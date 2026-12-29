using System.Globalization;
using System.Text;
using System.Xml;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.S3;

/// <summary>
/// Zero-reflection, NativeAOT-safe XML parser and writer for S3 REST API payloads
/// (<c>ListObjectsV2</c>, multipart upload XML, batch <c>DeleteObjects</c>, and error responses).
/// </summary>
internal static class S3XmlParser
{
   private static readonly XmlReaderSettings ReaderSettings = new()
   {
      DtdProcessing = DtdProcessing.Prohibit,
      XmlResolver = null,
      IgnoreWhitespace = true,
      IgnoreComments = true
   };

   public static BlobListPage ParseListObjectsV2(string xml, string storeName, string? stripKeyPrefix)
   {
      var items = new List<BlobMetadata>();
      var prefixes = new List<string>();
      string? nextToken = null;
      var isTruncated = false;
      var urlEncoded = false;

      using var stringReader = new StringReader(xml);
      using var reader = XmlReader.Create(stringReader, ReaderSettings);

      var inContents = false;
      var inCommonPrefixes = false;
      string? activeLeaf = null;
      string? key = null;
      long size = 0;
      string? etag = null;
      var lastModified = DateTimeOffset.UtcNow;

      while (reader.Read())
      {
         if (reader.NodeType == XmlNodeType.Element)
         {
            switch (reader.LocalName)
            {
               case "Contents":
                  inContents = true;
                  key = null;
                  size = 0;
                  etag = null;
                  lastModified = DateTimeOffset.UtcNow;
                  activeLeaf = null;
                  break;

               case "CommonPrefixes":
                  inCommonPrefixes = true;
                  activeLeaf = null;
                  break;

               default:
                  activeLeaf = reader.IsEmptyElement ? null : reader.LocalName;
                  break;
            }
         }
         else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA)
         {
            var text = reader.Value;

            if (activeLeaf == "IsTruncated" && !inContents && !inCommonPrefixes)
            {
               isTruncated = string.Equals(text, "true", StringComparison.OrdinalIgnoreCase);
            }
            else if (activeLeaf == "EncodingType" && !inContents && !inCommonPrefixes)
            {
               urlEncoded = string.Equals(text, "url", StringComparison.OrdinalIgnoreCase);
            }
            else if (activeLeaf == "NextContinuationToken" && !inContents && !inCommonPrefixes)
            {
               nextToken = text;
            }
            else if (inContents)
            {
               switch (activeLeaf)
               {
                  case "Key":
                     key = urlEncoded ? DecodeS3UrlKey(text) : text;
                     break;
                  case "Size":
                     long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out size);
                     break;
                  case "ETag":
                     etag = text;
                     break;
                  case "LastModified":
                     DateTimeOffset.TryParse(
                        text,
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                        out lastModified);
                     break;
               }
            }
            else if (inCommonPrefixes && activeLeaf == "Prefix")
            {
               var decoded = urlEncoded ? DecodeS3UrlKey(text) : text;
               var logicalPrefix = StripPrefix(decoded, stripKeyPrefix);

               if (!string.IsNullOrEmpty(logicalPrefix))
               {
                  prefixes.Add(logicalPrefix);
               }
            }
         }
         else if (reader.NodeType == XmlNodeType.EndElement)
         {
            activeLeaf = null;

            if (reader.LocalName == "Contents" && inContents)
            {
               inContents = false;
               var logicalKey = StripPrefix(key, stripKeyPrefix);

               if (!string.IsNullOrEmpty(logicalKey) && BlobKey.TryParse(logicalKey, out var parsedKey))
               {
                  items.Add(new BlobMetadata
                  {
                     Key = parsedKey,
                     StoreName = storeName,
                     ContentLength = size,
                     ContentType = MagicMimeInspector.GetMimeTypeForExtension(parsedKey.AsSpan()),
                     ETag = string.IsNullOrWhiteSpace(etag) ? "\"\"" : StorageHeaderSanitizer.FormatStrongETag(etag),
                     CreatedAtUtc = lastModified,
                     LastModifiedUtc = lastModified
                  });
               }
            }
            else if (reader.LocalName == "CommonPrefixes")
            {
               inCommonPrefixes = false;
            }
         }
      }

      return new BlobListPage(items, prefixes, isTruncated ? nextToken : null, isTruncated);
   }

   public static string? ParseUploadId(string xml)
      => ReadSingleElementText(xml, "UploadId");

   public static string? ParseCompleteMultipartETag(string xml)
      => ReadSingleElementText(xml, "ETag");

   public static int CountDeleteErrors(string xml, int fallbackErrorCount = 1)
   {
      if (string.IsNullOrWhiteSpace(xml))
      {
         return 0;
      }

      try
      {
         using var stringReader = new StringReader(xml);
         using var reader = XmlReader.Create(stringReader, ReaderSettings);
         var errors = 0;

         while (reader.Read())
         {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Error")
            {
               errors++;
            }
         }

         return errors;
      }
      catch
      {
         // ignored
         return fallbackErrorCount;
      }
   }

   public static (string? Code, string? Message) ParseError(string xml)
   {
      if (string.IsNullOrWhiteSpace(xml))
      {
         return (null, null);
      }

      try
      {
         using var stringReader = new StringReader(xml);
         using var reader = XmlReader.Create(stringReader, ReaderSettings);
         var inError = false;
         string? code = null;
         string? message = null;
         string? leaf = null;
         StringBuilder? leafBuilder = null;

         while (reader.Read())
         {
            if (reader.NodeType == XmlNodeType.Element)
            {
               if (reader.LocalName == "Error")
               {
                  inError = true;
               }

               leaf = reader.IsEmptyElement ? null : reader.LocalName;
               leafBuilder = null;
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA)
            {
               if (inError && (leaf == "Code" || leaf == "Message"))
               {
                  leafBuilder ??= new StringBuilder();
                  leafBuilder.Append(reader.Value);
               }
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
               if (inError && leafBuilder is not null)
               {
                  if (leaf == "Code")
                  {
                     code = leafBuilder.ToString();
                  }
                  else if (leaf == "Message")
                  {
                     message = leafBuilder.ToString();
                  }
               }

               if (reader.LocalName == "Error")
               {
                  inError = false;
               }

               leaf = null;
               leafBuilder = null;
            }
         }

         return (code, message);
      }
      catch
      {
         // ignored
         return (null, null);
      }
   }

   public static string BuildCompleteMultipartXml(IReadOnlyList<MultipartPartInfo> orderedParts)
   {
      var sb = new StringBuilder(orderedParts.Count * 96 + 64);
      sb.Append("<CompleteMultipartUpload>");

      for (var i = 0; i < orderedParts.Count; i++)
      {
         var part = orderedParts[i];
         sb.Append("<Part><PartNumber>");
         sb.Append(part.PartNumber.ToString(CultureInfo.InvariantCulture));
         sb.Append("</PartNumber><ETag>");
         AppendXmlEscaped(sb, part.ETag);
         sb.Append("</ETag></Part>");
      }

      sb.Append("</CompleteMultipartUpload>");
      return sb.ToString();
   }

   public static string BuildDeleteObjectsXml(IReadOnlyList<string> fullObjectKeys)
   {
      var sb = new StringBuilder(fullObjectKeys.Count * 64 + 64);
      sb.Append("<Delete><Quiet>true</Quiet>");

      for (var i = 0; i < fullObjectKeys.Count; i++)
      {
         sb.Append("<Object><Key>");
         AppendXmlEscaped(sb, fullObjectKeys[i]);
         sb.Append("</Key></Object>");
      }

      sb.Append("</Delete>");
      return sb.ToString();
   }

   private static string? ReadSingleElementText(string xml, string localName)
   {
      using var stringReader = new StringReader(xml);
      using var reader = XmlReader.Create(stringReader, ReaderSettings);
      string? leaf = null;
      StringBuilder? sb = null;

      while (reader.Read())
      {
         if (reader.NodeType == XmlNodeType.Element)
         {
            leaf = reader.IsEmptyElement ? null : reader.LocalName;
            sb = null;
         }
         else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA && leaf == localName)
         {
            sb ??= new StringBuilder();
            sb.Append(reader.Value);
         }
         else if (reader.NodeType == XmlNodeType.EndElement)
         {
            if (leaf == localName && sb is not null)
            {
               return sb.ToString();
            }

            leaf = null;
            sb = null;
         }
      }

      return null;
   }

   private static void AppendXmlEscaped(StringBuilder sb, string value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         switch (ch)
         {
            case '&':
               sb.Append("&amp;");
               break;
            case '<':
               sb.Append("&lt;");
               break;
            case '>':
               sb.Append("&gt;");
               break;
            case '"':
               sb.Append("&quot;");
               break;
            case '\'':
               sb.Append("&apos;");
               break;
            default:
               sb.Append(ch);
               break;
         }
      }
   }

   private static string? StripPrefix(string? rawKey, string? stripKeyPrefix)
   {
      if (string.IsNullOrEmpty(rawKey))
      {
         return null;
      }

      if (string.IsNullOrEmpty(stripKeyPrefix))
      {
         return rawKey;
      }

      return rawKey.StartsWith(stripKeyPrefix, StringComparison.Ordinal)
         ? rawKey[stripKeyPrefix.Length..]
         : null;
   }

   private static string DecodeS3UrlKey(string value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return value;
      }

      var replaced = value.Replace('+', ' ');

      try
      {
         return Uri.UnescapeDataString(replaced);
      }
      catch (UriFormatException)
      {
         return value;
      }
   }
}
