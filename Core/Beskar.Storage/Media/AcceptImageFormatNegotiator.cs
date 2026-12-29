using System.Globalization;
using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Media;

/// <summary>
/// Allocation-free HTTP <c>Accept</c> header parser selecting modern raster formats (<c>image/avif</c>, <c>image/webp</c>)
/// by RFC 9110 quality weights supported by both the client and the active <c>IImageProcessor</c>.
/// </summary>
public static class AcceptImageFormatNegotiator
{
   /// <summary>Negotiates the preferred output format when the requested format is <see cref="ImageOutputFormat.Original"/>.</summary>
   public static ImageOutputFormat Negotiate(
      ReadOnlySpan<char> acceptHeader,
      ImageOutputFormat requestedFormat,
      IReadOnlySet<ImageOutputFormat> supportedFormats)
   {
      if (requestedFormat != ImageOutputFormat.Original)
      {
         return requestedFormat;
      }

      if (acceptHeader.IsEmpty)
      {
         return ImageOutputFormat.Original;
      }

      var avifQ = supportedFormats.Contains(ImageOutputFormat.Avif)
         ? GetQualityWeight(acceptHeader, "image/avif")
         : 0.0;

      var webpQ = supportedFormats.Contains(ImageOutputFormat.WebP)
         ? GetQualityWeight(acceptHeader, "image/webp")
         : 0.0;

      if (avifQ <= 0.0 && webpQ <= 0.0)
      {
         return ImageOutputFormat.Original;
      }

      return avifQ >= webpQ ? ImageOutputFormat.Avif : ImageOutputFormat.WebP;
   }

   /// <summary>Maps an <see cref="ImageOutputFormat"/> to its standard MIME content type.</summary>
   public static string ToMimeType(ImageOutputFormat format, string fallbackMimeType = "image/jpeg")
      => format switch
      {
         ImageOutputFormat.Avif => "image/avif",
         ImageOutputFormat.WebP => "image/webp",
         ImageOutputFormat.Png => "image/png",
         ImageOutputFormat.Jpeg => "image/jpeg",
         ImageOutputFormat.Gif => "image/gif",
         _ => fallbackMimeType
      };

   /// <summary>Maps an <see cref="ImageOutputFormat"/> to its canonical file extension.</summary>
   public static string ToExtension(ImageOutputFormat format)
      => format switch
      {
         ImageOutputFormat.Avif => ".avif",
         ImageOutputFormat.WebP => ".webp",
         ImageOutputFormat.Png => ".png",
         ImageOutputFormat.Jpeg => ".jpg",
         ImageOutputFormat.Gif => ".gif",
         _ => ".img"
      };

   private static double GetQualityWeight(ReadOnlySpan<char> acceptHeader, ReadOnlySpan<char> mediaType)
   {
      var remaining = acceptHeader;
      var best = 0.0;

      while (!remaining.IsEmpty)
      {
         var comma = FindUnquotedComma(remaining);
         var segment = comma >= 0 ? remaining[..comma].Trim() : remaining.Trim();
         remaining = comma >= 0 ? remaining[(comma + 1)..] : [];

         var semi = FindUnquotedSemicolon(segment);
         var typePart = semi >= 0 ? segment[..semi].Trim() : segment;

         if (!typePart.Equals(mediaType, StringComparison.OrdinalIgnoreCase))
         {
            continue;
         }

         var q = 1.0;

         if (semi >= 0)
         {
            var paramsSpan = segment[(semi + 1)..];

            while (!paramsSpan.IsEmpty)
            {
               var nextSemi = FindUnquotedSemicolon(paramsSpan);
               var param = nextSemi >= 0 ? paramsSpan[..nextSemi].Trim() : paramsSpan.Trim();
               paramsSpan = nextSemi >= 0 ? paramsSpan[(nextSemi + 1)..] : [];

               if (param.StartsWith("q=", StringComparison.OrdinalIgnoreCase))
               {
                  if (!double.TryParse(param[2..].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed)
                     || double.IsNaN(parsed) || parsed < 0.0 || parsed > 1.0)
                  {
                     q = 0.0;
                  }
                  else
                  {
                     q = parsed;
                  }

                  break;
               }
            }
         }

         if (q > best)
         {
            best = q;
         }
      }

      return best;
   }

   private static int FindUnquotedComma(ReadOnlySpan<char> span)
      => FindUnquotedDelimiter(span, ',');

   private static int FindUnquotedSemicolon(ReadOnlySpan<char> span)
      => FindUnquotedDelimiter(span, ';');

   private static int FindUnquotedDelimiter(ReadOnlySpan<char> span, char delimiter)
   {
      var inQuotes = false;

      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (inQuotes)
         {
            if (ch == '\\' && i + 1 < span.Length)
            {
               i++;
               continue;
            }

            if (ch == '"')
            {
               inQuotes = false;
            }

            continue;
         }

         if (ch == '"')
         {
            inQuotes = true;
         }
         else if (ch == delimiter)
         {
            return i;
         }
      }

      return -1;
   }
}
