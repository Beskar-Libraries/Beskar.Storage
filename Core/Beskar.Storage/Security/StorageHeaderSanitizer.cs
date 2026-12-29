using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Security;

/// <summary>
/// RFC 9110 header sanitization, strong ETag normalization/comparison, and byte-range bounds validation helpers.
/// </summary>
public static class StorageHeaderSanitizer
{
   /// <summary>Returns <see langword="true"/> when <paramref name="value"/> is null or contains only RFC 9110 visible ASCII and horizontal tabs.</summary>
   public static bool IsSafeOptionalHeaderValue(string? value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return true;
      }

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch != '\t' && (ch < 0x20 || ch > 0x7E))
         {
            return false;
         }
      }

      return true;
   }

   /// <summary>Returns <see langword="true"/> when <paramref name="value"/> is null or a syntactically valid, header-safe RFC 9110 media type.</summary>
   public static bool IsSafeOptionalContentType(string? value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return true;
      }

      if (!IsSafeOptionalHeaderValue(value))
      {
         return false;
      }

      var span = value.AsSpan();
      var semi = span.IndexOf(';');
      var mediaType = (semi >= 0 ? span[..semi] : span).Trim();
      var slash = mediaType.IndexOf('/');

      if (slash <= 0 || slash == mediaType.Length - 1)
      {
         return false;
      }

      var typePart = mediaType[..slash];
      var subTypePart = mediaType[(slash + 1)..];

      if (subTypePart.IndexOf('/') >= 0)
      {
         return false;
      }

      return IsValidMimeToken(typePart) && IsValidMimeToken(subTypePart);
   }

   /// <summary>Returns <see langword="true"/> when <paramref name="name"/> is a non-empty RFC 9110 HTTP header token.</summary>
   public static bool IsSafeHeaderName(string? name)
   {
      if (string.IsNullOrEmpty(name) || name.Length > 128)
      {
         return false;
      }

      for (var i = 0; i < name.Length; i++)
      {
         var ch = name[i];

         if (!((ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch is '-' or '_' or '.'))
         {
            return false;
         }
      }

      return true;
   }

   /// <summary>Formats a hexadecimal hash or opaque token as a quoted strong HTTP ETag.</summary>
   public static string FormatStrongETag(string tokenOrHex)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(tokenOrHex);
      var trimmed = tokenOrHex.Trim();

      if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
      {
         var inner = trimmed.AsSpan(1, trimmed.Length - 2);

         if (!IsSafeOpaqueTag(inner))
         {
            throw new ArgumentException("ETag value contains invalid characters.", nameof(tokenOrHex));
         }

         return trimmed;
      }

      if (!IsSafeOpaqueTag(trimmed.AsSpan()))
      {
         throw new ArgumentException("ETag value contains invalid characters.", nameof(tokenOrHex));
      }

      return $"\"{trimmed}\"";
   }

   /// <summary>Performs strict single strong ETag equality without wildcard, weak-tag, or list matching (suitable for multipart part verification).</summary>
   public static bool ExactStrongETagEquals(string? providedETag, string actualETag)
   {
      if (string.IsNullOrWhiteSpace(providedETag) || string.IsNullOrWhiteSpace(actualETag))
      {
         return false;
      }

      var provided = providedETag.AsSpan().Trim();
      var actual = actualETag.AsSpan().Trim();

      if (provided is "*" || IsWeakETag(provided) || IsWeakETag(actual))
      {
         return false;
      }

      if (provided.IndexOf(',') >= 0 && !(provided.Length >= 2 && provided[0] == '"' && provided[^1] == '"'))
      {
         return false;
      }

      var pUnquoted = UnquoteStrongETag(provided, out var pValid);
      var aUnquoted = UnquoteStrongETag(actual, out var aValid);

      if (!pValid || !aValid || pUnquoted.IsEmpty || pUnquoted.Length != aUnquoted.Length)
      {
         return false;
      }

      return pUnquoted.SequenceEqual(aUnquoted);
   }

   /// <summary>Performs constant-time case-insensitive equality on ASCII hexadecimal digests (such as SHA-256 checksums).</summary>
   public static bool FixedTimeHexEquals(string? left, string? right)
   {
      if (string.IsNullOrEmpty(left) || string.IsNullOrEmpty(right) || left.Length != right.Length)
      {
         return false;
      }

      var len = left.Length;
      Span<byte> stackLeft = stackalloc byte[128];
      Span<byte> stackRight = stackalloc byte[128];
      using var leftOwner = len <= 128 ? new SpanOwner<byte>(stackLeft[..len]) : new SpanOwner<byte>(len, clearArray: false);
      using var rightOwner = len <= 128 ? new SpanOwner<byte>(stackRight[..len]) : new SpanOwner<byte>(len, clearArray: false);
      var lSpan = leftOwner.Span;
      var rSpan = rightOwner.Span;

      for (var i = 0; i < len; i++)
      {
         var lc = left[i];
         var rc = right[i];

         if (lc > 0x7F || rc > 0x7F)
         {
            return false;
         }

         lSpan[i] = (byte)(lc is >= 'A' and <= 'Z' ? lc + 32 : lc);
         rSpan[i] = (byte)(rc is >= 'A' and <= 'Z' ? rc + 32 : rc);
      }

      return CryptographicOperations.FixedTimeEquals(lSpan, rSpan);
   }

   /// <summary>Compares an HTTP <c>If-Match</c> or <c>If-None-Match</c> header list against an entity ETag per RFC 9110.</summary>
   public static bool ETagMatches(string? headerValue, string actualETag, bool strongComparison = false)
   {
      if (string.IsNullOrWhiteSpace(headerValue))
      {
         return false;
      }

      var headerSpan = headerValue.AsSpan().Trim();

      if (headerSpan is "*")
      {
         return true;
      }

      var actualTrimmed = actualETag.AsSpan().Trim();

      if (strongComparison && IsWeakETag(actualTrimmed))
      {
         return false;
      }

      var normalizedActual = UnquoteETag(actualTrimmed);

      while (!headerSpan.IsEmpty)
      {
         var comma = FindUnquotedComma(headerSpan);
         var candidate = comma >= 0 ? headerSpan[..comma].Trim() : headerSpan.Trim();
         headerSpan = comma >= 0 ? headerSpan[(comma + 1)..] : [];

         if (candidate.IsEmpty)
         {
            continue;
         }

         if (candidate is "*")
         {
            return true;
         }

         if (strongComparison && IsWeakETag(candidate))
         {
            continue;
         }

         if (UnquoteETag(candidate).SequenceEqual(normalizedActual))
         {
            return true;
         }
      }

      return false;
   }

   /// <summary>Evaluates RFC 9110 <c>If-Unmodified-Since</c> (precondition) and <c>If-Modified-Since</c> (not-modified) date conditions.</summary>
   public static (bool PreconditionFailed, bool NotModified) EvaluateConditionalDates(
      DateTimeOffset lastModifiedUtc,
      DateTimeOffset? ifUnmodifiedSince,
      DateTimeOffset? ifModifiedSince,
      bool hasIfMatch,
      bool hasIfNoneMatch)
   {
      var truncatedModified = TruncateToSeconds(lastModifiedUtc);

      if (!hasIfMatch && ifUnmodifiedSince is not null)
      {
         if (truncatedModified > TruncateToSeconds(ifUnmodifiedSince.Value))
         {
            return (PreconditionFailed: true, NotModified: false);
         }
      }

      if (!hasIfNoneMatch && ifModifiedSince is not null)
      {
         if (truncatedModified <= TruncateToSeconds(ifModifiedSince.Value))
         {
            return (PreconditionFailed: false, NotModified: true);
         }
      }

      return (PreconditionFailed: false, NotModified: false);
   }

   /// <summary>Formats a 32-byte SHA-256 digest into both its lowercase hex string and strong quoted HTTP ETag.</summary>
   public static string FormatStrongETagFromSha256(ReadOnlySpan<byte> sha256Digest, out string sha256Hex)
   {
      sha256Hex = Convert.ToHexStringLower(sha256Digest);
      return string.Create(sha256Hex.Length + 2, sha256Hex, static (dst, hex) =>
      {
         dst[0] = '"';
         hex.AsSpan().CopyTo(dst[1..]);
         dst[^1] = '"';
      });
   }

   /// <summary>Validates and resolves a byte-range or suffix-range request against a blob's total length.</summary>
   public static Result<(long Start, long End, long Length), StorageError> ResolveByteRange(
      long totalLength,
      long? rangeStart,
      long? rangeLength,
      string? storeName = null,
      string? key = null,
      long? suffixLength = null)
   {
      if (rangeStart is null && rangeLength is null && suffixLength is null)
      {
         var fullEnd = totalLength > 0 ? totalLength - 1 : 0;
         return new((0, fullEnd, totalLength));
      }

      if (suffixLength is not null)
      {
         if (rangeStart is not null || rangeLength is not null)
         {
            return new(StorageError.InvalidRange("Suffix byte range cannot be combined with explicit range start or length.", storeName, key));
         }

         if (suffixLength.Value <= 0 || totalLength == 0)
         {
            return new(StorageError.InvalidRange("Requested suffix byte range is not satisfiable.", storeName, key));
         }

         var effectiveSuffix = Math.Min(suffixLength.Value, totalLength);
         var suffixStart = totalLength - effectiveSuffix;
         var suffixEnd = totalLength - 1;
         return new((suffixStart, suffixEnd, effectiveSuffix));
      }

      if (totalLength == 0)
      {
         return new(StorageError.InvalidRange("Cannot serve a byte range from an empty blob.", storeName, key));
      }

      var start = rangeStart ?? 0;

      if (start < 0 || start >= totalLength)
      {
         return new(StorageError.InvalidRange("Requested range start is outside the blob bounds.", storeName, key));
      }

      if (rangeLength is <= 0)
      {
         return new(StorageError.InvalidRange("Requested range length must be greater than zero.", storeName, key));
      }

      var maxRemaining = totalLength - start;
      var effectiveLength = rangeLength is null ? maxRemaining : Math.Min(rangeLength.Value, maxRemaining);
      var end = start + effectiveLength - 1;

      return new((start, end, effectiveLength));
   }

   private static bool IsWeakETag(ReadOnlySpan<char> etag)
      => etag.StartsWith("W/", StringComparison.OrdinalIgnoreCase);

   private static DateTimeOffset TruncateToSeconds(DateTimeOffset utc)
   {
      var u = utc.ToUniversalTime();
      return new DateTimeOffset(u.UtcTicks - (u.UtcTicks % TimeSpan.TicksPerSecond), TimeSpan.Zero);
   }

   private static int FindUnquotedComma(ReadOnlySpan<char> span)
   {
      var inQuotes = false;

      for (var i = 0; i < span.Length; i++)
      {
         var ch = span[i];

         if (ch == '"')
         {
            inQuotes = !inQuotes;
         }
         else if (ch == ',' && !inQuotes)
         {
            return i;
         }
      }

      return -1;
   }

   private static ReadOnlySpan<char> UnquoteETag(ReadOnlySpan<char> etag)
   {
      etag = etag.Trim();

      if (etag.StartsWith("W/", StringComparison.OrdinalIgnoreCase))
      {
         etag = etag[2..].Trim();
      }

      if (etag.Length >= 2 && etag[0] == '"' && etag[^1] == '"')
      {
         etag = etag[1..^1];
      }

      return etag;
   }

   private static ReadOnlySpan<char> UnquoteStrongETag(ReadOnlySpan<char> etag, out bool isValid)
   {
      if (etag.Length >= 2 && etag[0] == '"' && etag[^1] == '"')
      {
         var inner = etag[1..^1];
         isValid = IsSafeOpaqueTag(inner);
         return inner;
      }

      isValid = IsSafeOpaqueTag(etag);
      return etag;
   }

   private static bool IsSafeOpaqueTag(ReadOnlySpan<char> value)
   {
      if (value.IsEmpty)
      {
         return false;
      }

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch == '"' || ch < 0x21 || ch > 0x7E)
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsValidMimeToken(ReadOnlySpan<char> token)
   {
      if (token.IsEmpty || token.Length > 127)
      {
         return false;
      }

      for (var i = 0; i < token.Length; i++)
      {
         var ch = token[i];
         var valid = (ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch is '!' or '#' or '$' or '&' or '-' or '^' or '_' or '.' or '+';

         if (!valid)
         {
            return false;
         }
      }

      return true;
   }
}
