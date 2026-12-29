using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;

namespace Beskar.Storage.Contracts.Primitives;

/// <summary>
/// Canonical, path-traversal-proof blob key validated across POSIX, Windows, SQL, and S3 bucket rules.
/// Keys use forward slashes (<c>/</c>), contain no leading or trailing slash, no empty or dot segments,
/// no control characters or backslashes, and no Windows reserved device names.
/// </summary>
public readonly record struct BlobKey : IComparable<BlobKey>, ISpanFormattable, ISpanParsable<BlobKey>
{
   /// <summary>Maximum permitted UTF-8 byte length for a canonical blob key.</summary>
   public const int MaxUtf8ByteLength = 1024;

   /// <summary>Maximum permitted path segment depth for a canonical blob key.</summary>
   public const int MaxSegmentDepth = 64;

   private readonly string? _value;

   private BlobKey(string value)
   {
      _value = value;
   }

   /// <summary>Gets the canonical normalized key text.</summary>
   public string Value => _value ?? string.Empty;

   /// <summary>Gets a value indicating whether this instance is uninitialized or empty.</summary>
   public bool IsEmpty => string.IsNullOrEmpty(_value);

   /// <summary>Gets the character span of the canonical key.</summary>
   public ReadOnlySpan<char> AsSpan() => Value.AsSpan();

   /// <summary>Parses and validates <paramref name="rawKey"/>, throwing an <see cref="ArgumentException"/> on failure.</summary>
   public static BlobKey Parse(string rawKey)
   {
      var result = TryCreate(rawKey);

      if (result.Failed)
      {
         throw new ArgumentException(result.Error.Message, nameof(rawKey));
      }

      return result.Success;
   }

   /// <summary>Parses and validates <paramref name="rawKey"/>, throwing a <see cref="FormatException"/> on failure.</summary>
   public static BlobKey Parse(string rawKey, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(rawKey);
      return Parse(rawKey.AsSpan(), provider);
   }

   /// <summary>Parses and validates <paramref name="rawKey"/>, throwing a <see cref="FormatException"/> on failure.</summary>
   public static BlobKey Parse(ReadOnlySpan<char> rawKey, IFormatProvider? provider)
   {
      var result = TryCreate(rawKey);

      if (result.Failed)
      {
         throw new FormatException(result.Error.Message);
      }

      return result.Success;
   }

   /// <summary>Attempts to validate and construct a canonical <see cref="BlobKey"/> from <paramref name="rawKey"/>.</summary>
   public static Result<BlobKey, StorageError> TryCreate(ReadOnlySpan<char> rawKey)
   {
      if (rawKey.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      if (rawKey[0] == '/' || rawKey[^1] == '/')
      {
         return new(StorageError.InvalidKey("Blob key must not start or end with '/'."));
      }

      var utf8Bytes = Encoding.UTF8.GetByteCount(rawKey);

      if (utf8Bytes is 0 or > MaxUtf8ByteLength)
      {
         return new(StorageError.InvalidKey(
            $"Blob key UTF-8 length must be between 1 and {MaxUtf8ByteLength.ToString(CultureInfo.InvariantCulture)} bytes."));
      }

      var segmentStart = 0;
      var segmentCount = 0;

      for (var i = 0; i <= rawKey.Length; i++)
      {
         var atEnd = i == rawKey.Length;

         if (!atEnd)
         {
            var ch = rawKey[i];

            if (char.IsHighSurrogate(ch))
            {
               if (i + 1 >= rawKey.Length || !char.IsLowSurrogate(rawKey[i + 1]))
               {
                  return new(StorageError.InvalidKey($"Blob key contains an unpaired UTF-16 surrogate at index {i.ToString(CultureInfo.InvariantCulture)}."));
               }
            }
            else if (char.IsLowSurrogate(ch))
            {
               if (i == 0 || !char.IsHighSurrogate(rawKey[i - 1]))
               {
                  return new(StorageError.InvalidKey($"Blob key contains an unpaired UTF-16 surrogate at index {i.ToString(CultureInfo.InvariantCulture)}."));
               }
            }

            if (ch == '\\' || ch == '\0' || ch == '?' || ch == '#' || ch == ':' || ch == '*' || ch == '"' || ch == '<' || ch == '>' || ch == '|' || char.IsControl(ch) || IsBidiOverrideChar(ch))
            {
               return new(StorageError.InvalidKey($"Blob key contains forbidden character at index {i.ToString(CultureInfo.InvariantCulture)}."));
            }
         }

         if (!atEnd && rawKey[i] != '/')
         {
            continue;
         }

         var segment = rawKey[segmentStart..i];

         if (segment.IsEmpty)
         {
            return new(StorageError.InvalidKey("Blob key must not contain empty path segments ('//')."));
         }

         segmentCount++;

         if (segmentCount > MaxSegmentDepth)
         {
            return new(StorageError.InvalidKey(
               $"Blob key exceeds maximum depth of {MaxSegmentDepth.ToString(CultureInfo.InvariantCulture)} segments."));
         }

         if (segment.SequenceEqual(".") || segment.SequenceEqual(".."))
         {
            return new(StorageError.InvalidKey("Blob key must not contain '.' or '..' traversal segments."));
         }

         if (segment[^1] == ' ' || segment[^1] == '.' || segment[0] == ' ')
         {
            return new(StorageError.InvalidKey("Blob key segments must not start with spaces or end with spaces or dots."));
         }

         if (IsWindowsReservedSegment(segment))
         {
            return new(StorageError.InvalidKey("Blob key contains a reserved operating system device name."));
         }

         segmentStart = i + 1;
      }

      return new(new BlobKey(rawKey.ToString()));
   }

   /// <summary>Attempts to parse <paramref name="rawKey"/> into a <see cref="BlobKey"/>.</summary>
   public static bool TryParse(ReadOnlySpan<char> rawKey, out BlobKey key)
   {
      var result = TryCreate(rawKey);

      if (result.HasValue)
      {
         key = result.Success;
         return true;
      }

      key = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out BlobKey result)
   {
      if (s is not null)
      {
         return TryParse(s.AsSpan(), out result);
      }

      result = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out BlobKey result)
      => TryParse(s, out result);

   /// <summary>Combines a directory prefix and relative key segment into a validated <see cref="BlobKey"/>.</summary>
   public static Result<BlobKey, StorageError> Combine(ReadOnlySpan<char> prefix, ReadOnlySpan<char> child)
   {
      var trimmedPrefix = prefix.Trim('/');
      var trimmedChild = child.Trim('/');

      if (trimmedChild.IsEmpty)
      {
         return new(StorageError.InvalidKey("Child blob key must not be empty."));
      }

      if (trimmedPrefix.IsEmpty)
      {
         return TryCreate(trimmedChild);
      }

      var totalLength = trimmedPrefix.Length + 1 + trimmedChild.Length;
      Span<char> stack = stackalloc char[256];
      using var owner = totalLength <= 256
         ? new SpanOwner<char>(stack[..totalLength])
         : new SpanOwner<char>(totalLength, clearArray: false);

      trimmedPrefix.CopyTo(owner.Span);
      owner.Span[trimmedPrefix.Length] = '/';
      trimmedChild.CopyTo(owner.Span[(trimmedPrefix.Length + 1)..]);

      return TryCreate(owner.Span);
   }

   /// <summary>Gets the file name portion after the last slash.</summary>
   public ReadOnlySpan<char> GetFileName()
   {
      var span = AsSpan();
      var slash = span.LastIndexOf('/');
      return slash < 0 ? span : span[(slash + 1)..];
   }

   /// <summary>Gets the file extension including the leading dot, or an empty span if none exists.</summary>
   public ReadOnlySpan<char> GetExtension()
   {
      var fileName = GetFileName();
      var dot = fileName.LastIndexOf('.');
      return dot <= 0 || dot == fileName.Length - 1 ? [] : fileName[dot..];
   }

   /// <summary>Gets the parent directory prefix before the last slash, or an empty span at root.</summary>
   public ReadOnlySpan<char> GetDirectoryPrefix()
   {
      var span = AsSpan();
      var slash = span.LastIndexOf('/');
      return slash < 0 ? [] : span[..slash];
   }

   /// <summary>Writes the 32-byte SHA-256 digest of this canonical key into <paramref name="destination"/>.</summary>
   public void ComputeSha256(Span<byte> destination)
   {
      if (destination.Length < SHA256.HashSizeInBytes)
      {
         throw new ArgumentException("Destination buffer must be at least 32 bytes.", nameof(destination));
      }

      var span = AsSpan();
      var byteCount = Encoding.UTF8.GetByteCount(span);
      Span<byte> stack = stackalloc byte[256];
      using var owner = byteCount <= 256
         ? new SpanOwner<byte>(stack[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      Encoding.UTF8.GetBytes(span, owner.Span);
      SHA256.HashData(owner.Span, destination);
   }

   /// <summary>Computes a 64-character lowercase hexadecimal SHA-256 digest of this key.</summary>
   public string ComputeSha256Hex()
   {
      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      ComputeSha256(digest);
      return Convert.ToHexStringLower(digest);
   }

   /// <inheritdoc />
   public int CompareTo(BlobKey other) => string.CompareOrdinal(Value, other.Value);

   /// <inheritdoc />
   public bool Equals(BlobKey other) => string.Equals(Value, other.Value, StringComparison.Ordinal);

   /// <inheritdoc />
   public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

   /// <inheritdoc />
   public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = null)
   {
      var span = AsSpan();

      if (destination.Length < span.Length)
      {
         charsWritten = 0;
         return false;
      }

      span.CopyTo(destination);
      charsWritten = span.Length;
      return true;
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider) => Value;

   /// <inheritdoc />
   public override string ToString() => Value;

   /// <summary>Implicitly converts a <see cref="BlobKey"/> to its canonical string representation.</summary>
   public static implicit operator string(BlobKey key) => key.Value;

   private static bool IsBidiOverrideChar(char ch)
      => ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200E' or '\u200F' or '\u061C';

   private static bool IsWindowsReservedSegment(ReadOnlySpan<char> segment)
   {
      var dot = segment.IndexOf('.');
      var stem = (dot >= 0 ? segment[..dot] : segment).TrimEnd(' ');

      if (stem.Length == 3)
      {
         return stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
            || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase);
      }

      if (stem.Length == 4)
      {
         var last = stem[3];

         if (last is (< '1' or > '9') and not '\u00B9' and not '\u00B2' and not '\u00B3')
         {
            return false;
         }

         var prefix = stem[..3];
         return prefix.Equals("COM", StringComparison.OrdinalIgnoreCase)
            || prefix.Equals("LPT", StringComparison.OrdinalIgnoreCase);
      }

      if (stem.Length == 6)
      {
         return stem.Equals("CONIN$", StringComparison.OrdinalIgnoreCase);
      }

      if (stem.Length == 7)
      {
         return stem.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase);
      }

      return false;
   }
}
