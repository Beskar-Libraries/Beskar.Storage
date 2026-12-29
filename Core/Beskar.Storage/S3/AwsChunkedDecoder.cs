using System.Text;

namespace Beskar.Storage.S3;

/// <summary>
/// Span-first decoder and cryptographic verifier for AWS S3 <c>aws-chunked</c> transfer encoding across
/// <c>STREAMING-UNSIGNED-PAYLOAD-TRAILER</c>, <c>STREAMING-AWS4-HMAC-SHA256-PAYLOAD</c>,
/// and <c>STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER</c>.
/// </summary>
public static class AwsChunkedDecoder
{
   private const int MaxTrailerLines = 32;

   /// <summary>Returns true when <paramref name="declaredSha256"/> selects an AWS S3 <c>aws-chunked</c> streaming mode.</summary>
   public static bool IsStreamingPayloadMode(string? declaredSha256)
      => string.Equals(declaredSha256, AwsSigV4Signer.StreamingUnsignedPayloadTrailer, StringComparison.Ordinal)
         || string.Equals(declaredSha256, AwsSigV4Signer.StreamingSignedPayload, StringComparison.Ordinal)
         || string.Equals(declaredSha256, AwsSigV4Signer.StreamingSignedPayloadTrailer, StringComparison.Ordinal);

   /// <summary>
   /// Decodes an <c>aws-chunked</c> wire body, validating chunk boundaries, optional <c>x-amz-decoded-content-length</c>,
   /// rolling SigV4 chunk and trailer signatures (for signed streaming modes), and trailing S3 checksums.
   /// </summary>
   public static AwsChunkedDecodeResult Decode(
      ReadOnlySpan<byte> wireBody,
      string declaredSha256,
      long? declaredDecodedLength,
      string? declaredTrailerHeader,
      long maxDecodedBytes,
      AwsSigV4Signer? signer = null,
      AwsSigV4VerifiedRequest verifiedRequest = default)
   {
      var isUnsignedTrailer = string.Equals(declaredSha256, AwsSigV4Signer.StreamingUnsignedPayloadTrailer, StringComparison.Ordinal);
      var isSignedNoTrailer = string.Equals(declaredSha256, AwsSigV4Signer.StreamingSignedPayload, StringComparison.Ordinal);
      var isSignedTrailer = string.Equals(declaredSha256, AwsSigV4Signer.StreamingSignedPayloadTrailer, StringComparison.Ordinal);

      if (!isUnsignedTrailer && !isSignedNoTrailer && !isSignedTrailer)
      {
         return AwsChunkedDecodeResult.Fail(400, "InvalidArgument", "Unsupported x-amz-content-sha256 streaming mode.");
      }

      var requiresChunkSignatures = isSignedNoTrailer || isSignedTrailer;
      var allowsTrailers = isUnsignedTrailer || isSignedTrailer;

      if (requiresChunkSignatures && (signer is null || string.IsNullOrEmpty(verifiedRequest.SignatureHex)))
      {
         return AwsChunkedDecodeResult.Fail(403, "SignatureDoesNotMatch", "Missing SigV4 seed signature for signed chunked upload.");
      }

      if (declaredDecodedLength is < 0)
      {
         return AwsChunkedDecodeResult.Fail(400, "InvalidArgument", "x-amz-decoded-content-length must be non-negative.");
      }

      if (declaredDecodedLength is not null && declaredDecodedLength.Value > maxDecodedBytes)
      {
         return AwsChunkedDecodeResult.Fail(413, "EntityTooLarge", "Declared decoded content length exceeds gateway maximum limit.");
      }

      var initialCapacity = declaredDecodedLength is > 0 and <= 4 * 1024 * 1024
         ? (int)declaredDecodedLength.Value
         : Math.Min(wireBody.Length, 65536);

      using var output = new MemoryStream(initialCapacity);
      var pos = 0;
      var previousSignature = verifiedRequest.SignatureHex;
      var sawTerminatingChunk = false;
      long decodedLength = 0;

      while (pos < wireBody.Length)
      {
         var crlfRel = FindCrlf(wireBody[pos..]);

         if (crlfRel <= 0)
         {
            return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Malformed aws-chunked header line.");
         }

         var headerLine = wireBody.Slice(pos, crlfRel);
         pos += crlfRel + 2;

         if (!TryParseChunkHeader(headerLine, requiresChunkSignatures, out var chunkSize, out var chunkSignature))
         {
            return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Invalid aws-chunked chunk size or chunk signature header.");
         }

         if (chunkSize > maxDecodedBytes - decodedLength)
         {
            return AwsChunkedDecodeResult.Fail(413, "EntityTooLarge", "Decoded aws-chunked payload exceeds gateway maximum limit.");
         }

         if (chunkSize > wireBody.Length - pos - 2 && chunkSize > 0)
         {
            return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Truncated aws-chunked payload chunk.");
         }

         if (chunkSize == 0)
         {
            if (requiresChunkSignatures && signer is not null)
            {
               if (chunkSignature is null
                  || !signer.VerifyChunkSignature(verifiedRequest.AmzDate, verifiedRequest.DateStamp, previousSignature, [], chunkSignature))
               {
                  return AwsChunkedDecodeResult.Fail(403, "SignatureDoesNotMatch", "Final chunk signature verification failed.");
               }

               previousSignature = chunkSignature;
            }

            sawTerminatingChunk = true;
            break;
         }

         var chunkInt = (int)chunkSize;
         var chunkSpan = wireBody.Slice(pos, chunkInt);
         pos += chunkInt;

         if (pos + 1 >= wireBody.Length || wireBody[pos] != (byte)'\r' || wireBody[pos + 1] != (byte)'\n')
         {
            return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Missing CRLF terminator after aws-chunked chunk data.");
         }

         pos += 2;

         if (requiresChunkSignatures && signer is not null)
         {
            if (chunkSignature is null
               || !signer.VerifyChunkSignature(verifiedRequest.AmzDate, verifiedRequest.DateStamp, previousSignature, chunkSpan, chunkSignature))
            {
               return AwsChunkedDecodeResult.Fail(403, "SignatureDoesNotMatch", "Chunk signature verification failed.");
            }

            previousSignature = chunkSignature;
         }

         output.Write(chunkSpan);
         decodedLength += chunkSize;
      }

      if (!sawTerminatingChunk)
      {
         return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Missing zero-length terminating aws-chunked chunk.");
      }

      var trailers = new List<(string Name, string Value)>(4);
      string? providedTrailerSignature = null;
      var sawEndBlankLine = false;

      while (pos < wireBody.Length)
      {
         var crlfRel = FindCrlf(wireBody[pos..]);

         if (crlfRel < 0)
         {
            return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Unterminated aws-chunked trailer section.");
         }

         if (crlfRel == 0)
         {
            pos += 2;
            sawEndBlankLine = true;
            break;
         }

         if (!allowsTrailers || trailers.Count >= MaxTrailerLines)
         {
            return AwsChunkedDecodeResult.Fail(400, "InvalidRequest", "Unexpected trailing headers in aws-chunked stream.");
         }

         var trailerLine = Encoding.ASCII.GetString(wireBody.Slice(pos, crlfRel));
         pos += crlfRel + 2;

         var colon = trailerLine.IndexOf(':');

         if (colon <= 0)
         {
            return AwsChunkedDecodeResult.Fail(400, "InvalidRequest", "Malformed aws-chunked trailer header.");
         }

         var name = trailerLine[..colon].Trim().ToLowerInvariant();
         var val = trailerLine[(colon + 1)..].Trim();

         if (string.Equals(name, "x-amz-trailer-signature", StringComparison.Ordinal))
         {
            if (!isSignedTrailer || providedTrailerSignature is not null)
            {
               return AwsChunkedDecodeResult.Fail(400, "InvalidRequest", "Unexpected or duplicate x-amz-trailer-signature.");
            }

            providedTrailerSignature = val;
         }
         else
         {
            trailers.Add((name, val));
         }
      }

      if (!sawEndBlankLine || pos != wireBody.Length)
      {
         return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Missing final CRLF or unexpected trailing bytes after aws-chunked stream.");
      }

      if (declaredDecodedLength is not null && declaredDecodedLength.Value != decodedLength)
      {
         return AwsChunkedDecodeResult.Fail(400, "IncompleteBody", "Decoded byte length did not match x-amz-decoded-content-length.");
      }

      if (isSignedTrailer && signer is not null)
      {
         if (string.IsNullOrEmpty(providedTrailerSignature)
            || !signer.VerifyTrailerSignature(verifiedRequest.AmzDate, verifiedRequest.DateStamp, previousSignature, trailers, providedTrailerSignature))
         {
            return AwsChunkedDecodeResult.Fail(403, "SignatureDoesNotMatch", "Trailing header signature verification failed.");
         }
      }

      var decodedBytes = output.ToArray();
      var verifiedChecksums = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      if (!string.IsNullOrWhiteSpace(declaredTrailerHeader))
      {
         var declaredNames = declaredTrailerHeader.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

         for (var i = 0; i < declaredNames.Length; i++)
         {
            var expectedName = declaredNames[i].ToLowerInvariant();
            var found = false;

            for (var j = 0; j < trailers.Count; j++)
            {
               if (string.Equals(trailers[j].Name, expectedName, StringComparison.Ordinal))
               {
                  found = true;
                  break;
               }
            }

            if (!found)
            {
               return AwsChunkedDecodeResult.Fail(400, "InvalidRequest", $"Declared trailer header '{expectedName}' was missing from aws-chunked stream.");
            }
         }
      }

      for (var i = 0; i < trailers.Count; i++)
      {
         var (name, val) = trailers[i];

         if (S3ChecksumHelper.IsChecksumHeader(name))
         {
            if (!S3ChecksumHelper.VerifyHeader(name, val, decodedBytes))
            {
               return AwsChunkedDecodeResult.Fail(400, "BadDigest", $"Trailing checksum header '{name}' did not match decoded payload.");
            }

            verifiedChecksums[name] = val;
         }
      }

      return AwsChunkedDecodeResult.Ok(decodedBytes, verifiedChecksums);
   }

   /// <summary>
   /// Strips the transport-only <c>aws-chunked</c> token from an HTTP <c>Content-Encoding</c> header value.
   /// </summary>
   public static string? StripAwsChunkedContentEncoding(string? rawContentEncoding)
   {
      if (string.IsNullOrWhiteSpace(rawContentEncoding))
      {
         return null;
      }

      var parts = rawContentEncoding.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
      List<string>? remaining = null;

      for (var i = 0; i < parts.Length; i++)
      {
         if (!string.Equals(parts[i], "aws-chunked", StringComparison.OrdinalIgnoreCase))
         {
            remaining ??= new List<string>(parts.Length);
            remaining.Add(parts[i]);
         }
      }

      return remaining is null ? null : string.Join(", ", remaining);
   }

   private static int FindCrlf(ReadOnlySpan<byte> span)
   {
      var offset = 0;

      while (offset < span.Length)
      {
         var idx = span[offset..].IndexOf((byte)'\r');

         if (idx < 0)
         {
            return -1;
         }

         var abs = offset + idx;

         if (abs + 1 < span.Length && span[abs + 1] == (byte)'\n')
         {
            return abs;
         }

         offset = abs + 1;
      }

      return -1;
   }

   private static bool TryParseChunkHeader(
      ReadOnlySpan<byte> headerLine,
      bool requiresChunkSignature,
      out long chunkSize,
      out string? chunkSignature)
   {
      chunkSize = 0;
      chunkSignature = null;

      var semi = headerLine.IndexOf((byte)';');
      var sizeSpan = semi >= 0 ? headerLine[..semi] : headerLine;

      if (sizeSpan.IsEmpty || sizeSpan.Length > 16)
      {
         return false;
      }

      ulong parsedSize = 0;

      for (var i = 0; i < sizeSpan.Length; i++)
      {
         var b = sizeSpan[i];
         uint nibble;

         if (b is >= (byte)'0' and <= (byte)'9')
         {
            nibble = (uint)(b - (byte)'0');
         }
         else if (b is >= (byte)'a' and <= (byte)'f')
         {
            nibble = (uint)(b - (byte)'a' + 10);
         }
         else if (b is >= (byte)'A' and <= (byte)'F')
         {
            nibble = (uint)(b - (byte)'A' + 10);
         }
         else
         {
            return false;
         }

         if (parsedSize > (ulong)(long.MaxValue >> 4))
         {
            return false;
         }

         parsedSize = (parsedSize << 4) | nibble;
      }

      chunkSize = (long)parsedSize;

      if (semi < 0)
      {
         return !requiresChunkSignature;
      }

      if (!requiresChunkSignature)
      {
         return false;
      }

      var extSpan = headerLine[(semi + 1)..];
      var extText = Encoding.ASCII.GetString(extSpan);
      const string SigPrefix = "chunk-signature=";

      if (!extText.StartsWith(SigPrefix, StringComparison.Ordinal))
      {
         return false;
      }

      var sig = extText[SigPrefix.Length..];

      if (sig.Length != 64)
      {
         return false;
      }

      chunkSignature = sig;
      return true;
   }
}
