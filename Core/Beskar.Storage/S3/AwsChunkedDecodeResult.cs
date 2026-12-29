using System.Collections.ObjectModel;

namespace Beskar.Storage.S3;

/// <summary>
/// Represents the outcome of decoding and verifying an AWS S3 <c>aws-chunked</c> streaming request body.
/// </summary>
public sealed record AwsChunkedDecodeResult
{
   /// <summary>Gets a value indicating whether decoding and all signature/checksum verifications succeeded.</summary>
   public required bool IsSuccess { get; init; }

   /// <summary>Gets the decoded raw object payload bytes when <see cref="IsSuccess"/> is true.</summary>
   public byte[] Payload { get; init; } = [];

   /// <summary>Gets verified trailing checksum headers (for example <c>x-amz-checksum-crc64nvme</c>) to echo in responses.</summary>
   public IReadOnlyDictionary<string, string> VerifiedChecksums { get; init; } = ReadOnlyDictionary<string, string>.Empty;

   /// <summary>Gets the HTTP status code to return when <see cref="IsSuccess"/> is false.</summary>
   public int ErrorStatusCode { get; init; }

   /// <summary>Gets the S3 XML error code when <see cref="IsSuccess"/> is false.</summary>
   public string? ErrorCode { get; init; }

   /// <summary>Gets the human-readable error message when <see cref="IsSuccess"/> is false.</summary>
   public string? ErrorMessage { get; init; }

   /// <summary>Creates a successful decode result.</summary>
   public static AwsChunkedDecodeResult Ok(byte[] payload, IReadOnlyDictionary<string, string>? verifiedChecksums = null)
      => new()
      {
         IsSuccess = true,
         Payload = payload,
         VerifiedChecksums = verifiedChecksums ?? ReadOnlyDictionary<string, string>.Empty
      };

   /// <summary>Creates a failed decode result with S3-compatible error metadata.</summary>
   public static AwsChunkedDecodeResult Fail(int statusCode, string code, string message)
      => new()
      {
         IsSuccess = false,
         ErrorStatusCode = statusCode,
         ErrorCode = code,
         ErrorMessage = message
      };
}
