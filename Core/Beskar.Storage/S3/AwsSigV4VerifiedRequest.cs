namespace Beskar.Storage.S3;

/// <summary>
/// Captures the verified authentication metadata of an incoming AWS SigV4 request,
/// enabling subsequent per-chunk and trailer signature verification on streaming uploads.
/// </summary>
public readonly record struct AwsSigV4VerifiedRequest(
   bool IsPresignedQuery,
   string AmzDate,
   string DateStamp,
   string SignatureHex);
