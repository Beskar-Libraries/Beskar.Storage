using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Active resumable multipart upload session handle.
/// </summary>
public sealed record MultipartUploadSession(
   string UploadId,
   string StoreName,
   BlobKey Key,
   string ContentType,
   DateTimeOffset InitiatedAtUtc,
   DateTimeOffset? ExpiresAtUtc);
