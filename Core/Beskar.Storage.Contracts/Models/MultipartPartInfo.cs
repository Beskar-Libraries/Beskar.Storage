namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Completed part receipt for a resumable multipart upload.
/// </summary>
public sealed record MultipartPartInfo(
   int PartNumber,
   string ETag,
   long SizeBytes,
   string? Sha256Hex = null);
