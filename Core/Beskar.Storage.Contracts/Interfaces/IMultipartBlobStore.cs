using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Optional capability contract for stores supporting resumable multipart uploads of large objects.
/// </summary>
public interface IMultipartBlobStore : IBlobStore
{
   /// <summary>Initiates a new multipart upload session for <paramref name="key"/>.</summary>
   public ValueTask<Result<MultipartUploadSession, StorageError>> InitiateMultipartUploadAsync(
      BlobKey key,
      BlobPutOptions? options = null,
      CancellationToken ct = default);

   /// <summary>Uploads a single numbered part (1-based) belonging to an active upload session.</summary>
   public ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartAsync(
      string uploadId,
      BlobKey key,
      int partNumber,
      Stream content,
      CancellationToken ct = default);

   /// <summary>Finalizes a multipart upload by assembling the ordered list of uploaded parts.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> CompleteMultipartUploadAsync(
      string uploadId,
      BlobKey key,
      IReadOnlyList<MultipartPartInfo> parts,
      CancellationToken ct = default);

   /// <summary>Aborts an active multipart upload and cleans up staged part data.</summary>
   public ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(
      string uploadId,
      BlobKey key,
      CancellationToken ct = default);
}
