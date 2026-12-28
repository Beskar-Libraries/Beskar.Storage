using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Unified asynchronous blob storage contract swapping cleanly across local disk, S3/R2/MinIO,
/// SQLite/PostgreSQL databases, in-memory stores, mirrored clusters, and encrypted wrappers.
/// </summary>
public interface IBlobStore
{
   /// <summary>Gets the unique registered name of this backing store.</summary>
   public string Name { get; }

   /// <summary>Gets the short provider kind identifier (for example <c>local-disk</c>, <c>s3</c>, <c>sqlite</c>, <c>postgresql</c>).</summary>
   public string ProviderKind { get; }

   /// <summary>Gets the capability bitmask supported by this store.</summary>
   public StorageCapability Capabilities { get; }

   /// <summary>Streams and stores a blob at <paramref name="key"/> with optional validation, preconditions, and metadata.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default);

   /// <summary>Stores an in-memory buffer at <paramref name="key"/> with optional validation, preconditions, and metadata.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default);

   /// <summary>Opens a readable stream and metadata handle for <paramref name="key"/> with optional byte-range and ETag checks.</summary>
   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default);

   /// <summary>Retrieves metadata for <paramref name="key"/> without transferring its payload.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(
      BlobKey key,
      CancellationToken ct = default);

   /// <summary>Checks whether a non-expired blob exists at <paramref name="key"/>.</summary>
   public ValueTask<Result<bool, StorageError>> ExistsAsync(
      BlobKey key,
      CancellationToken ct = default);

   /// <summary>Deletes the blob at <paramref name="key"/>, optionally enforcing an <paramref name="ifMatchETag"/> precondition.</summary>
   public ValueTask<Result<bool, StorageError>> DeleteAsync(
      BlobKey key,
      string? ifMatchETag = null,
      CancellationToken ct = default);

   /// <summary>Deletes all blobs whose key starts with <paramref name="prefix"/> and returns the deleted count.</summary>
   public ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(
      string prefix,
      CancellationToken ct = default);

   /// <summary>Lists blobs matching the optional prefix, delimiter, and pagination cursor.</summary>
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(
      BlobListOptions? options = null,
      CancellationToken ct = default);

   /// <summary>Copies a blob within the same store from <paramref name="sourceKey"/> to <paramref name="destinationKey"/>.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default);

   /// <summary>Creates a time-limited presigned URL for reading, uploading, or deleting <paramref name="request"/>.</summary>
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default);

   /// <summary>Performs a lightweight health probe against this backing store.</summary>
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default);
}
