using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Multi-backing-store router allowing callers to target explicit stores, apply declarative prefix/MIME/size
/// routing rules, and copy or move blobs across heterogeneous backends (Local Disk, S3/R2/MinIO, SQLite, PostgreSQL).
/// </summary>
public interface IBlobStoreRouter
{
   /// <summary>Gets the name of the default backing store used when no explicit store or rule matches.</summary>
   public string DefaultStoreName { get; }

   /// <summary>Gets the registered names of all backing stores managed by this router.</summary>
   public IReadOnlyCollection<string> StoreNames { get; }

   /// <summary>Gets all registered backing store instances.</summary>
   public IReadOnlyCollection<IBlobStore> Stores { get; }

   /// <summary>Resolves a backing store strictly by explicit name, or the default store when <paramref name="storeName"/> is null.</summary>
   public Result<IBlobStore, StorageError> GetStore(string? storeName = null);

   /// <summary>Resolves the target backing store for <paramref name="key"/> using explicit store override, routing rules, or default store.</summary>
   public Result<IBlobStore, StorageError> ResolveStore(
      BlobKey key,
      string? explicitStoreName = null,
      string? contentType = null,
      long? contentLength = null);

   /// <summary>Stores a stream in the resolved or explicitly targeted backing store.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default);

   /// <summary>Stores an in-memory buffer in the resolved or explicitly targeted backing store.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default);

   /// <summary>Opens a blob for reading from the resolved or explicitly targeted backing store.</summary>
   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default);

   /// <summary>Gets metadata for a blob in the resolved or explicitly targeted backing store.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(
      BlobKey key,
      string? storeName = null,
      CancellationToken ct = default);

   /// <summary>Deletes a blob from the resolved or explicitly targeted backing store.</summary>
   public ValueTask<Result<bool, StorageError>> DeleteAsync(
      BlobKey key,
      string? storeName = null,
      string? ifMatchETag = null,
      CancellationToken ct = default);

   /// <summary>Lists blobs in the specified or default backing store.</summary>
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(
      BlobListOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default);

   /// <summary>Creates a presigned URL targeting the specified or resolved backing store.</summary>
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default);

   /// <summary>Copies a blob within one store or streams it across two distinct backing stores with SHA-256 verification.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> CopyAcrossStoresAsync(
      BlobCopyOptions options,
      CancellationToken ct = default);

   /// <summary>Copies a blob to a destination store, verifies integrity, and deletes the source blob.</summary>
   public ValueTask<Result<BlobMetadata, StorageError>> MoveAcrossStoresAsync(
      BlobCopyOptions options,
      CancellationToken ct = default);

   /// <summary>Probes health and capabilities across all registered backing stores.</summary>
   public ValueTask<IReadOnlyDictionary<string, BlobStoreHealth>> CheckAllHealthAsync(CancellationToken ct = default);
}
