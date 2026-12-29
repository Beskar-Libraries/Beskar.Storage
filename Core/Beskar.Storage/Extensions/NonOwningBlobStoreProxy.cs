using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Extensions;

/// <summary>
/// Non-disposable delegating proxy returned by DI for the default <see cref="IBlobStore"/> registration
/// so <see cref="IServiceProvider"/> never disposes caller-owned stores or double-disposes router-owned stores.
/// </summary>
internal class NonOwningBlobStoreProxy : IBlobStore
{
   private readonly IBlobStore _inner;

   private NonOwningBlobStoreProxy(IBlobStore inner)
   {
      _inner = inner;
   }

   public static IBlobStore Wrap(IBlobStore store)
   {
      if (store is not IDisposable and not IAsyncDisposable)
      {
         return store;
      }

      if (store is IMultipartBlobStore mp && store is ISweepableBlobStore sw)
      {
         return new FullProxy(store, mp, sw);
      }

      if (store is IMultipartBlobStore mpOnly)
      {
         return new MultipartProxy(store, mpOnly);
      }

      if (store is ISweepableBlobStore swOnly)
      {
         return new SweepableProxy(store, swOnly);
      }

      return new NonOwningBlobStoreProxy(store);
   }

   public string Name => _inner.Name;

   public string ProviderKind => _inner.ProviderKind;

   public StorageCapability Capabilities => _inner.Capabilities;

   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(BlobKey key, Stream content, BlobPutOptions? options = null, CancellationToken ct = default)
      => _inner.PutAsync(key, content, options, ct);

   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(BlobKey key, ReadOnlyMemory<byte> content, BlobPutOptions? options = null, CancellationToken ct = default)
      => _inner.PutAsync(key, content, options, ct);

   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(BlobKey key, BlobReadOptions? options = null, CancellationToken ct = default)
      => _inner.OpenReadAsync(key, options, ct);

   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
      => _inner.GetMetadataAsync(key, ct);

   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
      => _inner.ExistsAsync(key, ct);

   public ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
      => _inner.DeleteAsync(key, ifMatchETag, ct);

   public ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
      => _inner.DeleteByPrefixAsync(prefix, ct);

   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
      => _inner.ListAsync(options, ct);

   public ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(BlobKey sourceKey, BlobKey destinationKey, bool overwrite = true, CancellationToken ct = default)
      => _inner.CopyAsync(sourceKey, destinationKey, overwrite, ct);

   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(PresignedUrlRequest request, CancellationToken ct = default)
      => _inner.CreatePresignedUrlAsync(request, ct);

   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
      => _inner.CheckHealthAsync(ct);

   private sealed class MultipartProxy(IBlobStore inner, IMultipartBlobStore multipart)
      : NonOwningBlobStoreProxy(inner), IMultipartBlobStore
   {
      public ValueTask<Result<MultipartUploadSession, StorageError>> InitiateMultipartUploadAsync(BlobKey key, BlobPutOptions? options = null, CancellationToken ct = default)
         => multipart.InitiateMultipartUploadAsync(key, options, ct);

      public ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartAsync(string uploadId, BlobKey key, int partNumber, Stream content, CancellationToken ct = default)
         => multipart.UploadPartAsync(uploadId, key, partNumber, content, ct);

      public ValueTask<Result<BlobMetadata, StorageError>> CompleteMultipartUploadAsync(string uploadId, BlobKey key, IReadOnlyList<MultipartPartInfo> parts, CancellationToken ct = default)
         => multipart.CompleteMultipartUploadAsync(uploadId, key, parts, ct);

      public ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
         => multipart.AbortMultipartUploadAsync(uploadId, key, ct);
   }

   private sealed class SweepableProxy(IBlobStore inner, ISweepableBlobStore sweepable)
      : NonOwningBlobStoreProxy(inner), ISweepableBlobStore
   {
      public ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
         => sweepable.SweepExpiredAsync(ct);
   }

   private sealed class FullProxy(IBlobStore inner, IMultipartBlobStore multipart, ISweepableBlobStore sweepable)
      : NonOwningBlobStoreProxy(inner), IMultipartBlobStore, ISweepableBlobStore
   {
      public ValueTask<Result<MultipartUploadSession, StorageError>> InitiateMultipartUploadAsync(BlobKey key, BlobPutOptions? options = null, CancellationToken ct = default)
         => multipart.InitiateMultipartUploadAsync(key, options, ct);

      public ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartAsync(string uploadId, BlobKey key, int partNumber, Stream content, CancellationToken ct = default)
         => multipart.UploadPartAsync(uploadId, key, partNumber, content, ct);

      public ValueTask<Result<BlobMetadata, StorageError>> CompleteMultipartUploadAsync(string uploadId, BlobKey key, IReadOnlyList<MultipartPartInfo> parts, CancellationToken ct = default)
         => multipart.CompleteMultipartUploadAsync(uploadId, key, parts, ct);

      public ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
         => multipart.AbortMultipartUploadAsync(uploadId, key, ct);

      public ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
         => sweepable.SweepExpiredAsync(ct);
   }
}
