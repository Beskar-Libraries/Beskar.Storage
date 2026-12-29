using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Stores;

namespace Beskar.Storage.Tests.Support;

internal sealed class TrackingDisposableBlobStore : IBlobStore, IDisposable
{
   private readonly InMemoryBlobStore _inner;

   public TrackingDisposableBlobStore(string name)
   {
      _inner = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = name });
   }

   public bool Disposed { get; private set; }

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

   public void Dispose() => Disposed = true;
}
