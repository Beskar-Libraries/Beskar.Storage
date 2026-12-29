using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class UnhealthyTestBlobStore : IBlobStore
{
   public UnhealthyTestBlobStore(string name)
   {
      Name = name;
   }

   public string Name { get; }

   public string ProviderKind => "faulty-test";

   public StorageCapability Capabilities => StorageCapability.None;

   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(BlobKey key, Stream content, BlobPutOptions? options = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobMetadata, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(BlobKey key, ReadOnlyMemory<byte> content, BlobPutOptions? options = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobMetadata, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(BlobKey key, BlobReadOptions? options = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobReadResult, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobMetadata, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<bool, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<bool, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, key.Value)));

   public ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<int, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name)));

   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobListPage, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name)));

   public ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(BlobKey sourceKey, BlobKey destinationKey, bool overwrite = true, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<BlobMetadata, StorageError>(StorageError.Create(StorageErrorCode.BackendUnavailable, "Offline", Name, sourceKey.Value)));

   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(PresignedUrlRequest request, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(StorageError.Unsupported("Offline", Name, request.Key.Value)));

   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
      => ValueTask.FromResult(new BlobStoreHealth(
         Name,
         ProviderKind,
         IsHealthy: false,
         Capabilities,
         TimeSpan.FromMilliseconds(5),
         Message: "Simulated backend outage"));
}
