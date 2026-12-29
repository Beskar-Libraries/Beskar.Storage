using System.Globalization;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Routing;

/// <summary>
/// Replicating <see cref="IBlobStore"/> that writes to a primary store and mirrors to one or more secondary
/// stores (for example Local Disk + S3/R2) with optional automatic read failover.
/// </summary>
public sealed class MirroredBlobStore : IBlobStore
{
   private readonly IBlobStore _primary;
   private readonly IReadOnlyList<IBlobStore> _secondaries;
   private readonly MirroredBlobStoreOptions _options;

   /// <summary>Initializes a new <see cref="MirroredBlobStore"/>.</summary>
   public MirroredBlobStore(IBlobStore primary, IReadOnlyList<IBlobStore> secondaries, MirroredBlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(primary);
      ArgumentNullException.ThrowIfNull(secondaries);
      ArgumentNullException.ThrowIfNull(options);

      if (secondaries.Count == 0)
      {
         throw new ArgumentException("At least one secondary replica store is required.", nameof(secondaries));
      }

      for (var i = 0; i < secondaries.Count; i++)
      {
         ArgumentNullException.ThrowIfNull(secondaries[i], nameof(secondaries));
      }

      _primary = primary;
      _secondaries = [.. secondaries];
      _options = options;
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "mirrored";

   /// <inheritdoc />
   public StorageCapability Capabilities =>
      (_primary.Capabilities & ~(StorageCapability.MultipartUpload | StorageCapability.ExpirationSweep))
      | StorageCapability.Replication;

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(content);

      if (options?.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      var maxBytes = options?.MaxBytes ?? 256L * 1024 * 1024;
      using var ms = new MemoryStream();
      using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long total = 0;

      while (true)
      {
         var read = await content.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         total += read;

         if (total > maxBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         ms.Write(chunkOwner.Span[..read]);
      }

      return await PutAsync(key, ms.ToArray(), options, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      var primaryResult = await _primary.PutAsync(key, content, options, ct).ConfigureAwait(false);

      if (primaryResult.Failed)
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var secondaryResult = await _secondaries[i].PutAsync(key, content, options, ct).ConfigureAwait(false);

         if (secondaryResult.Failed && _options.RequireAllReplicasOnWrite)
         {
            return new(secondaryResult.Error);
         }
      }

      return new(primaryResult.Success with { StoreName = Name });
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default)
   {
      var primaryResult = await _primary.OpenReadAsync(key, options, ct).ConfigureAwait(false);

      if (primaryResult.HasValue)
      {
         return new(NormalizeReadStoreName(primaryResult.Success));
      }

      if (!_options.FailoverOnRead || !ShouldFailoverRead(primaryResult.Error.Code))
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var fallback = await _secondaries[i].OpenReadAsync(key, options, ct).ConfigureAwait(false);

         if (fallback.HasValue)
         {
            return new(NormalizeReadStoreName(fallback.Success));
         }

         if (fallback.Error.Code is StorageErrorCode.PreconditionFailed or StorageErrorCode.InvalidRange)
         {
            return fallback;
         }
      }

      return primaryResult;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      var primaryResult = await _primary.GetMetadataAsync(key, ct).ConfigureAwait(false);

      if (primaryResult.HasValue)
      {
         return new(primaryResult.Success with { StoreName = Name });
      }

      if (_options.FailoverOnRead && ShouldFailoverRead(primaryResult.Error.Code))
      {
         for (var i = 0; i < _secondaries.Count; i++)
         {
            var fallback = await _secondaries[i].GetMetadataAsync(key, ct).ConfigureAwait(false);

            if (fallback.HasValue)
            {
               return new(fallback.Success with { StoreName = Name });
            }
         }
      }

      return primaryResult;
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      var primaryResult = await _primary.ExistsAsync(key, ct).ConfigureAwait(false);

      if (primaryResult.IsSuccess || !_options.FailoverOnRead || !ShouldFailoverRead(primaryResult.Error.Code))
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var fallback = await _secondaries[i].ExistsAsync(key, ct).ConfigureAwait(false);

         if (fallback.IsSuccess)
         {
            return fallback;
         }
      }

      return primaryResult;
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      var primaryResult = await _primary.DeleteAsync(key, ifMatchETag, ct).ConfigureAwait(false);

      if (primaryResult.Failed)
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var secondaryResult = await _secondaries[i].DeleteAsync(key, ifMatchETag, ct).ConfigureAwait(false);

         if (secondaryResult.Failed && _options.RequireAllReplicasOnWrite)
         {
            return secondaryResult;
         }
      }

      return primaryResult;
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      var primaryResult = await _primary.DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);

      if (primaryResult.Failed)
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var secRes = await _secondaries[i].DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);

         if (secRes.Failed && _options.RequireAllReplicasOnWrite)
         {
            return secRes;
         }
      }

      return primaryResult;
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
      => _primary.ListAsync(options, ct);

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default)
   {
      var primaryResult = await _primary.CopyAsync(sourceKey, destinationKey, overwrite, ct).ConfigureAwait(false);

      if (primaryResult.Failed)
      {
         return primaryResult;
      }

      for (var i = 0; i < _secondaries.Count; i++)
      {
         var secResult = await _secondaries[i].CopyAsync(sourceKey, destinationKey, overwrite, ct).ConfigureAwait(false);

         if (secResult.Failed && _options.RequireAllReplicasOnWrite)
         {
            return secResult;
         }
      }

      return new(primaryResult.Success with { StoreName = Name });
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
      => _primary.CreatePresignedUrlAsync(request, ct);

   /// <inheritdoc />
   public async ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      BlobStoreHealth primaryHealth;

      try
      {
         primaryHealth = await _primary.CheckHealthAsync(ct).ConfigureAwait(false);
      }
      catch (OperationCanceledException) when (ct.IsCancellationRequested)
      {
         throw;
      }
      catch
      {
         primaryHealth = new BlobStoreHealth(Name, ProviderKind, IsHealthy: false, Capabilities, TimeSpan.Zero, "Primary replica health probe failed.");
      }

      var allSecondariesHealthy = true;

      for (var i = 0; i < _secondaries.Count; i++)
      {
         try
         {
            var secHealth = await _secondaries[i].CheckHealthAsync(ct).ConfigureAwait(false);
            allSecondariesHealthy &= secHealth.IsHealthy;
         }
         catch (OperationCanceledException) when (ct.IsCancellationRequested)
         {
            throw;
         }
         catch
         {
            allSecondariesHealthy = false;
         }
      }

      return primaryHealth with
      {
         StoreName = Name,
         ProviderKind = ProviderKind,
         Capabilities = Capabilities,
         IsHealthy = primaryHealth.IsHealthy && (!_options.RequireAllReplicasOnWrite || allSecondariesHealthy)
      };
   }

   private static bool ShouldFailoverRead(StorageErrorCode code)
      => code is StorageErrorCode.BackendUnavailable
         or StorageErrorCode.Timeout
         or StorageErrorCode.InternalError
         or StorageErrorCode.NotFound;

   private BlobReadResult NormalizeReadStoreName(BlobReadResult result)
   {
      if (result.NotModified)
      {
         return BlobReadResult.CreateNotModified(result.Metadata with { StoreName = Name });
      }

      return new BlobReadResult(
         result.Metadata with { StoreName = Name },
         result.Content,
         result.IsPartialContent,
         result.RangeStart,
         result.RangeEnd,
         result.TotalLength);
   }
}
