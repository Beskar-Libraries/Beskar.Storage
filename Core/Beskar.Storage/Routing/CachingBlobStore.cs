using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Diagnostics;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;

namespace Beskar.Storage.Routing;

/// <summary>
/// Read-through caching <see cref="IBlobStore"/> decorator pairing a durable origin store (such as S3/R2 or DB)
/// with a fast local cache store and single-flight coalescing to prevent origin stampedes.
/// </summary>
public sealed class CachingBlobStore : IBlobStore, ISweepableBlobStore, IDisposable
{
   private readonly IBlobStore _origin;
   private readonly IBlobStore _cache;
   private readonly CachingBlobStoreOptions _options;
   private readonly TimeProvider _timeProvider;
   private readonly KeyedAsyncLockTable _inFlight = new(256);
   private bool _disposed;

   /// <summary>Initializes a new <see cref="CachingBlobStore"/>.</summary>
   public CachingBlobStore(IBlobStore origin, IBlobStore cache, CachingBlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(origin);
      ArgumentNullException.ThrowIfNull(cache);
      ArgumentNullException.ThrowIfNull(options);

      _origin = origin;
      _cache = cache;
      _options = options;
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      Name = StoreName.Parse(options.Name).Value;
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => $"cached-{_origin.ProviderKind}";

   /// <inheritdoc />
   public StorageCapability Capabilities => _origin.Capabilities;

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var result = await _origin.PutAsync(key, content, options, ct).ConfigureAwait(false);

      if (result.HasValue)
      {
         await _cache.DeleteAsync(key, ct: ct).ConfigureAwait(false);
         return new(result.Success with { StoreName = Name });
      }

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var result = await _origin.PutAsync(key, content, options, ct).ConfigureAwait(false);

      if (result.HasValue)
      {
         if (content.Length <= _options.MaxCacheableBlobBytes)
         {
            var cacheOpts = BuildCachePutOptions(result.Success);
            await _cache.PutAsync(key, content, cacheOpts, ct).ConfigureAwait(false);
         }
         else
         {
            await _cache.DeleteAsync(key, ct: ct).ConfigureAwait(false);
         }

         return new(result.Success with { StoreName = Name });
      }

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var opts = options ?? BlobReadOptions.Default;

      if (string.IsNullOrEmpty(opts.IfMatchETag))
      {
         var cached = await _cache.OpenReadAsync(key, opts, ct).ConfigureAwait(false);

         if (cached.HasValue)
         {
            StorageMetrics.RecordCacheLookup("blob_cache", hit: true);
            return new(RewriteStoreName(cached.Success));
         }

         if (cached.Error.Code == StorageErrorCode.InvalidRange)
         {
            return cached;
         }
      }

      StorageMetrics.RecordCacheLookup("blob_cache", hit: false);

      using (await _inFlight.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         if (string.IsNullOrEmpty(opts.IfMatchETag))
         {
            var recheck = await _cache.OpenReadAsync(key, opts, ct).ConfigureAwait(false);

            if (recheck.HasValue)
            {
               return new(RewriteStoreName(recheck.Success));
            }
         }

         var originMeta = await _origin.GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (originMeta.Failed)
         {
            return new(originMeta.Error);
         }

         if (originMeta.Success.ContentLength <= _options.MaxCacheableBlobBytes)
         {
            var fullRead = await _origin.OpenReadAsync(key, ct: ct).ConfigureAwait(false);

            if (fullRead.Failed)
            {
               return fullRead;
            }

            byte[]? payload = null;
            var fetchedMeta = originMeta.Success with { StoreName = Name };

            await using (var handle = fullRead.Success)
            {
               fetchedMeta = handle.Metadata with { StoreName = Name };
               payload = await TryReadBoundedAsync(handle.Content, _options.MaxCacheableBlobBytes, ct).ConfigureAwait(false);
            }

            if (payload is not null)
            {
               var cacheOpts = BuildCachePutOptions(fetchedMeta);
               var cachePut = await _cache.PutAsync(key, payload, cacheOpts, ct).ConfigureAwait(false);

               if (cachePut.IsSuccess)
               {
                  var fromCache = await _cache.OpenReadAsync(key, opts, ct).ConfigureAwait(false);

                  if (fromCache.HasValue)
                  {
                     return new(RewriteStoreName(fromCache.Success));
                  }

                  if (fromCache.Error.Code is StorageErrorCode.PreconditionFailed or StorageErrorCode.InvalidRange)
                  {
                     return fromCache;
                  }
               }

               return ServeFromBuffer(fetchedMeta, payload, opts);
            }
         }
      }

      var direct = await _origin.OpenReadAsync(key, opts, ct).ConfigureAwait(false);
      return direct.HasValue ? new(RewriteStoreName(direct.Success)) : direct;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      var cached = await _cache.GetMetadataAsync(key, ct).ConfigureAwait(false);

      if (cached.HasValue)
      {
         return new(cached.Success with { StoreName = Name });
      }

      var origin = await _origin.GetMetadataAsync(key, ct).ConfigureAwait(false);
      return origin.HasValue ? new(origin.Success with { StoreName = Name }) : origin;
   }

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
      => _origin.ExistsAsync(key, ct);

   /// <inheritdoc />
   public async ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      var removed = 0;

      if (_cache is ISweepableBlobStore sweepableCache)
      {
         removed += await sweepableCache.SweepExpiredAsync(ct).ConfigureAwait(false);
      }

      if (_origin is ISweepableBlobStore sweepableOrigin)
      {
         removed += await sweepableOrigin.SweepExpiredAsync(ct).ConfigureAwait(false);
      }

      return removed;
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      var result = await _origin.DeleteAsync(key, ifMatchETag, ct).ConfigureAwait(false);

      if (result.IsSuccess)
      {
         await _cache.DeleteAsync(key, ct: ct).ConfigureAwait(false);
      }

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      var result = await _origin.DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);

      if (result.IsSuccess)
      {
         await _cache.DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);
      }

      return result;
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
      => _origin.ListAsync(options, ct);

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default)
   {
      var result = await _origin.CopyAsync(sourceKey, destinationKey, overwrite, ct).ConfigureAwait(false);

      if (result.HasValue)
      {
         await _cache.DeleteAsync(destinationKey, ct: ct).ConfigureAwait(false);
         return new(result.Success with { StoreName = Name });
      }

      return result;
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
      => _origin.CreatePresignedUrlAsync(request, ct);

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
      => _origin.CheckHealthAsync(ct);

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      _inFlight.Dispose();
   }

   private BlobPutOptions BuildCachePutOptions(BlobMetadata meta)
      => new()
      {
         ContentType = meta.ContentType,
         CacheControl = meta.CacheControl,
         ContentDisposition = meta.ContentDisposition,
         ContentEncoding = meta.ContentEncoding,
         ExpiresAtUtc = ComputeCacheExpiry(meta.ExpiresAtUtc),
         CustomMetadata = meta.CustomMetadata,
         Tags = meta.Tags,
         VerifyMagicBytes = false
      };

   private BlobReadResult RewriteStoreName(BlobReadResult result)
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

   private Result<BlobReadResult, StorageError> ServeFromBuffer(BlobMetadata meta, byte[] payload, BlobReadOptions opts)
   {
      var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
      var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

      if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, meta.ETag, strongComparison: true))
      {
         return new(StorageError.PreconditionFailed("If-Match ETag did not match.", Name, meta.Key.Value));
      }

      if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, meta.ETag))
      {
         return new(BlobReadResult.CreateNotModified(meta));
      }

      var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
         meta.LastModifiedUtc,
         opts.IfUnmodifiedSince,
         opts.IfModifiedSince,
         hasIfMatch,
         hasIfNoneMatch);

      if (datePrecondFailed)
      {
         return new(StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, meta.Key.Value));
      }

      if (dateNotModified)
      {
         return new(BlobReadResult.CreateNotModified(meta));
      }

      var range = StorageHeaderSanitizer.ResolveByteRange(payload.Length, opts.RangeStart, opts.RangeLength, Name, meta.Key.Value, opts.SuffixLength);

      if (range.Failed)
      {
         return new(range.Error);
      }

      var (start, end, length) = range.Success;
      var isPartial = opts.RangeStart is not null || opts.RangeLength is not null || opts.SuffixLength is not null;
      return new(new BlobReadResult(meta, new MemoryStream(payload, (int)start, (int)length, writable: false), isPartial, start, end, payload.Length));
   }

   private static async ValueTask<byte[]?> TryReadBoundedAsync(Stream stream, long maxBytes, CancellationToken ct)
   {
      using var ms = new MemoryStream();
      using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long total = 0;

      while (true)
      {
         var read = await stream.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            return ms.ToArray();
         }

         total += read;

         if (total > maxBytes)
         {
            return null;
         }

         ms.Write(chunkOwner.Span[..read]);
      }
   }

   private DateTimeOffset? ComputeCacheExpiry(DateTimeOffset? blobExpiry)
   {
      if (_options.CacheTtl is null)
      {
         return blobExpiry;
      }

      var ttlExpiry = _timeProvider.GetUtcNow() + _options.CacheTtl.Value;

      if (blobExpiry is null)
      {
         return ttlExpiry;
      }

      return blobExpiry.Value < ttlExpiry ? blobExpiry : ttlExpiry;
   }
}
