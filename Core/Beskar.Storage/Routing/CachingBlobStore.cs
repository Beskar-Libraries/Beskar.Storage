using System.Collections.ObjectModel;
using System.Globalization;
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
   private const string OriginETagMetaKey = "__beskar_origin_etag";
   private const string OriginCreatedTicksMetaKey = "__beskar_origin_created_ticks";
   private const string OriginModifiedTicksMetaKey = "__beskar_origin_modified_ticks";
   private const string OriginExpiresTicksMetaKey = "__beskar_origin_expires_ticks";

   private readonly IBlobStore _origin;
   private readonly IBlobStore _cache;
   private readonly CachingBlobStoreOptions _options;
   private readonly TimeProvider _timeProvider;
   private readonly KeyedAsyncLockTable _inFlight = new(256);
   private long _invalidationGeneration;
   private int _disposed;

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
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => $"cached-{_origin.ProviderKind}";

   /// <inheritdoc />
   public StorageCapability Capabilities => _origin.Capabilities & ~StorageCapability.MultipartUpload;

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      using (await _inFlight.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         var result = await _origin.PutAsync(key, content, options, ct).ConfigureAwait(false);

         if (result.HasValue)
         {
            await InvalidateCacheSafeAsync(key).ConfigureAwait(false);
            return new(result.Success with { StoreName = Name });
         }

         return result;
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      using (await _inFlight.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         var result = await _origin.PutAsync(key, content, options, ct).ConfigureAwait(false);

         if (result.HasValue)
         {
            if (content.Length <= _options.MaxCacheableBlobBytes)
            {
               await PutCacheSafeAsync(key, content, result.Success).ConfigureAwait(false);
            }
            else
            {
               await InvalidateCacheSafeAsync(key).ConfigureAwait(false);
            }

            return new(result.Success with { StoreName = Name });
         }

         return result;
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var opts = options ?? BlobReadOptions.Default;

      var fastHit = await TryServeFromCacheAsync(key, opts, ct).ConfigureAwait(false);

      if (fastHit is not null)
      {
         StorageMetrics.RecordCacheLookup("blob_cache", hit: true);
         return fastHit.Value;
      }

      StorageMetrics.RecordCacheLookup("blob_cache", hit: false);

      using (await _inFlight.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         var recheckHit = await TryServeFromCacheAsync(key, opts, ct).ConfigureAwait(false);

         if (recheckHit is not null)
         {
            return recheckHit.Value;
         }

         var genBefore = Volatile.Read(ref _invalidationGeneration);
         var originMeta = await _origin.GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (originMeta.Failed)
         {
            return new(originMeta.Error);
         }

         var normalizedOriginMeta = originMeta.Success with { StoreName = Name };
         var preConditional = EvaluateConditionals(normalizedOriginMeta, opts);

         if (preConditional is not null)
         {
            return preConditional.Value;
         }

         if (originMeta.Success.ContentLength <= _options.MaxCacheableBlobBytes)
         {
            var fullRead = await _origin.OpenReadAsync(key, ct: ct).ConfigureAwait(false);

            if (fullRead.Failed)
            {
               return fullRead;
            }

            byte[]? payload = null;
            var fetchedMeta = normalizedOriginMeta;

            await using (var handle = fullRead.Success)
            {
               fetchedMeta = handle.Metadata with { StoreName = Name };
               payload = await TryReadBoundedAsync(handle.Content, _options.MaxCacheableBlobBytes, ct).ConfigureAwait(false);
            }

            if (payload is not null)
            {
               if (Volatile.Read(ref _invalidationGeneration) == genBefore)
               {
                  await PutCacheSafeAsync(key, payload, fetchedMeta).ConfigureAwait(false);
               }

               return ServeFromBuffer(fetchedMeta, payload, opts);
            }
         }
      }

      var direct = await _origin.OpenReadAsync(key, opts, ct).ConfigureAwait(false);
      return direct.HasValue ? new(RewriteStoreName(direct.Success, direct.Success.Metadata with { StoreName = Name })) : direct;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var cached = await _cache.GetMetadataAsync(key, ct).ConfigureAwait(false);

      if (cached.HasValue)
      {
         var now = _timeProvider.GetUtcNow();

         if (cached.Success.ExpiresAtUtc is null || cached.Success.ExpiresAtUtc.Value > now)
         {
            var restored = RestoreOriginMetadata(cached.Success);

            if (restored.ExpiresAtUtc is null || restored.ExpiresAtUtc.Value > now)
            {
               return new(restored);
            }
         }
      }

      var origin = await _origin.GetMetadataAsync(key, ct).ConfigureAwait(false);
      return origin.HasValue ? new(origin.Success with { StoreName = Name }) : origin;
   }

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      return _origin.ExistsAsync(key, ct);
   }

   /// <inheritdoc />
   public async ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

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
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      using (await _inFlight.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         var result = await _origin.DeleteAsync(key, ifMatchETag, ct).ConfigureAwait(false);

         if (result.IsSuccess)
         {
            await InvalidateCacheSafeAsync(key).ConfigureAwait(false);
         }

         return result;
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      Interlocked.Increment(ref _invalidationGeneration);

      try
      {
         return await _origin.DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);
      }
      finally
      {
         Interlocked.Increment(ref _invalidationGeneration);

         try
         {
            await _cache.DeleteByPrefixAsync(prefix, CancellationToken.None).ConfigureAwait(false);
         }
         catch
         {
            // ignored
         }
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      return _origin.ListAsync(options, ct);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      using (await _inFlight.AcquireAsync(destinationKey.Value, ct).ConfigureAwait(false))
      {
         var result = await _origin.CopyAsync(sourceKey, destinationKey, overwrite, ct).ConfigureAwait(false);

         if (result.HasValue)
         {
            await InvalidateCacheSafeAsync(destinationKey).ConfigureAwait(false);
            return new(result.Success with { StoreName = Name });
         }

         return result;
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      return _origin.CreatePresignedUrlAsync(request, ct);
   }

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      return _origin.CheckHealthAsync(ct);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      _inFlight.Dispose();
   }

   private async ValueTask<Result<BlobReadResult, StorageError>?> TryServeFromCacheAsync(
      BlobKey key,
      BlobReadOptions opts,
      CancellationToken ct)
   {
      var cachedMetaRes = await _cache.GetMetadataAsync(key, ct).ConfigureAwait(false);

      if (cachedMetaRes.Failed)
      {
         return null;
      }

      var now = _timeProvider.GetUtcNow();

      if (cachedMetaRes.Success.ExpiresAtUtc is not null && cachedMetaRes.Success.ExpiresAtUtc.Value <= now)
      {
         return null;
      }

      var restoredMeta = RestoreOriginMetadata(cachedMetaRes.Success);

      if (restoredMeta.ExpiresAtUtc is not null && restoredMeta.ExpiresAtUtc.Value <= now)
      {
         return null;
      }

      var conditionalCheck = EvaluateConditionals(restoredMeta, opts);

      if (conditionalCheck is not null)
      {
         return conditionalCheck.Value;
      }

      var rangeOnlyOpts = new BlobReadOptions
      {
         RangeStart = opts.RangeStart,
         RangeLength = opts.RangeLength,
         SuffixLength = opts.SuffixLength,
         IfMatchETag = cachedMetaRes.Success.ETag,
         ActorId = opts.ActorId
      };

      var cachedRead = await _cache.OpenReadAsync(key, rangeOnlyOpts, ct).ConfigureAwait(false);

      if (cachedRead.HasValue)
      {
         var finalMeta = RestoreOriginMetadata(cachedRead.Success.Metadata);

         if (finalMeta.ExpiresAtUtc is not null && finalMeta.ExpiresAtUtc.Value <= _timeProvider.GetUtcNow())
         {
            await cachedRead.Success.DisposeAsync().ConfigureAwait(false);
            return null;
         }

         return new Result<BlobReadResult, StorageError>(RewriteStoreName(cachedRead.Success, finalMeta));
      }

      if (cachedRead.Error.Code == StorageErrorCode.InvalidRange)
      {
         return cachedRead;
      }

      return null;
   }

   private Result<BlobReadResult, StorageError>? EvaluateConditionals(BlobMetadata meta, BlobReadOptions opts)
   {
      var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
      var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

      if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, meta.ETag, strongComparison: true))
      {
         return new Result<BlobReadResult, StorageError>(
            StorageError.PreconditionFailed("If-Match ETag did not match.", Name, meta.Key.Value));
      }

      var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
         meta.LastModifiedUtc,
         opts.IfUnmodifiedSince,
         opts.IfModifiedSince,
         hasIfMatch,
         hasIfNoneMatch);

      if (datePrecondFailed)
      {
         return new Result<BlobReadResult, StorageError>(
            StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, meta.Key.Value));
      }

      if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, meta.ETag))
      {
         return new Result<BlobReadResult, StorageError>(BlobReadResult.CreateNotModified(meta));
      }

      if (dateNotModified)
      {
         return new Result<BlobReadResult, StorageError>(BlobReadResult.CreateNotModified(meta));
      }

      return null;
   }

   private async ValueTask PutCacheSafeAsync(BlobKey key, ReadOnlyMemory<byte> payload, BlobMetadata originMeta)
   {
      try
      {
         var cacheOpts = BuildCachePutOptions(originMeta);
         var cachePut = await _cache.PutAsync(key, payload, cacheOpts, CancellationToken.None).ConfigureAwait(false);

         if (cachePut.Failed)
         {
            await InvalidateCacheSafeAsync(key).ConfigureAwait(false);
         }
      }
      catch
      {
         // ignored
         await InvalidateCacheSafeAsync(key).ConfigureAwait(false);
      }
   }

   private async ValueTask InvalidateCacheSafeAsync(BlobKey key)
   {
      try
      {
         await _cache.DeleteAsync(key, ct: CancellationToken.None).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }
   }

   private BlobPutOptions BuildCachePutOptions(BlobMetadata meta)
   {
      var custom = new Dictionary<string, string>(meta.CustomMetadata.Count + 4, StringComparer.Ordinal);

      foreach (var pair in meta.CustomMetadata)
      {
         if (IsReservedEnvelopeKey(pair.Key))
         {
            continue;
         }

         custom[pair.Key] = pair.Value;
      }

      custom[OriginETagMetaKey] = meta.ETag;
      custom[OriginCreatedTicksMetaKey] = meta.CreatedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture);
      custom[OriginModifiedTicksMetaKey] = meta.LastModifiedUtc.UtcTicks.ToString(CultureInfo.InvariantCulture);

      if (meta.ExpiresAtUtc is not null)
      {
         custom[OriginExpiresTicksMetaKey] = meta.ExpiresAtUtc.Value.UtcTicks.ToString(CultureInfo.InvariantCulture);
      }

      return new BlobPutOptions
      {
         ContentType = meta.ContentType,
         CacheControl = meta.CacheControl,
         ContentDisposition = meta.ContentDisposition,
         ContentEncoding = meta.ContentEncoding,
         ExpiresAtUtc = ComputeCacheExpiry(meta.ExpiresAtUtc),
         CustomMetadata = custom,
         Tags = meta.Tags,
         VerifyMagicBytes = false
      };
   }

   private BlobMetadata RestoreOriginMetadata(BlobMetadata cached)
   {
      var etag = cached.ETag;
      var created = cached.CreatedAtUtc;
      var modified = cached.LastModifiedUtc;
      var expires = cached.ExpiresAtUtc;
      var hasEnvelope = cached.CustomMetadata.ContainsKey(OriginETagMetaKey)
         || cached.CustomMetadata.ContainsKey(OriginModifiedTicksMetaKey)
         || cached.CustomMetadata.ContainsKey(OriginCreatedTicksMetaKey)
         || cached.CustomMetadata.ContainsKey(OriginExpiresTicksMetaKey);

      if (!hasEnvelope)
      {
         return cached with { StoreName = Name };
      }

      var cleaned = new Dictionary<string, string>(cached.CustomMetadata.Count, StringComparer.Ordinal);

      var hasValidOriginExpires = false;

      foreach (var pair in cached.CustomMetadata)
      {
         if (string.Equals(pair.Key, OriginETagMetaKey, StringComparison.Ordinal))
         {
            etag = pair.Value;
         }
         else if (string.Equals(pair.Key, OriginCreatedTicksMetaKey, StringComparison.Ordinal)
            && TryParseUtcTicks(pair.Value, out var ctTicks))
         {
            created = new DateTimeOffset(ctTicks, TimeSpan.Zero);
         }
         else if (string.Equals(pair.Key, OriginModifiedTicksMetaKey, StringComparison.Ordinal)
            && TryParseUtcTicks(pair.Value, out var modTicks))
         {
            modified = new DateTimeOffset(modTicks, TimeSpan.Zero);
         }
         else if (string.Equals(pair.Key, OriginExpiresTicksMetaKey, StringComparison.Ordinal))
         {
            if (TryParseUtcTicks(pair.Value, out var expTicks))
            {
               expires = new DateTimeOffset(expTicks, TimeSpan.Zero);
               hasValidOriginExpires = true;
            }
         }
         else
         {
            cleaned[pair.Key] = pair.Value;
         }
      }

      if (!hasValidOriginExpires)
      {
         expires = null;
      }

      return cached with
      {
         StoreName = Name,
         ETag = etag,
         CreatedAtUtc = created,
         LastModifiedUtc = modified,
         ExpiresAtUtc = expires,
         CustomMetadata = cleaned.Count == 0
            ? ReadOnlyDictionary<string, string>.Empty
            : new ReadOnlyDictionary<string, string>(cleaned)
      };
   }

   private static bool IsReservedEnvelopeKey(string key)
      => string.Equals(key, OriginETagMetaKey, StringComparison.Ordinal)
         || string.Equals(key, OriginCreatedTicksMetaKey, StringComparison.Ordinal)
         || string.Equals(key, OriginModifiedTicksMetaKey, StringComparison.Ordinal)
         || string.Equals(key, OriginExpiresTicksMetaKey, StringComparison.Ordinal);

   private static bool TryParseUtcTicks(string raw, out long ticks)
      => long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out ticks)
         && ticks >= DateTimeOffset.MinValue.UtcTicks
         && ticks <= DateTimeOffset.MaxValue.UtcTicks;

   private static BlobReadResult RewriteStoreName(BlobReadResult result, BlobMetadata metadata)
   {
      if (result.NotModified)
      {
         return BlobReadResult.CreateNotModified(metadata);
      }

      return new BlobReadResult(
         metadata,
         result.Content,
         result.IsPartialContent,
         result.RangeStart,
         result.RangeEnd,
         result.TotalLength);
   }

   private Result<BlobReadResult, StorageError> ServeFromBuffer(BlobMetadata meta, byte[] payload, BlobReadOptions opts)
   {
      var conditionalCheck = EvaluateConditionals(meta, opts);

      if (conditionalCheck is not null)
      {
         return conditionalCheck.Value;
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
