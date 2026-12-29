using System.Collections.ObjectModel;
using System.Diagnostics;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Diagnostics;

namespace Beskar.Storage.Routing;

/// <summary>
/// Multi-backing-store router orchestrating explicit store selection, declarative routing rules,
/// cross-store streaming copies/moves with SHA-256 verification, health checks, and shielded observability.
/// </summary>
public sealed class BlobStoreRouter : IBlobStoreRouter
{
   private readonly ReadOnlyDictionary<string, IBlobStore> _stores;
   private readonly StorageRoutingRule[] _rules;
   private readonly ShieldedStorageObserver _observer;
   private readonly TimeProvider _timeProvider;

   /// <summary>Initializes a new <see cref="BlobStoreRouter"/> managing <paramref name="stores"/>.</summary>
   public BlobStoreRouter(IEnumerable<IBlobStore> stores, BlobStoreRouterOptions options)
   {
      ArgumentNullException.ThrowIfNull(stores);
      ArgumentNullException.ThrowIfNull(options);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.DefaultStoreName);

      var map = new Dictionary<string, IBlobStore>(StringComparer.Ordinal);

      foreach (var store in stores)
      {
         ArgumentNullException.ThrowIfNull(store);
         var validatedName = StoreName.Parse(store.Name).Value;

         if (!map.TryAdd(validatedName, store))
         {
            throw new ArgumentException($"Duplicate backing store name '{validatedName}'.", nameof(stores));
         }
      }

      if (!map.ContainsKey(options.DefaultStoreName))
      {
         throw new ArgumentException($"Default store '{options.DefaultStoreName}' was not registered.", nameof(options));
      }

      DefaultStoreName = options.DefaultStoreName;
      _stores = new ReadOnlyDictionary<string, IBlobStore>(map);

      var ruleList = new List<StorageRoutingRule>(options.Rules);

      for (var i = 0; i < ruleList.Count; i++)
      {
         if (!map.ContainsKey(ruleList[i].TargetStoreName))
         {
            throw new ArgumentException($"Routing rule targets unknown store '{ruleList[i].TargetStoreName}'.", nameof(options));
         }
      }

      ruleList.Sort(static (a, b) => a.Priority.CompareTo(b.Priority));
      _rules = [.. ruleList];
      _observer = options.Observers.Count == 0 ? ShieldedStorageObserver.Empty : new ShieldedStorageObserver(options.Observers);
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public string DefaultStoreName { get; }

   /// <inheritdoc />
   public IReadOnlyCollection<string> StoreNames => _stores.Keys;

   /// <inheritdoc />
   public IReadOnlyCollection<IBlobStore> Stores => _stores.Values;

   /// <inheritdoc />
   public Result<IBlobStore, StorageError> GetStore(string? storeName = null)
   {
      var target = string.IsNullOrWhiteSpace(storeName) ? DefaultStoreName : storeName.Trim();

      if (_stores.TryGetValue(target, out var store))
      {
         return new(store);
      }

      return new(StorageError.StoreNotFound(target));
   }

   /// <inheritdoc />
   public Result<IBlobStore, StorageError> ResolveStore(
      BlobKey key,
      string? explicitStoreName = null,
      string? contentType = null,
      long? contentLength = null)
   {
      if (!string.IsNullOrWhiteSpace(explicitStoreName))
      {
         return GetStore(explicitStoreName);
      }

      for (var i = 0; i < _rules.Length; i++)
      {
         if (_rules[i].Matches(key, contentType, contentLength))
         {
            return GetStore(_rules[i].TargetStoreName);
         }
      }

      return GetStore(DefaultStoreName);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default)
   {
      var effectiveStoreName = storeName ?? options?.StoreName;
      long? knownLength = content.CanSeek ? content.Length - content.Position : null;
      var storeResult = ResolveStore(key, effectiveStoreName, options?.ContentType, knownLength);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var store = storeResult.Success;
      using var activity = StartActivity("storage.put", store.Name, key.Value);
      var start = _timeProvider.GetTimestamp();
      var result = await store.PutAsync(key, content, options, ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);
      CompleteActivity(activity, result.HasValue, result.HasValue ? result.Success.ContentLength : 0, result.Failed ? result.Error : default);

      await EmitTelemetryAsync(
         result.Failed && result.Error.Code is StorageErrorCode.MimeMismatch or StorageErrorCode.DisallowedContentType
            ? StorageOperationKind.MimeRejected
            : StorageOperationKind.Put,
         store.Name,
         key.Value,
         result.HasValue ? result.Success.ContentLength : 0,
         result.HasValue ? result.Success.ContentType : options?.ContentType,
         elapsed,
         result.HasValue,
         result.Failed ? result.Error : default,
         options?.ActorId,
         ct: ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default)
   {
      var effectiveStoreName = storeName ?? options?.StoreName;
      var storeResult = ResolveStore(key, effectiveStoreName, options?.ContentType, content.Length);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var store = storeResult.Success;
      using var activity = StartActivity("storage.put", store.Name, key.Value);
      var start = _timeProvider.GetTimestamp();
      var result = await store.PutAsync(key, content, options, ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);
      CompleteActivity(activity, result.HasValue, result.HasValue ? result.Success.ContentLength : content.Length, result.Failed ? result.Error : default);

      await EmitTelemetryAsync(
         result.Failed && result.Error.Code is StorageErrorCode.MimeMismatch or StorageErrorCode.DisallowedContentType
            ? StorageOperationKind.MimeRejected
            : StorageOperationKind.Put,
         store.Name,
         key.Value,
         result.HasValue ? result.Success.ContentLength : content.Length,
         result.HasValue ? result.Success.ContentType : options?.ContentType,
         elapsed,
         result.HasValue,
         result.Failed ? result.Error : default,
         options?.ActorId,
         ct: ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default)
   {
      var storeResult = ResolveStore(key, storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var store = storeResult.Success;
      using var activity = StartActivity("storage.get", store.Name, key.Value);
      var start = _timeProvider.GetTimestamp();
      var result = await store.OpenReadAsync(key, options, ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);
      CompleteActivity(activity, result.HasValue, result.HasValue && !result.Success.NotModified ? result.Success.Metadata.ContentLength : 0, result.Failed ? result.Error : default);

      await EmitTelemetryAsync(
         StorageOperationKind.Get,
         store.Name,
         key.Value,
         result.HasValue && !result.Success.NotModified ? result.Success.Metadata.ContentLength : 0,
         result.HasValue ? result.Success.Metadata.ContentType : null,
         elapsed,
         result.HasValue,
         result.Failed ? result.Error : default,
         options?.ActorId,
         ct: ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(
      BlobKey key,
      string? storeName = null,
      CancellationToken ct = default)
   {
      var storeResult = ResolveStore(key, storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      return await storeResult.Success.GetMetadataAsync(key, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(
      BlobKey key,
      string? storeName = null,
      string? ifMatchETag = null,
      CancellationToken ct = default)
   {
      var storeResult = ResolveStore(key, storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var store = storeResult.Success;
      using var activity = StartActivity("storage.delete", store.Name, key.Value);
      var start = _timeProvider.GetTimestamp();
      var result = await store.DeleteAsync(key, ifMatchETag, ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);
      CompleteActivity(activity, result.IsSuccess, 0, result.Failed ? result.Error : default);

      await EmitTelemetryAsync(
         StorageOperationKind.Delete,
         store.Name,
         key.Value,
         0,
         null,
         elapsed,
         result.IsSuccess,
         result.Failed ? result.Error : default,
         null,
         ct: ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobListPage, StorageError>> ListAsync(
      BlobListOptions? options = null,
      string? storeName = null,
      CancellationToken ct = default)
   {
      var storeResult = GetStore(storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      return await storeResult.Success.ListAsync(options, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);

      var storeResult = ResolveStore(request.Key, request.StoreName, request.ContentType);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var store = storeResult.Success;
      var start = _timeProvider.GetTimestamp();
      var result = await store.CreatePresignedUrlAsync(request with { StoreName = store.Name }, ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);

      await EmitTelemetryAsync(
         StorageOperationKind.Presign,
         store.Name,
         request.Key.Value,
         0,
         request.ContentType,
         elapsed,
         result.IsSuccess,
         result.Failed ? result.Error : default,
         null,
         ct: ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAcrossStoresAsync(
      BlobCopyOptions options,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(options);

      var sourceStoreResult = GetStore(options.SourceStore);

      if (sourceStoreResult.Failed)
      {
         return new(sourceStoreResult.Error);
      }

      var destStoreResult = GetStore(options.DestinationStore ?? options.SourceStore);

      if (destStoreResult.Failed)
      {
         return new(destStoreResult.Error);
      }

      var srcStore = sourceStoreResult.Success;
      var dstStore = destStoreResult.Success;
      var start = _timeProvider.GetTimestamp();

      Result<BlobMetadata, StorageError> result;

      if (string.Equals(srcStore.Name, dstStore.Name, StringComparison.Ordinal) && options.OverridePutOptions is null)
      {
         result = await srcStore.CopyAsync(options.SourceKey, options.DestinationKey, options.Overwrite, ct).ConfigureAwait(false);
      }
      else
      {
         var readResult = await srcStore.OpenReadAsync(options.SourceKey, ct: ct).ConfigureAwait(false);

         if (readResult.Failed)
         {
            return new(readResult.Error);
         }

         await using var handle = readResult.Success;
         var srcMeta = handle.Metadata;
         var putOpts = options.OverridePutOptions ?? new BlobPutOptions
         {
            ContentType = options.PreserveMetadata ? srcMeta.ContentType : null,
            ExpectedSha256Hex = srcMeta.Sha256Hex,
            WriteMode = options.Overwrite ? BlobWriteMode.Overwrite : BlobWriteMode.CreateOnly,
            CacheControl = options.PreserveMetadata ? srcMeta.CacheControl : null,
            ContentDisposition = options.PreserveMetadata ? srcMeta.ContentDisposition : null,
            ContentEncoding = options.PreserveMetadata ? srcMeta.ContentEncoding : ContentCompression.None,
            Tier = options.PreserveMetadata ? srcMeta.Tier : StorageTier.Hot,
            ExpiresAtUtc = options.PreserveMetadata ? srcMeta.ExpiresAtUtc : null,
            CustomMetadata = options.PreserveMetadata ? srcMeta.CustomMetadata : null,
            Tags = options.PreserveMetadata ? srcMeta.Tags : null,
            VerifyMagicBytes = true
         };

         result = await dstStore.PutAsync(options.DestinationKey, handle.Content, putOpts, ct).ConfigureAwait(false);
      }

      var elapsed = _timeProvider.GetElapsedTime(start);

      await EmitTelemetryAsync(
         StorageOperationKind.Copy,
         srcStore.Name,
         options.SourceKey.Value,
         result.HasValue ? result.Success.ContentLength : 0,
         result.HasValue ? result.Success.ContentType : null,
         elapsed,
         result.HasValue,
         result.Failed ? result.Error : default,
         null,
         dstStore.Name,
         options.DestinationKey.Value,
         ct).ConfigureAwait(false);

      return result;
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> MoveAcrossStoresAsync(
      BlobCopyOptions options,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(options);

      var sourceStoreName = options.SourceStore ?? DefaultStoreName;
      var destStoreName = options.DestinationStore ?? sourceStoreName;

      if (string.Equals(sourceStoreName, destStoreName, StringComparison.Ordinal) && options.SourceKey == options.DestinationKey)
      {
         return await GetMetadataAsync(options.SourceKey, sourceStoreName, ct).ConfigureAwait(false);
      }

      var start = _timeProvider.GetTimestamp();
      var copyResult = await CopyAcrossStoresAsync(options, ct).ConfigureAwait(false);

      if (copyResult.Failed)
      {
         return copyResult;
      }

      var srcStoreResult = GetStore(sourceStoreName);

      if (srcStoreResult.Failed)
      {
         return new(srcStoreResult.Error);
      }

      var srcStore = srcStoreResult.Success;
      var deleteResult = await srcStore.DeleteAsync(options.SourceKey, ct: ct).ConfigureAwait(false);
      var elapsed = _timeProvider.GetElapsedTime(start);

      await EmitTelemetryAsync(
         StorageOperationKind.Move,
         srcStore.Name,
         options.SourceKey.Value,
         copyResult.Success.ContentLength,
         copyResult.Success.ContentType,
         elapsed,
         deleteResult.IsSuccess,
         deleteResult.Failed ? deleteResult.Error : default,
         null,
         destStoreName,
         options.DestinationKey.Value,
         ct).ConfigureAwait(false);

      if (deleteResult.Failed)
      {
         return new(deleteResult.Error);
      }

      return copyResult;
   }

   /// <inheritdoc />
   public async ValueTask<IReadOnlyDictionary<string, BlobStoreHealth>> CheckAllHealthAsync(CancellationToken ct = default)
   {
      var results = new Dictionary<string, BlobStoreHealth>(_stores.Count, StringComparer.Ordinal);
      var tasks = new List<(string Name, Task<BlobStoreHealth> Task)>(_stores.Count);

      foreach (var pair in _stores)
      {
         tasks.Add((pair.Key, pair.Value.CheckHealthAsync(ct).AsTask()));
      }

      for (var i = 0; i < tasks.Count; i++)
      {
         results[tasks[i].Name] = await tasks[i].Task.ConfigureAwait(false);
      }

      return results;
   }

   private ValueTask EmitTelemetryAsync(
      StorageOperationKind kind,
      string storeName,
      string key,
      long bytes,
      string? contentType,
      TimeSpan duration,
      bool succeeded,
      StorageError error,
      string? actorId,
      string? destinationStore = null,
      string? destinationKey = null,
      CancellationToken ct = default)
   {
      StorageMetrics.RecordOperation(kind, storeName, succeeded, bytes, duration, error.Code);

      if (ReferenceEquals(_observer, ShieldedStorageObserver.Empty))
      {
         return ValueTask.CompletedTask;
      }

      return _observer.OnEventAsync(new StorageEvent
      {
         TimestampUtc = _timeProvider.GetUtcNow(),
         Operation = kind,
         StoreName = storeName,
         Key = key,
         DestinationStoreName = destinationStore,
         DestinationKey = destinationKey,
         Bytes = bytes,
         ContentType = contentType,
         Duration = duration,
         Succeeded = succeeded,
         ErrorCode = error.Code,
         ErrorMessage = error.IsNone ? null : error.Message,
         ActorId = actorId
      }, ct);
   }

   private static Activity? StartActivity(string operationName, string storeName, string key)
   {
      if (!StorageMetrics.ActivitySource.HasListeners())
      {
         return null;
      }

      var activity = StorageMetrics.ActivitySource.StartActivity(operationName, ActivityKind.Internal);
      activity?.SetTag("storage.store", storeName);
      activity?.SetTag("storage.key", key);
      return activity;
   }

   private static void CompleteActivity(Activity? activity, bool succeeded, long bytes, StorageError error)
   {
      if (activity is null)
      {
         return;
      }

      if (bytes > 0)
      {
         activity.SetTag("storage.bytes", bytes);
      }

      if (!succeeded && !error.IsNone)
      {
         activity.SetStatus(ActivityStatusCode.Error, error.Message);
         activity.SetTag("storage.error_code", error.Code.ToFastString());
      }
      else
      {
         activity.SetStatus(ActivityStatusCode.Ok);
      }
   }
}
