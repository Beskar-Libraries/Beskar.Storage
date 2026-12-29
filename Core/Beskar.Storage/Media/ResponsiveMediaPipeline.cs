using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Diagnostics;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;

namespace Beskar.Storage.Media;

/// <summary>
/// Cached responsive image transformation pipeline with ETag-versioned derivative caching,
/// local and optional distributed single-flight coalescing, decompression-bomb protection,
/// Accept-header AVIF/WebP negotiation, signed transform URLs, and HTML <c>&lt;picture&gt;</c> generation.
/// </summary>
public sealed class ResponsiveMediaPipeline : IMediaPipeline, IDisposable
{
   private readonly IBlobStoreRouter _router;
   private readonly IImageProcessor _processor;
   private readonly MediaPipelineOptions _options;
   private readonly IStorageDistributedCoordinator? _distributedCoordinator;
   private readonly MediaTransformUrlSigner? _urlSigner;
   private readonly ReadOnlyDictionary<string, MediaPreset> _presets;
   private readonly SemaphoreSlim _concurrencyGate;
   private readonly KeyedAsyncLockTable _singleFlightLocks = new(256);
   private readonly TimeProvider _timeProvider;
   private int _disposed;

   /// <summary>Initializes a new <see cref="ResponsiveMediaPipeline"/>.</summary>
   public ResponsiveMediaPipeline(
      IBlobStoreRouter router,
      IImageProcessor processor,
      MediaPipelineOptions? options = null,
      IStorageDistributedCoordinator? distributedCoordinator = null)
   {
      ArgumentNullException.ThrowIfNull(router);
      ArgumentNullException.ThrowIfNull(processor);

      _router = router;
      _processor = processor;
      _options = options ?? new MediaPipelineOptions();

      var cachePrefix = _options.DerivativeCacheKeyPrefix.Trim('/');

      if (string.IsNullOrEmpty(cachePrefix) || BlobKey.TryCreate($"{cachePrefix}/probe.bin").Failed)
      {
         throw new ArgumentException("DerivativeCacheKeyPrefix must be a non-empty valid blob key prefix.", nameof(options));
      }
      _distributedCoordinator = distributedCoordinator;
      _timeProvider = _options.TimeProvider ?? TimeProvider.System;
      _concurrencyGate = new SemaphoreSlim(Math.Max(1, _options.MaxConcurrentTransforms));

      if (_options.TransformSigningKey is not null)
      {
         _urlSigner = new MediaTransformUrlSigner(_options.TransformSigningKey, _timeProvider);
      }

      var presetMap = new Dictionary<string, MediaPreset>(StringComparer.OrdinalIgnoreCase);

      if (_options.IncludeDefaultPresets)
      {
         var defaults = MediaPipelineOptions.CreateDefaultPresets();

         for (var i = 0; i < defaults.Count; i++)
         {
            presetMap[defaults[i].Name] = defaults[i];
         }
      }

      for (var i = 0; i < _options.CustomPresets.Count; i++)
      {
         presetMap[_options.CustomPresets[i].Name] = _options.CustomPresets[i];
      }

      _presets = new ReadOnlyDictionary<string, MediaPreset>(presetMap);
   }

   /// <inheritdoc />
   public IReadOnlyDictionary<string, MediaPreset> Presets => _presets;

   /// <inheritdoc />
   public bool IsSigningEnabled => _urlSigner is not null || _options.RequireSignatureForAdHocTransforms;

   /// <inheritdoc />
   public ValueTask<Result<ImageTransformOutput, StorageError>> GetOrCreatePresetAsync(
      string? storeName,
      BlobKey key,
      string presetName,
      string? acceptHeader = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (!_presets.TryGetValue(presetName, out var preset))
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(
            StorageError.NotFound($"Media preset '{presetName}' is not registered.", storeName, key.Value)));
      }

      return GetOrCreateAsync(storeName, key, preset.Transform, acceptHeader, ct);
   }

   /// <inheritdoc />
   public async ValueTask<Result<ImageTransformOutput, StorageError>> GetOrCreateAsync(
      string? storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? acceptHeader = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      ArgumentNullException.ThrowIfNull(spec);

      var specValidation = ValidateTransformSpec(spec, storeName, key.Value);

      if (specValidation.Failed)
      {
         return new(specValidation.Error);
      }

      var sourceStoreResult = _router.ResolveStore(key, storeName);

      if (sourceStoreResult.Failed)
      {
         return new(sourceStoreResult.Error);
      }

      var sourceStore = sourceStoreResult.Success;
      var cacheStoreResult = _router.GetStore(_options.DerivativeCacheStoreName);

      if (cacheStoreResult.Failed)
      {
         return new(cacheStoreResult.Error);
      }

      var cacheStore = cacheStoreResult.Success;
      var metaResult = await sourceStore.GetMetadataAsync(key, ct).ConfigureAwait(false);

      if (metaResult.Failed)
      {
         return new(metaResult.Error);
      }

      var sourceMeta = metaResult.Success;

      if (sourceMeta.ContentLength > _options.MaxSourceBytes)
      {
         return new(StorageError.PayloadTooLarge(
            $"Source image exceeds transform limit of {_options.MaxSourceBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
            sourceStore.Name,
            key.Value));
      }

      var resolvedFormat = AcceptImageFormatNegotiator.Negotiate(
         acceptHeader.AsSpan(),
         spec.Format,
         _processor.SupportedOutputFormats);

      var effectiveSpec = NormalizeSpec(spec with { Format = resolvedFormat });

      var cacheKey = BuildDerivativeCacheKey(sourceStore.Name, key, sourceMeta.ETag, effectiveSpec);
      var cached = await TryReadCachedDerivativeAsync(cacheStore, cacheKey, ct).ConfigureAwait(false);

      if (cached is not null)
      {
         StorageMetrics.RecordCacheLookup("media_derivative", hit: true);
         return new(cached);
      }

      StorageMetrics.RecordCacheLookup("media_derivative", hit: false);
      using var keyLock = await _singleFlightLocks.AcquireAsync(cacheKey.Value, ct).ConfigureAwait(false);

      var recheck = await TryReadCachedDerivativeAsync(cacheStore, cacheKey, ct).ConfigureAwait(false);

      if (recheck is not null)
      {
         StorageMetrics.RecordCacheLookup("media_derivative", hit: true);
         return new(recheck);
      }

      if (_distributedCoordinator is not null)
      {
         return await _distributedCoordinator.ExecuteExclusiveAsync(
            $"media:{cacheKey.Value}",
            TimeSpan.FromSeconds(30),
            async innerCt =>
            {
               var distRecheck = await TryReadCachedDerivativeAsync(cacheStore, cacheKey, innerCt).ConfigureAwait(false);

               if (distRecheck is not null)
               {
                  return new Result<ImageTransformOutput, StorageError>(distRecheck);
               }

               return await GenerateAndCacheAsync(sourceStore, cacheStore, key, sourceMeta.ETag, cacheKey, effectiveSpec, innerCt).ConfigureAwait(false);
            },
            ct).ConfigureAwait(false);
      }

      return await GenerateAndCacheAsync(sourceStore, cacheStore, key, sourceMeta.ETag, cacheKey, effectiveSpec, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public Result<string, StorageError> BuildTransformUrl(
      string? storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName = null,
      TimeSpan? expiresIn = null)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      ArgumentNullException.ThrowIfNull(spec);

      var specValidation = ValidateTransformSpec(spec, storeName, key.Value);

      if (specValidation.Failed)
      {
         return new(specValidation.Error);
      }

      if (expiresIn is not null && expiresIn.Value <= TimeSpan.Zero)
      {
         return new(StorageError.InvalidArgument("Transform URL expiry must be greater than zero.", storeName, key.Value));
      }

      var storeResult = _router.ResolveStore(key, storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var normalizedSpec = NormalizeSpec(spec);
      var baselineSpec = !string.IsNullOrEmpty(presetName) && _presets.TryGetValue(presetName, out var basePreset)
         ? NormalizeSpec(basePreset.Transform)
         : new ImageTransformSpec();
      var resolvedStore = storeResult.Success.Name;
      var routePrefix = _options.MediaRoutePrefix.TrimEnd('/');
      var encodedKey = EncodeKeyPath(key.Value);
      var query = new List<string>(12);

      if (!string.IsNullOrEmpty(presetName))
      {
         query.Add($"preset={Uri.EscapeDataString(presetName)}");
      }

      if (normalizedSpec.Width is > 0)
      {
         query.Add($"w={normalizedSpec.Width.Value.ToString(CultureInfo.InvariantCulture)}");
      }

      if (normalizedSpec.Height is > 0)
      {
         query.Add($"h={normalizedSpec.Height.Value.ToString(CultureInfo.InvariantCulture)}");
      }

      if (normalizedSpec.Mode != baselineSpec.Mode)
      {
         query.Add($"fit={normalizedSpec.Mode.ToFastString().ToLowerInvariant()}");
      }

      if (normalizedSpec.Format != baselineSpec.Format)
      {
         query.Add($"fmt={normalizedSpec.Format.ToFastString().ToLowerInvariant()}");
      }

      if (normalizedSpec.Quality != baselineSpec.Quality)
      {
         query.Add($"q={normalizedSpec.Quality.ToString(CultureInfo.InvariantCulture)}");
      }

      if (normalizedSpec.Dpr != baselineSpec.Dpr)
      {
         query.Add($"dpr={normalizedSpec.Dpr.ToString(CultureInfo.InvariantCulture)}");
      }

      if (Math.Abs(normalizedSpec.FocalX - baselineSpec.FocalX) > 0.0005 || Math.Abs(normalizedSpec.FocalY - baselineSpec.FocalY) > 0.0005)
      {
         query.Add($"fx={normalizedSpec.FocalX.ToString("F3", CultureInfo.InvariantCulture)}");
         query.Add($"fy={normalizedSpec.FocalY.ToString("F3", CultureInfo.InvariantCulture)}");
      }

      if (normalizedSpec.StripMetadata != baselineSpec.StripMetadata)
      {
         query.Add(normalizedSpec.StripMetadata ? "strip=1" : "strip=0");
      }

      if (normalizedSpec.AutoOrient != baselineSpec.AutoOrient)
      {
         query.Add(normalizedSpec.AutoOrient ? "orient=1" : "orient=0");
      }

      if (normalizedSpec.Sharpen != baselineSpec.Sharpen)
      {
         query.Add(normalizedSpec.Sharpen ? "sharpen=1" : "sharpen=0");
      }

      if (Math.Abs(normalizedSpec.BlurSigma - baselineSpec.BlurSigma) >= 0.005)
      {
         query.Add($"blur={normalizedSpec.BlurSigma.ToString("F2", CultureInfo.InvariantCulture)}");
      }

      if (_urlSigner is not null)
      {
         long? expMs = null;

         if (expiresIn is not null)
         {
            var now = _timeProvider.GetUtcNow();

            if (expiresIn.Value > DateTimeOffset.MaxValue - now)
            {
               return new(StorageError.InvalidArgument("Transform URL expiry overflows DateTimeOffset range.", storeName, key.Value));
            }

            expMs = (now + expiresIn.Value).ToUnixTimeMilliseconds();
            query.Add($"exp={expMs.Value.ToString(CultureInfo.InvariantCulture)}");
         }

         var sig = _urlSigner.ComputeSignature(resolvedStore, key, normalizedSpec, presetName, expMs);
         query.Add($"sig={sig}");
      }

      var baseUrl = $"{routePrefix}/{Uri.EscapeDataString(resolvedStore)}/{encodedKey}";
      return new(query.Count == 0 ? baseUrl : $"{baseUrl}?{string.Join('&', query)}");
   }

   /// <inheritdoc />
   public VoidResult<StorageError> VerifyTransformSignature(
      string storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName,
      string? signature,
      long? expiresUnixMs)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
      ArgumentNullException.ThrowIfNull(spec);

      var specValidation = ValidateTransformSpec(spec, storeName, key.Value);

      if (specValidation.Failed)
      {
         return specValidation;
      }

      var normalizedSpec = NormalizeSpec(spec);

      if (!string.IsNullOrEmpty(presetName))
      {
         if (!_presets.TryGetValue(presetName, out var preset))
         {
            return new(StorageError.NotFound($"Media preset '{presetName}' is not registered.", storeName, key.Value));
         }

         var normalizedPreset = NormalizeSpec(preset.Transform);
         var matchesPresetExactly = normalizedSpec.Width == normalizedPreset.Width
            && normalizedSpec.Height == normalizedPreset.Height
            && normalizedSpec.Mode == normalizedPreset.Mode
            && normalizedSpec.Format == normalizedPreset.Format
            && normalizedSpec.Quality == normalizedPreset.Quality
            && normalizedSpec.Dpr == normalizedPreset.Dpr
            && Math.Round(normalizedSpec.FocalX, 3) == Math.Round(normalizedPreset.FocalX, 3)
            && Math.Round(normalizedSpec.FocalY, 3) == Math.Round(normalizedPreset.FocalY, 3)
            && normalizedSpec.StripMetadata == normalizedPreset.StripMetadata
            && normalizedSpec.AutoOrient == normalizedPreset.AutoOrient
            && Math.Round(normalizedSpec.BlurSigma, 2) == Math.Round(normalizedPreset.BlurSigma, 2)
            && normalizedSpec.Sharpen == normalizedPreset.Sharpen;

         if (matchesPresetExactly)
         {
            if (expiresUnixMs is not null && string.IsNullOrEmpty(signature))
            {
               return new(StorageError.SignatureInvalid("Expiry parameter requires a valid media transform signature.", storeName, key.Value));
            }

            if (!string.IsNullOrEmpty(signature))
            {
               if (_urlSigner is null)
               {
                  return new(StorageError.SignatureInvalid("Media transform URL signing is not configured.", storeName, key.Value));
               }

               return _urlSigner.Verify(storeName, key, normalizedSpec, presetName, signature, expiresUnixMs);
            }

            return new();
         }
      }

      if (_options.RequireSignatureForAdHocTransforms)
      {
         if (_urlSigner is null)
         {
            return new(StorageError.Unauthorized("Ad-hoc media transforms require a configured TransformSigningKey.", storeName, key.Value));
         }

         return _urlSigner.Verify(storeName, key, normalizedSpec, presetName, signature, expiresUnixMs);
      }

      if (!string.IsNullOrEmpty(signature) || expiresUnixMs is not null)
      {
         if (_urlSigner is null)
         {
            return new(StorageError.SignatureInvalid("Media transform URL signing is not configured.", storeName, key.Value));
         }

         return _urlSigner.Verify(storeName, key, normalizedSpec, presetName, signature, expiresUnixMs);
      }

      if (_options.AllowedAdHocWidths is not null
         && (normalizedSpec.Width is null || !_options.AllowedAdHocWidths.Contains(normalizedSpec.Width.Value)))
      {
         return new(StorageError.Unauthorized("Requested transform width is not in the configured allowlist.", storeName, key.Value));
      }

      return new();
   }

   /// <inheritdoc />
   public async ValueTask<Result<ResponsiveImageSet, StorageError>> BuildResponsiveSetAsync(
      string? storeName,
      BlobKey key,
      string presetName,
      string? sizesAttribute = null,
      TimeSpan? expiresIn = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      if (!_presets.TryGetValue(presetName, out var preset))
      {
         return new(StorageError.NotFound($"Media preset '{presetName}' is not registered.", storeName, key.Value));
      }

      var storeResult = _router.ResolveStore(key, storeName);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var resolvedStore = storeResult.Success;
      int? intrinsicW = null;
      int? intrinsicH = null;

      var readRes = await resolvedStore.OpenReadAsync(key, new BlobReadOptions { RangeStart = 0, RangeLength = 65536 }, ct).ConfigureAwait(false);

      if (readRes.Failed)
      {
         return new(readRes.Error);
      }

      await using (var handle = readRes.Success)
      {
         using var ms = new MemoryStream(65536);
         using var chunkOwner = new MemoryOwner<byte>(16384, clearArray: false);
         var remaining = 65536;

         while (remaining > 0)
         {
            var read = await handle.Content.ReadAsync(chunkOwner.Memory[..Math.Min(remaining, chunkOwner.Length)], ct).ConfigureAwait(false);

            if (read == 0)
            {
               break;
            }

            ms.Write(chunkOwner.Span[..read]);
            remaining -= read;
         }

         var probe = _processor.Probe(ms.ToArray());

         if (probe.HasValue)
         {
            intrinsicW = probe.Success.Width;
            intrinsicH = probe.Success.Height;
         }
      }

      var widths = preset.ResponsiveWidths.Count > 0
         ? preset.ResponsiveWidths
         : [preset.Transform.Width ?? intrinsicW ?? 800];

      var variants = new List<ResponsiveImageVariant>();
      var srcSets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      var formatsToEmit = new List<ImageOutputFormat>();

      for (var i = 0; i < preset.PreferredFormats.Count; i++)
      {
         var fmt = preset.PreferredFormats[i];

         if (_processor.SupportedOutputFormats.Contains(fmt))
         {
            formatsToEmit.Add(fmt);
         }
      }

      formatsToEmit.Add(ImageOutputFormat.Original);

      for (var f = 0; f < formatsToEmit.Count; f++)
      {
         var fmt = formatsToEmit[f];
         var entries = new List<string>(widths.Count);
         var mime = fmt == ImageOutputFormat.Original
            ? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan())
            : AcceptImageFormatNegotiator.ToMimeType(fmt);

         for (var w = 0; w < widths.Count; w++)
         {
            var targetWidth = widths[w];

            if (intrinsicW is not null && targetWidth > intrinsicW.Value && preset.Transform.Mode == ImageResizeMode.ScaleDown)
            {
               continue;
            }

            int? scaledHeight = null;

            if (preset.Transform.Width is > 0 && preset.Transform.Height is > 0)
            {
               var computedHeight = Math.Round((double)targetWidth * preset.Transform.Height.Value / preset.Transform.Width.Value);
               scaledHeight = (int)Math.Clamp(computedHeight, 1.0, _options.MaxOutputHeight);
            }

            var variantSpec = preset.Transform with
            {
               Width = targetWidth,
               Height = scaledHeight,
               Format = fmt
            };

            var urlRes = BuildTransformUrl(resolvedStore.Name, key, variantSpec, presetName: null, expiresIn);

            if (urlRes.Failed)
            {
               return new(urlRes.Error);
            }

            entries.Add($"{urlRes.Success} {targetWidth.ToString(CultureInfo.InvariantCulture)}w");
            variants.Add(new ResponsiveImageVariant(targetWidth, variantSpec.Dpr, fmt, mime, urlRes.Success));
         }

         if (entries.Count == 0)
         {
            var fallbackWidth = intrinsicW ?? preset.Transform.Width ?? 800;
            var urlRes = BuildTransformUrl(resolvedStore.Name, key, preset.Transform with { Width = fallbackWidth, Format = fmt }, null, expiresIn);

            if (urlRes.HasValue)
            {
               entries.Add($"{urlRes.Success} {fallbackWidth.ToString(CultureInfo.InvariantCulture)}w");
               variants.Add(new ResponsiveImageVariant(fallbackWidth, 1, fmt, mime, urlRes.Success));
            }
         }

         if (entries.Count > 0)
         {
            srcSets[mime] = string.Join(", ", entries);
         }
      }

      var originalUrlRes = BuildTransformUrl(resolvedStore.Name, key, new ImageTransformSpec(), null, expiresIn);
      var fallbackUrlRes = BuildTransformUrl(resolvedStore.Name, key, preset.Transform with { Format = ImageOutputFormat.Original }, presetName, expiresIn);

      return new(new ResponsiveImageSet(
         originalUrlRes.HasValue ? originalUrlRes.Success : string.Empty,
         fallbackUrlRes.HasValue ? fallbackUrlRes.Success : string.Empty,
         intrinsicW,
         intrinsicH,
         sizesAttribute ?? preset.DefaultSizes,
         srcSets,
         variants));
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> PurgeDerivativesAsync(
      string? storeName,
      BlobKey key,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      var sourceStoreRes = _router.ResolveStore(key, storeName);

      if (sourceStoreRes.Failed)
      {
         return new(sourceStoreRes.Error);
      }

      var cacheStoreRes = _router.GetStore(_options.DerivativeCacheStoreName);

      if (cacheStoreRes.Failed)
      {
         return new(cacheStoreRes.Error);
      }

      var prefix = BuildDerivativePrefix(sourceStoreRes.Success.Name, key);
      return await cacheStoreRes.Success.DeleteByPrefixAsync(prefix, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      try
      {
         _concurrencyGate.Dispose();
      }
      finally
      {
         try
         {
            _singleFlightLocks.Dispose();
         }
         finally
         {
            _urlSigner?.Dispose();
         }
      }
   }

   private async ValueTask<Result<ImageTransformOutput, StorageError>> GenerateAndCacheAsync(
      IBlobStore sourceStore,
      IBlobStore cacheStore,
      BlobKey sourceKey,
      string expectedSourceETag,
      BlobKey cacheKey,
      ImageTransformSpec spec,
      CancellationToken ct)
   {
      var readResult = await sourceStore.OpenReadAsync(sourceKey, new BlobReadOptions { IfMatchETag = expectedSourceETag }, ct).ConfigureAwait(false);

      if (readResult.Failed)
      {
         return new(readResult.Error);
      }

      byte[] sourceBytes;
      string actualSourceETag;

      await using (var handle = readResult.Success)
      {
         actualSourceETag = handle.Metadata.ETag;
         using var ms = new MemoryStream((int)Math.Min(Math.Max(0, handle.Metadata.ContentLength), Math.Min(_options.MaxSourceBytes, 1024 * 1024)));
         using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
         long totalRead = 0;

         while (true)
         {
            var read = await handle.Content.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

            if (read == 0)
            {
               break;
            }

            totalRead += read;

            if (totalRead > _options.MaxSourceBytes)
            {
               return new(StorageError.PayloadTooLarge(
                  $"Source image exceeds transform limit of {_options.MaxSourceBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                  sourceStore.Name,
                  sourceKey.Value));
            }

            ms.Write(chunkOwner.Span[..read]);
         }

         sourceBytes = ms.ToArray();
      }

      var probe = _processor.Probe(sourceBytes);

      if (probe.Failed)
      {
         return new(probe.Error with { StoreName = sourceStore.Name, Key = sourceKey.Value });
      }

      if (probe.Success.Width <= 0 || probe.Success.Height <= 0)
      {
         return new(StorageError.UnsupportedMediaFormat(
            "Image probe reported non-positive source dimensions.",
            sourceStore.Name,
            sourceKey.Value));
      }

      var totalPixels = (long)probe.Success.Width * probe.Success.Height;

      if (totalPixels > _options.MaxSourcePixels)
      {
         return new(StorageError.DecompressionBomb(
            $"Image dimensions {probe.Success.Width.ToString(CultureInfo.InvariantCulture)}x{probe.Success.Height.ToString(CultureInfo.InvariantCulture)} exceed maximum pixel limit of {_options.MaxSourcePixels.ToString(CultureInfo.InvariantCulture)}.",
            sourceStore.Name,
            sourceKey.Value));
      }

      if (spec.Width is null && (long)probe.Success.Width * spec.Dpr > _options.MaxOutputWidth)
      {
         return new(StorageError.InvalidArgument(
            $"Effective output width exceeds maximum of {_options.MaxOutputWidth.ToString(CultureInfo.InvariantCulture)}px.",
            sourceStore.Name,
            sourceKey.Value));
      }

      if (spec.Height is null && (long)probe.Success.Height * spec.Dpr > _options.MaxOutputHeight)
      {
         return new(StorageError.InvalidArgument(
            $"Effective output height exceeds maximum of {_options.MaxOutputHeight.ToString(CultureInfo.InvariantCulture)}px.",
            sourceStore.Name,
            sourceKey.Value));
      }

      await _concurrencyGate.WaitAsync(ct).ConfigureAwait(false);
      Result<ImageTransformOutput, StorageError> transformed;

      try
      {
         transformed = await _processor.TransformAsync(sourceBytes, spec, ct).ConfigureAwait(false);
      }
      finally
      {
         _concurrencyGate.Release();
      }

      if (transformed.Failed)
      {
         return transformed;
      }

      if (!StorageHeaderSanitizer.ExactStrongETagEquals(actualSourceETag, expectedSourceETag))
      {
         return transformed;
      }

      var output = transformed.Success;
      var cacheMeta = new Dictionary<string, string>(StringComparer.Ordinal)
      {
         ["w"] = output.Width.ToString(CultureInfo.InvariantCulture),
         ["h"] = output.Height.ToString(CultureInfo.InvariantCulture),
         ["fmt"] = ((byte)output.Format).ToString(CultureInfo.InvariantCulture)
      };

      await cacheStore.PutAsync(cacheKey, output.Content, new BlobPutOptions
      {
         ContentType = output.ContentType,
         CacheControl = "public, max-age=31536000, immutable",
         ExpiresAtUtc = _options.DerivativeCacheTtl is null ? null : _timeProvider.GetUtcNow() + _options.DerivativeCacheTtl.Value,
         CustomMetadata = cacheMeta,
         VerifyMagicBytes = false
      }, ct).ConfigureAwait(false);

      return transformed;
   }

   private static async ValueTask<ImageTransformOutput?> TryReadCachedDerivativeAsync(
      IBlobStore cacheStore,
      BlobKey cacheKey,
      CancellationToken ct)
   {
      var read = await cacheStore.OpenReadAsync(cacheKey, ct: ct).ConfigureAwait(false);

      if (read.Failed)
      {
         return null;
      }

      await using var handle = read.Success;
      var capacity = handle.Metadata.ContentLength > 0 ? (int)Math.Min(handle.Metadata.ContentLength, 1024 * 1024) : 0;
      using var ms = new MemoryStream(capacity);
      await handle.Content.CopyToAsync(ms, ct).ConfigureAwait(false);
      var bytes = ms.ToArray();

      var w = 0;
      var h = 0;
      var fmt = ImageOutputFormat.Original;

      if (handle.Metadata.CustomMetadata.TryGetValue("w", out var wText))
      {
         int.TryParse(wText, NumberStyles.Integer, CultureInfo.InvariantCulture, out w);
      }

      if (handle.Metadata.CustomMetadata.TryGetValue("h", out var hText))
      {
         int.TryParse(hText, NumberStyles.Integer, CultureInfo.InvariantCulture, out h);
      }

      if (handle.Metadata.CustomMetadata.TryGetValue("fmt", out var fmtText)
         && byte.TryParse(fmtText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var fmtByte))
      {
         fmt = (ImageOutputFormat)fmtByte;
      }

      var shaHex = handle.Metadata.Sha256Hex;

      if (string.IsNullOrEmpty(shaHex))
      {
         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         SHA256.HashData(bytes, digest);
         shaHex = Convert.ToHexStringLower(digest);
      }

      return new ImageTransformOutput(
         bytes,
         handle.Metadata.ContentType,
         fmt,
         w,
         h,
         shaHex,
         handle.Metadata.ETag);
   }

   private VoidResult<StorageError> ValidateTransformSpec(ImageTransformSpec spec, string? storeName, string key)
   {
      if (spec.Width is <= 0 || spec.Height is <= 0)
      {
         return new(StorageError.InvalidArgument("Transform width and height must be positive.", storeName, key));
      }

      if (!Enum.IsDefined(spec.Mode) || !Enum.IsDefined(spec.Format))
      {
         return new(StorageError.InvalidArgument("Unsupported image resize mode or output format.", storeName, key));
      }

      if (double.IsNaN(spec.FocalX) || double.IsInfinity(spec.FocalX) || spec.FocalX is < 0.0 or > 1.0
         || double.IsNaN(spec.FocalY) || double.IsInfinity(spec.FocalY) || spec.FocalY is < 0.0 or > 1.0)
      {
         return new(StorageError.InvalidArgument("Focal point coordinates must be finite values between 0.0 and 1.0.", storeName, key));
      }

      if (double.IsNaN(spec.BlurSigma) || double.IsInfinity(spec.BlurSigma) || spec.BlurSigma is < 0.0 or > 50.0)
      {
         return new(StorageError.InvalidArgument("BlurSigma must be between 0.0 and 50.0.", storeName, key));
      }

      var effectiveDpr = Math.Clamp(spec.Dpr, 1, 3);

      if (spec.Width is not null && (long)spec.Width.Value * effectiveDpr > _options.MaxOutputWidth)
      {
         return new(StorageError.InvalidArgument(
            $"Requested output width exceeds maximum of {_options.MaxOutputWidth.ToString(CultureInfo.InvariantCulture)}px.",
            storeName,
            key));
      }

      if (spec.Height is not null && (long)spec.Height.Value * effectiveDpr > _options.MaxOutputHeight)
      {
         return new(StorageError.InvalidArgument(
            $"Requested output height exceeds maximum of {_options.MaxOutputHeight.ToString(CultureInfo.InvariantCulture)}px.",
            storeName,
            key));
      }

      return new();
   }

   private static ImageTransformSpec NormalizeSpec(ImageTransformSpec spec)
   {
      var focalX = Math.Clamp(spec.FocalX, 0.0, 1.0);
      var focalY = Math.Clamp(spec.FocalY, 0.0, 1.0);
      var blur = double.IsNaN(spec.BlurSigma) || double.IsInfinity(spec.BlurSigma) ? 0.0 : Math.Clamp(spec.BlurSigma, 0.0, 50.0);

      return spec with
      {
         Quality = Math.Clamp(spec.Quality, 1, 100),
         Dpr = Math.Clamp(spec.Dpr, 1, 3),
         FocalX = focalX == 0.0 ? 0.0 : focalX,
         FocalY = focalY == 0.0 ? 0.0 : focalY,
         BlurSigma = blur == 0.0 ? 0.0 : blur
      };
   }

   private string BuildDerivativePrefix(string sourceStoreName, BlobKey sourceKey)
   {
      var prefix = _options.DerivativeCacheKeyPrefix.Trim('/');
      var keyHash = sourceKey.ComputeSha256Hex();
      return $"{prefix}/{sourceStoreName}/{keyHash[..16]}/";
   }

   private BlobKey BuildDerivativeCacheKey(string sourceStoreName, BlobKey sourceKey, string sourceETag, ImageTransformSpec spec)
   {
      var fingerprintInput = string.Create(
         CultureInfo.InvariantCulture,
         $"{sourceETag}|w={spec.Width}|h={spec.Height}|m={(byte)spec.Mode}|f={(byte)spec.Format}|q={spec.Quality}|d={spec.Dpr}|fx={spec.FocalX:F3}|fy={spec.FocalY:F3}|sm={spec.StripMetadata}|ao={spec.AutoOrient}|sh={spec.Sharpen}|bl={spec.BlurSigma:F2}");

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(Encoding.UTF8.GetBytes(fingerprintInput), digest);
      var specHash = Convert.ToHexStringLower(digest[..12]);
      var ext = AcceptImageFormatNegotiator.ToExtension(spec.Format);
      var fullKey = $"{BuildDerivativePrefix(sourceStoreName, sourceKey)}{specHash}{ext}";
      return BlobKey.Parse(fullKey);
   }

   private static string EncodeKeyPath(string key)
   {
      var segments = key.Split('/');

      for (var i = 0; i < segments.Length; i++)
      {
         segments[i] = Uri.EscapeDataString(segments[i]);
      }

      return string.Join('/', segments);
   }
}
