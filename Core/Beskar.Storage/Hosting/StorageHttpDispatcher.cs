using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Memory.Results;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Hosting;

/// <summary>
/// Framework-agnostic HTTP endpoint dispatcher for <c>Beskar.Storage</c> requiring zero ASP.NET Core dependencies.
/// Plugs directly into <c>System.Net.HttpListener</c>, <c>Beskar.Networking</c>, serverless handlers,
/// or any custom web host while enforcing identical fail-closed auth, RFC 9110 conditionals, byte ranges,
/// pre-compressed Zstd/Brotli/Gzip static assets, responsive WebP/AVIF media, and multi-store routing.
/// </summary>
public sealed class StorageHttpDispatcher
{
   private readonly IBlobStoreRouter _router;
   private readonly StorageHostOptions _options;
   private readonly IMediaPipeline? _mediaPipeline;
   private readonly IStaticAssetRegistry? _staticAssets;
   private readonly IBlobPresignSigner? _presignSigner;
   private readonly string _apiPrefix;
   private readonly string _mediaPrefix;
   private readonly string _mediaSetPrefix;
   private readonly string _assetsPrefix;
   private readonly string _healthPath;

   /// <summary>Initializes a new <see cref="StorageHttpDispatcher"/>.</summary>
   public StorageHttpDispatcher(
      IBlobStoreRouter router,
      StorageHostOptions? options = null,
      IMediaPipeline? mediaPipeline = null,
      IStaticAssetRegistry? staticAssets = null,
      IBlobPresignSigner? presignSigner = null)
   {
      ArgumentNullException.ThrowIfNull(router);

      _router = router;
      _options = options ?? new StorageHostOptions();
      _mediaPipeline = mediaPipeline;
      _staticAssets = staticAssets;
      _presignSigner = presignSigner;

      _apiPrefix = _options.ResolveRoute(_options.ApiPrefix);
      _mediaPrefix = _options.ResolveRoute(_options.MediaPrefix);
      _mediaSetPrefix = string.IsNullOrEmpty(_mediaPrefix) ? "/media-set" : $"{_mediaPrefix}-set";
      _assetsPrefix = _options.ResolveRoute(_options.StaticAssetsPrefix);
      _healthPath = _options.ResolveRoute(_options.HealthPath);
   }

   /// <summary>Gets the active host options.</summary>
   public StorageHostOptions Options => _options;

   /// <summary>
   /// Attempts to handle <paramref name="request"/> against enabled storage routes.
   /// Returns <see langword="null"/> when the request path does not match any enabled <c>Beskar.Storage</c> endpoint,
   /// allowing the host application to continue dispatching its own routes.
   /// </summary>
   public async ValueTask<StorageHttpResponse?> TryHandleAsync(StorageHttpRequest request, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);

      var path = NormalizeRequestPath(request.Path);
      var method = request.Method.ToUpperInvariant();

      if (_options.EnableHealth && string.Equals(path, _healthPath, StringComparison.Ordinal))
      {
         if (method is "GET" or "HEAD")
         {
            return await HandleHealthAsync(isHead: method == "HEAD", ct).ConfigureAwait(false);
         }

         return new StorageHttpResponse(405);
      }

      if (_options.EnableMedia && _mediaPipeline is not null)
      {
         if (MatchesPrefix(path, _mediaSetPrefix, out var setRemainder) && setRemainder.Length > 1)
         {
            if (method == "GET")
            {
               return await HandleMediaSetAsync(request, _mediaPipeline, setRemainder, ct).ConfigureAwait(false);
            }

            return new StorageHttpResponse(405);
         }

         if (MatchesPrefix(path, _mediaPrefix, out var mediaRemainder) && mediaRemainder.Length > 1)
         {
            if (method is "GET" or "HEAD")
            {
               return await HandleMediaAsync(request, _mediaPipeline, mediaRemainder, isHead: method == "HEAD", ct).ConfigureAwait(false);
            }

            return new StorageHttpResponse(405);
         }
      }

      if (_options.EnableApi && MatchesPrefix(path, _apiPrefix, out var apiRemainder))
      {
         var apiResponse = await HandleApiAsync(request, method, apiRemainder, ct).ConfigureAwait(false);

         if (apiResponse is not null)
         {
            return apiResponse;
         }
      }

      if (_options.EnableStaticAssets && _staticAssets is not null && MatchesPrefix(path, _assetsPrefix, out _))
      {
         if (method is "GET" or "HEAD")
         {
            var assetResponse = HandleStaticAsset(request, _staticAssets, path, isHead: method == "HEAD");

            if (assetResponse.StatusCode != 404 || !string.IsNullOrEmpty(_assetsPrefix))
            {
               return assetResponse;
            }
         }
         else if (!string.IsNullOrEmpty(_assetsPrefix))
         {
            return new StorageHttpResponse(405);
         }
      }

      return null;
   }

   private async ValueTask<StorageHttpResponse> HandleHealthAsync(bool isHead, CancellationToken ct)
   {
      var healthMap = await _router.CheckAllHealthAsync(ct).ConfigureAwait(false);
      var allHealthy = true;

      foreach (var entry in healthMap.Values)
      {
         if (!entry.IsHealthy)
         {
            allHealthy = false;
            break;
         }
      }

      var status = allHealthy ? 200 : 503;
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["Cache-Control"] = "no-store"
      };

      if (isHead)
      {
         return new StorageHttpResponse(status, "application/json; charset=utf-8", headers: headers);
      }

      var buffer = new ArrayBufferWriter<byte>(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("status", allHealthy ? "healthy" : "degraded");
         writer.WriteStartObject("stores");

         foreach (var pair in healthMap)
         {
            var h = pair.Value;
            writer.WriteStartObject(pair.Key);
            writer.WriteBoolean("healthy", h.IsHealthy);
            writer.WriteString("providerKind", h.ProviderKind);
            writer.WriteNumber("latencyMs", h.Latency.TotalMilliseconds);

            if (h.BlobCountEstimate is not null)
            {
               writer.WriteNumber("blobCount", h.BlobCountEstimate.Value);
            }

            if (h.UsedBytesEstimate is not null)
            {
               writer.WriteNumber("usedBytes", h.UsedBytesEstimate.Value);
            }

            if (h.Message is not null)
            {
               writer.WriteString("message", h.Message);
            }

            writer.WriteEndObject();
         }

         writer.WriteEndObject();
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(status, "application/json; charset=utf-8", bytes.Length, bytes, headers: headers);
   }

   private StorageHttpResponse HandleStaticAsset(StorageHttpRequest request, IStaticAssetRegistry staticAssets, string path, bool isHead)
   {
      var acceptEncoding = request.TryGetHeader("Accept-Encoding", out var ae) ? ae : string.Empty;
      var lookupPath = string.IsNullOrEmpty(_options.BasePath)
         ? path
         : path[_options.ResolveRoute(string.Empty).Length..];

      if (!staticAssets.TryResolve(lookupPath, acceptEncoding, out var payload)
         && !staticAssets.TryResolve(path, acceptEncoding, out payload))
      {
         return new StorageHttpResponse(404);
      }

      var desc = payload.Descriptor;
      var variantETag = FormatVariantETag(desc.ETag, payload.Encoding);
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["ETag"] = variantETag,
         ["Vary"] = "Accept-Encoding",
         ["X-Content-Type-Options"] = "nosniff",
         ["Last-Modified"] = desc.LastModifiedUtc.UtcDateTime.ToString("R", CultureInfo.InvariantCulture),
         ["Cache-Control"] = payload.IsImmutableRequest
            ? "public, max-age=31536000, immutable"
            : "public, max-age=0, must-revalidate"
      };

      var hasInm = request.TryGetHeader("If-None-Match", out var inm) && !string.IsNullOrWhiteSpace(inm);

      if (hasInm && StorageHeaderSanitizer.ETagMatches(inm, variantETag))
      {
         return new StorageHttpResponse(304, headers: headers);
      }

      if (!hasInm)
      {
         var ims = TryParseHttpDate(request, "If-Modified-Since");

         if (StorageHeaderSanitizer.EvaluateConditionalDates(desc.LastModifiedUtc, null, ims, false, false).NotModified)
         {
            return new StorageHttpResponse(304, headers: headers);
         }
      }

      var encToken = AcceptEncodingNegotiator.ToHeaderToken(payload.Encoding);

      if (encToken is not null)
      {
         headers["Content-Encoding"] = encToken;
      }

      return new StorageHttpResponse(
         200,
         desc.ContentType,
         payload.Content.Length,
         isHead ? default : payload.Content,
         headers: headers);
   }

   private async ValueTask<StorageHttpResponse> HandleMediaAsync(StorageHttpRequest request, IMediaPipeline mediaPipeline, string remainder, bool isHead, CancellationToken ct)
   {
      if (_options.RequireAuthForMedia && !await CheckAuthAsync(request, isWrite: false).ConfigureAwait(false))
      {
         return CreateErrorResponse(StorageError.Unauthorized("Authentication is required for media endpoints."), isHead);
      }

      if (!TrySplitStoreAndKey(remainder, out var rawStore, out var rawKey))
      {
         return CreateErrorResponse(StorageError.InvalidKey("Media route must specify store and key."), isHead);
      }

      var storeRes = StoreName.TryCreate(rawStore);

      if (storeRes.Failed)
      {
         return CreateErrorResponse(storeRes.Error, isHead);
      }

      var store = storeRes.Success.Value;
      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         return CreateErrorResponse(keyRes.Error, isHead);
      }

      if (!TryCheckMediaStorePolicy(store, out var policyError))
      {
         return CreateErrorResponse(policyError, isHead);
      }

      var q = request.Query;
      var presetName = q.TryGetValue("preset", out var pr) && !string.IsNullOrWhiteSpace(pr) ? pr : null;
      var sig = q.TryGetValue("sig", out var sg) ? sg : null;
      long? expMs = null;

      if (q.TryGetValue("exp", out var ex) && !string.IsNullOrEmpty(ex))
      {
         if (!long.TryParse(ex, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedExp))
         {
            return CreateErrorResponse(StorageError.SignatureInvalid("Malformed media expiry timestamp.", store, keyRes.Success.Value), isHead);
         }

         expMs = parsedExp;
      }

      var spec = presetName is not null && mediaPipeline.Presets.TryGetValue(presetName, out var preset)
         ? ApplyQueryOverrides(preset.Transform, q)
         : ApplyQueryOverrides(new ImageTransformSpec(), q);

      var verify = mediaPipeline.VerifyTransformSignature(store, keyRes.Success, spec, presetName, sig, expMs);

      if (verify.Failed)
      {
         return CreateErrorResponse(verify.Error, isHead);
      }

      var accept = request.TryGetHeader("Accept", out var acc) ? acc : string.Empty;
      var result = await mediaPipeline.GetOrCreateAsync(store, keyRes.Success, spec, accept, ct).ConfigureAwait(false);

      if (result.Failed)
      {
         return CreateErrorResponse(result.Error, isHead);
      }

      var output = result.Success;
      var cacheControl = expMs is not null
         ? "private, no-store"
         : _options.RequireAuthForMedia
            ? "private, max-age=3600, must-revalidate"
            : "public, max-age=31536000, immutable";

      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["ETag"] = output.ETag,
         ["Vary"] = _options.RequireAuthForMedia ? "Accept, Authorization, X-Api-Key" : "Accept",
         ["X-Content-Type-Options"] = "nosniff",
         ["X-Beskar-Dimensions"] = $"{output.Width.ToString(CultureInfo.InvariantCulture)}x{output.Height.ToString(CultureInfo.InvariantCulture)}",
         ["Cache-Control"] = cacheControl
      };

      if (request.TryGetHeader("If-None-Match", out var inm) && StorageHeaderSanitizer.ETagMatches(inm, output.ETag))
      {
         return new StorageHttpResponse(304, headers: headers);
      }

      return new StorageHttpResponse(200, output.ContentType, output.Content.Length, isHead ? default : output.Content, headers: headers);
   }

   private async ValueTask<StorageHttpResponse> HandleMediaSetAsync(StorageHttpRequest request, IMediaPipeline mediaPipeline, string remainder, CancellationToken ct)
   {
      var requireSetAuth = _options.RequireAuthForMediaSet ?? (_options.RequireAuthForMedia || mediaPipeline.IsSigningEnabled);

      if (requireSetAuth && !await CheckAuthAsync(request, isWrite: false).ConfigureAwait(false))
      {
         return CreateErrorJsonResponse(StorageError.Unauthorized("Authentication is required for responsive media-set endpoints."));
      }

      if (!TrySplitStoreAndKey(remainder, out var rawStore, out var rawKey))
      {
         return CreateErrorJsonResponse(StorageError.InvalidKey("Media route must specify store and key."));
      }

      var storeRes = StoreName.TryCreate(rawStore);

      if (storeRes.Failed)
      {
         return CreateErrorJsonResponse(storeRes.Error);
      }

      var store = storeRes.Success.Value;
      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         return CreateErrorJsonResponse(keyRes.Error);
      }

      if (!TryCheckMediaStorePolicy(store, out var policyError))
      {
         return CreateErrorJsonResponse(policyError);
      }

      var presetName = request.Query.TryGetValue("preset", out var p) && !string.IsNullOrWhiteSpace(p) ? p : "blog-content";
      var setRes = await mediaPipeline.BuildResponsiveSetAsync(store, keyRes.Success, presetName, ct: ct).ConfigureAwait(false);

      if (setRes.Failed)
      {
         return CreateErrorJsonResponse(setRes.Error);
      }

      var set = setRes.Success;
      var alt = request.Query.TryGetValue("alt", out var altVal) && !string.IsNullOrWhiteSpace(altVal)
         ? altVal
         : keyRes.Success.GetFileName().ToString();

      var buffer = new ArrayBufferWriter<byte>(1024);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("originalUrl", set.OriginalUrl);
         writer.WriteString("fallbackSrc", set.FallbackSrc);

         if (set.IntrinsicWidth is not null)
         {
            writer.WriteNumber("intrinsicWidth", set.IntrinsicWidth.Value);
         }

         if (set.IntrinsicHeight is not null)
         {
            writer.WriteNumber("intrinsicHeight", set.IntrinsicHeight.Value);
         }

         writer.WriteString("sizes", set.SizesAttribute);
         writer.WriteString("pictureHtml", set.RenderPictureHtml(alt));
         writer.WriteStartObject("srcSetByMimeType");

         foreach (var pair in set.SrcSetByMimeType)
         {
            writer.WriteString(pair.Key, pair.Value);
         }

         writer.WriteEndObject();
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      Dictionary<string, string>? setHeaders = requireSetAuth
         ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["Cache-Control"] = "private, no-store",
            ["Vary"] = "Authorization, X-Api-Key"
         }
         : null;
      return new StorageHttpResponse(200, "application/json; charset=utf-8", bytes.Length, bytes, headers: setHeaders);
   }

   private async ValueTask<StorageHttpResponse?> HandleApiAsync(StorageHttpRequest request, string method, string remainder, CancellationToken ct)
   {
      if (string.Equals(remainder, "/stores", StringComparison.Ordinal) && method == "GET")
      {
         if (_options.RequireAuthForReads && !await CheckAuthAsync(request, isWrite: false).ConfigureAwait(false))
         {
            return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
         }

         return await HandleListStoresAsync(ct).ConfigureAwait(false);
      }

      if (remainder.StartsWith("/list/", StringComparison.Ordinal) && method == "GET")
      {
         if (_options.RequireAuthForReads && !await CheckAuthAsync(request, isWrite: false).ConfigureAwait(false))
         {
            return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
         }

         var store = UnescapeSegment(remainder["/list/".Length..]);
         return await HandleListBlobsAsync(request, store, ct).ConfigureAwait(false);
      }

      if (remainder.StartsWith("/blobs/", StringComparison.Ordinal))
      {
         if (!TrySplitStoreAndKey(remainder["/blobs".Length..], out var store, out var rawKey))
         {
            return CreateErrorResponse(StorageError.InvalidKey("Blob path must specify store and key."), method == "HEAD");
         }

         var storeValidation = StoreName.TryCreate(store);

         if (storeValidation.Failed)
         {
            return CreateErrorResponse(storeValidation.Error, method == "HEAD");
         }

         store = storeValidation.Success.Value;

         if (method is "GET" or "HEAD")
         {
            if (_options.RequireAuthForReads && !await CheckAuthAsync(request, isWrite: false).ConfigureAwait(false))
            {
               return method == "HEAD"
                  ? new StorageHttpResponse(403)
                  : CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
            }

            return await HandleBlobReadOrHeadAsync(request, store, rawKey, isHead: method == "HEAD", overrideDisposition: null, isPrivateResponse: _options.RequireAuthForReads, isExpiringSigned: false, ct).ConfigureAwait(false);
         }

         if (method == "PUT")
         {
            if (_options.RequireAuthForWrites && !await CheckAuthAsync(request, isWrite: true).ConfigureAwait(false))
            {
               return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
            }

            return await HandleBlobPutAsync(request, store, rawKey, ct).ConfigureAwait(false);
         }

         if (method == "DELETE")
         {
            if (_options.RequireAuthForWrites && !await CheckAuthAsync(request, isWrite: true).ConfigureAwait(false))
            {
               return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
            }

            var keyRes = BlobKey.TryCreate(rawKey);

            if (keyRes.Failed)
            {
               return CreateErrorJsonResponse(keyRes.Error);
            }

            var ifMatch = request.TryGetHeader("If-Match", out var im) ? im : null;
            var delRes = await _router.DeleteAsync(keyRes.Success, store, ifMatch, ct).ConfigureAwait(false);

            if (delRes.Failed)
            {
               return CreateErrorJsonResponse(delRes.Error);
            }

            return new StorageHttpResponse(delRes.Success ? 204 : 404);
         }

         return new StorageHttpResponse(405);
      }

      if (remainder.StartsWith("/prefix/", StringComparison.Ordinal) && method == "DELETE")
      {
         if (_options.RequireAuthForWrites && !await CheckAuthAsync(request, isWrite: true).ConfigureAwait(false))
         {
            return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
         }

         var storeName = UnescapeSegment(remainder["/prefix/".Length..]);
         return await HandleDeletePrefixAsync(request, storeName, ct).ConfigureAwait(false);
      }

      if (string.Equals(remainder, "/transfer", StringComparison.Ordinal) && method == "POST")
      {
         if (_options.RequireAuthForWrites && !await CheckAuthAsync(request, isWrite: true).ConfigureAwait(false))
         {
            return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
         }

         return await HandleTransferAsync(request, ct).ConfigureAwait(false);
      }

      if (string.Equals(remainder, "/presign", StringComparison.Ordinal) && method == "POST")
      {
         if (_options.RequireAuthForWrites && !await CheckAuthAsync(request, isWrite: true).ConfigureAwait(false))
         {
            return CreateErrorJsonResponse(StorageError.Unauthorized("Missing or invalid API key."));
         }

         return await HandlePresignMintAsync(request, ct).ConfigureAwait(false);
      }

      if (remainder.StartsWith("/signed/", StringComparison.Ordinal))
      {
         if (!TrySplitStoreAndKey(remainder["/signed".Length..], out var store, out var rawKey))
         {
            return CreateErrorResponse(StorageError.InvalidKey("Signed route must specify store and key."), isHead: method == "HEAD");
         }

         return await HandleSignedExecutionAsync(request, method, store, rawKey, ct).ConfigureAwait(false);
      }

      return null;
   }

   private async ValueTask<StorageHttpResponse> HandleListStoresAsync(CancellationToken ct)
   {
      var healthMap = await _router.CheckAllHealthAsync(ct).ConfigureAwait(false);
      var buffer = new ArrayBufferWriter<byte>(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("defaultStore", _router.DefaultStoreName);
         writer.WriteStartArray("stores");

         foreach (var store in _router.Stores)
         {
            healthMap.TryGetValue(store.Name, out var health);
            writer.WriteStartObject();
            writer.WriteString("name", store.Name);
            writer.WriteString("providerKind", store.ProviderKind);
            writer.WriteBoolean("isDefault", string.Equals(store.Name, _router.DefaultStoreName, StringComparison.Ordinal));
            writer.WriteBoolean("isHealthy", health?.IsHealthy ?? true);
            writer.WriteNumber("latencyMs", health?.Latency.TotalMilliseconds ?? 0);
            writer.WriteEndObject();
         }

         writer.WriteEndArray();
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(200, "application/json; charset=utf-8", bytes.Length, bytes);
   }

   private async ValueTask<StorageHttpResponse> HandleListBlobsAsync(StorageHttpRequest request, string store, CancellationToken ct)
   {
      var storeCheck = StoreName.TryCreate(store);

      if (storeCheck.Failed)
      {
         return CreateErrorJsonResponse(storeCheck.Error);
      }

      store = storeCheck.Success.Value;
      var q = request.Query;
      var maxResults = q.TryGetValue("max", out var maxText) && int.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
         ? Math.Clamp(parsed, 1, 1000)
         : 100;

      var listRes = await _router.ListAsync(new BlobListOptions
      {
         Prefix = q.TryGetValue("prefix", out var p) ? p : null,
         Delimiter = q.TryGetValue("delimiter", out var d) ? d : null,
         ContinuationToken = q.TryGetValue("cursor", out var c) ? c : null,
         MaxResults = maxResults
      }, store, ct).ConfigureAwait(false);

      if (listRes.Failed)
      {
         return CreateErrorJsonResponse(listRes.Error);
      }

      var page = listRes.Success;
      var buffer = new ArrayBufferWriter<byte>(1024);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("store", store);
         writer.WriteBoolean("hasMore", page.HasMore);

         if (page.ContinuationToken is not null)
         {
            writer.WriteString("continuationToken", page.ContinuationToken);
         }

         writer.WriteStartArray("commonPrefixes");

         for (var i = 0; i < page.CommonPrefixes.Count; i++)
         {
            writer.WriteStringValue(page.CommonPrefixes[i]);
         }

         writer.WriteEndArray();
         writer.WriteStartArray("items");

         for (var i = 0; i < page.Items.Count; i++)
         {
            WriteMetadataJson(writer, page.Items[i]);
         }

         writer.WriteEndArray();
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(200, "application/json; charset=utf-8", bytes.Length, bytes);
   }

   private async ValueTask<StorageHttpResponse> HandleBlobPutAsync(StorageHttpRequest request, string store, string rawKey, CancellationToken ct)
   {
      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         return CreateErrorJsonResponse(keyRes.Error);
      }

      var writeMode = BlobWriteMode.Overwrite;
      string? ifMatch = null;

      if (request.TryGetHeader("If-Match", out var im) && !string.IsNullOrWhiteSpace(im))
      {
         writeMode = BlobWriteMode.IfMatch;
         ifMatch = im;
      }
      else if (request.TryGetHeader("If-None-Match", out var inm) && string.Equals(inm.Trim(), "*", StringComparison.Ordinal))
      {
         writeMode = BlobWriteMode.CreateOnly;
      }

      var verifyMagic = !_options.AllowClientMimeVerificationBypass
         || !request.TryGetHeader("X-Beskar-Verify-Mime", out var vm)
         || !string.Equals(vm, "false", StringComparison.OrdinalIgnoreCase);

      var putOpts = new BlobPutOptions
      {
         ContentType = request.GetEffectiveContentType(),
         ExpectedSha256Hex = request.TryGetHeader("X-Beskar-Sha256", out var sha) ? sha : null,
         WriteMode = writeMode,
         IfMatchETag = ifMatch,
         CacheControl = request.TryGetHeader("X-Beskar-Cache-Control", out var cc) ? cc : null,
         ContentDisposition = request.TryGetHeader("X-Beskar-Content-Disposition", out var cd) ? cd : null,
         VerifyMagicBytes = verifyMagic,
         MaxBytes = _options.MaxUploadBytes,
         StoreName = store
      };

      using var boundedBody = new BoundedRequestStream(request.Body, _options.MaxUploadBytes);
      Result<BlobMetadata, StorageError> putRes;

      try
      {
         putRes = await _router.PutAsync(keyRes.Success, boundedBody, putOpts, store, ct).ConfigureAwait(false);
      }
      catch (InvalidDataException) when (boundedBody.LimitExceeded)
      {
         return CreateErrorJsonResponse(StorageError.PayloadTooLarge("Uploaded payload exceeds maximum upload size.", store, keyRes.Success.Value));
      }

      if (putRes.Failed)
      {
         return CreateErrorJsonResponse(putRes.Error);
      }

      return CreateMetadataJsonResponse(putRes.Success, 201);
   }

   private async ValueTask<StorageHttpResponse> HandleBlobReadOrHeadAsync(
      StorageHttpRequest request,
      string store,
      string rawKey,
      bool isHead,
      string? overrideDisposition,
      bool isPrivateResponse,
      bool isExpiringSigned,
      CancellationToken ct)
   {
      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         return CreateErrorResponse(keyRes.Error, isHead);
      }

      var ifMatch = request.TryGetHeader("If-Match", out var im) ? im : null;
      var ifNoneMatch = request.TryGetHeader("If-None-Match", out var inm) ? inm : null;
      var ifModifiedSince = TryParseHttpDate(request, "If-Modified-Since");
      var ifUnmodifiedSince = TryParseHttpDate(request, "If-Unmodified-Since");

      if (isHead)
      {
         var metaRes = await _router.GetMetadataAsync(keyRes.Success, store, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            return new StorageHttpResponse(MapErrorStatus(metaRes.Error.Code));
         }

         var meta = metaRes.Success;

         if (!string.IsNullOrEmpty(ifMatch) && !StorageHeaderSanitizer.ETagMatches(ifMatch, meta.ETag, strongComparison: true))
         {
            return new StorageHttpResponse(412);
         }

         var dateCheck = StorageHeaderSanitizer.EvaluateConditionalDates(
            meta.LastModifiedUtc,
            ifUnmodifiedSince,
            ifModifiedSince,
            !string.IsNullOrEmpty(ifMatch),
            !string.IsNullOrEmpty(ifNoneMatch));

         if (dateCheck.PreconditionFailed)
         {
            return new StorageHttpResponse(412);
         }

         var headHeaders = BuildBlobHeaders(meta, overrideDisposition, isPrivateResponse, isExpiringSigned);

         if (!string.IsNullOrEmpty(ifNoneMatch) && StorageHeaderSanitizer.ETagMatches(ifNoneMatch, meta.ETag))
         {
            return new StorageHttpResponse(304, headers: headHeaders);
         }

         if (dateCheck.NotModified)
         {
            return new StorageHttpResponse(304, headers: headHeaders);
         }

         return new StorageHttpResponse(200, SanitizeResponseContentType(meta.ContentType), meta.ContentLength, headers: headHeaders);
      }

      var rangeHeader = request.TryGetHeader("Range", out var rh) ? rh : null;
      var ifRangeHeader = request.TryGetHeader("If-Range", out var ir) ? ir : null;
      var rangeStatus = ParseSingleByteRange(rangeHeader, out var rangeStart, out var rangeLen, out var suffixLen);
      string? ifRangeBoundETag = null;

      if (rangeStatus == RangeParseStatus.Malformed)
      {
         var metaCheck = await _router.GetMetadataAsync(keyRes.Success, store, ct).ConfigureAwait(false);

         if (metaCheck.Failed)
         {
            return CreateErrorJsonResponse(metaCheck.Error);
         }

         var preCondResp = EvaluateGetConditionalsEarly(metaCheck.Success, ifMatch, ifNoneMatch, ifModifiedSince, ifUnmodifiedSince, overrideDisposition, isPrivateResponse, isExpiringSigned);

         if (preCondResp is not null)
         {
            return preCondResp;
         }

         var errResp = CreateErrorJsonResponse(StorageError.InvalidRange("Malformed Range header.", store, keyRes.Success.Value));
         errResp.Headers["Content-Range"] = $"bytes */{metaCheck.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
         return errResp;
      }

      if (rangeStatus == RangeParseStatus.Valid && !string.IsNullOrWhiteSpace(ifRangeHeader))
      {
         var metaForIfRange = await _router.GetMetadataAsync(keyRes.Success, store, ct).ConfigureAwait(false);

         if (metaForIfRange.Failed)
         {
            return CreateErrorJsonResponse(metaForIfRange.Error);
         }

         var preCondResp = EvaluateGetConditionalsEarly(metaForIfRange.Success, ifMatch, ifNoneMatch, ifModifiedSince, ifUnmodifiedSince, overrideDisposition, isPrivateResponse, isExpiringSigned);

         if (preCondResp is not null)
         {
            return preCondResp;
         }

         if (EvaluateIfRange(ifRangeHeader, metaForIfRange.Success))
         {
            ifRangeBoundETag = metaForIfRange.Success.ETag;
         }
         else
         {
            rangeStatus = RangeParseStatus.Ignored;
            rangeStart = null;
            rangeLen = null;
            suffixLen = null;
         }
      }

      var effectiveIfMatch = string.IsNullOrEmpty(ifMatch) ? ifRangeBoundETag : ifMatch;
      var readRes = await _router.OpenReadAsync(keyRes.Success, new BlobReadOptions
      {
         RangeStart = rangeStart,
         RangeLength = rangeLen,
         SuffixLength = suffixLen,
         IfMatchETag = effectiveIfMatch,
         IfNoneMatchETag = ifNoneMatch,
         IfModifiedSince = ifModifiedSince,
         IfUnmodifiedSince = ifUnmodifiedSince
      }, store, ct).ConfigureAwait(false);

      if (readRes.Failed
         && readRes.Error.Code == StorageErrorCode.PreconditionFailed
         && string.IsNullOrEmpty(ifMatch)
         && ifRangeBoundETag is not null)
      {
         readRes = await _router.OpenReadAsync(keyRes.Success, new BlobReadOptions
         {
            IfNoneMatchETag = ifNoneMatch,
            IfModifiedSince = ifModifiedSince,
            IfUnmodifiedSince = ifUnmodifiedSince
         }, store, ct).ConfigureAwait(false);
      }

      if (readRes.Failed)
      {
         var errResp = CreateErrorJsonResponse(readRes.Error);

         if (readRes.Error.Code == StorageErrorCode.InvalidRange)
         {
            await TryAttachUnsatisfiableRangeAsync(errResp, store, keyRes.Success, ct).ConfigureAwait(false);
         }

         return errResp;
      }

      var handle = readRes.Success;
      var headers = BuildBlobHeaders(handle.Metadata, overrideDisposition, isPrivateResponse, isExpiringSigned);
      var safeContentType = SanitizeResponseContentType(handle.Metadata.ContentType);

      if (handle.NotModified)
      {
         await handle.DisposeAsync().ConfigureAwait(false);
         return new StorageHttpResponse(304, headers: headers);
      }

      if (handle.IsPartialContent)
      {
         headers["Content-Range"] = $"bytes {handle.RangeStart.ToString(CultureInfo.InvariantCulture)}-{handle.RangeEnd.ToString(CultureInfo.InvariantCulture)}/{handle.TotalLength.ToString(CultureInfo.InvariantCulture)}";
         return new StorageHttpResponse(206, safeContentType, handle.Length, bodyStream: handle.Content, ownedResource: handle, headers: headers);
      }

      return new StorageHttpResponse(200, safeContentType, handle.Length, bodyStream: handle.Content, ownedResource: handle, headers: headers);
   }

   private async ValueTask<StorageHttpResponse> HandleDeletePrefixAsync(StorageHttpRequest request, string storeName, CancellationToken ct)
   {
      var storeCheck = StoreName.TryCreate(storeName);

      if (storeCheck.Failed)
      {
         return CreateErrorJsonResponse(storeCheck.Error);
      }

      storeName = storeCheck.Success.Value;
      var rawPrefix = request.Query.TryGetValue("prefix", out var p) ? p : string.Empty;
      var confirmAll = request.Query.TryGetValue("confirmAll", out var ca)
         && string.Equals(ca, "true", StringComparison.OrdinalIgnoreCase);

      if (string.IsNullOrEmpty(rawPrefix) && !confirmAll)
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("Non-empty 'prefix' query parameter is required unless 'confirmAll=true' is specified.", storeName));
      }

      var storeRes = _router.GetStore(storeName);

      if (storeRes.Failed)
      {
         return CreateErrorJsonResponse(storeRes.Error);
      }

      var delRes = await storeRes.Success.DeleteByPrefixAsync(rawPrefix, ct).ConfigureAwait(false);

      if (delRes.Failed)
      {
         return CreateErrorJsonResponse(delRes.Error);
      }

      var buffer = new ArrayBufferWriter<byte>(128);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("store", storeName);
         writer.WriteString("prefix", rawPrefix);
         writer.WriteNumber("deletedCount", delRes.Success);
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(200, "application/json; charset=utf-8", bytes.Length, bytes);
   }

   private async ValueTask<StorageHttpResponse> HandleTransferAsync(StorageHttpRequest request, CancellationToken ct)
   {
      JsonDocument doc;

      try
      {
         using var bounded = new BoundedRequestStream(request.Body, 256 * 1024);
         doc = await JsonDocument.ParseAsync(bounded, cancellationToken: ct).ConfigureAwait(false);
      }
      catch (InvalidDataException)
      {
         return CreateErrorJsonResponse(StorageError.PayloadTooLarge("Transfer request JSON body exceeds maximum allowed size."));
      }
      catch (JsonException)
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("Malformed JSON request body."));
      }

      using var owned = doc;
      var root = owned.RootElement;

      if (root.ValueKind != JsonValueKind.Object)
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("Expected a JSON object body."));
      }

      if (!TryGetOptionalJsonString(root, "sourceStore", out var srcStore)
         || !TryGetOptionalJsonString(root, "destinationStore", out var dstStore)
         || !TryGetOptionalJsonString(root, "sourceKey", out var srcKeyRaw)
         || !TryGetOptionalJsonString(root, "destinationKey", out var dstKeyRaw)
         || !TryGetOptionalJsonBool(root, "move", defaultValue: false, out var move)
         || !TryGetOptionalJsonBool(root, "overwrite", defaultValue: true, out var overwrite))
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("One or more transfer fields have an invalid JSON type."));
      }

      dstKeyRaw ??= srcKeyRaw;

      var srcKeyRes = BlobKey.TryCreate(srcKeyRaw.AsSpan());
      var dstKeyRes = BlobKey.TryCreate(dstKeyRaw.AsSpan());

      if (srcKeyRes.Failed || dstKeyRes.Failed)
      {
         return CreateErrorJsonResponse(srcKeyRes.Failed ? srcKeyRes.Error : dstKeyRes.Error);
      }

      var opts = new BlobCopyOptions
      {
         SourceStore = srcStore,
         SourceKey = srcKeyRes.Success,
         DestinationStore = dstStore,
         DestinationKey = dstKeyRes.Success,
         Overwrite = overwrite
      };

      var res = move
         ? await _router.MoveAcrossStoresAsync(opts, ct).ConfigureAwait(false)
         : await _router.CopyAcrossStoresAsync(opts, ct).ConfigureAwait(false);

      return res.Failed ? CreateErrorJsonResponse(res.Error) : CreateMetadataJsonResponse(res.Success, 200);
   }

   private async ValueTask<StorageHttpResponse> HandlePresignMintAsync(StorageHttpRequest request, CancellationToken ct)
   {
      JsonDocument doc;

      try
      {
         using var bounded = new BoundedRequestStream(request.Body, 256 * 1024);
         doc = await JsonDocument.ParseAsync(bounded, cancellationToken: ct).ConfigureAwait(false);
      }
      catch (InvalidDataException)
      {
         return CreateErrorJsonResponse(StorageError.PayloadTooLarge("Presign request JSON body exceeds maximum allowed size."));
      }
      catch (JsonException)
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("Malformed JSON request body."));
      }

      using var owned = doc;
      var root = owned.RootElement;

      if (root.ValueKind != JsonValueKind.Object)
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("Expected a JSON object body."));
      }

      if (!TryGetOptionalJsonString(root, "store", out var store)
         || !TryGetOptionalJsonString(root, "key", out var keyRaw)
         || !TryGetOptionalJsonString(root, "method", out var methodRaw)
         || !TryGetOptionalJsonString(root, "contentType", out var ctHeader)
         || !TryGetOptionalJsonString(root, "contentDisposition", out var cdHeader)
         || !TryGetOptionalJsonInt32(root, "expiresSeconds", out var expSecOpt)
         || !TryGetOptionalJsonInt32(root, "expiresInSeconds", out var expInSecOpt)
         || !TryGetOptionalJsonInt64(root, "maxContentLength", out var maxLen))
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument("One or more presign fields have an invalid JSON type."));
      }

      methodRaw ??= "GET";
      var expiresSec = expSecOpt ?? expInSecOpt ?? 900;

      var keyRes = BlobKey.TryCreate(keyRaw.AsSpan());

      if (keyRes.Failed)
      {
         return CreateErrorJsonResponse(keyRes.Error);
      }

      if (!TryParsePresignMethod(methodRaw, out var presignMethod))
      {
         return CreateErrorJsonResponse(StorageError.InvalidArgument($"Unsupported presign HTTP method '{methodRaw}'."));
      }

      var res = await _router.CreatePresignedUrlAsync(new PresignedUrlRequest
      {
         StoreName = store,
         Key = keyRes.Success,
         Method = presignMethod,
         ExpiresIn = TimeSpan.FromSeconds(Math.Clamp(expiresSec, 1, 604800)),
         ContentType = ctHeader,
         ContentDisposition = cdHeader,
         MaxContentLength = maxLen
      }, ct).ConfigureAwait(false);

      if (res.Failed)
      {
         return CreateErrorJsonResponse(res.Error);
      }

      var signed = res.Success;
      var buffer = new ArrayBufferWriter<byte>(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("url", signed.Uri.ToString());
         writer.WriteString("method", signed.Method.ToFastString().ToUpperInvariant());
         writer.WriteString("expiresAtUtc", signed.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture));
         writer.WriteBoolean("isNativeProviderUrl", signed.IsNativeProviderUrl);
         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(200, "application/json; charset=utf-8", bytes.Length, bytes);
   }

   private async ValueTask<StorageHttpResponse> HandleSignedExecutionAsync(
      StorageHttpRequest request,
      string method,
      string store,
      string rawKey,
      CancellationToken ct)
   {
      var isHead = string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase);

      if (_presignSigner is null)
      {
         return CreateErrorResponse(StorageError.Unsupported("Self-hosted presign signer is not configured."), isHead);
      }

      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         return CreateErrorResponse(keyRes.Error, isHead);
      }

      if (!TryParsePresignMethod(method, out var presignMethod))
      {
         return new StorageHttpResponse(405);
      }

      var storeCheck = StoreName.TryCreate(store);

      if (storeCheck.Failed)
      {
         return CreateErrorResponse(storeCheck.Error, presignMethod == PresignMethod.Head);
      }

      store = storeCheck.Success.Value;

      var verify = _presignSigner.Verify(store, keyRes.Success, presignMethod, request.Query, request.GetEffectiveContentType(), request.ContentLength);

      if (verify.Failed)
      {
         return CreateErrorResponse(verify.Error, presignMethod == PresignMethod.Head);
      }

      var claims = verify.Success;

      if (presignMethod is PresignMethod.Get or PresignMethod.Head)
      {
         return await HandleBlobReadOrHeadAsync(request, store, rawKey, presignMethod == PresignMethod.Head, claims.ContentDisposition, isPrivateResponse: false, isExpiringSigned: true, ct).ConfigureAwait(false);
      }

      if (presignMethod == PresignMethod.Put)
      {
         var effectiveMax = claims.MaxContentLength is not null
            ? Math.Min(claims.MaxContentLength.Value, _options.MaxUploadBytes)
            : _options.MaxUploadBytes;

         using var boundedSignedBody = new BoundedRequestStream(request.Body, effectiveMax);
         Result<BlobMetadata, StorageError> putRes;

         try
         {
            putRes = await _router.PutAsync(keyRes.Success, boundedSignedBody, new BlobPutOptions
            {
               ContentType = claims.RequiredContentType ?? request.GetEffectiveContentType(),
               ContentDisposition = claims.ContentDisposition,
               MaxBytes = effectiveMax,
               VerifyMagicBytes = true,
               StoreName = store
            }, store, ct).ConfigureAwait(false);
         }
         catch (InvalidDataException) when (boundedSignedBody.LimitExceeded)
         {
            return CreateErrorJsonResponse(StorageError.PayloadTooLarge("Signed upload exceeds maximum allowed size.", store, keyRes.Success.Value));
         }

         return putRes.Failed ? CreateErrorJsonResponse(putRes.Error) : CreateMetadataJsonResponse(putRes.Success, 201);
      }

      var delRes = await _router.DeleteAsync(keyRes.Success, store, ct: ct).ConfigureAwait(false);
      return delRes.Failed ? CreateErrorJsonResponse(delRes.Error) : new StorageHttpResponse(delRes.Success ? 204 : 404);
   }

   private async ValueTask<bool> CheckAuthAsync(StorageHttpRequest request, bool isWrite)
   {
      if (_options.AuthorizeAsync is not null)
      {
         return await _options.AuthorizeAsync(request, isWrite).ConfigureAwait(false);
      }

      if (string.IsNullOrEmpty(_options.ApiKey))
      {
         return false;
      }

      string? provided = null;

      if (request.TryGetHeader("X-Api-Key", out var headerKey))
      {
         provided = headerKey;
      }
      else if (request.TryGetHeader("Authorization", out var authHeader)
         && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
      {
         provided = authHeader["Bearer ".Length..].Trim();
      }

      if (string.IsNullOrEmpty(provided))
      {
         return false;
      }

      Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
      Span<byte> providedHash = stackalloc byte[SHA256.HashSizeInBytes];
      HashUtf8Zeroized(_options.ApiKey, expectedHash);
      HashUtf8Zeroized(provided, providedHash);
      return CryptographicOperations.FixedTimeEquals(expectedHash, providedHash);
   }

   private bool TryCheckMediaStorePolicy(string storeName, out StorageError error)
   {
      if (_options.MediaDeniedStores is not null && _options.MediaDeniedStores.Contains(storeName))
      {
         error = StorageError.Unauthorized("Store is denied on public media endpoints.", storeName);
         return false;
      }

      if (_options.MediaAllowedStores is not null && !_options.MediaAllowedStores.Contains(storeName))
      {
         error = StorageError.Unauthorized("Store is not in the media endpoint allowlist.", storeName);
         return false;
      }

      error = default;
      return true;
   }

   private async ValueTask TryAttachUnsatisfiableRangeAsync(StorageHttpResponse response, string store, BlobKey key, CancellationToken ct)
   {
      var metaRes = await _router.GetMetadataAsync(key, store, ct).ConfigureAwait(false);

      if (metaRes.HasValue)
      {
         response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
      }
   }

   private static StorageHttpResponse? EvaluateGetConditionalsEarly(
      BlobMetadata meta,
      string? ifMatch,
      string? ifNoneMatch,
      DateTimeOffset? ifModifiedSince,
      DateTimeOffset? ifUnmodifiedSince,
      string? overrideDisposition,
      bool isPrivateResponse,
      bool isExpiringSigned)
   {
      if (!string.IsNullOrEmpty(ifMatch) && !StorageHeaderSanitizer.ETagMatches(ifMatch, meta.ETag, strongComparison: true))
      {
         return CreateErrorJsonResponse(StorageError.PreconditionFailed("If-Match ETag did not match.", meta.StoreName, meta.Key.Value));
      }

      var dateCheck = StorageHeaderSanitizer.EvaluateConditionalDates(
         meta.LastModifiedUtc,
         ifUnmodifiedSince,
         ifModifiedSince,
         !string.IsNullOrEmpty(ifMatch),
         !string.IsNullOrEmpty(ifNoneMatch));

      if (dateCheck.PreconditionFailed)
      {
         return CreateErrorJsonResponse(StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", meta.StoreName, meta.Key.Value));
      }

      if ((!string.IsNullOrEmpty(ifNoneMatch) && StorageHeaderSanitizer.ETagMatches(ifNoneMatch, meta.ETag))
         || dateCheck.NotModified)
      {
         return new StorageHttpResponse(304, headers: BuildBlobHeaders(meta, overrideDisposition, isPrivateResponse, isExpiringSigned));
      }

      return null;
   }

   private static string SanitizeResponseContentType(string? contentType)
      => !string.IsNullOrWhiteSpace(contentType) && StorageHeaderSanitizer.IsSafeOptionalContentType(contentType)
         ? contentType
         : "application/octet-stream";

   private static Dictionary<string, string> BuildBlobHeaders(
      BlobMetadata meta,
      string? overrideDisposition,
      bool isPrivateResponse,
      bool isExpiringSigned)
   {
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["Accept-Ranges"] = "bytes",
         ["X-Content-Type-Options"] = "nosniff",
         ["Last-Modified"] = meta.LastModifiedUtc.UtcDateTime.ToString("R", CultureInfo.InvariantCulture)
      };

      if (!string.IsNullOrEmpty(meta.ETag) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.ETag))
      {
         headers["ETag"] = meta.ETag;
      }

      var encodingToken = AcceptEncodingNegotiator.ToHeaderToken(meta.ContentEncoding);

      if (encodingToken is not null)
      {
         headers["Content-Encoding"] = encodingToken;
      }

      if (!string.IsNullOrEmpty(meta.Sha256Hex) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.Sha256Hex))
      {
         headers["X-Beskar-Sha256"] = meta.Sha256Hex;
      }

      if (isExpiringSigned)
      {
         headers["Cache-Control"] = "private, no-store";
      }
      else if (isPrivateResponse)
      {
         headers["Vary"] = "Authorization, X-Api-Key";
         headers["Cache-Control"] = SanitizePrivateCacheControl(meta.CacheControl);
      }
      else if (!string.IsNullOrEmpty(meta.CacheControl) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.CacheControl))
      {
         headers["Cache-Control"] = meta.CacheControl;
      }

      var disp = overrideDisposition ?? meta.ContentDisposition;

      if (!string.IsNullOrEmpty(disp) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(disp))
      {
         headers["Content-Disposition"] = disp;
      }

      if (RequiresSandboxCsp(meta.ContentType))
      {
         headers["Content-Security-Policy"] = "default-src 'none'; sandbox";
      }

      return headers;
   }

   private static string SanitizePrivateCacheControl(string? configuredCacheControl)
   {
      if (string.IsNullOrWhiteSpace(configuredCacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(configuredCacheControl))
      {
         return "private, no-store";
      }

      var parts = configuredCacheControl.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
      var filtered = new List<string>(parts.Length + 1);
      var hasPrivate = false;

      for (var i = 0; i < parts.Length; i++)
      {
         if (string.Equals(parts[i], "public", StringComparison.OrdinalIgnoreCase)
            || parts[i].StartsWith("s-maxage=", StringComparison.OrdinalIgnoreCase))
         {
            continue;
         }

         if (string.Equals(parts[i], "private", StringComparison.OrdinalIgnoreCase))
         {
            hasPrivate = true;
         }

         filtered.Add(parts[i]);
      }

      if (!hasPrivate)
      {
         filtered.Insert(0, "private");
      }

      return string.Join(", ", filtered);
   }

   private static bool RequiresSandboxCsp(string contentType)
      => MagicMimeInspector.RequiresSandboxCsp(contentType);

   private static StorageHttpResponse CreateErrorResponse(StorageError error, bool isHead)
      => isHead ? new StorageHttpResponse(MapErrorStatus(error.Code)) : CreateErrorJsonResponse(error);

   private static string FormatVariantETag(string baseETag, ContentCompression encoding)
   {
      var suffix = AcceptEncodingNegotiator.ToHeaderToken(encoding);

      if (suffix is null)
      {
         return baseETag;
      }

      var trimmed = baseETag.Trim();

      if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
      {
         return $"\"{trimmed[1..^1]}-{suffix}\"";
      }

      return $"\"{trimmed}-{suffix}\"";
   }

   private static bool TryGetOptionalJsonString(JsonElement obj, string propertyName, out string? value)
   {
      if (!obj.TryGetProperty(propertyName, out var el) || el.ValueKind == JsonValueKind.Null)
      {
         value = null;
         return true;
      }

      if (el.ValueKind == JsonValueKind.String)
      {
         value = el.GetString();
         return true;
      }

      value = null;
      return false;
   }

   private static bool TryGetOptionalJsonBool(JsonElement obj, string propertyName, bool defaultValue, out bool value)
   {
      value = defaultValue;

      if (!obj.TryGetProperty(propertyName, out var el) || el.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (el.ValueKind == JsonValueKind.True)
      {
         value = true;
         return true;
      }

      if (el.ValueKind == JsonValueKind.False)
      {
         value = false;
         return true;
      }

      return false;
   }

   private static bool TryGetOptionalJsonInt32(JsonElement obj, string propertyName, out int? value)
   {
      value = null;

      if (!obj.TryGetProperty(propertyName, out var el) || el.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out var parsed))
      {
         return false;
      }

      value = parsed;
      return true;
   }

   private static bool TryGetOptionalJsonInt64(JsonElement obj, string propertyName, out long? value)
   {
      value = null;

      if (!obj.TryGetProperty(propertyName, out var el) || el.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out var parsed))
      {
         return false;
      }

      value = parsed;
      return true;
   }

   private static bool TryParsePresignMethod(string? method, out PresignMethod parsed)
   {
      switch (method?.ToUpperInvariant())
      {
         case "GET":
            parsed = PresignMethod.Get;
            return true;

         case "HEAD":
            parsed = PresignMethod.Head;
            return true;

         case "PUT":
            parsed = PresignMethod.Put;
            return true;

         case "DELETE":
            parsed = PresignMethod.Delete;
            return true;

         default:
            parsed = default;
            return false;
      }
   }

   private static bool EvaluateIfRange(string ifRangeHeader, BlobMetadata meta)
   {
      var trimmed = ifRangeHeader.Trim();

      if (trimmed.StartsWith("W/", StringComparison.OrdinalIgnoreCase))
      {
         return false;
      }

      if (trimmed.StartsWith('"'))
      {
         return StorageHeaderSanitizer.ExactStrongETagEquals(trimmed, meta.ETag);
      }

      if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
      {
         var modSec = meta.LastModifiedUtc.ToUniversalTime().UtcTicks / TimeSpan.TicksPerSecond;
         var hdrSec = date.ToUniversalTime().UtcTicks / TimeSpan.TicksPerSecond;
         return modSec == hdrSec;
      }

      return false;
   }

   private static StorageHttpResponse CreateErrorJsonResponse(StorageError error)
   {
      var buffer = new ArrayBufferWriter<byte>(256);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         writer.WriteStartObject();
         writer.WriteString("code", error.Code.ToFastString());
         writer.WriteString("message", error.Message);

         if (error.StoreName is not null)
         {
            writer.WriteString("store", error.StoreName);
         }

         if (error.Key is not null)
         {
            writer.WriteString("key", error.Key);
         }

         writer.WriteEndObject();
      }

      var bytes = buffer.WrittenMemory.ToArray();
      return new StorageHttpResponse(MapErrorStatus(error.Code), "application/json; charset=utf-8", bytes.Length, bytes);
   }

   private static StorageHttpResponse CreateMetadataJsonResponse(BlobMetadata meta, int statusCode)
   {
      var buffer = new ArrayBufferWriter<byte>(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         WriteMetadataJson(writer, meta);
      }

      var bytes = buffer.WrittenMemory.ToArray();
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["ETag"] = meta.ETag
      };

      return new StorageHttpResponse(statusCode, "application/json; charset=utf-8", bytes.Length, bytes, headers: headers);
   }

   private static void WriteMetadataJson(Utf8JsonWriter writer, BlobMetadata meta)
   {
      writer.WriteStartObject();
      writer.WriteString("key", meta.Key.Value);
      writer.WriteString("store", meta.StoreName);
      writer.WriteNumber("contentLength", meta.ContentLength);
      writer.WriteString("contentType", meta.ContentType);
      writer.WriteString("etag", meta.ETag);

      if (meta.Sha256Hex is not null)
      {
         writer.WriteString("sha256", meta.Sha256Hex);
      }

      writer.WriteString("createdAtUtc", meta.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));
      writer.WriteString("lastModifiedUtc", meta.LastModifiedUtc.ToString("O", CultureInfo.InvariantCulture));
      writer.WriteEndObject();
   }

   private static int MapErrorStatus(StorageErrorCode code)
      => code switch
      {
         StorageErrorCode.NotFound or StorageErrorCode.StoreNotFound => 404,
         StorageErrorCode.AlreadyExists or StorageErrorCode.Conflict => 409,
         StorageErrorCode.InvalidKey or StorageErrorCode.InvalidStoreName or StorageErrorCode.InvalidArgument => 400,
         StorageErrorCode.MimeMismatch or StorageErrorCode.DisallowedContentType or StorageErrorCode.UnsupportedMediaFormat => 415,
         StorageErrorCode.PayloadTooLarge or StorageErrorCode.DecompressionBomb => 413,
         StorageErrorCode.ChecksumMismatch or StorageErrorCode.PreconditionFailed => 412,
         StorageErrorCode.InvalidRange => 416,
         StorageErrorCode.SignatureInvalid or StorageErrorCode.SignatureExpired or StorageErrorCode.Unauthorized => 403,
         StorageErrorCode.QuotaExceeded => 507,
         StorageErrorCode.UnsupportedOperation => 501,
         StorageErrorCode.BackendUnavailable => 503,
         StorageErrorCode.Timeout => 504,
         _ => 500
      };

   private static DateTimeOffset? TryParseHttpDate(StorageHttpRequest request, string headerName)
   {
      if (!request.TryGetHeader(headerName, out var raw) || string.IsNullOrWhiteSpace(raw))
      {
         return null;
      }

      return DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
         ? parsed
         : null;
   }

   private enum RangeParseStatus
   {
      None,
      Valid,
      Ignored,
      Malformed
   }

   private static RangeParseStatus ParseSingleByteRange(string? rangeHeader, out long? start, out long? length, out long? suffixLength)
   {
      start = null;
      length = null;
      suffixLength = null;

      if (string.IsNullOrWhiteSpace(rangeHeader))
      {
         return RangeParseStatus.None;
      }

      var span = rangeHeader.AsSpan().Trim();

      if (!span.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
      {
         return RangeParseStatus.Ignored;
      }

      span = span["bytes=".Length..].Trim();

      if (span.IndexOf(',') >= 0)
      {
         return RangeParseStatus.Ignored;
      }

      var dash = span.IndexOf('-');

      if (dash < 0)
      {
         return RangeParseStatus.Malformed;
      }

      var startPart = span[..dash].Trim();
      var endPart = span[(dash + 1)..].Trim();

      if (startPart.IsEmpty)
      {
         if (endPart.IsEmpty || !long.TryParse(endPart, NumberStyles.None, CultureInfo.InvariantCulture, out var suf) || suf <= 0)
         {
            return RangeParseStatus.Malformed;
         }

         suffixLength = suf;
         return RangeParseStatus.Valid;
      }

      if (!long.TryParse(startPart, NumberStyles.None, CultureInfo.InvariantCulture, out var s))
      {
         return RangeParseStatus.Malformed;
      }

      start = s;

      if (!endPart.IsEmpty)
      {
         if (!long.TryParse(endPart, NumberStyles.None, CultureInfo.InvariantCulture, out var e) || e < s || e - s == long.MaxValue)
         {
            return RangeParseStatus.Malformed;
         }

         length = e - s + 1;
      }

      return RangeParseStatus.Valid;
   }

   private static ImageTransformSpec ApplyQueryOverrides(ImageTransformSpec baseSpec, IReadOnlyDictionary<string, string> q)
   {
      var width = baseSpec.Width;
      var height = baseSpec.Height;
      var mode = baseSpec.Mode;
      var format = baseSpec.Format;
      var quality = baseSpec.Quality;
      var dpr = baseSpec.Dpr;
      var focalX = baseSpec.FocalX;
      var focalY = baseSpec.FocalY;
      var stripMetadata = baseSpec.StripMetadata;
      var autoOrient = baseSpec.AutoOrient;
      var sharpen = baseSpec.Sharpen;
      var blurSigma = baseSpec.BlurSigma;

      if (q.TryGetValue("w", out var ws) && int.TryParse(ws, NumberStyles.Integer, CultureInfo.InvariantCulture, out var w))
      {
         width = w;
      }

      if (q.TryGetValue("h", out var hs) && int.TryParse(hs, NumberStyles.Integer, CultureInfo.InvariantCulture, out var h))
      {
         height = h;
      }

      if (q.TryGetValue("q", out var qs) && int.TryParse(qs, NumberStyles.Integer, CultureInfo.InvariantCulture, out var qual))
      {
         quality = qual;
      }

      if (q.TryGetValue("dpr", out var ds) && int.TryParse(ds, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedDpr))
      {
         dpr = parsedDpr;
      }

      if (q.TryGetValue("fx", out var fxs) && double.TryParse(fxs, NumberStyles.Float, CultureInfo.InvariantCulture, out var fx))
      {
         focalX = fx;
      }

      if (q.TryGetValue("fy", out var fys) && double.TryParse(fys, NumberStyles.Float, CultureInfo.InvariantCulture, out var fy))
      {
         focalY = fy;
      }

      if (q.TryGetValue("strip", out var st))
      {
         if (st == "0" || string.Equals(st, "false", StringComparison.OrdinalIgnoreCase))
         {
            stripMetadata = false;
         }
         else if (st == "1" || string.Equals(st, "true", StringComparison.OrdinalIgnoreCase))
         {
            stripMetadata = true;
         }
      }

      if (q.TryGetValue("orient", out var orVal))
      {
         if (orVal == "0" || string.Equals(orVal, "false", StringComparison.OrdinalIgnoreCase))
         {
            autoOrient = false;
         }
         else if (orVal == "1" || string.Equals(orVal, "true", StringComparison.OrdinalIgnoreCase))
         {
            autoOrient = true;
         }
      }

      if (q.TryGetValue("sharpen", out var sh))
      {
         if (sh == "1" || string.Equals(sh, "true", StringComparison.OrdinalIgnoreCase))
         {
            sharpen = true;
         }
         else if (sh == "0" || string.Equals(sh, "false", StringComparison.OrdinalIgnoreCase))
         {
            sharpen = false;
         }
      }

      if (q.TryGetValue("blur", out var bl) && double.TryParse(bl, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedBlur))
      {
         blurSigma = parsedBlur;
      }

      if (q.TryGetValue("fit", out var fit))
      {
         mode = fit.ToLowerInvariant() switch
         {
            "contain" => ImageResizeMode.Contain,
            "cover" => ImageResizeMode.Cover,
            "pad" => ImageResizeMode.Pad,
            "stretch" => ImageResizeMode.Stretch,
            _ => ImageResizeMode.ScaleDown
         };
      }

      if (q.TryGetValue("fmt", out var fmt))
      {
         format = fmt.ToLowerInvariant() switch
         {
            "avif" => ImageOutputFormat.Avif,
            "webp" => ImageOutputFormat.WebP,
            "jpeg" or "jpg" => ImageOutputFormat.Jpeg,
            "png" => ImageOutputFormat.Png,
            "gif" => ImageOutputFormat.Gif,
            _ => ImageOutputFormat.Original
         };
      }

      return baseSpec with
      {
         Width = width,
         Height = height,
         Mode = mode,
         Format = format,
         Quality = quality,
         Dpr = dpr,
         FocalX = focalX,
         FocalY = focalY,
         StripMetadata = stripMetadata,
         AutoOrient = autoOrient,
         Sharpen = sharpen,
         BlurSigma = blurSigma
      };
   }

   private static string NormalizeRequestPath(string path)
   {
      if (string.IsNullOrEmpty(path))
      {
         return "/";
      }

      var qIdx = path.IndexOf('?');
      var clean = qIdx >= 0 ? path[..qIdx] : path;
      return clean.Length == 0 || clean[0] != '/' ? "/" + clean : clean;
   }

   private static bool MatchesPrefix(string path, string prefix, out string remainder)
   {
      if (string.IsNullOrEmpty(prefix))
      {
         remainder = path;
         return true;
      }

      if (string.Equals(path, prefix, StringComparison.Ordinal))
      {
         remainder = string.Empty;
         return true;
      }

      if (path.StartsWith(prefix, StringComparison.Ordinal) && path.Length > prefix.Length && path[prefix.Length] == '/')
      {
         remainder = path[prefix.Length..];
         return true;
      }

      remainder = string.Empty;
      return false;
   }

   private static bool TrySplitStoreAndKey(string slashPrefixedRemainder, out string store, out string rawKey)
   {
      var span = slashPrefixedRemainder.TrimStart('/');
      var slash = span.IndexOf('/');

      if (slash <= 0 || slash == span.Length - 1)
      {
         store = string.Empty;
         rawKey = string.Empty;
         return false;
      }

      store = UnescapeSegment(span[..slash]);
      rawKey = UnescapeSegment(span[(slash + 1)..]);
      return store.Length > 0 && rawKey.Length > 0;
   }

   private static string UnescapeSegment(string value)
   {
      try
      {
         return Uri.UnescapeDataString(value);
      }
      catch (UriFormatException)
      {
         return value;
      }
   }

   private static void HashUtf8Zeroized(string value, Span<byte> destination)
   {
      var byteCount = Encoding.UTF8.GetByteCount(value);
      Span<byte> stack = stackalloc byte[256];
      byte[]? rented = null;
      var buffer = byteCount <= stack.Length
         ? stack[..byteCount]
         : (rented = ArrayPool<byte>.Shared.Rent(byteCount)).AsSpan(0, byteCount);

      try
      {
         Encoding.UTF8.GetBytes(value, buffer);
         SHA256.HashData(buffer, destination);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(buffer);

         if (rented is not null)
         {
            ArrayPool<byte>.Shared.Return(rented);
         }
      }
   }
}
