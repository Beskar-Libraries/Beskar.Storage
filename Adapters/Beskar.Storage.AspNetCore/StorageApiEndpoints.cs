using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Maps multi-store REST management, direct streaming blob upload/download, cross-store copy/move,
/// and self-hosted HMAC presigned execution endpoints.
/// </summary>
internal static class StorageApiEndpoints
{
   public static void Map(IEndpointRouteBuilder endpoints, StorageApiOptions options)
   {
      var prefix = options.RoutePrefix.TrimEnd('/');

      endpoints.MapGet($"{prefix}/stores", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var healthMap = await router.CheckAllHealthAsync(ctx.RequestAborted).ConfigureAwait(false);

         var buffer = new ArrayBufferWriter<byte>(512);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartObject();
            writer.WriteString("defaultStore", router.DefaultStoreName);
            writer.WriteStartArray("stores");

            foreach (var store in router.Stores)
            {
               healthMap.TryGetValue(store.Name, out var health);
               writer.WriteStartObject();
               writer.WriteString("name", store.Name);
               writer.WriteString("providerKind", store.ProviderKind);
               writer.WriteBoolean("isDefault", string.Equals(store.Name, router.DefaultStoreName, StringComparison.Ordinal));
               writer.WriteBoolean("isHealthy", health?.IsHealthy ?? true);
               writer.WriteNumber("latencyMs", health?.Latency.TotalMilliseconds ?? 0);
               writer.WriteNumber("capabilities", (uint)store.Capabilities);
               writer.WriteBoolean("nativePresign", (store.Capabilities & StorageCapability.NativePresign) != 0);
               writer.WriteBoolean("selfHostedPresign", (store.Capabilities & StorageCapability.SelfHostedPresign) != 0);

               if (health?.BlobCountEstimate is not null)
               {
                  writer.WriteNumber("blobCount", health.BlobCountEstimate.Value);
               }

               if (health?.UsedBytesEstimate is not null)
               {
                  writer.WriteNumber("usedBytes", health.UsedBytesEstimate.Value);
               }

               if (health?.Message is not null)
               {
                  writer.WriteString("message", health.Message);
               }

               writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapGet($"{prefix}/list/{{store}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var store = storeNameRes.Success.Value;

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var q = ctx.Request.Query;
         var maxResults = 100;

         if (q.TryGetValue("max", out var maxText) && int.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedMax))
         {
            maxResults = Math.Clamp(parsedMax, 1, 1000);
         }

         var listOpts = new BlobListOptions
         {
            Prefix = q.TryGetValue("prefix", out var p) ? p.ToString() : null,
            Delimiter = q.TryGetValue("delimiter", out var d) ? d.ToString() : null,
            ContinuationToken = q.TryGetValue("cursor", out var c) ? c.ToString() : null,
            MaxResults = maxResults
         };

         var result = await router.ListAsync(listOpts, store, ctx.RequestAborted).ConfigureAwait(false);

         if (result.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, result.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var page = result.Success;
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
               StorageHttpHelpers.WriteBlobMetadataObject(writer, page.Items[i]);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPut($"{prefix}/blobs/{{store}}/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var store = storeNameRes.Success.Value;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;

         if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > options.MaxUploadBytes)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded payload exceeds maximum upload size.", store), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var keyRes = BlobKey.TryCreate(key);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var putOpts = BuildPutOptionsFromHeaders(ctx, options, store);
         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         Result<BlobMetadata, StorageError> res;

         try
         {
            using var limitedBody = new UploadLimitStream(ctx.Request.Body, options.MaxUploadBytes);
            res = await router.PutAsync(keyRes.Success, limitedBody, putOpts, store, ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded payload exceeds maximum upload size.", store, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (res.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, res.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         await StorageHttpHelpers.WriteMetadataJsonAsync(ctx, res.Success, StatusCodes.Status201Created, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPost($"{prefix}/upload/{{store}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var store = storeNameRes.Success.Value;

         if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > options.MaxUploadBytes)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded payload exceeds maximum upload size.", store), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (!ctx.Request.HasFormContentType)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Expected multipart/form-data request."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         IFormCollection form;

         try
         {
            var boundedFormOptions = new FormOptions
            {
               MultipartBodyLengthLimit = options.MaxUploadBytes,
               ValueLengthLimit = (int)Math.Min(Math.Max(options.MaxUploadBytes, 1L), 4L * 1024 * 1024)
            };
            var formFeature = new FormFeature(ctx.Request, boundedFormOptions);
            form = await formFeature.ReadFormAsync(ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (InvalidDataException ex) when (ex.Message.Contains("limit", StringComparison.OrdinalIgnoreCase))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded payload exceeds maximum upload size.", store), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }
         catch (InvalidDataException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Malformed multipart/form-data payload."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var file = form.Files.Count > 0 ? form.Files[0] : null;

         if (file is null)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("No file uploaded in form field."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (file.Length > options.MaxUploadBytes)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded file exceeds maximum upload size.", store), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var requestedKey = form.TryGetValue("key", out var kVal) && !string.IsNullOrWhiteSpace(kVal)
            ? kVal.ToString().Trim()
            : form.TryGetValue("prefix", out var pVal) && !string.IsNullOrWhiteSpace(pVal)
               ? $"{pVal.ToString().Trim().Trim('/')}/{Path.GetFileName(file.FileName)}"
               : Path.GetFileName(file.FileName);

         var keyRes = BlobKey.TryCreate(requestedKey);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var verifyMagic = !options.AllowClientMimeVerificationBypass
            || !form.TryGetValue("verifyMagicBytes", out var vmb)
            || !string.Equals(vmb.ToString(), "false", StringComparison.OrdinalIgnoreCase);

         var putOpts = new BlobPutOptions
         {
            ContentType = string.IsNullOrWhiteSpace(file.ContentType) ? null : file.ContentType,
            MaxBytes = options.MaxUploadBytes,
            VerifyMagicBytes = verifyMagic,
            CacheControl = form.TryGetValue("cacheControl", out var cc) && !string.IsNullOrWhiteSpace(cc) ? cc.ToString() : null,
            StoreName = store
         };

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         await using var stream = file.OpenReadStream();
         Result<BlobMetadata, StorageError> res;

         try
         {
            using var limitedStream = new UploadLimitStream(stream, options.MaxUploadBytes);
            res = await router.PutAsync(keyRes.Success, limitedStream, putOpts, store, ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Uploaded file exceeds maximum upload size.", store, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (res.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, res.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         await StorageHttpHelpers.WriteMetadataJsonAsync(ctx, res.Success, StatusCodes.Status201Created, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapGet($"{prefix}/blobs/{{store}}/{{*key}}", async ctx =>
      {
         var store = ctx.GetRouteValue("store")?.ToString() ?? string.Empty;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;

         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         await HandleBlobGetOrHeadAsync(ctx, store, key, isHead: false, overrideDisposition: null, isPrivateResponse: options.RequireAuthForReads).ConfigureAwait(false);
      });

      endpoints.MapMethods($"{prefix}/blobs/{{store}}/{{*key}}", ["HEAD"], async ctx =>
      {
         var store = ctx.GetRouteValue("store")?.ToString() ?? string.Empty;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;

         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
         }

         await HandleBlobGetOrHeadAsync(ctx, store, key, isHead: true, overrideDisposition: null, isPrivateResponse: options.RequireAuthForReads).ConfigureAwait(false);
      });

      endpoints.MapDelete($"{prefix}/blobs/{{store}}/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var store = storeNameRes.Success.Value;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;

         var keyRes = BlobKey.TryCreate(key);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var ifMatch = ctx.Request.Headers.TryGetValue("If-Match", out var im) ? im.ToString() : null;
         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var res = await router.DeleteAsync(keyRes.Success, store, ifMatch, ctx.RequestAborted).ConfigureAwait(false);

         if (res.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, res.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         ctx.Response.StatusCode = res.Success ? StatusCodes.Status204NoContent : StatusCodes.Status404NotFound;
      });

      endpoints.MapDelete($"{prefix}/prefix/{{store}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeName = storeNameRes.Success.Value;

         var rawPrefix = ctx.Request.Query.TryGetValue("prefix", out var pVal) ? pVal.ToString() : string.Empty;
         var confirmAll = ctx.Request.Query.TryGetValue("confirmAll", out var caVal)
            && string.Equals(caVal.ToString(), "true", StringComparison.OrdinalIgnoreCase);

         if (string.IsNullOrEmpty(rawPrefix) && !confirmAll)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(
               ctx,
               StorageError.InvalidArgument("Non-empty 'prefix' query parameter is required unless 'confirmAll=true' is explicitly specified.", storeName),
               ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var storeRes = router.GetStore(storeName);

         if (storeRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var delRes = await storeRes.Success.DeleteByPrefixAsync(rawPrefix, ctx.RequestAborted).ConfigureAwait(false);

         if (delRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, delRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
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

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPost($"{prefix}/transfer", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         JsonDocument doc;

         try
         {
            using var limitedBody = new UploadLimitStream(ctx.Request.Body, 256 * 1024);
            doc = await JsonDocument.ParseAsync(limitedBody, cancellationToken: ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Transfer request JSON body exceeds maximum allowed size."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }
         catch (JsonException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Malformed JSON request body."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         using var ownedDoc = doc;
         var root = ownedDoc.RootElement;

         if (root.ValueKind != JsonValueKind.Object)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Expected a JSON object body."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (!TryReadOptionalJsonString(root, "sourceStore", out var srcStore)
            || !TryReadOptionalJsonString(root, "destinationStore", out var dstStore)
            || !TryReadOptionalJsonString(root, "sourceKey", out var srcKeyRaw)
            || !TryReadOptionalJsonString(root, "destinationKey", out var dstKeyOverride)
            || !TryReadOptionalJsonBool(root, "move", defaultValue: false, out var move)
            || !TryReadOptionalJsonBool(root, "overwrite", defaultValue: true, out var overwrite))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("One or more transfer fields have an invalid JSON type."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var dstKeyRaw = dstKeyOverride ?? srcKeyRaw;

         var srcKeyRes = BlobKey.TryCreate(srcKeyRaw.AsSpan());
         var dstKeyRes = BlobKey.TryCreate(dstKeyRaw.AsSpan());

         if (srcKeyRes.Failed || dstKeyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, srcKeyRes.Failed ? srcKeyRes.Error : dstKeyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var copyOpts = new BlobCopyOptions
         {
            SourceStore = srcStore,
            SourceKey = srcKeyRes.Success,
            DestinationStore = dstStore,
            DestinationKey = dstKeyRes.Success,
            Overwrite = overwrite
         };

         var res = move
            ? await router.MoveAcrossStoresAsync(copyOpts, ctx.RequestAborted).ConfigureAwait(false)
            : await router.CopyAcrossStoresAsync(copyOpts, ctx.RequestAborted).ConfigureAwait(false);

         if (res.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, res.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         await StorageHttpHelpers.WriteMetadataJsonAsync(ctx, res.Success, StatusCodes.Status200OK, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPost($"{prefix}/presign", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         JsonDocument doc;

         try
         {
            using var limitedBody = new UploadLimitStream(ctx.Request.Body, 256 * 1024);
            doc = await JsonDocument.ParseAsync(limitedBody, cancellationToken: ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Presign request JSON body exceeds maximum allowed size."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }
         catch (JsonException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Malformed JSON request body."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         using var ownedDoc = doc;
         var root = ownedDoc.RootElement;

         if (root.ValueKind != JsonValueKind.Object)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Expected a JSON object body."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (!TryReadOptionalJsonString(root, "store", out var store)
            || !TryReadOptionalJsonString(root, "key", out var keyRaw)
            || !TryReadOptionalJsonString(root, "method", out var methodRaw)
            || !TryReadOptionalJsonString(root, "contentType", out var ctHeader)
            || !TryReadOptionalJsonString(root, "contentDisposition", out var cdHeader)
            || !TryReadOptionalJsonInt32(root, "expiresSeconds", out var expSecOpt)
            || !TryReadOptionalJsonInt32(root, "expiresInSeconds", out var expInSecOpt)
            || !TryReadOptionalJsonInt64(root, "maxContentLength", out var maxLen))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("One or more presign fields have an invalid JSON type."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var expiresSec = expSecOpt ?? expInSecOpt ?? 900;

         var keyRes = BlobKey.TryCreate(keyRaw.AsSpan());

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         PresignMethod method;

         switch ((methodRaw ?? "GET").ToUpperInvariant())
         {
            case "GET":
               method = PresignMethod.Get;
               break;
            case "HEAD":
               method = PresignMethod.Head;
               break;
            case "PUT":
               method = PresignMethod.Put;
               break;
            case "DELETE":
               method = PresignMethod.Delete;
               break;
            default:
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument($"Unsupported presign HTTP method '{methodRaw}'."), ctx.RequestAborted).ConfigureAwait(false);
               return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var res = await router.CreatePresignedUrlAsync(new PresignedUrlRequest
         {
            StoreName = store,
            Key = keyRes.Success,
            Method = method,
            ExpiresIn = TimeSpan.FromSeconds(Math.Clamp(expiresSec, 1, 604800)),
            ContentType = ctHeader,
            ContentDisposition = cdHeader,
            MaxContentLength = maxLen
         }, ctx.RequestAborted).ConfigureAwait(false);

         if (res.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, res.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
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
            writer.WriteStartObject("requiredHeaders");

            foreach (var pair in signed.RequiredHeaders)
            {
               writer.WriteString(pair.Key, pair.Value);
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapMethods($"{prefix}/signed/{{store}}/{{*key}}", ["GET", "HEAD", "PUT", "DELETE"], async ctx =>
      {
         var isHead = HttpMethods.IsHead(ctx.Request.Method);
         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            if (isHead)
            {
               ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(storeNameRes.Error.Code);
            }
            else
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            }

            return;
         }

         var store = storeNameRes.Success.Value;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;
         var signer = ctx.RequestServices.GetService<IBlobPresignSigner>();

         if (signer is null)
         {
            var err = StorageError.Unsupported("Self-hosted presign signer is not configured.");

            if (isHead)
            {
               ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(err.Code);
            }
            else
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, err, ctx.RequestAborted).ConfigureAwait(false);
            }

            return;
         }

         var keyRes = BlobKey.TryCreate(key);

         if (keyRes.Failed)
         {
            if (isHead)
            {
               ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(keyRes.Error.Code);
            }
            else
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            }

            return;
         }

         var method = ctx.Request.Method.ToUpperInvariant() switch
         {
            "HEAD" => PresignMethod.Head,
            "PUT" => PresignMethod.Put,
            "DELETE" => PresignMethod.Delete,
            _ => PresignMethod.Get
         };

         var queryMap = new Dictionary<string, string>(StringComparer.Ordinal);

         foreach (var pair in ctx.Request.Query)
         {
            queryMap[pair.Key] = pair.Value.ToString();
         }

         var verify = signer.Verify(store, keyRes.Success, method, queryMap, ctx.Request.ContentType, ctx.Request.ContentLength);

         if (verify.Failed)
         {
            if (isHead)
            {
               ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(verify.Error.Code);
            }
            else
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, verify.Error, ctx.RequestAborted).ConfigureAwait(false);
            }

            return;
         }

         var claims = verify.Success;

         if (method is PresignMethod.Get or PresignMethod.Head)
         {
            await HandleBlobGetOrHeadAsync(ctx, store, key, isHead: method == PresignMethod.Head, claims.ContentDisposition, isPrivateResponse: false, isExpiringSigned: true).ConfigureAwait(false);
            return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();

         if (method == PresignMethod.Put)
         {
            var effectiveLimit = claims.MaxContentLength is not null
               ? Math.Min(claims.MaxContentLength.Value, options.MaxUploadBytes)
               : options.MaxUploadBytes;

            if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > effectiveLimit)
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Signed upload exceeds maximum allowed size.", store, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            var putOpts = new BlobPutOptions
            {
               ContentType = claims.RequiredContentType ?? ctx.Request.ContentType,
               ContentDisposition = claims.ContentDisposition,
               MaxBytes = effectiveLimit,
               VerifyMagicBytes = true,
               StoreName = store
            };

            Result<BlobMetadata, StorageError> putRes;

            try
            {
               using var limitedBody = new UploadLimitStream(ctx.Request.Body, effectiveLimit);
               putRes = await router.PutAsync(keyRes.Success, limitedBody, putOpts, store, ctx.RequestAborted).ConfigureAwait(false);
            }
            catch (UploadLimitExceededException)
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Signed upload exceeds maximum allowed size.", store, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            if (putRes.Failed)
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, putRes.Error, ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            await StorageHttpHelpers.WriteMetadataJsonAsync(ctx, putRes.Success, StatusCodes.Status201Created, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var delRes = await router.DeleteAsync(keyRes.Success, store, ct: ctx.RequestAborted).ConfigureAwait(false);

         if (delRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, delRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         ctx.Response.StatusCode = delRes.Success ? StatusCodes.Status204NoContent : StatusCodes.Status404NotFound;
      });

      endpoints.MapGet($"{prefix}/assets", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var assets = ctx.RequestServices.GetRequiredService<IStaticAssetRegistry>().GetAll();
         var buffer = new ArrayBufferWriter<byte>(512);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartArray();

            foreach (var a in assets)
            {
               writer.WriteStartObject();
               writer.WriteString("logicalPath", a.LogicalPath);
               writer.WriteString("fingerprintedPath", a.FingerprintedPath);
               writer.WriteString("contentType", a.ContentType);
               writer.WriteString("etag", a.ETag);
               writer.WriteNumber("rawLength", a.RawLength);
               writer.WriteNumber("brotliLength", a.BrotliLength);
               writer.WriteNumber("zstdLength", a.ZstdLength);
               writer.WriteNumber("gzipLength", a.GzipLength);
               writer.WriteString("sourceKind", a.SourceKind.ToFastString());
               writer.WriteEndObject();
            }

            writer.WriteEndArray();
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapGet($"{prefix}/presets", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: false).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var media = ctx.RequestServices.GetRequiredService<IMediaPipeline>();
         var buffer = new ArrayBufferWriter<byte>(512);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartArray();

            foreach (var preset in media.Presets.Values)
            {
               writer.WriteStartObject();
               writer.WriteString("name", preset.Name);

               if (preset.Transform.Width is not null)
               {
                  writer.WriteNumber("width", preset.Transform.Width.Value);
               }

               if (preset.Transform.Height is not null)
               {
                  writer.WriteNumber("height", preset.Transform.Height.Value);
               }

               writer.WriteString("mode", preset.Transform.Mode.ToFastString());
               writer.WriteNumber("quality", preset.Transform.Quality);
               writer.WriteString("defaultSizes", preset.DefaultSizes);
               writer.WriteEndObject();
            }

            writer.WriteEndArray();
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPost($"{prefix}/multipart/{{store}}/init/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeName = storeNameRes.Success.Value;
         var keyRaw = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;
         var keyRes = BlobKey.TryCreate(keyRaw);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeRes = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>().GetStore(storeName);

         if (storeRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (storeRes.Success is not IMultipartBlobStore mpStore)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unsupported("Store does not support multipart uploads.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var putOpts = BuildPutOptionsFromHeaders(ctx, options, storeName);
         var initRes = await mpStore.InitiateMultipartUploadAsync(keyRes.Success, putOpts, ctx.RequestAborted).ConfigureAwait(false);

         if (initRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, initRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var session = initRes.Success;
         var buffer = new ArrayBufferWriter<byte>(256);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartObject();
            writer.WriteString("uploadId", session.UploadId);
            writer.WriteString("store", session.StoreName);
            writer.WriteString("key", session.Key.Value);
            writer.WriteString("contentType", session.ContentType);
            writer.WriteEndObject();
         }

         ctx.Response.StatusCode = StatusCodes.Status201Created;
         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPut($"{prefix}/multipart/{{store}}/{{uploadId}}/parts/{{partNumber:int}}/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeName = storeNameRes.Success.Value;
         var uploadId = ctx.GetRouteValue("uploadId")?.ToString() ?? string.Empty;

         if (!int.TryParse(ctx.GetRouteValue("partNumber")?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var partNumber)
            || partNumber is < 1 or > 10_000)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Part number must be between 1 and 10000.", storeName), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > options.MaxUploadBytes)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Multipart part exceeds maximum upload size.", storeName), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var keyRes = BlobKey.TryCreate(ctx.GetRouteValue("key")?.ToString() ?? string.Empty);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeRes = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>().GetStore(storeName);

         if (storeRes.Failed || storeRes.Success is not IMultipartBlobStore mpStore)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeRes.Failed ? storeRes.Error : StorageError.Unsupported("Store does not support multipart uploads.", storeName), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         Result<MultipartPartInfo, StorageError> partRes;

         try
         {
            using var limitedBody = new UploadLimitStream(ctx.Request.Body, options.MaxUploadBytes);
            partRes = await mpStore.UploadPartAsync(uploadId, keyRes.Success, partNumber, limitedBody, ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Multipart part exceeds maximum upload size.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (partRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, partRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var part = partRes.Success;
         var buffer = new ArrayBufferWriter<byte>(256);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartObject();
            writer.WriteNumber("partNumber", part.PartNumber);
            writer.WriteString("etag", part.ETag);
            writer.WriteNumber("sizeBytes", part.SizeBytes);
            writer.WriteEndObject();
         }

         ctx.Response.Headers.ETag = part.ETag;
         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapPost($"{prefix}/multipart/{{store}}/{{uploadId}}/complete/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeName = storeNameRes.Success.Value;
         var uploadId = ctx.GetRouteValue("uploadId")?.ToString() ?? string.Empty;
         var keyRes = BlobKey.TryCreate(ctx.GetRouteValue("key")?.ToString() ?? string.Empty);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeRes = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>().GetStore(storeName);

         if (storeRes.Failed || storeRes.Success is not IMultipartBlobStore mpStore)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeRes.Failed ? storeRes.Error : StorageError.Unsupported("Store does not support multipart uploads.", storeName), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         JsonDocument doc;

         try
         {
            using var limitedBody = new UploadLimitStream(ctx.Request.Body, 4 * 1024 * 1024);
            doc = await JsonDocument.ParseAsync(limitedBody, cancellationToken: ctx.RequestAborted).ConfigureAwait(false);
         }
         catch (UploadLimitExceededException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.PayloadTooLarge("Multipart completion JSON exceeds maximum allowed size.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }
         catch (JsonException)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Malformed JSON request body.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         using var ownedDoc = doc;

         if (ownedDoc.RootElement.ValueKind != JsonValueKind.Object
            || !ownedDoc.RootElement.TryGetProperty("parts", out var partsArr)
            || partsArr.ValueKind != JsonValueKind.Array)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Expected a JSON object with a 'parts' array.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var parts = new List<MultipartPartInfo>();

         foreach (var item in partsArr.EnumerateArray())
         {
            if (item.ValueKind != JsonValueKind.Object
               || !item.TryGetProperty("partNumber", out var pnEl)
               || pnEl.ValueKind != JsonValueKind.Number
               || !pnEl.TryGetInt32(out var pn)
               || !item.TryGetProperty("etag", out var etagEl)
               || etagEl.ValueKind != JsonValueKind.String)
            {
               await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.InvalidArgument("Invalid part descriptor in multipart completion payload.", storeName, keyRes.Success.Value), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            parts.Add(new MultipartPartInfo(pn, etagEl.GetString() ?? string.Empty, 0));
         }

         var completeRes = await mpStore.CompleteMultipartUploadAsync(uploadId, keyRes.Success, parts, ctx.RequestAborted).ConfigureAwait(false);

         if (completeRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, completeRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         await StorageHttpHelpers.WriteMetadataJsonAsync(ctx, completeRes.Success, StatusCodes.Status200OK, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapDelete($"{prefix}/multipart/{{store}}/{{uploadId}}/{{*key}}", async ctx =>
      {
         if (!await StorageHttpHelpers.IsAuthorizedAsync(ctx, options, isWrite: true).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Missing or invalid API key."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeNameRes = StoreName.TryCreate(ctx.GetRouteValue("store")?.ToString() ?? string.Empty);

         if (storeNameRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeName = storeNameRes.Success.Value;
         var uploadId = ctx.GetRouteValue("uploadId")?.ToString() ?? string.Empty;
         var keyRes = BlobKey.TryCreate(ctx.GetRouteValue("key")?.ToString() ?? string.Empty);

         if (keyRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var storeRes = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>().GetStore(storeName);

         if (storeRes.Failed || storeRes.Success is not IMultipartBlobStore mpStore)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeRes.Failed ? storeRes.Error : StorageError.Unsupported("Store does not support multipart uploads.", storeName), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var abortRes = await mpStore.AbortMultipartUploadAsync(uploadId, keyRes.Success, ctx.RequestAborted).ConfigureAwait(false);

         if (abortRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, abortRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         ctx.Response.StatusCode = StatusCodes.Status204NoContent;
      });
   }

   private static async Task HandleBlobGetOrHeadAsync(
      HttpContext ctx,
      string rawStore,
      string rawKey,
      bool isHead,
      string? overrideDisposition,
      bool isPrivateResponse = false,
      bool isExpiringSigned = false)
   {
      var storeNameRes = StoreName.TryCreate(rawStore);

      if (storeNameRes.Failed)
      {
         if (isHead)
         {
            ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(storeNameRes.Error.Code);
         }
         else
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, storeNameRes.Error, ctx.RequestAborted).ConfigureAwait(false);
         }

         return;
      }

      var store = storeNameRes.Success.Value;
      var keyRes = BlobKey.TryCreate(rawKey);

      if (keyRes.Failed)
      {
         if (isHead)
         {
            ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(keyRes.Error.Code);
         }
         else
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, keyRes.Error, ctx.RequestAborted).ConfigureAwait(false);
         }

         return;
      }

      var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
      await StorageHttpHelpers.StreamBlobFromRouterAsync(
         ctx,
         router,
         keyRes.Success,
         store,
         isHead,
         overrideDisposition,
         ctx.RequestAborted,
         isPrivateResponse,
         isExpiringSigned).ConfigureAwait(false);
   }

   private static BlobPutOptions BuildPutOptionsFromHeaders(HttpContext ctx, StorageApiOptions options, string store)
   {
      var headers = ctx.Request.Headers;
      var writeMode = BlobWriteMode.Overwrite;
      string? ifMatch = null;

      if (headers.TryGetValue("If-Match", out var im) && !string.IsNullOrWhiteSpace(im))
      {
         writeMode = BlobWriteMode.IfMatch;
         ifMatch = im.ToString();
      }
      else if (headers.TryGetValue("If-None-Match", out var inm) && string.Equals(inm.ToString().Trim(), "*", StringComparison.Ordinal))
      {
         writeMode = BlobWriteMode.CreateOnly;
      }

      var customMeta = new Dictionary<string, string>(StringComparer.Ordinal);

      foreach (var pair in headers)
      {
         if (pair.Key.StartsWith("X-Beskar-Meta-", StringComparison.OrdinalIgnoreCase))
         {
            var metaKey = pair.Key["X-Beskar-Meta-".Length..];
            var metaVal = pair.Value.ToString();

            if (StorageHeaderSanitizer.IsSafeHeaderName(metaKey)
               && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(metaVal))
            {
               customMeta[metaKey] = metaVal;
            }
         }
      }

      var verifyMagic = !options.AllowClientMimeVerificationBypass
         || !headers.TryGetValue("X-Beskar-Verify-Mime", out var vm)
         || !string.Equals(vm.ToString(), "false", StringComparison.OrdinalIgnoreCase);

      return new BlobPutOptions
      {
         ContentType = string.IsNullOrWhiteSpace(ctx.Request.ContentType) ? null : ctx.Request.ContentType,
         ExpectedSha256Hex = headers.TryGetValue("X-Beskar-Sha256", out var sha) ? sha.ToString() : null,
         WriteMode = writeMode,
         IfMatchETag = ifMatch,
         CacheControl = headers.TryGetValue("X-Beskar-Cache-Control", out var cc) ? cc.ToString() : null,
         ContentDisposition = headers.TryGetValue("X-Beskar-Content-Disposition", out var cd) ? cd.ToString() : null,
         CustomMetadata = customMeta.Count > 0 ? customMeta : null,
         VerifyMagicBytes = verifyMagic,
         MaxBytes = options.MaxUploadBytes,
         StoreName = store
      };
   }

   private static bool TryReadOptionalJsonString(JsonElement root, string name, out string? value)
   {
      value = null;

      if (!root.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (prop.ValueKind != JsonValueKind.String)
      {
         return false;
      }

      value = prop.GetString();
      return true;
   }

   private static bool TryReadOptionalJsonBool(JsonElement root, string name, bool defaultValue, out bool value)
   {
      value = defaultValue;

      if (!root.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (prop.ValueKind == JsonValueKind.True)
      {
         value = true;
         return true;
      }

      if (prop.ValueKind == JsonValueKind.False)
      {
         value = false;
         return true;
      }

      return false;
   }

   private static bool TryReadOptionalJsonInt32(JsonElement root, string name, out int? value)
   {
      value = null;

      if (!root.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out var parsed))
      {
         return false;
      }

      value = parsed;
      return true;
   }

   private static bool TryReadOptionalJsonInt64(JsonElement root, string name, out long? value)
   {
      value = null;

      if (!root.TryGetProperty(name, out var prop) || prop.ValueKind == JsonValueKind.Null)
      {
         return true;
      }

      if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt64(out var parsed))
      {
         return false;
      }

      value = parsed;
      return true;
   }
}
