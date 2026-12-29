using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Maps immutable pre-compressed static asset endpoints (Brotli/Zstd/Gzip) and cached responsive media endpoints
/// using reflection-free <see cref="RequestDelegate"/> handlers for full NativeAOT compatibility.
/// </summary>
internal static class StaticAndMediaEndpoints
{
   public static void MapStaticAssets(IEndpointRouteBuilder endpoints, string routePrefix)
   {
      var prefix = routePrefix.Trim().TrimEnd('/');
      var pattern = string.IsNullOrEmpty(prefix) ? "/{*assetPath}" : $"{prefix}/{{*assetPath}}";

      endpoints.MapMethods(pattern, ["GET", "HEAD"], async ctx =>
      {
         var assetPath = ctx.GetRouteValue("assetPath")?.ToString() ?? string.Empty;
         var registry = ctx.RequestServices.GetRequiredService<IStaticAssetRegistry>();
         var fullPath = string.IsNullOrEmpty(prefix) ? $"/{assetPath}" : $"{prefix}/{assetPath}";
         var acceptEncoding = ctx.Request.Headers.AcceptEncoding.ToString();
         var requestPath = ctx.Request.Path.Value ?? fullPath;

         if (!registry.TryResolve(fullPath, acceptEncoding, out var payload)
            && !registry.TryResolve(requestPath, acceptEncoding, out payload))
         {
            ctx.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
         }

         await WriteStaticAssetResponseAsync(ctx, payload, isHead: HttpMethods.IsHead(ctx.Request.Method)).ConfigureAwait(false);
      });
   }

   public static async Task WriteStaticAssetResponseAsync(HttpContext ctx, StaticAssetPayload payload, bool isHead)
   {
      var desc = payload.Descriptor;
      var variantETag = FormatVariantETag(desc.ETag, payload.Encoding);
      ctx.Response.Headers.ETag = variantETag;
      ctx.Response.Headers.Vary = "Accept-Encoding";
      ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
      ctx.Response.Headers["Last-Modified"] = desc.LastModifiedUtc.UtcDateTime.ToString("R", CultureInfo.InvariantCulture);
      ctx.Response.Headers.CacheControl = payload.IsImmutableRequest
         ? "public, max-age=31536000, immutable"
         : "public, max-age=0, must-revalidate";

      var hasIfNoneMatch = ctx.Request.Headers.TryGetValue("If-None-Match", out var inm) && !string.IsNullOrWhiteSpace(inm);

      if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(inm.ToString(), variantETag))
      {
         ctx.Response.StatusCode = StatusCodes.Status304NotModified;
         return;
      }

      if (!hasIfNoneMatch)
      {
         var ims = StorageHttpHelpers.TryParseHttpDateHeader(ctx, "If-Modified-Since");

         if (StorageHeaderSanitizer.EvaluateConditionalDates(desc.LastModifiedUtc, ifUnmodifiedSince: null, ifModifiedSince: ims, hasIfMatch: false, hasIfNoneMatch: false).NotModified)
         {
            ctx.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
         }
      }

      ctx.Response.ContentType = desc.ContentType;
      var encToken = AcceptEncodingNegotiator.ToHeaderToken(payload.Encoding);

      if (encToken is not null)
      {
         ctx.Response.Headers.ContentEncoding = encToken;
      }

      ctx.Response.ContentLength = payload.Content.Length;
      ctx.Response.StatusCode = StatusCodes.Status200OK;

      if (!isHead && !payload.Content.IsEmpty)
      {
         await ctx.Response.Body.WriteAsync(payload.Content, ctx.RequestAborted).ConfigureAwait(false);
      }
   }

   public static void MapMedia(IEndpointRouteBuilder endpoints, MediaEndpointOptions options)
   {
      var prefix = options.RoutePrefix.TrimEnd('/');

      endpoints.MapMethods($"{prefix}/{{store}}/{{*key}}", ["GET", "HEAD"], async ctx =>
      {
         var isHead = HttpMethods.IsHead(ctx.Request.Method);

         if (options.RequireAuth
            && !await StorageHttpHelpers.CheckRequestAuthAsync(ctx, options.ApiKey, options.AuthorizeAsync).ConfigureAwait(false))
         {
            await WriteMediaErrorAsync(ctx, StorageError.Unauthorized("Authentication is required for media endpoints."), isHead).ConfigureAwait(false);
            return;
         }

         var rawStore = ctx.GetRouteValue("store")?.ToString() ?? string.Empty;
         var storeNameRes = StoreName.TryCreate(rawStore);

         if (storeNameRes.Failed)
         {
            await WriteMediaErrorAsync(ctx, storeNameRes.Error, isHead).ConfigureAwait(false);
            return;
         }

         var store = storeNameRes.Success.Value;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;
         var keyRes = BlobKey.TryCreate(key);

         if (keyRes.Failed)
         {
            await WriteMediaErrorAsync(ctx, keyRes.Error, isHead).ConfigureAwait(false);
            return;
         }

         if (!TryCheckMediaStorePolicy(options, store, out var policyError))
         {
            await WriteMediaErrorAsync(ctx, policyError, isHead).ConfigureAwait(false);
            return;
         }

         var pipeline = ctx.RequestServices.GetRequiredService<IMediaPipeline>();
         var q = ctx.Request.Query;
         var presetName = q.TryGetValue("preset", out var pr) && !string.IsNullOrWhiteSpace(pr) ? pr.ToString() : null;
         var sig = q.TryGetValue("sig", out var sg) ? sg.ToString() : null;
         long? expMs = null;

         if (q.TryGetValue("exp", out var ex) && !string.IsNullOrEmpty(ex))
         {
            if (!long.TryParse(ex, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedExp))
            {
               await WriteMediaErrorAsync(ctx, StorageError.SignatureInvalid("Malformed transform expiration timestamp.", store, keyRes.Success.Value), isHead).ConfigureAwait(false);
               return;
            }

            expMs = parsedExp;
         }

         var spec = presetName is not null && pipeline.Presets.TryGetValue(presetName, out var preset)
            ? ApplyQueryOverrides(preset.Transform, q)
            : ApplyQueryOverrides(new ImageTransformSpec(), q);

         var verify = pipeline.VerifyTransformSignature(store, keyRes.Success, spec, presetName, sig, expMs);

         if (verify.Failed)
         {
            await WriteMediaErrorAsync(ctx, verify.Error, isHead).ConfigureAwait(false);
            return;
         }

         var acceptHeader = ctx.Request.Headers.Accept.ToString();
         var result = await pipeline.GetOrCreateAsync(store, keyRes.Success, spec, acceptHeader, ctx.RequestAborted).ConfigureAwait(false);

         if (result.Failed)
         {
            await WriteMediaErrorAsync(ctx, result.Error, isHead).ConfigureAwait(false);
            return;
         }

         var output = result.Success;
         ctx.Response.Headers.ETag = output.ETag;
         ctx.Response.Headers.Vary = options.RequireAuth ? "Accept, Authorization, X-Api-Key" : "Accept";
         ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
         ctx.Response.Headers["X-Beskar-Dimensions"] = $"{output.Width.ToString(CultureInfo.InvariantCulture)}x{output.Height.ToString(CultureInfo.InvariantCulture)}";
         ctx.Response.Headers.CacheControl = expMs is not null
            ? "private, no-store"
            : options.RequireAuth
               ? "private, max-age=3600, must-revalidate"
               : "public, max-age=31536000, immutable";

         if (ctx.Request.Headers.TryGetValue("If-None-Match", out var inm)
            && StorageHeaderSanitizer.ETagMatches(inm.ToString(), output.ETag))
         {
            ctx.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
         }

         ctx.Response.ContentType = output.ContentType;
         ctx.Response.ContentLength = output.Content.Length;

         if (!isHead && !output.Content.IsEmpty)
         {
            await ctx.Response.Body.WriteAsync(output.Content, ctx.RequestAborted).ConfigureAwait(false);
         }
      });

      endpoints.MapGet($"{prefix}-set/{{store}}/{{*key}}", async ctx =>
      {
         var pipeline = ctx.RequestServices.GetRequiredService<IMediaPipeline>();
         var requireMediaSetAuth = options.RequireAuthForMediaSet ?? (options.RequireAuth || pipeline.IsSigningEnabled);

         if (requireMediaSetAuth
            && !await StorageHttpHelpers.CheckRequestAuthAsync(ctx, options.ApiKey, options.AuthorizeAsync).ConfigureAwait(false))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, StorageError.Unauthorized("Authentication is required for media-set endpoints."), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var rawStore = ctx.GetRouteValue("store")?.ToString() ?? string.Empty;
         var storeNameRes = StoreName.TryCreate(rawStore);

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

         if (!TryCheckMediaStorePolicy(options, store, out var policyError))
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, policyError, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var presetName = ctx.Request.Query.TryGetValue("preset", out var p) && !string.IsNullOrWhiteSpace(p)
            ? p.ToString()
            : "blog-content";

         var setRes = await pipeline.BuildResponsiveSetAsync(store, keyRes.Success, presetName, ct: ctx.RequestAborted).ConfigureAwait(false);

         if (setRes.Failed)
         {
            await StorageHttpHelpers.WriteErrorJsonAsync(ctx, setRes.Error, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         var set = setRes.Success;
         var altText = ctx.Request.Query.TryGetValue("alt", out var altVal) && !string.IsNullOrWhiteSpace(altVal)
            ? altVal.ToString()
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
            writer.WriteString("pictureHtml", set.RenderPictureHtml(altText));
            writer.WriteStartObject("srcSetByMimeType");

            foreach (var pair in set.SrcSetByMimeType)
            {
               writer.WriteString(pair.Key, pair.Value);
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
         }

         if (requireMediaSetAuth)
         {
            ctx.Response.Headers.CacheControl = "private, no-store";
            ctx.Response.Headers.Vary = "Authorization, X-Api-Key";
         }

         ctx.Response.ContentType = "application/json; charset=utf-8";
         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });
   }

   private static async Task WriteMediaErrorAsync(HttpContext ctx, StorageError error, bool isHead)
   {
      if (isHead)
      {
         ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(error.Code);
         return;
      }

      await StorageHttpHelpers.WriteErrorJsonAsync(ctx, error, ctx.RequestAborted).ConfigureAwait(false);
   }

   private static string FormatVariantETag(string baseETag, ContentCompression encoding)
   {
      var encToken = AcceptEncodingNegotiator.ToHeaderToken(encoding);

      if (encToken is null || baseETag.Length < 2 || baseETag[^1] != '"')
      {
         return baseETag;
      }

      return $"{baseETag[..^1]}-{encToken}\"";
   }

   private static bool TryCheckMediaStorePolicy(MediaEndpointOptions options, string storeName, out StorageError error)
   {
      if (options.DeniedStores is not null && options.DeniedStores.Contains(storeName))
      {
         error = StorageError.Unauthorized("Store is denied on public media endpoints.", storeName);
         return false;
      }

      if (options.AllowedStores is not null && !options.AllowedStores.Contains(storeName))
      {
         error = StorageError.Unauthorized("Store is not in the media endpoint allowlist.", storeName);
         return false;
      }

      error = default;
      return true;
   }

   private static ImageTransformSpec ApplyQueryOverrides(ImageTransformSpec baseSpec, IQueryCollection q)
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

      if (q.TryGetValue("w", out var wStr) && int.TryParse(wStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var w))
      {
         width = w;
      }

      if (q.TryGetValue("h", out var hStr) && int.TryParse(hStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var h))
      {
         height = h;
      }

      if (q.TryGetValue("q", out var qStr) && int.TryParse(qStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var qual))
      {
         quality = qual;
      }

      if (q.TryGetValue("dpr", out var dStr) && int.TryParse(dStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedDpr))
      {
         dpr = parsedDpr;
      }

      if (q.TryGetValue("fx", out var fxStr) && double.TryParse(fxStr, NumberStyles.Float, CultureInfo.InvariantCulture, out var fx))
      {
         focalX = fx;
      }

      if (q.TryGetValue("fy", out var fyStr) && double.TryParse(fyStr, NumberStyles.Float, CultureInfo.InvariantCulture, out var fy))
      {
         focalY = fy;
      }

      if (q.TryGetValue("strip", out var stripStr) && TryParseFlag(stripStr.ToString(), out var parsedStrip))
      {
         stripMetadata = parsedStrip;
      }

      if (q.TryGetValue("orient", out var orientStr) && TryParseFlag(orientStr.ToString(), out var parsedOrient))
      {
         autoOrient = parsedOrient;
      }

      if (q.TryGetValue("sharpen", out var shStr) && TryParseFlag(shStr.ToString(), out var parsedSharpen))
      {
         sharpen = parsedSharpen;
      }

      if (q.TryGetValue("blur", out var blurStr) && double.TryParse(blurStr, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedBlur))
      {
         blurSigma = parsedBlur;
      }

      if (q.TryGetValue("fit", out var fitStr))
      {
         mode = fitStr.ToString().ToLowerInvariant() switch
         {
            "contain" => ImageResizeMode.Contain,
            "cover" => ImageResizeMode.Cover,
            "pad" => ImageResizeMode.Pad,
            "stretch" => ImageResizeMode.Stretch,
            _ => ImageResizeMode.ScaleDown
         };
      }

      if (q.TryGetValue("fmt", out var fmtStr))
      {
         format = fmtStr.ToString().ToLowerInvariant() switch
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

   private static bool TryParseFlag(string value, out bool result)
   {
      if (value == "1" || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
      {
         result = true;
         return true;
      }

      if (value == "0" || string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
      {
         result = false;
         return true;
      }

      result = false;
      return false;
   }
}
