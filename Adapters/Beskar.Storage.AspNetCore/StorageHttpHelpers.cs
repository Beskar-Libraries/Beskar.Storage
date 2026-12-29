using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;
using Microsoft.AspNetCore.Http;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// NativeAOT-safe HTTP response writers, status code mappers, RFC 9110 byte-range parser,
/// blob streaming responders, and constant-time auth checks.
/// </summary>
internal static class StorageHttpHelpers
{
   public static int MapErrorToStatusCode(StorageErrorCode code)
      => code switch
      {
         StorageErrorCode.NotFound or StorageErrorCode.StoreNotFound => StatusCodes.Status404NotFound,
         StorageErrorCode.AlreadyExists or StorageErrorCode.Conflict => StatusCodes.Status409Conflict,
         StorageErrorCode.InvalidKey or StorageErrorCode.InvalidStoreName or StorageErrorCode.InvalidArgument => StatusCodes.Status400BadRequest,
         StorageErrorCode.MimeMismatch or StorageErrorCode.DisallowedContentType or StorageErrorCode.UnsupportedMediaFormat => StatusCodes.Status415UnsupportedMediaType,
         StorageErrorCode.PayloadTooLarge or StorageErrorCode.DecompressionBomb => StatusCodes.Status413PayloadTooLarge,
         StorageErrorCode.ChecksumMismatch or StorageErrorCode.PreconditionFailed => StatusCodes.Status412PreconditionFailed,
         StorageErrorCode.InvalidRange => StatusCodes.Status416RangeNotSatisfiable,
         StorageErrorCode.SignatureInvalid or StorageErrorCode.SignatureExpired or StorageErrorCode.Unauthorized => StatusCodes.Status403Forbidden,
         StorageErrorCode.QuotaExceeded => StatusCodes.Status507InsufficientStorage,
         StorageErrorCode.UnsupportedOperation => StatusCodes.Status501NotImplemented,
         StorageErrorCode.BackendUnavailable => StatusCodes.Status503ServiceUnavailable,
         StorageErrorCode.Timeout => StatusCodes.Status504GatewayTimeout,
         _ => StatusCodes.Status500InternalServerError
      };

   public static async Task StreamBlobFromRouterAsync(
      HttpContext ctx,
      IBlobStoreRouter router,
      BlobKey key,
      string? storeName,
      bool isHead,
      string? overrideDisposition,
      CancellationToken ct,
      bool isPrivateResponse = false,
      bool isExpiringSigned = false)
   {
      if (key.IsEmpty)
      {
         var err = StorageError.InvalidKey("Blob key must not be empty.");

         if (isHead)
         {
            ctx.Response.StatusCode = MapErrorToStatusCode(err.Code);
         }
         else
         {
            await WriteErrorJsonAsync(ctx, err, ct).ConfigureAwait(false);
         }

         return;
      }

      if (isHead)
      {
         var metaRes = await router.GetMetadataAsync(key, storeName, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            ctx.Response.StatusCode = MapErrorToStatusCode(metaRes.Error.Code);
            return;
         }

         WriteHeadMetadataResponse(ctx, metaRes.Success, overrideDisposition, isPrivateResponse, isExpiringSigned);
         return;
      }

      var rangeHeader = ctx.Request.Headers.TryGetValue("Range", out var rh) ? rh.ToString() : null;

      if (!TryParseSingleByteRange(rangeHeader, out var rangeStart, out var rangeLength, out var suffixLength))
      {
         var metaRes = await router.GetMetadataAsync(key, storeName, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            await WriteErrorJsonAsync(ctx, metaRes.Error, ct).ConfigureAwait(false);
            return;
         }

         var condStatus = EvaluateHeadConditionals(ctx, metaRes.Success);

         if (condStatus == StatusCodes.Status412PreconditionFailed)
         {
            await WriteErrorJsonAsync(ctx, StorageError.PreconditionFailed("Conditional request precondition failed.", storeName, key.Value), ct).ConfigureAwait(false);
            return;
         }

         if (condStatus == StatusCodes.Status304NotModified)
         {
            ApplyBlobResponseHeaders(ctx.Response, metaRes.Success, overrideDisposition, isPrivateResponse, isExpiringSigned);
            ctx.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
         }

         ctx.Response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
         await WriteErrorJsonAsync(ctx, StorageError.InvalidRange("Malformed Range header.", storeName, key.Value), ct).ConfigureAwait(false);
         return;
      }

      string? ifRangeBoundETag = null;

      if ((rangeStart is not null || suffixLength is not null)
         && ctx.Request.Headers.TryGetValue("If-Range", out var ifRangeVal)
         && !string.IsNullOrWhiteSpace(ifRangeVal))
      {
         var metaRes = await router.GetMetadataAsync(key, storeName, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            await WriteErrorJsonAsync(ctx, metaRes.Error, ct).ConfigureAwait(false);
            return;
         }

         if (!IfRangeMatches(ifRangeVal.ToString(), metaRes.Success))
         {
            rangeStart = null;
            rangeLength = null;
            suffixLength = null;
         }
         else if (!ctx.Request.Headers.TryGetValue("If-Match", out var existingIm) || string.IsNullOrWhiteSpace(existingIm))
         {
            ifRangeBoundETag = metaRes.Success.ETag;
         }
      }

      var readOpts = BuildReadOptions(ctx, rangeStart, rangeLength, suffixLength, ifRangeBoundETag);
      var readRes = await router.OpenReadAsync(key, readOpts, storeName, ct).ConfigureAwait(false);

      if (readRes.Failed
         && readRes.Error.Code == StorageErrorCode.PreconditionFailed
         && ifRangeBoundETag is not null)
      {
         readOpts = BuildReadOptions(ctx, rangeStart: null, rangeLength: null, suffixLength: null, ifRangeBoundETag: null);
         readRes = await router.OpenReadAsync(key, readOpts, storeName, ct).ConfigureAwait(false);
      }

      if (readRes.Failed)
      {
         if (readRes.Error.Code == StorageErrorCode.InvalidRange)
         {
            var metaRes = await router.GetMetadataAsync(key, storeName, ct).ConfigureAwait(false);

            if (metaRes.HasValue)
            {
               ctx.Response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
            }
         }

         await WriteErrorJsonAsync(ctx, readRes.Error, ct).ConfigureAwait(false);
         return;
      }

      await WriteBlobReadResultAsync(ctx, readRes.Success, isHead: false, overrideDisposition, ct, isPrivateResponse, isExpiringSigned).ConfigureAwait(false);
   }

   public static async Task StreamBlobFromStoreAsync(
      HttpContext ctx,
      IBlobStore store,
      BlobKey key,
      bool isHead,
      string? overrideDisposition,
      CancellationToken ct,
      bool isPrivateResponse = false,
      bool isExpiringSigned = false)
   {
      if (key.IsEmpty)
      {
         var err = StorageError.InvalidKey("Blob key must not be empty.");

         if (isHead)
         {
            ctx.Response.StatusCode = MapErrorToStatusCode(err.Code);
         }
         else
         {
            await WriteErrorJsonAsync(ctx, err, ct).ConfigureAwait(false);
         }

         return;
      }

      if (isHead)
      {
         var metaRes = await store.GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            ctx.Response.StatusCode = MapErrorToStatusCode(metaRes.Error.Code);
            return;
         }

         WriteHeadMetadataResponse(ctx, metaRes.Success, overrideDisposition, isPrivateResponse, isExpiringSigned);
         return;
      }

      var rangeHeader = ctx.Request.Headers.TryGetValue("Range", out var rh) ? rh.ToString() : null;

      if (!TryParseSingleByteRange(rangeHeader, out var rangeStart, out var rangeLength, out var suffixLength))
      {
         var metaRes = await store.GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            await WriteErrorJsonAsync(ctx, metaRes.Error, ct).ConfigureAwait(false);
            return;
         }

         var condStatus = EvaluateHeadConditionals(ctx, metaRes.Success);

         if (condStatus == StatusCodes.Status412PreconditionFailed)
         {
            await WriteErrorJsonAsync(ctx, StorageError.PreconditionFailed("Conditional request precondition failed.", store.Name, key.Value), ct).ConfigureAwait(false);
            return;
         }

         if (condStatus == StatusCodes.Status304NotModified)
         {
            ApplyBlobResponseHeaders(ctx.Response, metaRes.Success, overrideDisposition, isPrivateResponse, isExpiringSigned);
            ctx.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
         }

         ctx.Response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
         await WriteErrorJsonAsync(ctx, StorageError.InvalidRange("Malformed Range header.", store.Name, key.Value), ct).ConfigureAwait(false);
         return;
      }

      string? ifRangeBoundETag = null;

      if ((rangeStart is not null || suffixLength is not null)
         && ctx.Request.Headers.TryGetValue("If-Range", out var ifRangeVal)
         && !string.IsNullOrWhiteSpace(ifRangeVal))
      {
         var metaRes = await store.GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (metaRes.Failed)
         {
            await WriteErrorJsonAsync(ctx, metaRes.Error, ct).ConfigureAwait(false);
            return;
         }

         if (!IfRangeMatches(ifRangeVal.ToString(), metaRes.Success))
         {
            rangeStart = null;
            rangeLength = null;
            suffixLength = null;
         }
         else if (!ctx.Request.Headers.TryGetValue("If-Match", out var existingIm) || string.IsNullOrWhiteSpace(existingIm))
         {
            ifRangeBoundETag = metaRes.Success.ETag;
         }
      }

      var readOpts = BuildReadOptions(ctx, rangeStart, rangeLength, suffixLength, ifRangeBoundETag);
      var readRes = await store.OpenReadAsync(key, readOpts, ct).ConfigureAwait(false);

      if (readRes.Failed
         && readRes.Error.Code == StorageErrorCode.PreconditionFailed
         && ifRangeBoundETag is not null)
      {
         readOpts = BuildReadOptions(ctx, rangeStart: null, rangeLength: null, suffixLength: null, ifRangeBoundETag: null);
         readRes = await store.OpenReadAsync(key, readOpts, ct).ConfigureAwait(false);
      }

      if (readRes.Failed)
      {
         if (readRes.Error.Code == StorageErrorCode.InvalidRange)
         {
            var metaRes = await store.GetMetadataAsync(key, ct).ConfigureAwait(false);

            if (metaRes.HasValue)
            {
               ctx.Response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
            }
         }

         await WriteErrorJsonAsync(ctx, readRes.Error, ct).ConfigureAwait(false);
         return;
      }

      await WriteBlobReadResultAsync(ctx, readRes.Success, isHead: false, overrideDisposition, ct, isPrivateResponse, isExpiringSigned).ConfigureAwait(false);
   }

   public static async Task WriteBlobReadResultAsync(
      HttpContext ctx,
      BlobReadResult readResult,
      bool isHead,
      string? overrideDisposition,
      CancellationToken ct,
      bool isPrivateResponse = false,
      bool isExpiringSigned = false)
   {
      await using var handle = readResult;
      ApplyBlobResponseHeaders(ctx.Response, handle.Metadata, overrideDisposition, isPrivateResponse, isExpiringSigned);

      if (handle.NotModified)
      {
         ctx.Response.StatusCode = StatusCodes.Status304NotModified;
         return;
      }

      if (handle.IsPartialContent)
      {
         ctx.Response.StatusCode = StatusCodes.Status206PartialContent;
         ctx.Response.Headers["Content-Range"] = $"bytes {handle.RangeStart.ToString(CultureInfo.InvariantCulture)}-{handle.RangeEnd.ToString(CultureInfo.InvariantCulture)}/{handle.TotalLength.ToString(CultureInfo.InvariantCulture)}";
         ctx.Response.ContentLength = handle.Length;
      }
      else
      {
         ctx.Response.StatusCode = StatusCodes.Status200OK;
         ctx.Response.ContentLength = handle.TotalLength;
      }

      if (!isHead)
      {
         await handle.Content.CopyToAsync(ctx.Response.Body, ct).ConfigureAwait(false);
      }
   }

   public static async Task WriteErrorJsonAsync(HttpContext context, StorageError error, CancellationToken ct)
   {
      var status = MapErrorToStatusCode(error.Code);
      context.Response.StatusCode = status;
      context.Response.ContentType = "application/json; charset=utf-8";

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

      await context.Response.Body.WriteAsync(buffer.WrittenMemory, ct).ConfigureAwait(false);
   }

   public static async Task WriteMetadataJsonAsync(HttpContext context, BlobMetadata meta, int statusCode, CancellationToken ct)
   {
      context.Response.StatusCode = statusCode;
      context.Response.ContentType = "application/json; charset=utf-8";
      context.Response.Headers.ETag = meta.ETag;

      var buffer = new ArrayBufferWriter<byte>(512);

      using (var writer = new Utf8JsonWriter(buffer))
      {
         WriteBlobMetadataObject(writer, meta);
      }

      await context.Response.Body.WriteAsync(buffer.WrittenMemory, ct).ConfigureAwait(false);
   }

   public static void WriteBlobMetadataObject(Utf8JsonWriter writer, BlobMetadata meta)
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

      if (meta.ExpiresAtUtc is not null)
      {
         writer.WriteString("expiresAtUtc", meta.ExpiresAtUtc.Value.ToString("O", CultureInfo.InvariantCulture));
      }

      if (meta.CacheControl is not null)
      {
         writer.WriteString("cacheControl", meta.CacheControl);
      }

      writer.WriteStartObject("customMetadata");

      foreach (var pair in meta.CustomMetadata)
      {
         writer.WriteString(pair.Key, pair.Value);
      }

      writer.WriteEndObject();
      writer.WriteEndObject();
   }

   public static async ValueTask<bool> IsAuthorizedAsync(HttpContext context, StorageApiOptions options, bool isWrite)
   {
      var required = isWrite ? options.RequireAuthForWrites : options.RequireAuthForReads;

      if (!required)
      {
         return true;
      }

      return await CheckRequestAuthAsync(context, options.ApiKey, options.AuthorizeAsync).ConfigureAwait(false);
   }

   public static async ValueTask<bool> CheckRequestAuthAsync(
      HttpContext context,
      string? expectedApiKey,
      Func<HttpContext, ValueTask<bool>>? authorizeAsync)
   {
      if (authorizeAsync is not null)
      {
         return await authorizeAsync(context).ConfigureAwait(false);
      }

      if (string.IsNullOrEmpty(expectedApiKey))
      {
         return false;
      }

      string? provided = null;

      if (context.Request.Headers.TryGetValue("X-Api-Key", out var apiKeyHeader))
      {
         provided = apiKeyHeader.ToString();
      }
      else if (context.Request.Headers.TryGetValue("Authorization", out var authHeader))
      {
         var raw = authHeader.ToString();

         if (raw.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
         {
            provided = raw["Bearer ".Length..].Trim();
         }
      }

      if (string.IsNullOrEmpty(provided))
      {
         return false;
      }

      Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
      Span<byte> providedHash = stackalloc byte[SHA256.HashSizeInBytes];
      HashUtf8Zeroized(expectedApiKey, expectedHash);
      HashUtf8Zeroized(provided, providedHash);

      return CryptographicOperations.FixedTimeEquals(expectedHash, providedHash);
   }

   public static int? EvaluateHeadConditionals(HttpContext context, BlobMetadata meta)
   {
      var ifMatch = context.Request.Headers.TryGetValue("If-Match", out var im) ? im.ToString() : null;
      var ifNoneMatch = context.Request.Headers.TryGetValue("If-None-Match", out var inm) ? inm.ToString() : null;
      var ifModifiedSince = TryParseHttpDateHeader(context, "If-Modified-Since");
      var ifUnmodifiedSince = TryParseHttpDateHeader(context, "If-Unmodified-Since");

      if (!string.IsNullOrEmpty(ifMatch) && !StorageHeaderSanitizer.ETagMatches(ifMatch, meta.ETag, strongComparison: true))
      {
         return StatusCodes.Status412PreconditionFailed;
      }

      var dateCheck = StorageHeaderSanitizer.EvaluateConditionalDates(
         meta.LastModifiedUtc,
         ifUnmodifiedSince,
         ifModifiedSince,
         !string.IsNullOrEmpty(ifMatch),
         !string.IsNullOrEmpty(ifNoneMatch));

      if (dateCheck.PreconditionFailed)
      {
         return StatusCodes.Status412PreconditionFailed;
      }

      if (!string.IsNullOrEmpty(ifNoneMatch) && StorageHeaderSanitizer.ETagMatches(ifNoneMatch, meta.ETag))
      {
         return StatusCodes.Status304NotModified;
      }

      if (dateCheck.NotModified)
      {
         return StatusCodes.Status304NotModified;
      }

      return null;
   }

   public static DateTimeOffset? TryParseHttpDateHeader(HttpContext context, string headerName)
   {
      if (!context.Request.Headers.TryGetValue(headerName, out var raw) || string.IsNullOrWhiteSpace(raw))
      {
         return null;
      }

      return DateTimeOffset.TryParse(
         raw.ToString(),
         CultureInfo.InvariantCulture,
         DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
         out var parsed)
         ? parsed
         : null;
   }

   public static bool TryParseSingleByteRange(
      string? rangeHeader,
      out long? start,
      out long? length,
      out long? suffixLength)
   {
      start = null;
      length = null;
      suffixLength = null;

      if (string.IsNullOrWhiteSpace(rangeHeader))
      {
         return true;
      }

      var span = rangeHeader.AsSpan().Trim();

      if (!span.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      span = span["bytes=".Length..].Trim();

      if (span.IsEmpty)
      {
         return false;
      }

      if (span.IndexOf(',') >= 0)
      {
         return true;
      }

      var dash = span.IndexOf('-');

      if (dash < 0)
      {
         return false;
      }

      var startPart = span[..dash].Trim();
      var endPart = span[(dash + 1)..].Trim();

      if (startPart.IsEmpty)
      {
         if (endPart.IsEmpty
            || !long.TryParse(endPart, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedSuffix)
            || parsedSuffix <= 0)
         {
            return false;
         }

         suffixLength = parsedSuffix;
         return true;
      }

      if (!long.TryParse(startPart, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedStart))
      {
         return false;
      }

      start = parsedStart;

      if (!endPart.IsEmpty)
      {
         if (!long.TryParse(endPart, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedEnd) || parsedEnd < parsedStart)
         {
            return false;
         }

         var diff = parsedEnd - parsedStart;

         if (diff < long.MaxValue)
         {
            length = diff + 1;
         }
      }

      return true;
   }

   public static bool IfRangeMatches(string ifRangeHeader, BlobMetadata meta)
   {
      var trimmed = ifRangeHeader.Trim();

      if (trimmed.StartsWith("W/", StringComparison.Ordinal))
      {
         return false;
      }

      if (trimmed.StartsWith('"'))
      {
         return StorageHeaderSanitizer.ExactStrongETagEquals(trimmed, meta.ETag);
      }

      if (DateTimeOffset.TryParse(
         trimmed,
         CultureInfo.InvariantCulture,
         DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
         out var parsedDate))
      {
         return meta.LastModifiedUtc.ToUnixTimeSeconds() == parsedDate.ToUnixTimeSeconds();
      }

      return false;
   }

   public static void ApplyBlobResponseHeaders(
      HttpResponse response,
      BlobMetadata meta,
      string? overrideDisposition = null,
      bool isPrivateResponse = false,
      bool isExpiringSigned = false)
   {
      var safeContentType = StorageHeaderSanitizer.IsSafeOptionalContentType(meta.ContentType) && !string.IsNullOrEmpty(meta.ContentType)
         ? meta.ContentType
         : "application/octet-stream";

      response.ContentType = safeContentType;

      if (!string.IsNullOrEmpty(meta.ETag) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.ETag))
      {
         response.Headers.ETag = meta.ETag;
      }

      response.Headers["Accept-Ranges"] = "bytes";
      response.Headers["X-Content-Type-Options"] = "nosniff";
      response.Headers["Last-Modified"] = meta.LastModifiedUtc.UtcDateTime.ToString("R", CultureInfo.InvariantCulture);

      var encodingToken = AcceptEncodingNegotiator.ToHeaderToken(meta.ContentEncoding);

      if (encodingToken is not null)
      {
         response.Headers.ContentEncoding = encodingToken;
      }

      if (!string.IsNullOrEmpty(meta.Sha256Hex) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.Sha256Hex))
      {
         response.Headers["X-Beskar-Sha256"] = meta.Sha256Hex;
      }

      if (isExpiringSigned)
      {
         response.Headers.CacheControl = "private, no-store";
      }
      else if (isPrivateResponse)
      {
         response.Headers.CacheControl = SanitizePrivateCacheControl(meta.CacheControl);
         response.Headers.Vary = "Authorization, X-Api-Key";
      }
      else if (!string.IsNullOrEmpty(meta.CacheControl) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(meta.CacheControl))
      {
         response.Headers.CacheControl = meta.CacheControl;
      }

      var disp = overrideDisposition ?? meta.ContentDisposition;

      if (!string.IsNullOrEmpty(disp) && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(disp))
      {
         response.Headers.ContentDisposition = disp;
      }

      if (MagicMimeInspector.RequiresSandboxCsp(safeContentType))
      {
         response.Headers["Content-Security-Policy"] = "default-src 'none'; sandbox";
      }
   }

   private static string SanitizePrivateCacheControl(string? rawCacheControl)
   {
      if (string.IsNullOrWhiteSpace(rawCacheControl) || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(rawCacheControl))
      {
         return "private, no-store";
      }

      var parts = rawCacheControl.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
      var filtered = new List<string>(parts.Length + 1);
      var hasPrivate = false;

      for (var i = 0; i < parts.Length; i++)
      {
         var token = parts[i];

         if (string.Equals(token, "public", StringComparison.OrdinalIgnoreCase)
            || token.StartsWith("s-maxage", StringComparison.OrdinalIgnoreCase))
         {
            continue;
         }

         if (string.Equals(token, "private", StringComparison.OrdinalIgnoreCase)
            || token.StartsWith("private=", StringComparison.OrdinalIgnoreCase))
         {
            hasPrivate = true;
         }

         filtered.Add(token);
      }

      if (!hasPrivate)
      {
         filtered.Insert(0, "private");
      }

      return filtered.Count == 1 && string.Equals(filtered[0], "private", StringComparison.OrdinalIgnoreCase)
         ? "private, no-store"
         : string.Join(", ", filtered);
   }

   private static void WriteHeadMetadataResponse(
      HttpContext ctx,
      BlobMetadata meta,
      string? overrideDisposition,
      bool isPrivateResponse,
      bool isExpiringSigned)
   {
      var headCond = EvaluateHeadConditionals(ctx, meta);

      if (headCond == StatusCodes.Status412PreconditionFailed)
      {
         ctx.Response.StatusCode = StatusCodes.Status412PreconditionFailed;
         return;
      }

      ApplyBlobResponseHeaders(ctx.Response, meta, overrideDisposition, isPrivateResponse, isExpiringSigned);

      if (headCond is not null)
      {
         ctx.Response.StatusCode = headCond.Value;
         return;
      }

      ctx.Response.ContentLength = meta.ContentLength;
      ctx.Response.StatusCode = StatusCodes.Status200OK;
   }

   private static BlobReadOptions BuildReadOptions(
      HttpContext ctx,
      long? rangeStart,
      long? rangeLength,
      long? suffixLength,
      string? ifRangeBoundETag)
      => new()
      {
         RangeStart = rangeStart,
         RangeLength = rangeLength,
         SuffixLength = suffixLength,
         IfMatchETag = ifRangeBoundETag ?? (ctx.Request.Headers.TryGetValue("If-Match", out var im) ? im.ToString() : null),
         IfNoneMatchETag = ctx.Request.Headers.TryGetValue("If-None-Match", out var inm) ? inm.ToString() : null,
         IfModifiedSince = TryParseHttpDateHeader(ctx, "If-Modified-Since"),
         IfUnmodifiedSince = TryParseHttpDateHeader(ctx, "If-Unmodified-Since")
      };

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
