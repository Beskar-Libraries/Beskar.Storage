using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Beskar.Memory.Owners;
using Beskar.Memory.Writers;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Self-hosted S3-compatible SigV4 HTTP bucket gateway exposing every registered <see cref="IBlobStore"/>
/// as a standard S3 bucket supporting multi-credential key rotation, per-credential bucket RBAC and read-only scopes,
/// <c>ListBuckets</c>, <c>HeadBucket</c>, <c>ListObjectsV2</c> (with <c>start-after</c> and <c>encoding-type=url</c>),
/// <c>PutObject</c> (with <c>Content-MD5</c>, <c>aws-chunked</c> streaming, and flexible checksums),
/// <c>GetObject</c> (with Range and conditional headers), <c>HeadObject</c>, <c>DeleteObject</c>,
/// batch <c>DeleteObjects</c>, <c>CopyObject</c> (with <c>x-amz-metadata-directive</c>),
/// multipart uploads, and query-string presigned URLs.
/// </summary>
internal static class S3GatewayEndpoints
{
   private static readonly XmlReaderSettings XmlSettings = new()
   {
      DtdProcessing = DtdProcessing.Prohibit,
      XmlResolver = null,
      IgnoreWhitespace = true
   };

   public static void Map(IEndpointRouteBuilder endpoints, S3GatewayOptions options)
   {
      var prefix = options.RoutePrefix.TrimEnd('/');
      var credentialEntries = BuildCredentialEntries(options);
      var lifetime = endpoints.ServiceProvider.GetService<IHostApplicationLifetime>();

      lifetime?.ApplicationStopped.Register(() =>
      {
         for (var i = 0; i < credentialEntries.Length; i++)
         {
            credentialEntries[i].Signer.Dispose();
         }
      });

      endpoints.MapGet(string.IsNullOrEmpty(prefix) ? "/" : prefix, async ctx =>
      {
         if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var cred, out _, out var bodylessErrCode, out var bodylessErrStatus))
         {
            await WriteS3ErrorAsync(ctx, bodylessErrStatus, bodylessErrCode, GetAuthErrorMessage(bodylessErrCode)).ConfigureAwait(false);
            return;
         }

         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var sb = new StringBuilder(512);
         sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Buckets>");

         foreach (var name in router.StoreNames)
         {
            if (!IsBucketAllowed(cred, name))
            {
               continue;
            }

            sb.Append("<Bucket><Name>");
            AppendXml(sb, name);
            sb.Append("</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket>");
         }

         sb.Append("</Buckets></ListAllMyBucketsResult>");
         ctx.Response.ContentType = "application/xml";
         await ctx.Response.WriteAsync(sb.ToString(), ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapMethods($"{prefix}/{{bucket}}", ["HEAD", "GET", "POST"], async ctx =>
      {
         var bucket = ctx.GetRouteValue("bucket")?.ToString() ?? string.Empty;
         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();

         if (HttpMethods.IsHead(ctx.Request.Method))
         {
            if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var headCred, out _, out _, out var headErrStatus))
            {
               ctx.Response.StatusCode = headErrStatus;
               return;
            }

            if (!IsBucketAllowed(headCred, bucket))
            {
               ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
               return;
            }

            var headStoreRes = router.GetStore(bucket);
            ctx.Response.StatusCode = headStoreRes.Failed ? StatusCodes.Status404NotFound : StatusCodes.Status200OK;
            return;
         }

         if (HttpMethods.IsPost(ctx.Request.Method))
         {
            if (!TryAuthenticateBeforeBodyRead(ctx, credentialEntries, options, out var declaredSha, out var postCred, out var postSigner, out var postVerified))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "SignatureDoesNotMatch", "The request signature does not match.").ConfigureAwait(false);
               return;
            }

            if (postCred.ReadOnly || !IsBucketAllowed(postCred, bucket))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
               return;
            }

            if (!ctx.Request.Query.ContainsKey("delete"))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidRequest", "Unsupported POST operation on bucket resource.").ConfigureAwait(false);
               return;
            }

            var postStoreRes = router.GetStore(bucket);

            if (postStoreRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
               return;
            }

            var maxDeleteBodyBytes = Math.Min(options.MaxRequestBodyBytes, 4L * 1024 * 1024);

            if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > maxDeleteBodyBytes)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var wireBytes = await TryReadBoundedBodyAsync(ctx.Request.Body, maxDeleteBodyBytes, ctx.RequestAborted).ConfigureAwait(false);

            if (wireBytes is null)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var bodyOutcome = UnwrapAndVerifyBody(ctx, wireBytes, declaredSha, maxDeleteBodyBytes, postSigner, postVerified);

            if (!bodyOutcome.IsSuccess)
            {
               await WriteS3ErrorAsync(ctx, bodyOutcome.ErrorStatusCode, bodyOutcome.ErrorCode ?? "InvalidRequest", bodyOutcome.ErrorMessage ?? "Invalid request body.").ConfigureAwait(false);
               return;
            }

            var bodyBytes = bodyOutcome.Payload;

            if (!TryParseDeleteRequest(Encoding.UTF8.GetString(bodyBytes), out var keys, out var quiet))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "MalformedXML", "The XML provided was not well-formed.").ConfigureAwait(false);
               return;
            }

            var postStore = postStoreRes.Success;
            var deletedKeys = new List<string>(keys.Count);
            var deleteErrors = new List<(string Key, string Code, string Message)>();

            for (var i = 0; i < keys.Count; i++)
            {
               var rawKey = keys[i];

               if (!BlobKey.TryParse(rawKey, CultureInfo.InvariantCulture, out var k))
               {
                  deleteErrors.Add((rawKey, "InvalidKey", "Blob key is invalid."));
                  continue;
               }

               var delRes = await postStore.DeleteAsync(k, ct: ctx.RequestAborted).ConfigureAwait(false);

               if (delRes.Failed)
               {
                  deleteErrors.Add((rawKey, delRes.Error.Code.ToFastString(), delRes.Error.Message));
               }
               else
               {
                  deletedKeys.Add(rawKey);
               }
            }

            ctx.Response.ContentType = "application/xml";
            await ctx.Response.WriteAsync(BuildDeleteResultXml(deletedKeys, deleteErrors, quiet), ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var listCred, out _, out var listErrCode, out var listErrStatus))
         {
            await WriteS3ErrorAsync(ctx, listErrStatus, listErrCode, GetAuthErrorMessage(listErrCode)).ConfigureAwait(false);
            return;
         }

         if (!IsBucketAllowed(listCred, bucket))
         {
            await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
            return;
         }

         var storeRes = router.GetStore(bucket);

         if (storeRes.Failed)
         {
            await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
            return;
         }

         var store = storeRes.Success;
         var q = ctx.Request.Query;
         var maxKeys = q.TryGetValue("max-keys", out var mk) && int.TryParse(mk, NumberStyles.Integer, CultureInfo.InvariantCulture, out var m)
            ? Math.Clamp(m, 1, 1000)
            : 1000;

         string? continuationToken = null;
         string? startAfterValue = null;

         if (q.TryGetValue("continuation-token", out var ctTok) && !string.IsNullOrEmpty(ctTok))
         {
            continuationToken = ctTok.ToString();
         }
         else if (q.TryGetValue("start-after", out var startAfter) && !string.IsNullOrEmpty(startAfter))
         {
            startAfterValue = startAfter.ToString();
            continuationToken = startAfterValue;
         }

         var delimiter = q.TryGetValue("delimiter", out var d) && !string.IsNullOrEmpty(d) ? d.ToString() : null;
         var prefixFilter = q.TryGetValue("prefix", out var p) ? p.ToString() : string.Empty;
         var urlEncode = q.TryGetValue("encoding-type", out var encType)
            && string.Equals(encType.ToString(), "url", StringComparison.OrdinalIgnoreCase);

         var listRes = await store.ListAsync(new BlobListOptions
         {
            Prefix = string.IsNullOrEmpty(prefixFilter) ? null : prefixFilter,
            Delimiter = delimiter,
            ContinuationToken = continuationToken,
            MaxResults = maxKeys
         }, ctx.RequestAborted).ConfigureAwait(false);

         if (listRes.Failed)
         {
            await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(listRes.Error.Code), listRes.Error.Code.ToFastString(), listRes.Error.Message).ConfigureAwait(false);
            return;
         }

         var page = listRes.Success;
         var xml = BuildListObjectsV2Xml(bucket, prefixFilter, delimiter, startAfterValue, maxKeys, urlEncode, page);
         ctx.Response.ContentType = "application/xml";
         await ctx.Response.WriteAsync(xml, ctx.RequestAborted).ConfigureAwait(false);
      });

      endpoints.MapMethods($"{prefix}/{{bucket}}/{{*key}}", ["GET", "HEAD", "PUT", "POST", "DELETE"], async ctx =>
      {
         var bucket = ctx.GetRouteValue("bucket")?.ToString() ?? string.Empty;
         var key = ctx.GetRouteValue("key")?.ToString() ?? string.Empty;
         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var method = ctx.Request.Method.ToUpperInvariant();

         if (method is "GET" or "HEAD")
         {
            if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var readCred, out _, out var readErrCode, out var readErrStatus))
            {
               if (method == "HEAD")
               {
                  ctx.Response.StatusCode = readErrStatus;
               }
               else
               {
                  await WriteS3ErrorAsync(ctx, readErrStatus, readErrCode, GetAuthErrorMessage(readErrCode)).ConfigureAwait(false);
               }

               return;
            }

            if (!IsBucketAllowed(readCred, bucket))
            {
               if (method == "HEAD")
               {
                  ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
               }
               else
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
               }

               return;
            }

            var storeRes = router.GetStore(bucket);

            if (storeRes.Failed)
            {
               if (method == "HEAD")
               {
                  ctx.Response.StatusCode = StatusCodes.Status404NotFound;
               }
               else
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
               }

               return;
            }

            var keyRes = BlobKey.TryCreate(key);

            if (keyRes.Failed)
            {
               if (method == "HEAD")
               {
                  ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
               }
               else
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", keyRes.Error.Message).ConfigureAwait(false);
               }

               return;
            }

            var store = storeRes.Success;
            var blobKey = keyRes.Success;

            if (method == "HEAD")
            {
               var metaRes = await store.GetMetadataAsync(blobKey, ctx.RequestAborted).ConfigureAwait(false);

               if (metaRes.Failed)
               {
                  ctx.Response.StatusCode = StorageHttpHelpers.MapErrorToStatusCode(metaRes.Error.Code);
                  return;
               }

               var headCond = StorageHttpHelpers.EvaluateHeadConditionals(ctx, metaRes.Success);

               if (headCond == StatusCodes.Status412PreconditionFailed)
               {
                  ctx.Response.StatusCode = StatusCodes.Status412PreconditionFailed;
                  return;
               }

               WriteS3ObjectHeaders(ctx.Response, metaRes.Success, null);

               if (headCond is not null)
               {
                  ctx.Response.StatusCode = headCond.Value;
                  return;
               }

               ctx.Response.ContentLength = metaRes.Success.ContentLength;
               return;
            }

            var dispOverride = ctx.Request.Query.TryGetValue("response-content-disposition", out var rcd) ? rcd.ToString() : null;

            if (!StorageHeaderSanitizer.IsSafeOptionalHeaderValue(dispOverride))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidArgument", "response-content-disposition contains invalid header characters.").ConfigureAwait(false);
               return;
            }

            var rangeHeader = ctx.Request.Headers.TryGetValue("Range", out var rh) ? rh.ToString() : null;
            var callerIfMatch = ctx.Request.Headers.TryGetValue("If-Match", out var im) ? im.ToString() : null;
            var callerIfNoneMatch = ctx.Request.Headers.TryGetValue("If-None-Match", out var inm) ? inm.ToString() : null;
            var callerIfModifiedSince = StorageHttpHelpers.TryParseHttpDateHeader(ctx, "If-Modified-Since");
            var callerIfUnmodifiedSince = StorageHttpHelpers.TryParseHttpDateHeader(ctx, "If-Unmodified-Since");

            if (!StorageHttpHelpers.TryParseSingleByteRange(rangeHeader, out var rangeStart, out var rangeLen, out var suffixLen))
            {
               var metaCheck = await store.GetMetadataAsync(blobKey, ctx.RequestAborted).ConfigureAwait(false);

               if (metaCheck.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(metaCheck.Error.Code), metaCheck.Error.Code == StorageErrorCode.NotFound ? "NoSuchKey" : metaCheck.Error.Code.ToFastString(), metaCheck.Error.Message).ConfigureAwait(false);
                  return;
               }

               var condStatus = StorageHttpHelpers.EvaluateHeadConditionals(ctx, metaCheck.Success);

               if (condStatus == StatusCodes.Status412PreconditionFailed)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status412PreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.").ConfigureAwait(false);
                  return;
               }

               if (condStatus == StatusCodes.Status304NotModified)
               {
                  WriteS3ObjectHeaders(ctx.Response, metaCheck.Success, dispOverride);
                  ctx.Response.StatusCode = StatusCodes.Status304NotModified;
                  return;
               }

               ctx.Response.Headers["Content-Range"] = $"bytes */{metaCheck.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
               await WriteS3ErrorAsync(ctx, StatusCodes.Status416RangeNotSatisfiable, "InvalidRange", "Requested range is invalid.").ConfigureAwait(false);
               return;
            }

            string? ifRangeBoundETag = null;

            if ((rangeStart is not null || suffixLen is not null)
               && ctx.Request.Headers.TryGetValue("If-Range", out var ifRangeVal)
               && !string.IsNullOrWhiteSpace(ifRangeVal))
            {
               var metaCheck = await store.GetMetadataAsync(blobKey, ctx.RequestAborted).ConfigureAwait(false);

               if (metaCheck.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(metaCheck.Error.Code), metaCheck.Error.Code == StorageErrorCode.NotFound ? "NoSuchKey" : metaCheck.Error.Code.ToFastString(), metaCheck.Error.Message).ConfigureAwait(false);
                  return;
               }

               if (!StorageHttpHelpers.IfRangeMatches(ifRangeVal.ToString(), metaCheck.Success))
               {
                  rangeStart = null;
                  rangeLen = null;
                  suffixLen = null;
               }
               else if (string.IsNullOrEmpty(callerIfMatch))
               {
                  ifRangeBoundETag = metaCheck.Success.ETag;
               }
            }

            var readRes = await store.OpenReadAsync(blobKey, new BlobReadOptions
            {
               RangeStart = rangeStart,
               RangeLength = rangeLen,
               SuffixLength = suffixLen,
               IfMatchETag = ifRangeBoundETag ?? callerIfMatch,
               IfNoneMatchETag = callerIfNoneMatch,
               IfModifiedSince = callerIfModifiedSince,
               IfUnmodifiedSince = callerIfUnmodifiedSince
            }, ctx.RequestAborted).ConfigureAwait(false);

            if (readRes.Failed
               && readRes.Error.Code == StorageErrorCode.PreconditionFailed
               && ifRangeBoundETag is not null)
            {
               readRes = await store.OpenReadAsync(blobKey, new BlobReadOptions
               {
                  IfMatchETag = callerIfMatch,
                  IfNoneMatchETag = callerIfNoneMatch,
                  IfModifiedSince = callerIfModifiedSince,
                  IfUnmodifiedSince = callerIfUnmodifiedSince
               }, ctx.RequestAborted).ConfigureAwait(false);
            }

            if (readRes.Failed)
            {
               if (readRes.Error.Code == StorageErrorCode.InvalidRange)
               {
                  await TryWriteUnsatisfiableRangeHeaderAsync(ctx, store, blobKey).ConfigureAwait(false);
               }

               await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(readRes.Error.Code), readRes.Error.Code == StorageErrorCode.NotFound ? "NoSuchKey" : readRes.Error.Code.ToFastString(), readRes.Error.Message).ConfigureAwait(false);
               return;
            }

            await using var handle = readRes.Success;
            WriteS3ObjectHeaders(ctx.Response, handle.Metadata, dispOverride);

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

            await handle.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted).ConfigureAwait(false);
            return;
         }

         if (method == "DELETE")
         {
            if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var delCred, out _, out var delErrCode, out var delErrStatus))
            {
               await WriteS3ErrorAsync(ctx, delErrStatus, delErrCode, GetAuthErrorMessage(delErrCode)).ConfigureAwait(false);
               return;
            }

            if (delCred.ReadOnly || !IsBucketAllowed(delCred, bucket))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
               return;
            }

            var storeRes = router.GetStore(bucket);

            if (storeRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
               return;
            }

            var keyRes = BlobKey.TryCreate(key);

            if (keyRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", keyRes.Error.Message).ConfigureAwait(false);
               return;
            }

            var store = storeRes.Success;
            var blobKey = keyRes.Success;

            if (ctx.Request.Query.TryGetValue("uploadId", out var abortId))
            {
               if (store is not IMultipartBlobStore mpAbort)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status501NotImplemented, "NotImplemented", "Backing store does not support multipart uploads.").ConfigureAwait(false);
                  return;
               }

               var abortRes = await mpAbort.AbortMultipartUploadAsync(abortId.ToString(), blobKey, ctx.RequestAborted).ConfigureAwait(false);

               if (abortRes.Failed)
               {
                  var s3Code = abortRes.Error.Code == StorageErrorCode.NotFound ? "NoSuchUpload" : abortRes.Error.Code.ToFastString();
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(abortRes.Error.Code), s3Code, abortRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               ctx.Response.StatusCode = StatusCodes.Status204NoContent;
               return;
            }

            var ifMatch = ctx.Request.Headers.TryGetValue("If-Match", out var im) ? im.ToString() : null;
            var delRes = await store.DeleteAsync(blobKey, ifMatch, ctx.RequestAborted).ConfigureAwait(false);

            if (delRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(delRes.Error.Code), delRes.Error.Code.ToFastString(), delRes.Error.Message).ConfigureAwait(false);
               return;
            }

            ctx.Response.StatusCode = StatusCodes.Status204NoContent;
            return;
         }

         if (method == "POST")
         {
            if (!TryAuthenticateBeforeBodyRead(ctx, credentialEntries, options, out var declaredSha, out var mpCred, out var mpSigner, out var mpVerified))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "SignatureDoesNotMatch", "The request signature does not match.").ConfigureAwait(false);
               return;
            }

            if (mpCred.ReadOnly || !IsBucketAllowed(mpCred, bucket))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
               return;
            }

            var storeRes = router.GetStore(bucket);

            if (storeRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
               return;
            }

            var keyRes = BlobKey.TryCreate(key);

            if (keyRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", keyRes.Error.Message).ConfigureAwait(false);
               return;
            }

            var store = storeRes.Success;
            var blobKey = keyRes.Success;

            if (store is not IMultipartBlobStore mpStore)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status501NotImplemented, "NotImplemented", "Backing store does not support multipart uploads.").ConfigureAwait(false);
               return;
            }

            if (!ctx.Request.Query.ContainsKey("uploads") && !ctx.Request.Query.ContainsKey("uploadId"))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidRequest", "Unsupported POST operation on object resource.").ConfigureAwait(false);
               return;
            }

            var maxPostControlBytes = Math.Min(options.MaxRequestBodyBytes, 4L * 1024 * 1024);

            if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > maxPostControlBytes)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var wireBytes = await TryReadBoundedBodyAsync(ctx.Request.Body, maxPostControlBytes, ctx.RequestAborted).ConfigureAwait(false);

            if (wireBytes is null)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var bodyOutcome = UnwrapAndVerifyBody(ctx, wireBytes, declaredSha, maxPostControlBytes, mpSigner, mpVerified);

            if (!bodyOutcome.IsSuccess)
            {
               await WriteS3ErrorAsync(ctx, bodyOutcome.ErrorStatusCode, bodyOutcome.ErrorCode ?? "InvalidRequest", bodyOutcome.ErrorMessage ?? "Invalid request body.").ConfigureAwait(false);
               return;
            }

            var bodyBytes = bodyOutcome.Payload;

            if (ctx.Request.Query.ContainsKey("uploads"))
            {
               var mpCustomMeta = ExtractAmzCustomMetadata(ctx.Request.Headers);
               var initRes = await mpStore.InitiateMultipartUploadAsync(blobKey, new BlobPutOptions
               {
                  ContentType = string.IsNullOrWhiteSpace(ctx.Request.ContentType) ? null : ctx.Request.ContentType,
                  CacheControl = ctx.Request.Headers.TryGetValue("Cache-Control", out var mpCc) ? mpCc.ToString() : null,
                  ContentDisposition = ctx.Request.Headers.TryGetValue("Content-Disposition", out var mpCd) ? mpCd.ToString() : null,
                  CustomMetadata = mpCustomMeta.Count > 0 ? mpCustomMeta : null,
                  VerifyMagicBytes = true
               }, ctx.RequestAborted).ConfigureAwait(false);

               if (initRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(initRes.Error.Code), initRes.Error.Code.ToFastString(), initRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               ctx.Response.ContentType = "application/xml";
               var initXml = new StringBuilder(256);
               initXml.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>");
               AppendXml(initXml, bucket);
               initXml.Append("</Bucket><Key>");
               AppendXml(initXml, blobKey.Value);
               initXml.Append("</Key><UploadId>");
               AppendXml(initXml, initRes.Success.UploadId);
               initXml.Append("</UploadId></InitiateMultipartUploadResult>");
               await ctx.Response.WriteAsync(initXml.ToString(), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            if (ctx.Request.Query.TryGetValue("uploadId", out var completeUploadId))
            {
               if (!TryParseCompleteParts(Encoding.UTF8.GetString(bodyBytes), out var parts))
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "MalformedXML", "The XML provided was not well-formed.").ConfigureAwait(false);
                  return;
               }

               var completeRes = await mpStore.CompleteMultipartUploadAsync(completeUploadId.ToString(), blobKey, parts, ctx.RequestAborted).ConfigureAwait(false);

               if (completeRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(completeRes.Error.Code), completeRes.Error.Code.ToFastString(), completeRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               ctx.Response.ContentType = "application/xml";
               ctx.Response.Headers.ETag = completeRes.Success.ETag;
               var compXml = new StringBuilder(256);
               compXml.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>");
               AppendXml(compXml, bucket);
               compXml.Append("</Bucket><Key>");
               AppendXml(compXml, blobKey.Value);
               compXml.Append("</Key><ETag>");
               AppendXml(compXml, completeRes.Success.ETag);
               compXml.Append("</ETag></CompleteMultipartUploadResult>");
               await ctx.Response.WriteAsync(compXml.ToString(), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidRequest", "Unsupported POST operation on object resource.").ConfigureAwait(false);
            return;
         }

         if (method == "PUT")
         {
            if (ctx.Request.Headers.TryGetValue("x-amz-copy-source", out var copySourceHeader))
            {
               if (!TryAuthenticateBodyless(ctx, credentialEntries, options, out var copyCred, out var copyVerified, out var copyErrCode, out var copyErrStatus))
               {
                  await WriteS3ErrorAsync(ctx, copyErrStatus, copyErrCode, GetAuthErrorMessage(copyErrCode)).ConfigureAwait(false);
                  return;
               }

               if (!copyVerified.IsHeaderSigned("x-amz-copy-source")
                  || (ctx.Request.Headers.ContainsKey("x-amz-metadata-directive")
                     && !copyVerified.IsHeaderSigned("x-amz-metadata-directive")))
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Copy control headers must be signed.").ConfigureAwait(false);
                  return;
               }

               if (copyCred.ReadOnly || !IsBucketAllowed(copyCred, bucket))
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
                  return;
               }

               var dstStoreRes = router.GetStore(bucket);

               if (dstStoreRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
                  return;
               }

               var dstKeyRes = BlobKey.TryCreate(key);

               if (dstKeyRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", dstKeyRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               var rawCopyHeader = copySourceHeader.ToString().TrimStart('/');
               var slash = rawCopyHeader.IndexOf('/');

               if (slash <= 0 || slash == rawCopyHeader.Length - 1)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidArgument", "Invalid x-amz-copy-source header.").ConfigureAwait(false);
                  return;
               }

               if (!TryUnescapeCopySource(rawCopyHeader[..slash], out var srcBucket)
                  || !TryUnescapeCopySource(rawCopyHeader[(slash + 1)..], out var rawSrcKey))
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidArgument", "Malformed percent-encoding in x-amz-copy-source header.").ConfigureAwait(false);
                  return;
               }

               var srcBucketRes = StoreName.TryCreate(srcBucket);

               if (srcBucketRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidBucketName", srcBucketRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               srcBucket = srcBucketRes.Success.Value;

               if (!IsBucketAllowed(copyCred, srcBucket))
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
                  return;
               }

               var srcKeyRes = BlobKey.TryCreate(rawSrcKey.AsSpan());

               if (srcKeyRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", srcKeyRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               var overwrite = !(ctx.Request.Headers.TryGetValue("If-None-Match", out var inm) && inm.ToString().Trim() == "*");
               var replaceMetadata = ctx.Request.Headers.TryGetValue("x-amz-metadata-directive", out var mdDir)
                  && string.Equals(mdDir.ToString().Trim(), "REPLACE", StringComparison.OrdinalIgnoreCase);

               BlobPutOptions? overridePutOpts = null;

               if (replaceMetadata)
               {
                  var copyCustomMeta = ExtractAmzCustomMetadata(ctx.Request.Headers);
                  overridePutOpts = new BlobPutOptions
                  {
                     ContentType = string.IsNullOrWhiteSpace(ctx.Request.ContentType) ? null : ctx.Request.ContentType,
                     WriteMode = overwrite ? BlobWriteMode.Overwrite : BlobWriteMode.CreateOnly,
                     CacheControl = ctx.Request.Headers.TryGetValue("Cache-Control", out var copyCc) ? copyCc.ToString() : null,
                     ContentDisposition = ctx.Request.Headers.TryGetValue("Content-Disposition", out var copyCd) ? copyCd.ToString() : null,
                     CustomMetadata = copyCustomMeta.Count > 0 ? copyCustomMeta : null,
                     VerifyMagicBytes = true
                  };
               }

               var copyRes = await router.CopyAcrossStoresAsync(new BlobCopyOptions
               {
                  SourceStore = srcBucket,
                  SourceKey = srcKeyRes.Success,
                  DestinationStore = bucket,
                  DestinationKey = dstKeyRes.Success,
                  Overwrite = overwrite,
                  PreserveMetadata = !replaceMetadata,
                  OverridePutOptions = overridePutOpts
               }, ctx.RequestAborted).ConfigureAwait(false);

               if (copyRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(copyRes.Error.Code), copyRes.Error.Code.ToFastString(), copyRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               ctx.Response.ContentType = "application/xml";
               ctx.Response.Headers.ETag = copyRes.Success.ETag;
               var copyXml = new StringBuilder(192);
               copyXml.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ETag>");
               AppendXml(copyXml, copyRes.Success.ETag);
               copyXml.Append("</ETag><LastModified>");
               copyXml.Append(copyRes.Success.LastModifiedUtc.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
               copyXml.Append("</LastModified></CopyObjectResult>");
               await ctx.Response.WriteAsync(copyXml.ToString(), ctx.RequestAborted).ConfigureAwait(false);
               return;
            }

            if (!TryAuthenticateBeforeBodyRead(ctx, credentialEntries, options, out var declaredSha, out var putCred, out var putSigner, out var putVerified))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "SignatureDoesNotMatch", "The request signature does not match.").ConfigureAwait(false);
               return;
            }

            if (putCred.ReadOnly || !IsBucketAllowed(putCred, bucket))
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status403Forbidden, "AccessDenied", "Access Denied.").ConfigureAwait(false);
               return;
            }

            var putStoreRes = router.GetStore(bucket);

            if (putStoreRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status404NotFound, "NoSuchBucket", $"Bucket '{bucket}' does not exist.").ConfigureAwait(false);
               return;
            }

            var putKeyRes = BlobKey.TryCreate(key);

            if (putKeyRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidKey", putKeyRes.Error.Message).ConfigureAwait(false);
               return;
            }

            var store = putStoreRes.Success;
            var blobKey = putKeyRes.Success;
            var isMultipartPart = ctx.Request.Query.ContainsKey("uploadId") || ctx.Request.Query.ContainsKey("partNumber");
            string? partUploadIdValue = null;
            var partNum = 0;

            if (isMultipartPart)
            {
               if (store is not IMultipartBlobStore)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status501NotImplemented, "NotImplemented", "Backing store does not support multipart uploads.").ConfigureAwait(false);
                  return;
               }

               if (!ctx.Request.Query.TryGetValue("uploadId", out var partUploadId)
                  || string.IsNullOrWhiteSpace(partUploadId)
                  || !ctx.Request.Query.TryGetValue("partNumber", out var partNumText)
                  || !int.TryParse(partNumText, NumberStyles.None, CultureInfo.InvariantCulture, out partNum)
                  || partNum is < 1 or > 10_000)
               {
                  await WriteS3ErrorAsync(ctx, StatusCodes.Status400BadRequest, "InvalidArgument", "Both uploadId and a valid partNumber (1-10000) are required for multipart part upload.").ConfigureAwait(false);
                  return;
               }

               partUploadIdValue = partUploadId.ToString();
            }

            if (ctx.Request.ContentLength is not null && ctx.Request.ContentLength.Value > options.MaxRequestBodyBytes)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var wireBytes = await TryReadBoundedBodyAsync(ctx.Request.Body, options.MaxRequestBodyBytes, ctx.RequestAborted).ConfigureAwait(false);

            if (wireBytes is null)
            {
               await WriteS3ErrorAsync(ctx, StatusCodes.Status413PayloadTooLarge, "EntityTooLarge", "Request body exceeds S3 gateway maximum limit.").ConfigureAwait(false);
               return;
            }

            var bodyOutcome = UnwrapAndVerifyBody(ctx, wireBytes, declaredSha, options.MaxRequestBodyBytes, putSigner, putVerified);

            if (!bodyOutcome.IsSuccess)
            {
               await WriteS3ErrorAsync(ctx, bodyOutcome.ErrorStatusCode, bodyOutcome.ErrorCode ?? "InvalidRequest", bodyOutcome.ErrorMessage ?? "Invalid request body.").ConfigureAwait(false);
               return;
            }

            var bodyBytes = bodyOutcome.Payload;

            if (isMultipartPart && partUploadIdValue is not null && store is IMultipartBlobStore mpPartStore)
            {
               using var partStream = new MemoryStream(bodyBytes, writable: false);
               var partRes = await mpPartStore.UploadPartAsync(partUploadIdValue, blobKey, partNum, partStream, ctx.RequestAborted).ConfigureAwait(false);

               if (partRes.Failed)
               {
                  await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(partRes.Error.Code), partRes.Error.Code.ToFastString(), partRes.Error.Message).ConfigureAwait(false);
                  return;
               }

               ctx.Response.Headers.ETag = partRes.Success.ETag;
               ApplyVerifiedChecksumHeaders(ctx, bodyOutcome.VerifiedChecksums, bodyBytes);
               ctx.Response.StatusCode = StatusCodes.Status200OK;
               return;
            }

            var customMeta = ExtractAmzCustomMetadata(ctx.Request.Headers);
            var writeMode = BlobWriteMode.Overwrite;
            string? ifMatch = null;

            if (ctx.Request.Headers.TryGetValue("If-Match", out var imPut) && !string.IsNullOrWhiteSpace(imPut))
            {
               writeMode = BlobWriteMode.IfMatch;
               ifMatch = imPut.ToString();
            }
            else if (ctx.Request.Headers.TryGetValue("If-None-Match", out var inmPut) && inmPut.ToString().Trim() == "*")
            {
               writeMode = BlobWriteMode.CreateOnly;
            }

            var rawContentEncoding = ctx.Request.Headers.TryGetValue("Content-Encoding", out var ceHdr) ? ceHdr.ToString() : null;
            var cleanEncoding = AwsChunkedDecoder.StripAwsChunkedContentEncoding(rawContentEncoding);
            var contentCompression = ParseContentCompression(cleanEncoding);

            var putRes = await store.PutAsync(blobKey, bodyBytes, new BlobPutOptions
            {
               ContentType = string.IsNullOrWhiteSpace(ctx.Request.ContentType) ? null : ctx.Request.ContentType,
               WriteMode = writeMode,
               IfMatchETag = ifMatch,
               CacheControl = ctx.Request.Headers.TryGetValue("Cache-Control", out var cc) ? cc.ToString() : null,
               ContentDisposition = ctx.Request.Headers.TryGetValue("Content-Disposition", out var cd) ? cd.ToString() : null,
               ContentEncoding = contentCompression,
               CustomMetadata = customMeta.Count > 0 ? customMeta : null,
               MaxBytes = options.MaxRequestBodyBytes,
               VerifyMagicBytes = true
            }, ctx.RequestAborted).ConfigureAwait(false);

            if (putRes.Failed)
            {
               await WriteS3ErrorAsync(ctx, StorageHttpHelpers.MapErrorToStatusCode(putRes.Error.Code), putRes.Error.Code.ToFastString(), putRes.Error.Message).ConfigureAwait(false);
               return;
            }

            ctx.Response.Headers.ETag = putRes.Success.ETag;
            ApplyVerifiedChecksumHeaders(ctx, bodyOutcome.VerifiedChecksums, bodyBytes);
            ctx.Response.StatusCode = StatusCodes.Status200OK;
         }
      });
   }

   private static (S3GatewayCredential Credential, AwsSigV4Signer Signer)[] BuildCredentialEntries(S3GatewayOptions options)
   {
      var list = new List<(S3GatewayCredential Credential, AwsSigV4Signer Signer)>(options.Credentials.Count + 1);

      try
      {
         if (!string.IsNullOrWhiteSpace(options.AccessKeyId) && !string.IsNullOrWhiteSpace(options.SecretAccessKey))
         {
            var rootCred = new S3GatewayCredential
            {
               AccessKeyId = options.AccessKeyId,
               SecretAccessKey = options.SecretAccessKey
            };

            list.Add((rootCred, new AwsSigV4Signer(rootCred.AccessKeyId, rootCred.SecretAccessKey, options.Region, "s3")));
         }

         for (var i = 0; i < options.Credentials.Count; i++)
         {
            var cred = options.Credentials[i];
            list.Add((cred, new AwsSigV4Signer(cred.AccessKeyId, cred.SecretAccessKey, options.Region, "s3", cred.SessionToken)));
         }

         if (list.Count == 0)
         {
            throw new ArgumentException("At least one S3 gateway credential must be configured via AccessKeyId/SecretAccessKey or Credentials.", nameof(options));
         }

         return [.. list];
      }
      catch
      {
         for (var i = 0; i < list.Count; i++)
         {
            list[i].Signer.Dispose();
         }

         throw;
      }
   }

   private static bool IsBucketAllowed(S3GatewayCredential credential, string bucket)
      => credential.AllowedBuckets is null || credential.AllowedBuckets.Contains(bucket);

   private static bool TryAuthenticateBeforeBodyRead(
      HttpContext ctx,
      (S3GatewayCredential Credential, AwsSigV4Signer Signer)[] entries,
      S3GatewayOptions options,
      out string declaredSha,
      [NotNullWhen(true)] out S3GatewayCredential? matchedCredential,
      [NotNullWhen(true)] out AwsSigV4Signer? matchedSigner,
      out AwsSigV4VerifiedRequest verifiedRequest)
   {
      if (ctx.Request.Headers.TryGetValue("x-amz-content-sha256", out var hSha))
      {
         var trimmed = hSha.ToString().Trim();

         if (!string.IsNullOrEmpty(trimmed))
         {
            declaredSha = trimmed;
            return TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out matchedSigner, out verifiedRequest);
         }
      }

      if (ctx.Request.ContentLength == 0)
      {
         declaredSha = AwsSigV4Signer.EmptyPayloadSha256Hex;

         if (TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out matchedSigner, out verifiedRequest))
         {
            return true;
         }

         declaredSha = AwsSigV4Signer.UnsignedPayload;
         return TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out matchedSigner, out verifiedRequest);
      }

      declaredSha = AwsSigV4Signer.UnsignedPayload;

      if (TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out matchedSigner, out verifiedRequest))
      {
         return true;
      }

      if (ctx.Request.ContentLength is null)
      {
         declaredSha = AwsSigV4Signer.EmptyPayloadSha256Hex;
         return TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out matchedSigner, out verifiedRequest);
      }

      return false;
   }

   private static string ResolveDeclaredPayloadSha(HttpContext ctx, bool hasBody)
   {
      if (ctx.Request.Headers.TryGetValue("x-amz-content-sha256", out var hSha))
      {
         var trimmed = hSha.ToString().Trim();

         if (!string.IsNullOrEmpty(trimmed))
         {
            return trimmed;
         }
      }

      return hasBody ? AwsSigV4Signer.UnsignedPayload : AwsSigV4Signer.EmptyPayloadSha256Hex;
   }

   private static bool TryAuthenticateBodyless(
      HttpContext ctx,
      (S3GatewayCredential Credential, AwsSigV4Signer Signer)[] entries,
      S3GatewayOptions options,
      [NotNullWhen(true)] out S3GatewayCredential? matchedCredential,
      out AwsSigV4VerifiedRequest verifiedRequest,
      out string errorCode,
      out int errorStatus)
   {
      var declaredSha = ResolveDeclaredPayloadSha(ctx, hasBody: false);

      if (!TryAuthenticate(ctx, entries, options, declaredSha, out matchedCredential, out _, out verifiedRequest))
      {
         errorCode = "SignatureDoesNotMatch";
         errorStatus = StatusCodes.Status403Forbidden;
         return false;
      }

      if (!verifiedRequest.IsPresignedQuery
         && !string.Equals(declaredSha, AwsSigV4Signer.EmptyPayloadSha256Hex, StringComparison.OrdinalIgnoreCase)
         && !string.Equals(declaredSha, AwsSigV4Signer.UnsignedPayload, StringComparison.Ordinal))
      {
         matchedCredential = null;
         verifiedRequest = default;
         errorCode = "XAmzContentSHA256Mismatch";
         errorStatus = StatusCodes.Status400BadRequest;
         return false;
      }

      errorCode = string.Empty;
      errorStatus = StatusCodes.Status200OK;
      return true;
   }

   private static string GetAuthErrorMessage(string errorCode)
      => string.Equals(errorCode, "XAmzContentSHA256Mismatch", StringComparison.Ordinal)
         ? "Provided content SHA-256 did not match payload."
         : "The request signature does not match.";

   private static bool TryAuthenticate(
      HttpContext ctx,
      (S3GatewayCredential Credential, AwsSigV4Signer Signer)[] entries,
      S3GatewayOptions options,
      string payloadSha256Hex,
      [NotNullWhen(true)] out S3GatewayCredential? matchedCredential,
      [NotNullWhen(true)] out AwsSigV4Signer? matchedSigner,
      out AwsSigV4VerifiedRequest verifiedRequest)
   {
      var query = new Dictionary<string, string>(StringComparer.Ordinal);

      foreach (var pair in ctx.Request.Query)
      {
         query[pair.Key] = pair.Value.ToString();
      }

      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      foreach (var pair in ctx.Request.Headers)
      {
         headers[pair.Key] = string.Join(',', pair.Value.ToArray());
      }

      if (!headers.ContainsKey("host"))
      {
         headers["host"] = ctx.Request.Host.Value ?? string.Empty;
      }

      var rawTarget = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget;
      string rawPath;
      bool pathAlreadyDecoded;

      if (!string.IsNullOrEmpty(rawTarget))
      {
         var qIdx = rawTarget.IndexOf('?');
         rawPath = qIdx >= 0 ? rawTarget[..qIdx] : rawTarget;
         pathAlreadyDecoded = false;
      }
      else
      {
         rawPath = ctx.Request.Path.Value ?? "/";
         pathAlreadyDecoded = true;
      }

      var now = options.TimeProvider.GetUtcNow();

      for (var i = 0; i < entries.Length; i++)
      {
         if (entries[i].Signer.TryVerifyIncomingRequest(
            ctx.Request.Method,
            rawPath,
            query,
            headers,
            payloadSha256Hex,
            now,
            out verifiedRequest,
            options.MaxClockSkew,
            pathAlreadyDecoded))
         {
            matchedCredential = entries[i].Credential;
            matchedSigner = entries[i].Signer;
            return true;
         }
      }

      matchedCredential = null;
      matchedSigner = null;
      verifiedRequest = default;
      return false;
   }

   private static AwsChunkedDecodeResult UnwrapAndVerifyBody(
      HttpContext ctx,
      byte[] wireBytes,
      string declaredSha,
      long maxDecodedBytes,
      AwsSigV4Signer signer,
      AwsSigV4VerifiedRequest verifiedRequest)
   {
      byte[] payloadBytes;
      Dictionary<string, string> verifiedChecksums;

      if (!verifiedRequest.IsPresignedQuery && AwsChunkedDecoder.IsStreamingPayloadMode(declaredSha))
      {
         if (ctx.Request.Headers.ContainsKey("x-amz-decoded-content-length")
            && !verifiedRequest.IsHeaderSigned("x-amz-decoded-content-length"))
         {
            return AwsChunkedDecodeResult.Fail(StatusCodes.Status403Forbidden, "AccessDenied", "Header 'x-amz-decoded-content-length' must be signed.");
         }

         if (ctx.Request.Headers.ContainsKey("x-amz-trailer")
            && !verifiedRequest.IsHeaderSigned("x-amz-trailer"))
         {
            return AwsChunkedDecodeResult.Fail(StatusCodes.Status403Forbidden, "AccessDenied", "Header 'x-amz-trailer' must be signed.");
         }

         long? decodedLength = null;

         if (ctx.Request.Headers.TryGetValue("x-amz-decoded-content-length", out var lenHeader) && !string.IsNullOrWhiteSpace(lenHeader))
         {
            if (!long.TryParse(lenHeader.ToString().Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedLen) || parsedLen < 0)
            {
               return AwsChunkedDecodeResult.Fail(StatusCodes.Status400BadRequest, "InvalidArgument", "Invalid x-amz-decoded-content-length header.");
            }

            decodedLength = parsedLen;
         }

         var trailerHeader = ctx.Request.Headers.TryGetValue("x-amz-trailer", out var trHdr) ? trHdr.ToString() : null;
         var decoded = AwsChunkedDecoder.Decode(
            wireBytes,
            declaredSha,
            decodedLength,
            trailerHeader,
            maxDecodedBytes,
            signer,
            verifiedRequest);

         if (!decoded.IsSuccess)
         {
            return decoded;
         }

         payloadBytes = decoded.Payload;
         verifiedChecksums = new Dictionary<string, string>(decoded.VerifiedChecksums, StringComparer.OrdinalIgnoreCase);
      }
      else
      {
         if (!verifiedRequest.IsPresignedQuery
            && !string.Equals(declaredSha, AwsSigV4Signer.UnsignedPayload, StringComparison.Ordinal))
         {
            var actualSha = AwsSigV4Signer.ComputePayloadSha256Hex(wireBytes);

            if (!FixedTimeShaHexEquals(declaredSha, actualSha))
            {
               return AwsChunkedDecodeResult.Fail(StatusCodes.Status400BadRequest, "XAmzContentSHA256Mismatch", "Provided content SHA-256 did not match payload.");
            }
         }

         payloadBytes = wireBytes;
         verifiedChecksums = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      }

      if (!VerifyOptionalContentMd5(ctx, payloadBytes))
      {
         return AwsChunkedDecodeResult.Fail(StatusCodes.Status400BadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.");
      }

      foreach (var header in ctx.Request.Headers)
      {
         if (!S3ChecksumHelper.IsChecksumHeader(header.Key))
         {
            continue;
         }

         var val = header.Value.ToString().Trim();

         if (!S3ChecksumHelper.VerifyHeader(header.Key, val, payloadBytes))
         {
            return AwsChunkedDecodeResult.Fail(StatusCodes.Status400BadRequest, "BadDigest", $"Checksum header '{header.Key}' did not match payload.");
         }

         verifiedChecksums[header.Key.ToLowerInvariant()] = val;
      }

      return AwsChunkedDecodeResult.Ok(payloadBytes, verifiedChecksums);
   }

   private static void ApplyVerifiedChecksumHeaders(
      HttpContext ctx,
      IReadOnlyDictionary<string, string> verifiedChecksums,
      ReadOnlySpan<byte> payloadBytes)
   {
      foreach (var pair in verifiedChecksums)
      {
         ctx.Response.Headers[pair.Key] = pair.Value;
      }

      if (ctx.Request.Headers.TryGetValue("x-amz-checksum-algorithm", out var algHeader) && !string.IsNullOrWhiteSpace(algHeader))
      {
         var headerName = algHeader.ToString().Trim().ToUpperInvariant() switch
         {
            "CRC32" => S3ChecksumHelper.HeaderCrc32,
            "CRC32C" => S3ChecksumHelper.HeaderCrc32C,
            "CRC64NVME" => S3ChecksumHelper.HeaderCrc64Nvme,
            "SHA1" => S3ChecksumHelper.HeaderSha1,
            "SHA256" => S3ChecksumHelper.HeaderSha256,
            _ => null
         };

         if (headerName is not null
            && !verifiedChecksums.ContainsKey(headerName)
            && S3ChecksumHelper.TryComputeBase64(headerName, payloadBytes, out var computed))
         {
            ctx.Response.Headers[headerName] = computed;
         }
      }
   }

   private static bool FixedTimeShaHexEquals(string providedHex, string expectedHex)
   {
      if (providedHex.Length != 64 || expectedHex.Length != 64)
      {
         return false;
      }

      Span<byte> a = stackalloc byte[32];
      Span<byte> b = stackalloc byte[32];

      if (Convert.FromHexString(providedHex, a, out _, out var wA) != OperationStatus.Done
         || Convert.FromHexString(expectedHex, b, out _, out var wB) != OperationStatus.Done
         || wA != 32
         || wB != 32)
      {
         return false;
      }

      return CryptographicOperations.FixedTimeEquals(a, b);
   }

   private static ContentCompression ParseContentCompression(string? encoding)
   {
      if (string.IsNullOrWhiteSpace(encoding))
      {
         return ContentCompression.None;
      }

      if (string.Equals(encoding, "gzip", StringComparison.OrdinalIgnoreCase))
      {
         return ContentCompression.Gzip;
      }

      if (string.Equals(encoding, "br", StringComparison.OrdinalIgnoreCase))
      {
         return ContentCompression.Brotli;
      }

      if (string.Equals(encoding, "zstd", StringComparison.OrdinalIgnoreCase))
      {
         return ContentCompression.Zstd;
      }

      return ContentCompression.None;
   }

   private static bool VerifyOptionalContentMd5(HttpContext ctx, ReadOnlySpan<byte> body)
   {
      if (!ctx.Request.Headers.TryGetValue("Content-MD5", out var md5Header) || string.IsNullOrWhiteSpace(md5Header))
      {
         return true;
      }

      Span<byte> expected = stackalloc byte[MD5.HashSizeInBytes];

      if (!Convert.TryFromBase64String(md5Header.ToString().Trim(), expected, out var written) || written != MD5.HashSizeInBytes)
      {
         return false;
      }

      Span<byte> actual = stackalloc byte[MD5.HashSizeInBytes];
#pragma warning disable CA5351 // S3 Content-MD5 wire integrity check per RFC 1864
      MD5.HashData(body, actual);
#pragma warning restore CA5351

      return CryptographicOperations.FixedTimeEquals(actual, expected);
   }

   private static bool TryUnescapeCopySource(string rawSegment, out string unescaped)
   {
      for (var i = 0; i < rawSegment.Length; i++)
      {
         if (rawSegment[i] == '%')
         {
            if (i + 2 >= rawSegment.Length || !char.IsAsciiHexDigit(rawSegment[i + 1]) || !char.IsAsciiHexDigit(rawSegment[i + 2]))
            {
               unescaped = string.Empty;
               return false;
            }

            i += 2;
         }
      }

      try
      {
         unescaped = Uri.UnescapeDataString(rawSegment);
         return true;
      }
      catch (UriFormatException)
      {
         unescaped = string.Empty;
         return false;
      }
   }

   private static Dictionary<string, string> ExtractAmzCustomMetadata(IHeaderDictionary headers)
   {
      var customMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      foreach (var h in headers)
      {
         if (h.Key.StartsWith("x-amz-meta-", StringComparison.OrdinalIgnoreCase))
         {
            var metaKey = h.Key["x-amz-meta-".Length..];
            var metaVal = h.Value.ToString();

            if (StorageHeaderSanitizer.IsSafeHeaderName(metaKey)
               && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(metaVal))
            {
               customMeta[metaKey] = metaVal;
            }
         }
      }

      return customMeta;
   }

   private static void WriteS3ObjectHeaders(HttpResponse response, BlobMetadata meta, string? overrideDisposition)
   {
      StorageHttpHelpers.ApplyBlobResponseHeaders(response, meta, overrideDisposition, isPrivateResponse: true);

      foreach (var pair in meta.CustomMetadata)
      {
         if (StorageHeaderSanitizer.IsSafeHeaderName(pair.Key)
            && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(pair.Value))
         {
            response.Headers[$"x-amz-meta-{pair.Key}"] = pair.Value;
         }
      }
   }

   private static async Task TryWriteUnsatisfiableRangeHeaderAsync(HttpContext ctx, IBlobStore store, BlobKey key)
   {
      var metaRes = await store.GetMetadataAsync(key, ctx.RequestAborted).ConfigureAwait(false);

      if (metaRes.HasValue)
      {
         ctx.Response.Headers["Content-Range"] = $"bytes */{metaRes.Success.ContentLength.ToString(CultureInfo.InvariantCulture)}";
      }
   }

   private static async Task WriteS3ErrorAsync(HttpContext ctx, int status, string code, string message)
   {
      ctx.Response.StatusCode = status;
      ctx.Response.ContentType = "application/xml";
      var sb = new StringBuilder(256);
      sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>");
      AppendXml(sb, code);
      sb.Append("</Code><Message>");
      AppendXml(sb, message);
      sb.Append("</Message></Error>");
      await ctx.Response.WriteAsync(sb.ToString(), ctx.RequestAborted).ConfigureAwait(false);
   }

   private static string BuildDeleteResultXml(
      List<string> deletedKeys,
      List<(string Key, string Code, string Message)> errors,
      bool quiet)
   {
      var sb = new StringBuilder(256);
      sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");

      if (!quiet)
      {
         for (var i = 0; i < deletedKeys.Count; i++)
         {
            sb.Append("<Deleted><Key>");
            AppendXml(sb, deletedKeys[i]);
            sb.Append("</Key></Deleted>");
         }
      }

      for (var i = 0; i < errors.Count; i++)
      {
         sb.Append("<Error><Key>");
         AppendXml(sb, errors[i].Key);
         sb.Append("</Key><Code>");
         AppendXml(sb, errors[i].Code);
         sb.Append("</Code><Message>");
         AppendXml(sb, errors[i].Message);
         sb.Append("</Message></Error>");
      }

      sb.Append("</DeleteResult>");
      return sb.ToString();
   }

   private static string BuildListObjectsV2Xml(
      string bucket,
      string prefix,
      string? delimiter,
      string? startAfter,
      int maxKeys,
      bool urlEncode,
      BlobListPage page)
   {
      var sb = new StringBuilder(1024);
      sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>");
      AppendXml(sb, bucket);
      sb.Append("</Name><Prefix>");
      AppendXml(sb, urlEncode ? EncodeS3UrlKey(prefix) : prefix);
      sb.Append("</Prefix>");

      if (!string.IsNullOrEmpty(delimiter))
      {
         sb.Append("<Delimiter>");
         AppendXml(sb, urlEncode ? EncodeS3UrlKey(delimiter) : delimiter);
         sb.Append("</Delimiter>");
      }

      if (!string.IsNullOrEmpty(startAfter))
      {
         sb.Append("<StartAfter>");
         AppendXml(sb, urlEncode ? EncodeS3UrlKey(startAfter) : startAfter);
         sb.Append("</StartAfter>");
      }

      if (urlEncode)
      {
         sb.Append("<EncodingType>url</EncodingType>");
      }

      sb.Append("<KeyCount>");
      sb.Append((page.Items.Count + page.CommonPrefixes.Count).ToString(CultureInfo.InvariantCulture));
      sb.Append("</KeyCount><MaxKeys>");
      sb.Append(maxKeys.ToString(CultureInfo.InvariantCulture));
      sb.Append("</MaxKeys><IsTruncated>");
      sb.Append(page.HasMore ? "true" : "false");
      sb.Append("</IsTruncated>");

      if (!string.IsNullOrEmpty(page.ContinuationToken))
      {
         sb.Append("<NextContinuationToken>");
         AppendXml(sb, page.ContinuationToken);
         sb.Append("</NextContinuationToken>");
      }

      for (var i = 0; i < page.Items.Count; i++)
      {
         var item = page.Items[i];
         sb.Append("<Contents><Key>");
         AppendXml(sb, urlEncode ? EncodeS3UrlKey(item.Key.Value) : item.Key.Value);
         sb.Append("</Key><LastModified>");
         sb.Append(item.LastModifiedUtc.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
         sb.Append("</LastModified><ETag>");
         AppendXml(sb, item.ETag);
         sb.Append("</ETag><Size>");
         sb.Append(item.ContentLength.ToString(CultureInfo.InvariantCulture));
         sb.Append("</Size></Contents>");
      }

      for (var i = 0; i < page.CommonPrefixes.Count; i++)
      {
         sb.Append("<CommonPrefixes><Prefix>");
         AppendXml(sb, urlEncode ? EncodeS3UrlKey(page.CommonPrefixes[i]) : page.CommonPrefixes[i]);
         sb.Append("</Prefix></CommonPrefixes>");
      }

      sb.Append("</ListBucketResult>");
      return sb.ToString();
   }

   private static string EncodeS3UrlKey(string value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return string.Empty;
      }

      Span<byte> stack = stackalloc byte[128];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         AwsSigV4Signer.WriteRfc3986Encoded(ref writer, value, encodeSlash: false);
         return Encoding.ASCII.GetString(writer.WrittenSpan);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static bool TryParseDeleteRequest(string xml, out List<string> keys, out bool quiet)
   {
      keys = [];
      quiet = false;

      try
      {
         using var sr = new StringReader(xml);
         using var reader = XmlReader.Create(sr, XmlSettings);
         string? leaf = null;
         StringBuilder? leafText = null;

         while (reader.Read())
         {
            if (reader.NodeType == XmlNodeType.Element)
            {
               leaf = reader.IsEmptyElement ? null : reader.LocalName;

               if (leaf is "Key" or "Quiet")
               {
                  leafText ??= new StringBuilder(64);
                  leafText.Clear();
               }
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA)
            {
               if (leaf is "Key" or "Quiet" && leafText is not null)
               {
                  leafText.Append(reader.Value);
               }
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
               if (leaf is not null && leafText is not null)
               {
                  if (leaf == "Key")
                  {
                     if (keys.Count >= 1000)
                     {
                        return false;
                     }

                     keys.Add(leafText.ToString());
                  }
                  else if (leaf == "Quiet")
                  {
                     quiet = string.Equals(leafText.ToString().Trim(), "true", StringComparison.OrdinalIgnoreCase);
                  }
               }

               leaf = null;
            }
         }

         return true;
      }
      catch (XmlException)
      {
         return false;
      }
   }

   private static bool TryParseCompleteParts(string xml, out List<MultipartPartInfo> parts)
   {
      parts = [];

      try
      {
         using var sr = new StringReader(xml);
         using var reader = XmlReader.Create(sr, XmlSettings);

         var partNumber = 0;
         string? etag = null;
         string? leaf = null;
         StringBuilder? leafText = null;

         while (reader.Read())
         {
            if (reader.NodeType == XmlNodeType.Element)
            {
               leaf = reader.IsEmptyElement ? null : reader.LocalName;

               if (leaf is "PartNumber" or "ETag")
               {
                  leafText ??= new StringBuilder(64);
                  leafText.Clear();
               }
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA)
            {
               if (leaf is "PartNumber" or "ETag" && leafText is not null)
               {
                  leafText.Append(reader.Value);
               }
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
               if (leaf is not null && leafText is not null)
               {
                  if (leaf == "PartNumber")
                  {
                     int.TryParse(leafText.ToString().Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out partNumber);
                  }
                  else if (leaf == "ETag")
                  {
                     etag = leafText.ToString();
                  }
               }

               leaf = null;

               if (reader.LocalName == "Part")
               {
                  if (partNumber > 0 && !string.IsNullOrEmpty(etag))
                  {
                     if (parts.Count >= 10_000)
                     {
                        return false;
                     }

                     parts.Add(new MultipartPartInfo(partNumber, etag, 0));
                  }

                  partNumber = 0;
                  etag = null;
               }
            }
         }

         return true;
      }
      catch (XmlException)
      {
         return false;
      }
   }

   private static async ValueTask<byte[]?> TryReadBoundedBodyAsync(Stream stream, long maxBytes, CancellationToken ct)
   {
      if (maxBytes <= 0)
      {
         return null;
      }

      using var ms = new MemoryStream();
      using var bufferOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long total = 0;

      while (true)
      {
         var remaining = maxBytes - total;
         var toRead = remaining >= bufferOwner.Length ? bufferOwner.Length : (int)remaining + 1;
         var read = await stream.ReadAsync(bufferOwner.Memory[..toRead], ct).ConfigureAwait(false);

         if (read == 0)
         {
            return ms.ToArray();
         }

         total += read;

         if (total > maxBytes)
         {
            return null;
         }

         ms.Write(bufferOwner.Span[..read]);
      }
   }

   private static void AppendXml(StringBuilder sb, string value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         switch (value[i])
         {
            case '&': sb.Append("&amp;"); break;
            case '<': sb.Append("&lt;"); break;
            case '>': sb.Append("&gt;"); break;
            case '"': sb.Append("&quot;"); break;
            case '\'': sb.Append("&apos;"); break;
            default: sb.Append(value[i]); break;
         }
      }
   }
}
