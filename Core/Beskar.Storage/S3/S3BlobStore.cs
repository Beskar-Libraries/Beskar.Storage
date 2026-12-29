using System.Buffers;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Writers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.S3;

/// <summary>
/// Zero-AWS-SDK, NativeAOT-safe S3-compatible <see cref="IBlobStore"/> and <see cref="IMultipartBlobStore"/>
/// working with AWS S3, Cloudflare R2, MinIO, Backblaze B2, DigitalOcean Spaces, and Beskar S3 gateways.
/// </summary>
public sealed class S3BlobStore : IMultipartBlobStore, IDisposable
{
   private readonly S3BlobStoreOptions _options;
   private readonly AwsSigV4Signer _signer;
   private readonly HttpClient _httpClient;
   private readonly bool _ownsHttpClient;
   private readonly IMimeInspector _mimeInspector;
   private readonly TimeProvider _timeProvider;
   private readonly string? _normalizedPrefix;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="S3BlobStore"/>.</summary>
   public S3BlobStore(S3BlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentNullException.ThrowIfNull(options.Endpoint);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.Bucket);

      _options = options;
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;
      _mimeInspector = options.MimeInspector ?? new MagicMimeInspector();
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      _signer = new AwsSigV4Signer(
         options.AccessKeyId,
         options.SecretAccessKey,
         options.Region,
         options.ServiceName,
         options.SessionToken);

      if (options.HttpClient is not null)
      {
         _httpClient = options.HttpClient;
         _ownsHttpClient = false;
      }
      else
      {
         _httpClient = new HttpClient();
         _ownsHttpClient = true;
      }

      if (!string.IsNullOrWhiteSpace(options.KeyPrefix))
      {
         var trimmed = options.KeyPrefix.Trim('/');
         _normalizedPrefix = trimmed.Length == 0 ? null : $"{trimmed}/";
      }
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "s3";

   /// <inheritdoc />
   public StorageCapability Capabilities =>
      StorageCapability.Read
      | StorageCapability.Write
      | StorageCapability.Delete
      | StorageCapability.List
      | StorageCapability.RangeRead
      | StorageCapability.NativePresign
      | StorageCapability.ServerSideCopy
      | StorageCapability.MultipartUpload
      | StorageCapability.ConditionalWrite
      | StorageCapability.Streaming;

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(content);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      var opts = options ?? BlobPutOptions.Default;

      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (opts.WriteMode == BlobWriteMode.IfMatch && string.IsNullOrWhiteSpace(opts.IfMatchETag))
      {
         return new(StorageError.InvalidArgument("IfMatchETag must be provided when WriteMode is IfMatch.", Name, key.Value));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.IfMatchETag))
      {
         return new(StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value));
      }

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);
      using var peekable = await PeekableStream.CreateAsync(content, MagicMimeInspector.RecommendedHeaderBytes, leaveOpen: true, ct).ConfigureAwait(false);

      string contentType;

      if (opts.VerifyMagicBytes)
      {
         var mimeResult = MagicMimeInspector.VerifyForOptions(_mimeInspector, peekable.PeekedSpan, key, opts);

         if (mimeResult.Failed)
         {
            return new(mimeResult.Error with { StoreName = Name });
         }

         contentType = mimeResult.Success.MimeType;
      }
      else
      {
         contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      }

      if (!MimePolicy.IsAllowedByList(contentType, opts.AllowedMimeTypes))
      {
         return new(StorageError.DisallowedContentType(
            $"Content type '{contentType}' is not permitted by upload allowlist.",
            Name,
            key.Value));
      }

      var threshold = Math.Max(1024 * 1024L, _options.MultipartThresholdBytes);
      var writer = new ArrayBufferWriter<byte>((int)Math.Min(threshold, 65536));
      using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long totalRead = 0;

      while (totalRead <= threshold)
      {
         var read = await peekable.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            return await PutSingleBufferAsync(key, writer.WrittenSpan.ToArray(), contentType, opts, ct).ConfigureAwait(false);
         }

         totalRead += read;

         if (totalRead > maxBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         chunkOwner.Span[..read].CopyTo(writer.GetSpan(read));
         writer.Advance(read);
      }

      return await PutStreamingMultipartAsync(key, writer.WrittenSpan.ToArray(), peekable, contentType, opts, maxBytes, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      var opts = options ?? BlobPutOptions.Default;

      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (opts.WriteMode == BlobWriteMode.IfMatch && string.IsNullOrWhiteSpace(opts.IfMatchETag))
      {
         return new(StorageError.InvalidArgument("IfMatchETag must be provided when WriteMode is IfMatch.", Name, key.Value));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.IfMatchETag))
      {
         return new(StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value));
      }

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);

      if (content.Length > maxBytes)
      {
         return new(StorageError.PayloadTooLarge(
            $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
            Name,
            key.Value));
      }

      var headerSlice = content.Length > MagicMimeInspector.RecommendedHeaderBytes
         ? content.Span[..MagicMimeInspector.RecommendedHeaderBytes]
         : content.Span;

      string contentType;

      if (opts.VerifyMagicBytes)
      {
         var mimeResult = MagicMimeInspector.VerifyForOptions(_mimeInspector, headerSlice, key, opts);

         if (mimeResult.Failed)
         {
            return new(mimeResult.Error with { StoreName = Name });
         }

         contentType = mimeResult.Success.MimeType;
      }
      else
      {
         contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      }

      if (!MimePolicy.IsAllowedByList(contentType, opts.AllowedMimeTypes))
      {
         return new(StorageError.DisallowedContentType(
            $"Content type '{contentType}' is not permitted by upload allowlist.",
            Name,
            key.Value));
      }

      return await PutSingleBufferAsync(key, content.ToArray(), contentType, opts, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      var opts = options ?? BlobReadOptions.Default;

      if (!StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.IfMatchETag)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.IfNoneMatchETag))
      {
         return new(StorageError.InvalidArgument("Conditional ETag headers must be header-safe.", Name, key.Value));
      }

      if (opts.RangeStart is < 0 || opts.RangeLength is <= 0 || opts.SuffixLength is <= 0
         || (opts.SuffixLength is not null && (opts.RangeStart is not null || opts.RangeLength is not null)))
      {
         return new(StorageError.InvalidRange("Invalid byte-range bounds.", Name, key.Value));
      }

      var uri = BuildObjectUri(key);
      HttpResponseMessage? response = null;

      try
      {
         response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Get, uri);

            if (!string.IsNullOrEmpty(opts.IfMatchETag))
            {
               req.Headers.TryAddWithoutValidation("If-Match", opts.IfMatchETag);
            }

            if (!string.IsNullOrEmpty(opts.IfNoneMatchETag))
            {
               req.Headers.TryAddWithoutValidation("If-None-Match", opts.IfNoneMatchETag);
            }

            if (opts.IfModifiedSince is not null)
            {
               req.Headers.IfModifiedSince = opts.IfModifiedSince.Value.ToUniversalTime();
            }

            if (opts.IfUnmodifiedSince is not null)
            {
               req.Headers.IfUnmodifiedSince = opts.IfUnmodifiedSince.Value.ToUniversalTime();
            }

            if (opts.SuffixLength is not null)
            {
               req.Headers.TryAddWithoutValidation("Range", $"bytes=-{opts.SuffixLength.Value.ToString(CultureInfo.InvariantCulture)}");
            }
            else if (opts.RangeStart is not null || opts.RangeLength is not null)
            {
               var start = opts.RangeStart ?? 0;
               string rangeHeader;

               if (opts.RangeLength is null)
               {
                  rangeHeader = $"bytes={start.ToString(CultureInfo.InvariantCulture)}-";
               }
               else
               {
                  var end = start == long.MaxValue
                     ? long.MaxValue
                     : start > long.MaxValue - opts.RangeLength.Value
                        ? long.MaxValue
                        : start + opts.RangeLength.Value - 1;
                  rangeHeader = $"bytes={start.ToString(CultureInfo.InvariantCulture)}-{end.ToString(CultureInfo.InvariantCulture)}";
               }

               req.Headers.TryAddWithoutValidation("Range", rangeHeader);
            }

            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         if (response.StatusCode == HttpStatusCode.NotModified)
         {
            var meta = ExtractMetadataFromHeaders(key, response);
            response.Dispose();
            return new(BlobReadResult.CreateNotModified(meta));
         }

         if (!response.IsSuccessStatusCode)
         {
            var err = await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false);
            response.Dispose();
            return new(err);
         }

         var metadata = ExtractMetadataFromHeaders(key, response);
         var isPartial = response.StatusCode == HttpStatusCode.PartialContent;
         var totalLength = metadata.ContentLength;
         long rangeStart = 0;
         long rangeEnd = totalLength > 0 ? totalLength - 1 : 0;

         if (isPartial && response.Content.Headers.ContentRange is { } cr)
         {
            rangeStart = cr.From ?? 0;
            rangeEnd = cr.To ?? rangeEnd;

            if (cr.Length is not null)
            {
               totalLength = cr.Length.Value;
               metadata = metadata with { ContentLength = totalLength };
            }
         }

         var innerStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
         var owningStream = new ResponseOwningStream(innerStream, response);
         return new(new BlobReadResult(metadata, owningStream, isPartial, rangeStart, rangeEnd, totalLength));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         response?.Dispose();
         return new(StorageError.Timeout("S3 GET request timed out.", Name, key.Value, ex));
      }
      catch (OperationCanceledException)
      {
         response?.Dispose();
         throw;
      }
      catch (Exception ex)
      {
         response?.Dispose();
         return new(StorageError.BackendUnavailable("S3 GET request failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      var uri = BuildObjectUri(key);

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Head, uri);
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         return new(ExtractMetadataFromHeaders(key, response));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 HEAD request timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 HEAD request failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      var result = await GetMetadataAsync(key, ct).ConfigureAwait(false);
      return result.IsSuccess ? new(true) : result.Error.Code == StorageErrorCode.NotFound ? new(false) : new(result.Error);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalHeaderValue(ifMatchETag))
      {
         return new(StorageError.InvalidArgument("If-Match header must be header-safe.", Name, key.Value));
      }

      var uri = BuildObjectUri(key);

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Delete, uri);

            if (!string.IsNullOrEmpty(ifMatchETag))
            {
               req.Headers.TryAddWithoutValidation("If-Match", ifMatchETag);
            }

            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         if (response.StatusCode == HttpStatusCode.NotFound)
         {
            return new(false);
         }

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         return new(true);
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 DELETE request timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 DELETE request failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var deletedTotal = 0;
      string? continuationToken = null;

      while (true)
      {
         var pageResult = await ListAsync(new BlobListOptions
         {
            Prefix = prefix,
            MaxResults = 1000,
            ContinuationToken = continuationToken
         }, ct).ConfigureAwait(false);

         if (pageResult.Failed)
         {
            return new(pageResult.Error);
         }

         var page = pageResult.Success;

         if (page.Items.Count > 0)
         {
            var fullKeys = new List<string>(page.Items.Count);

            for (var i = 0; i < page.Items.Count; i++)
            {
               fullKeys.Add(ApplyKeyPrefix(page.Items[i].Key.Value));
            }

            var batchXml = S3XmlParser.BuildDeleteObjectsXml(fullKeys);
            var batchBytes = Encoding.UTF8.GetBytes(batchXml);
            var shaHex = AwsSigV4Signer.ComputePayloadSha256Hex(batchBytes);
            var md5Base64 = Convert.ToBase64String(MD5.HashData(batchBytes));
            var deleteUri = BuildBucketUri("delete=");

            try
            {
               using var response = await SendWithRetryAsync(() =>
               {
                  var req = new HttpRequestMessage(HttpMethod.Post, deleteUri)
                  {
                     Content = new ByteArrayContent(batchBytes)
                  };

                  req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/xml");
                  req.Content.Headers.TryAddWithoutValidation("Content-MD5", md5Base64);
                  _signer.SignRequest(req, _timeProvider.GetUtcNow(), shaHex);
                  return req;
               }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

               if (!response.IsSuccessStatusCode)
               {
                  return new(await MapErrorResponseAsync(response, prefix, ct).ConfigureAwait(false));
               }

               var deleteRespXml = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
               var errorCount = S3XmlParser.CountDeleteErrors(deleteRespXml, fullKeys.Count);
               deletedTotal += Math.Max(0, fullKeys.Count - errorCount);
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
            {
               return new(StorageError.Timeout("S3 DeleteObjects request timed out.", Name, prefix, ex));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
               return new(StorageError.BackendUnavailable("S3 DeleteObjects request failed.", Name, prefix, ex));
            }
         }

         if (!page.HasMore || string.IsNullOrEmpty(page.ContinuationToken))
         {
            break;
         }

         continuationToken = page.ContinuationToken;
      }

      return new(deletedTotal);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var opts = options ?? BlobListOptions.Default;
      var maxKeys = Math.Clamp(opts.MaxResults, 1, 1000);
      var sb = new StringBuilder(128);
      sb.Append("list-type=2&max-keys=");
      sb.Append(maxKeys.ToString(CultureInfo.InvariantCulture));

      var effectivePrefix = ApplyKeyPrefix(opts.Prefix ?? string.Empty);

      if (!string.IsNullOrEmpty(effectivePrefix))
      {
         sb.Append("&prefix=");
         sb.Append(Uri.EscapeDataString(effectivePrefix));
      }

      if (!string.IsNullOrEmpty(opts.Delimiter))
      {
         sb.Append("&delimiter=");
         sb.Append(Uri.EscapeDataString(opts.Delimiter));
      }

      if (!string.IsNullOrEmpty(opts.ContinuationToken))
      {
         sb.Append("&continuation-token=");
         sb.Append(Uri.EscapeDataString(opts.ContinuationToken));
      }

      var uri = BuildBucketUri(sb.ToString());

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Get, uri);
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, opts.Prefix, ct).ConfigureAwait(false));
         }

         var xml = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
         return new(S3XmlParser.ParseListObjectsV2(xml, Name, _normalizedPrefix));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 ListObjectsV2 request timed out.", Name, opts.Prefix, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 ListObjectsV2 request failed.", Name, opts.Prefix, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (sourceKey.IsEmpty || destinationKey.IsEmpty)
      {
         return new(StorageError.InvalidKey("Source and destination keys must not be empty."));
      }

      var uri = BuildObjectUri(destinationKey);
      var copySource = $"/{Uri.EscapeDataString(_options.Bucket)}/{EncodeKeyPath(ApplyKeyPrefix(sourceKey.Value))}";

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Put, uri);
            req.Headers.TryAddWithoutValidation("x-amz-copy-source", copySource);

            if (!overwrite)
            {
               req.Headers.TryAddWithoutValidation("If-None-Match", "*");
            }

            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            var err = await MapErrorResponseAsync(response, destinationKey.Value, ct).ConfigureAwait(false);

            if (!overwrite && response.StatusCode == HttpStatusCode.PreconditionFailed)
            {
               return new(StorageError.AlreadyExists($"Destination blob '{destinationKey.Value}' already exists.", Name, destinationKey.Value));
            }

            return new(err);
         }

         var copyBody = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
         var (copyErrCode, copyErrMsg) = S3XmlParser.ParseError(copyBody);

         if (!string.IsNullOrEmpty(copyErrCode))
         {
            return new(StorageError.BackendUnavailable($"{copyErrCode}: {copyErrMsg ?? "S3 CopyObject returned an error body."}", Name, destinationKey.Value));
         }

         return await GetMetadataAsync(destinationKey, ct).ConfigureAwait(false);
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 CopyObject request timed out.", Name, destinationKey.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 CopyObject request failed.", Name, destinationKey.Value, ex));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(request);
      ct.ThrowIfCancellationRequested();

      if (request.Key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.")));
      }

      var effectiveMaxLifetime = _options.MaxPresignLifetime > TimeSpan.FromDays(7)
         ? TimeSpan.FromDays(7)
         : _options.MaxPresignLifetime;

      if (!Enum.IsDefined(request.Method))
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.InvalidArgument("Unsupported presign HTTP method.", Name, request.Key.Value)));
      }

      if (request.ExpiresIn <= TimeSpan.Zero || request.ExpiresIn > effectiveMaxLifetime)
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.InvalidArgument("Presigned URL expiry is outside allowed S3 SigV4 bounds (1s to 7d).", Name, request.Key.Value)));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(request.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(request.ContentDisposition))
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.InvalidArgument("Presigned URL header values must be valid and header-safe.", Name, request.Key.Value)));
      }

      var now = _timeProvider.GetUtcNow();
      var expiresSeconds = Math.Clamp((int)Math.Ceiling(request.ExpiresIn.TotalSeconds), 1, 604800);
      var targetUri = BuildObjectUri(request.Key);
      var extraQuery = new Dictionary<string, string>(StringComparer.Ordinal);
      var signedHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      var requiredHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      if (request.QueryParameters is not null)
      {
         foreach (var pair in request.QueryParameters)
         {
            if (pair.Key.StartsWith("X-Amz-", StringComparison.OrdinalIgnoreCase))
            {
               return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
                  StorageError.InvalidArgument("Reserved SigV4 'X-Amz-*' query parameters cannot be overridden.", Name, request.Key.Value)));
            }

            extraQuery[pair.Key] = pair.Value;
         }
      }

      if (request.Method == PresignMethod.Get && !string.IsNullOrEmpty(request.ContentDisposition))
      {
         extraQuery["response-content-disposition"] = request.ContentDisposition;
      }

      if (request.Method == PresignMethod.Put && !string.IsNullOrEmpty(request.ContentType))
      {
         signedHeaders["content-type"] = request.ContentType;
         requiredHeaders["Content-Type"] = request.ContentType;
      }

      var signedUri = _signer.CreatePresignedUri(
         request.Method.ToFastString().ToUpperInvariant(),
         targetUri,
         now,
         expiresSeconds,
         extraQuery.Count > 0 ? extraQuery : null,
         signedHeaders.Count > 0 ? signedHeaders : null);

      return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
         new PresignedUrlResult(
            signedUri,
            request.Method,
            now.AddSeconds(expiresSeconds),
            requiredHeaders,
            IsNativeProviderUrl: true)));
   }

   /// <inheritdoc />
   public async ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var start = _timeProvider.GetTimestamp();
      var uri = BuildBucketUri(null);

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Head, uri);
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         return new BlobStoreHealth(
            Name,
            ProviderKind,
            response.IsSuccessStatusCode,
            Capabilities,
            _timeProvider.GetElapsedTime(start),
            response.IsSuccessStatusCode ? null : $"Bucket HEAD returned HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)}.");
      }
      catch (OperationCanceledException) when (ct.IsCancellationRequested)
      {
         throw;
      }
      catch
      {
         return new BlobStoreHealth(Name, ProviderKind, IsHealthy: false, Capabilities, _timeProvider.GetElapsedTime(start), "S3 health probe failed.");
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<MultipartUploadSession, StorageError>> InitiateMultipartUploadAsync(
      BlobKey key,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      var opts = options ?? BlobPutOptions.Default;

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value));
      }

      var contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      var uri = BuildObjectUri(key, "uploads=");

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Post, uri);
            req.Content = new ByteArrayContent([]);
            req.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
            ApplyPutHeaders(req, opts);
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         var xml = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
         var uploadId = S3XmlParser.ParseUploadId(xml);

         if (string.IsNullOrEmpty(uploadId))
         {
            return new(StorageError.BackendUnavailable("S3 InitiateMultipartUpload did not return an UploadId.", Name, key.Value));
         }

         return new(new MultipartUploadSession(uploadId, Name, key, contentType, _timeProvider.GetUtcNow(), null));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 InitiateMultipartUpload timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 InitiateMultipartUpload failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartAsync(
      string uploadId,
      BlobKey key,
      int partNumber,
      Stream content,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(content);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      if (string.IsNullOrWhiteSpace(uploadId) || partNumber is < 1 or > 10_000)
      {
         return new(StorageError.InvalidArgument("UploadId must be non-empty and part number must be between 1 and 10000.", Name, key.Value));
      }

      var writer = new ArrayBufferWriter<byte>(65536);
      using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long totalRead = 0;

      while (true)
      {
         var read = await content.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         totalRead += read;

         if (totalRead > _options.MaxBlobBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Multipart part exceeds maximum size of {_options.MaxBlobBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         chunkOwner.Span[..read].CopyTo(writer.GetSpan(read));
         writer.Advance(read);
      }

      var partBytes = writer.WrittenSpan.ToArray();
      return await UploadPartBytesAsync(uploadId, key, partNumber, partBytes, partBytes.Length, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CompleteMultipartUploadAsync(
      string uploadId,
      BlobKey key,
      IReadOnlyList<MultipartPartInfo> parts,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      if (string.IsNullOrWhiteSpace(uploadId) || parts is null || parts.Count == 0)
      {
         return new(StorageError.InvalidArgument("UploadId and at least one part are required.", Name, key.Value));
      }

      var ordered = new List<MultipartPartInfo>(parts.Count);

      for (var i = 0; i < parts.Count; i++)
      {
         if (parts[i] is null)
         {
            return new(StorageError.InvalidArgument("Multipart part entries must not be null.", Name, key.Value));
         }

         ordered.Add(parts[i]);
      }

      ordered.Sort(static (a, b) => a.PartNumber.CompareTo(b.PartNumber));

      var xml = S3XmlParser.BuildCompleteMultipartXml(ordered);
      var bytes = Encoding.UTF8.GetBytes(xml);
      var shaHex = AwsSigV4Signer.ComputePayloadSha256Hex(bytes);
      var uri = BuildObjectUri(key, $"uploadId={Uri.EscapeDataString(uploadId)}");

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Post, uri)
            {
               Content = new ByteArrayContent(bytes)
            };

            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/xml");
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), shaHex);
            return req;
         }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         var respXml = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
         var (errCode, errMessage) = S3XmlParser.ParseError(respXml);

         if (!string.IsNullOrEmpty(errCode))
         {
            return new(StorageError.BackendUnavailable($"{errCode}: {errMessage ?? "S3 CompleteMultipartUpload returned an error body."}", Name, key.Value));
         }

         var etag = S3XmlParser.ParseCompleteMultipartETag(respXml) ?? response.Headers.ETag?.Tag;

         var metaResult = await GetMetadataAsync(key, ct).ConfigureAwait(false);

         if (metaResult.IsSuccess)
         {
            return metaResult;
         }

         long total = 0;

         for (var i = 0; i < ordered.Count; i++)
         {
            total += ordered[i].SizeBytes;
         }

         var now = _timeProvider.GetUtcNow();
         return new(new BlobMetadata
         {
            Key = key,
            StoreName = Name,
            ContentLength = total,
            ContentType = MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan()),
            ETag = FormatOptionalETag(etag),
            CreatedAtUtc = now,
            LastModifiedUtc = now
         });
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 CompleteMultipartUpload timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 CompleteMultipartUpload failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      if (string.IsNullOrWhiteSpace(uploadId))
      {
         return new(StorageError.InvalidArgument("UploadId must not be empty.", Name, key.Value));
      }

      var uri = BuildObjectUri(key, $"uploadId={Uri.EscapeDataString(uploadId)}");

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Delete, uri);
            _signer.SignRequest(req, _timeProvider.GetUtcNow(), AwsSigV4Signer.EmptyPayloadSha256Hex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         return response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound
            ? new()
            : new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 AbortMultipartUpload timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 AbortMultipartUpload failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      _signer.Dispose();

      if (_ownsHttpClient)
      {
         _httpClient.Dispose();
      }
   }

   private async ValueTask<Result<BlobMetadata, StorageError>> PutSingleBufferAsync(
      BlobKey key,
      byte[] payload,
      string contentType,
      BlobPutOptions opts,
      CancellationToken ct)
   {
      var shaHex = AwsSigV4Signer.ComputePayloadSha256Hex(payload);

      if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex)
         && !StorageHeaderSanitizer.FixedTimeHexEquals(opts.ExpectedSha256Hex.Trim(), shaHex))
      {
         return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
      }

      var uri = BuildObjectUri(key);

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Put, uri)
            {
               Content = new ByteArrayContent(payload)
            };

            req.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
            ApplyPutHeaders(req, opts);

            if (opts.WriteMode == BlobWriteMode.CreateOnly)
            {
               req.Headers.TryAddWithoutValidation("If-None-Match", "*");
            }
            else if (opts.WriteMode == BlobWriteMode.IfMatch && !string.IsNullOrEmpty(opts.IfMatchETag))
            {
               req.Headers.TryAddWithoutValidation("If-Match", opts.IfMatchETag);
            }

            _signer.SignRequest(req, _timeProvider.GetUtcNow(), shaHex);
            return req;
         }, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            if (opts.WriteMode == BlobWriteMode.CreateOnly && response.StatusCode == HttpStatusCode.PreconditionFailed)
            {
               return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
            }

            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         var now = _timeProvider.GetUtcNow();
         var rawETag = response.Headers.ETag?.Tag ?? shaHex;

         return new(new BlobMetadata
         {
            Key = key,
            StoreName = Name,
            ContentLength = payload.Length,
            ContentType = contentType,
            ETag = StorageHeaderSanitizer.FormatStrongETag(rawETag),
            Sha256Hex = shaHex,
            CreatedAtUtc = now,
            LastModifiedUtc = now,
            ExpiresAtUtc = opts.ExpiresAtUtc,
            CacheControl = opts.CacheControl,
            ContentDisposition = opts.ContentDisposition,
            ContentEncoding = opts.ContentEncoding,
            Tier = opts.Tier,
            CustomMetadata = opts.CustomMetadata is null || opts.CustomMetadata.Count == 0
               ? ReadOnlyDictionary<string, string>.Empty
               : new Dictionary<string, string>(opts.CustomMetadata, StringComparer.Ordinal)
         });
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 PUT request timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 PUT request failed.", Name, key.Value, ex));
      }
   }

   private async ValueTask<Result<BlobMetadata, StorageError>> PutStreamingMultipartAsync(
      BlobKey key,
      byte[] initialBytes,
      Stream remainingStream,
      string contentType,
      BlobPutOptions opts,
      long maxBytes,
      CancellationToken ct)
   {
      if (opts.WriteMode != BlobWriteMode.Overwrite)
      {
         return new(StorageError.Unsupported("Conditional WriteMode (CreateOnly/IfMatch) is not supported for streaming S3 multipart uploads exceeding the single-PUT threshold.", Name, key.Value));
      }

      var initResult = await InitiateMultipartUploadAsync(key, opts with { ContentType = contentType }, ct).ConfigureAwait(false);

      if (initResult.Failed)
      {
         return new(initResult.Error);
      }

      var uploadId = initResult.Success.UploadId;
      var partSize = Math.Max(5 * 1024 * 1024, _options.MultipartPartSizeBytes);
      var parts = new List<MultipartPartInfo>();
      var partNumber = 1;
      long totalBytes = 0;

      try
      {
         using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
         var buffer = new byte[partSize];
         var initialOffset = 0;

         while (true)
         {
            var filled = 0;

            if (initialOffset < initialBytes.Length)
            {
               var take = Math.Min(partSize, initialBytes.Length - initialOffset);
               Buffer.BlockCopy(initialBytes, initialOffset, buffer, 0, take);
               initialOffset += take;
               filled += take;
            }

            while (filled < partSize)
            {
               var read = await remainingStream.ReadAsync(buffer.AsMemory(filled, partSize - filled), ct).ConfigureAwait(false);

               if (read == 0)
               {
                  break;
               }

               filled += read;
            }

            if (filled == 0)
            {
               break;
            }

            totalBytes += filled;

            if (totalBytes > maxBytes)
            {
               await AbortMultipartUploadAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
               return new(StorageError.PayloadTooLarge(
                  $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                  Name,
                  key.Value));
            }

            hasher.AppendData(buffer.AsSpan(0, filled));

            var partRes = await UploadPartBytesAsync(uploadId, key, partNumber++, buffer, filled, ct).ConfigureAwait(false);

            if (partRes.Failed)
            {
               await AbortMultipartUploadAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
               return new(partRes.Error);
            }

            parts.Add(partRes.Success);
         }

         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         hasher.GetHashAndReset(digest);
         var shaHex = Convert.ToHexStringLower(digest);

         if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex)
            && !StorageHeaderSanitizer.FixedTimeHexEquals(opts.ExpectedSha256Hex.Trim(), shaHex))
         {
            await AbortMultipartUploadAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
            return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
         }

         var completed = await CompleteMultipartUploadAsync(uploadId, key, parts, ct).ConfigureAwait(false);

         if (completed.Failed)
         {
            await AbortMultipartUploadAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
            return completed;
         }

         return new(completed.Success with { Sha256Hex = shaHex });
      }
      catch
      {
         await AbortMultipartUploadAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
         throw;
      }
   }

   private async ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartBytesAsync(
      string uploadId,
      BlobKey key,
      int partNumber,
      byte[] partBuffer,
      int count,
      CancellationToken ct)
   {
      var shaHex = AwsSigV4Signer.ComputePayloadSha256Hex(partBuffer.AsSpan(0, count));
      var uri = BuildObjectUri(key, $"partNumber={partNumber.ToString(CultureInfo.InvariantCulture)}&uploadId={Uri.EscapeDataString(uploadId)}");

      try
      {
         using var response = await SendWithRetryAsync(() =>
         {
            var req = new HttpRequestMessage(HttpMethod.Put, uri)
            {
               Content = new ByteArrayContent(partBuffer, 0, count)
            };

            _signer.SignRequest(req, _timeProvider.GetUtcNow(), shaHex);
            return req;
         }, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

         if (!response.IsSuccessStatusCode)
         {
            return new(await MapErrorResponseAsync(response, key.Value, ct).ConfigureAwait(false));
         }

         var etag = response.Headers.ETag?.Tag ?? StorageHeaderSanitizer.FormatStrongETag(shaHex);
         return new(new MultipartPartInfo(partNumber, StorageHeaderSanitizer.FormatStrongETag(etag), count, shaHex));
      }
      catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
      {
         return new(StorageError.Timeout("S3 UploadPart timed out.", Name, key.Value, ex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("S3 UploadPart failed.", Name, key.Value, ex));
      }
   }

   private async ValueTask<HttpResponseMessage> SendWithRetryAsync(
      Func<HttpRequestMessage> requestFactory,
      HttpCompletionOption completionOption,
      CancellationToken ct)
   {
      var maxAttempts = Math.Max(1, _options.MaxRetries + 1);

      for (var attempt = 1; attempt <= maxAttempts; attempt++)
      {
         using var req = requestFactory();
         HttpResponseMessage response;

         try
         {
            response = await _httpClient.SendAsync(req, completionOption, ct).ConfigureAwait(false);
         }
         catch (HttpRequestException) when (attempt < maxAttempts)
         {
            await DelayBackoffAsync(attempt, ct).ConfigureAwait(false);
            continue;
         }

         if (attempt < maxAttempts && IsTransientStatus(response.StatusCode))
         {
            response.Dispose();
            await DelayBackoffAsync(attempt, ct).ConfigureAwait(false);
            continue;
         }

         return response;
      }

      throw new InvalidOperationException("Unreachable retry state.");
   }

   private async ValueTask DelayBackoffAsync(int attempt, CancellationToken ct)
   {
      var delayMs = _options.RetryBaseDelay.TotalMilliseconds * Math.Pow(2, attempt - 1);
      await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(delayMs, 5000)), _timeProvider, ct).ConfigureAwait(false);
   }

   private static bool IsTransientStatus(HttpStatusCode status)
      => status is HttpStatusCode.TooManyRequests
         or HttpStatusCode.InternalServerError
         or HttpStatusCode.BadGateway
         or HttpStatusCode.ServiceUnavailable
         or HttpStatusCode.GatewayTimeout;

   private Uri BuildBucketUri(string? query)
   {
      var ep = _options.Endpoint;
      var portPart = ep.IsDefaultPort ? string.Empty : $":{ep.Port.ToString(CultureInfo.InvariantCulture)}";
      var endpointPath = ep.AbsolutePath.TrimEnd('/');
      var basePath = _options.ForcePathStyle
         ? $"{ep.Scheme}://{ep.Host}{portPart}{endpointPath}/{Uri.EscapeDataString(_options.Bucket)}"
         : $"{ep.Scheme}://{_options.Bucket}.{ep.Host}{portPart}{endpointPath}/";

      return string.IsNullOrEmpty(query) ? new Uri(basePath, UriKind.Absolute) : new Uri($"{basePath}?{query}", UriKind.Absolute);
   }

   private Uri BuildObjectUri(BlobKey key, string? query = null)
   {
      var ep = _options.Endpoint;
      var portPart = ep.IsDefaultPort ? string.Empty : $":{ep.Port.ToString(CultureInfo.InvariantCulture)}";
      var endpointPath = ep.AbsolutePath.TrimEnd('/');
      var fullKey = EncodeKeyPath(ApplyKeyPrefix(key.Value));
      var basePath = _options.ForcePathStyle
         ? $"{ep.Scheme}://{ep.Host}{portPart}{endpointPath}/{Uri.EscapeDataString(_options.Bucket)}/{fullKey}"
         : $"{ep.Scheme}://{_options.Bucket}.{ep.Host}{portPart}{endpointPath}/{fullKey}";

      return string.IsNullOrEmpty(query) ? new Uri(basePath, UriKind.Absolute) : new Uri($"{basePath}?{query}", UriKind.Absolute);
   }

   private string ApplyKeyPrefix(string key)
      => _normalizedPrefix is null ? key : string.Concat(_normalizedPrefix, key);

   private static string EncodeKeyPath(string key)
   {
      Span<byte> stack = stackalloc byte[128];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         AwsSigV4Signer.WriteRfc3986Encoded(ref writer, key, encodeSlash: false);
         return Encoding.ASCII.GetString(writer.WrittenSpan);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void ApplyPutHeaders(HttpRequestMessage req, BlobPutOptions opts)
   {
      if (!string.IsNullOrEmpty(opts.CacheControl))
      {
         req.Headers.TryAddWithoutValidation("Cache-Control", opts.CacheControl);
      }

      if (!string.IsNullOrEmpty(opts.ContentDisposition))
      {
         req.Content?.Headers.TryAddWithoutValidation("Content-Disposition", opts.ContentDisposition);
      }

      if (opts.ContentEncoding != ContentCompression.None)
      {
         var enc = opts.ContentEncoding switch
         {
            ContentCompression.Gzip => "gzip",
            ContentCompression.Brotli => "br",
            ContentCompression.Zstd => "zstd",
            _ => null
         };

         if (enc is not null)
         {
            req.Content?.Headers.TryAddWithoutValidation("Content-Encoding", enc);
         }
      }

      if (opts.CustomMetadata is not null)
      {
         foreach (var pair in opts.CustomMetadata)
         {
            if (StorageHeaderSanitizer.IsSafeHeaderName(pair.Key)
               && StorageHeaderSanitizer.IsSafeOptionalHeaderValue(pair.Value))
            {
               req.Headers.TryAddWithoutValidation($"x-amz-meta-{pair.Key.ToLowerInvariant()}", pair.Value);
            }
         }
      }
   }

   private BlobMetadata ExtractMetadataFromHeaders(BlobKey key, HttpResponseMessage response)
   {
      var customMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      foreach (var header in response.Headers)
      {
         if (header.Key.StartsWith("x-amz-meta-", StringComparison.OrdinalIgnoreCase))
         {
            customMeta[header.Key["x-amz-meta-".Length..]] = string.Join(',', header.Value);
         }
      }

      var contentLength = response.Content.Headers.ContentLength ?? 0;
      var contentType = response.Content.Headers.ContentType?.ToString()
         ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      var etag = response.Headers.ETag?.Tag;
      var lastModified = response.Content.Headers.LastModified ?? _timeProvider.GetUtcNow();
      var cacheControl = response.Headers.CacheControl?.ToString();
      var contentDisposition = response.Content.Headers.ContentDisposition?.ToString();
      var contentEncoding = ContentCompression.None;

      foreach (var enc in response.Content.Headers.ContentEncoding)
      {
         if (string.Equals(enc, "gzip", StringComparison.OrdinalIgnoreCase))
         {
            contentEncoding = ContentCompression.Gzip;
            break;
         }

         if (string.Equals(enc, "br", StringComparison.OrdinalIgnoreCase))
         {
            contentEncoding = ContentCompression.Brotli;
            break;
         }

         if (string.Equals(enc, "zstd", StringComparison.OrdinalIgnoreCase))
         {
            contentEncoding = ContentCompression.Zstd;
            break;
         }
      }

      return new BlobMetadata
      {
         Key = key,
         StoreName = Name,
         ContentLength = contentLength,
         ContentType = contentType,
         ETag = FormatOptionalETag(etag),
         CreatedAtUtc = lastModified,
         LastModifiedUtc = lastModified,
         CacheControl = cacheControl,
         ContentDisposition = contentDisposition,
         ContentEncoding = contentEncoding,
         CustomMetadata = customMeta
      };
   }

   private async ValueTask<StorageError> MapErrorResponseAsync(HttpResponseMessage response, string? key, CancellationToken ct)
   {
      string? body = null;

      try
      {
         body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }

      var (s3Code, s3Message) = S3XmlParser.ParseError(body ?? string.Empty);
      var msg = string.IsNullOrWhiteSpace(s3Message)
         ? $"S3 request failed with HTTP {((int)response.StatusCode).ToString(CultureInfo.InvariantCulture)} ({s3Code ?? response.ReasonPhrase})."
         : $"{s3Code}: {s3Message}";

      return response.StatusCode switch
      {
         HttpStatusCode.NotFound => StorageError.NotFound(msg, Name, key),
         HttpStatusCode.PreconditionFailed => StorageError.PreconditionFailed(msg, Name, key),
         HttpStatusCode.Conflict => StorageError.AlreadyExists(msg, Name, key),
         HttpStatusCode.RequestedRangeNotSatisfiable => StorageError.InvalidRange(msg, Name, key),
         HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => StorageError.Unauthorized(msg, Name, key),
         HttpStatusCode.RequestEntityTooLarge => StorageError.PayloadTooLarge(msg, Name, key),
         _ => StorageError.BackendUnavailable(msg, Name, key)
      };
   }

   private static string FormatOptionalETag(string? rawETag)
   {
      if (string.IsNullOrWhiteSpace(rawETag) || string.Equals(rawETag.Trim(), "\"\"", StringComparison.Ordinal))
      {
         return "\"\"";
      }

      try
      {
         return StorageHeaderSanitizer.FormatStrongETag(rawETag);
      }
      catch (ArgumentException)
      {
         return "\"\"";
      }
   }

   private sealed class ResponseOwningStream(Stream inner, HttpResponseMessage response) : Stream
   {
      private bool _disposed;

      public override bool CanRead => inner.CanRead;

      public override bool CanSeek => inner.CanSeek;

      public override bool CanWrite => false;

      public override long Length => inner.Length;

      public override long Position
      {
         get => inner.Position;
         set => inner.Position = value;
      }

      public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

      public override int Read(Span<byte> buffer) => inner.Read(buffer);

      public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
         => inner.ReadAsync(buffer, cancellationToken);

      public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
         => inner.ReadAsync(buffer, offset, count, cancellationToken);

      public override void Flush()
      {
      }

      public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);

      public override void SetLength(long value) => throw new NotSupportedException();

      public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

      protected override void Dispose(bool disposing)
      {
         if (!_disposed)
         {
            _disposed = true;

            if (disposing)
            {
               try
               {
                  inner.Dispose();
               }
               finally
               {
                  response.Dispose();
               }
            }
         }

         base.Dispose(disposing);
      }

      public override async ValueTask DisposeAsync()
      {
         if (!_disposed)
         {
            _disposed = true;

            try
            {
               await inner.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
               response.Dispose();
            }
         }

         await base.DisposeAsync().ConfigureAwait(false);
      }
   }
}
