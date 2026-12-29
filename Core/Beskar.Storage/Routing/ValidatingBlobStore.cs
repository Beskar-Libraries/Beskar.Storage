using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Hosting;
using Beskar.Storage.Mime;

namespace Beskar.Storage.Routing;

/// <summary>
/// Policy-enforcing <see cref="IBlobStore"/> decorator applying a dedicated <see cref="IMimeInspector"/>
/// and maximum upload size uniformly across any backing store.
/// </summary>
public sealed class ValidatingBlobStore : IBlobStore
{
   private readonly IBlobStore _inner;
   private readonly IMimeInspector _mimeInspector;
   private readonly long? _maxBlobBytes;

   /// <summary>Initializes a new <see cref="ValidatingBlobStore"/>.</summary>
   public ValidatingBlobStore(IBlobStore inner, IMimeInspector mimeInspector, long? maxBlobBytes = null)
   {
      ArgumentNullException.ThrowIfNull(inner);
      ArgumentNullException.ThrowIfNull(mimeInspector);

      if (maxBlobBytes is <= 0)
      {
         throw new ArgumentOutOfRangeException(nameof(maxBlobBytes), "Max blob bytes must be greater than zero.");
      }

      _inner = inner;
      _mimeInspector = mimeInspector;
      _maxBlobBytes = maxBlobBytes;
   }

   /// <inheritdoc />
   public string Name => _inner.Name;

   /// <inheritdoc />
   public string ProviderKind => _inner.ProviderKind;

   /// <inheritdoc />
   public StorageCapability Capabilities => _inner.Capabilities & ~(StorageCapability.MultipartUpload | StorageCapability.ExpirationSweep);

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(content);

      var opts = options ?? BlobPutOptions.Default;
      var effectiveMax = _maxBlobBytes is null
         ? opts.MaxBytes
         : opts.MaxBytes is null
            ? _maxBlobBytes
            : Math.Min(_maxBlobBytes.Value, opts.MaxBytes.Value);

      if (effectiveMax is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      using var bounded = effectiveMax is not null ? new BoundedRequestStream(content, effectiveMax.Value) : null;
      var sourceStream = (Stream?)bounded ?? content;
      PeekableStream peekable;

      try
      {
         peekable = await PeekableStream.CreateAsync(sourceStream, MagicMimeInspector.RecommendedHeaderBytes, leaveOpen: true, ct).ConfigureAwait(false);
      }
      catch (InvalidDataException) when (bounded is { LimitExceeded: true })
      {
         return new(StorageError.PayloadTooLarge("Upload exceeds store validation limit.", Name, key.Value));
      }

      using (peekable)
      {
         var verify = MagicMimeInspector.VerifyForOptions(_mimeInspector, peekable.PeekedSpan, key, opts);

         if (verify.Failed)
         {
            return new(verify.Error with { StoreName = Name });
         }

         if (!MimePolicy.IsAllowedByList(verify.Success.MimeType, opts.AllowedMimeTypes))
         {
            return new(StorageError.DisallowedContentType(
               $"Content type '{verify.Success.MimeType}' is not permitted by bucket allowlist.",
               Name,
               key.Value));
         }

         var updatedOpts = opts with
         {
            ContentType = verify.Success.MimeType,
            MaxBytes = effectiveMax,
            VerifyMagicBytes = false
         };

         try
         {
            return await _inner.PutAsync(key, peekable, updatedOpts, ct).ConfigureAwait(false);
         }
         catch (InvalidDataException) when (bounded is { LimitExceeded: true })
         {
            return new(StorageError.PayloadTooLarge("Upload exceeds store validation limit.", Name, key.Value));
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      var opts = options ?? BlobPutOptions.Default;
      var effectiveMax = _maxBlobBytes is null
         ? opts.MaxBytes
         : opts.MaxBytes is null
            ? _maxBlobBytes
            : Math.Min(_maxBlobBytes.Value, opts.MaxBytes.Value);

      if (effectiveMax is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (effectiveMax is not null && content.Length > effectiveMax.Value)
      {
         return new(StorageError.PayloadTooLarge("Upload exceeds store validation limit.", Name, key.Value));
      }

      var header = content.Length > MagicMimeInspector.RecommendedHeaderBytes
         ? content.Span[..MagicMimeInspector.RecommendedHeaderBytes]
         : content.Span;

      var verify = MagicMimeInspector.VerifyForOptions(_mimeInspector, header, key, opts);

      if (verify.Failed)
      {
         return new(verify.Error with { StoreName = Name });
      }

      if (!MimePolicy.IsAllowedByList(verify.Success.MimeType, opts.AllowedMimeTypes))
      {
         return new(StorageError.DisallowedContentType(
            $"Content type '{verify.Success.MimeType}' is not permitted by bucket allowlist.",
            Name,
            key.Value));
      }

      var updatedOpts = opts with
      {
         ContentType = verify.Success.MimeType,
         MaxBytes = effectiveMax,
         VerifyMagicBytes = false
      };

      return await _inner.PutAsync(key, content, updatedOpts, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(BlobKey key, BlobReadOptions? options = null, CancellationToken ct = default)
      => _inner.OpenReadAsync(key, options, ct);

   /// <inheritdoc />
   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
      => _inner.GetMetadataAsync(key, ct);

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
      => _inner.ExistsAsync(key, ct);

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
      => _inner.DeleteAsync(key, ifMatchETag, ct);

   /// <inheritdoc />
   public ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
      => _inner.DeleteByPrefixAsync(prefix, ct);

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
      => _inner.ListAsync(options, ct);

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(BlobKey sourceKey, BlobKey destinationKey, bool overwrite = true, CancellationToken ct = default)
   {
      var metaRes = await _inner.GetMetadataAsync(sourceKey, ct).ConfigureAwait(false);

      if (metaRes.Failed)
      {
         return metaRes;
      }

      var srcMeta = metaRes.Success;

      if (_maxBlobBytes is not null && srcMeta.ContentLength > _maxBlobBytes.Value)
      {
         return new(StorageError.PayloadTooLarge("Copied blob exceeds store validation limit.", Name, destinationKey.Value));
      }

      byte[] headerBytes = [];

      if (srcMeta.ContentLength > 0)
      {
         var headRead = await _inner.OpenReadAsync(
            sourceKey,
            new BlobReadOptions
            {
               RangeStart = 0,
               RangeLength = Math.Min(srcMeta.ContentLength, MagicMimeInspector.RecommendedHeaderBytes),
               IfMatchETag = srcMeta.ETag
            },
            ct).ConfigureAwait(false);

         if (headRead.Failed)
         {
            return new(headRead.Error);
         }

         await using var handle = headRead.Success;
         var toRead = (int)Math.Min(handle.Length, MagicMimeInspector.RecommendedHeaderBytes);
         headerBytes = new byte[toRead];
         var offset = 0;

         while (offset < toRead)
         {
            var r = await handle.Content.ReadAsync(headerBytes.AsMemory(offset, toRead - offset), ct).ConfigureAwait(false);

            if (r == 0)
            {
               break;
            }

            offset += r;
         }

         if (offset < headerBytes.Length)
         {
            headerBytes = headerBytes[..offset];
         }
      }

      var verifyOpts = new BlobPutOptions
      {
         ContentType = srcMeta.ContentType,
         ContentEncoding = srcMeta.ContentEncoding
      };
      var verify = MagicMimeInspector.VerifyForOptions(_mimeInspector, headerBytes, destinationKey, verifyOpts);

      if (verify.Failed)
      {
         return new(verify.Error with { StoreName = Name });
      }

      return await _inner.CopyAsync(sourceKey, destinationKey, overwrite, ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(PresignedUrlRequest request, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(request);

      if (request.Method == PresignMethod.Put)
      {
         if (_mimeInspector is MagicMimeInspector magic)
         {
            var policyCheck = magic.VerifyCompressed([], request.Key, request.ContentType, ContentCompression.Brotli);

            if (policyCheck.Failed)
            {
               return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(policyCheck.Error with { StoreName = Name }));
            }
         }

         if (_maxBlobBytes is not null)
         {
            var cappedMax = request.MaxContentLength is null
               ? _maxBlobBytes.Value
               : Math.Min(request.MaxContentLength.Value, _maxBlobBytes.Value);
            request = request with { MaxContentLength = cappedMax };
         }
      }

      return _inner.CreatePresignedUrlAsync(request, ct);
   }

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
      => _inner.CheckHealthAsync(ct);
}
