using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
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

      _inner = inner;
      _mimeInspector = mimeInspector;
      _maxBlobBytes = maxBlobBytes;
   }

   /// <inheritdoc />
   public string Name => _inner.Name;

   /// <inheritdoc />
   public string ProviderKind => _inner.ProviderKind;

   /// <inheritdoc />
   public StorageCapability Capabilities => _inner.Capabilities;

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(content);

      var opts = options ?? BlobPutOptions.Default;
      using var peekable = await PeekableStream.CreateAsync(content, MagicMimeInspector.RecommendedHeaderBytes, leaveOpen: true, ct).ConfigureAwait(false);
      var verify = _mimeInspector.Verify(peekable.PeekedSpan, key, opts.ContentType);

      if (verify.Failed)
      {
         return new(verify.Error with { StoreName = Name });
      }

      var effectiveMax = _maxBlobBytes is null
         ? opts.MaxBytes
         : opts.MaxBytes is null
            ? _maxBlobBytes
            : Math.Min(_maxBlobBytes.Value, opts.MaxBytes.Value);

      var updatedOpts = opts with
      {
         ContentType = verify.Success.MimeType,
         MaxBytes = effectiveMax,
         VerifyMagicBytes = false
      };

      return await _inner.PutAsync(key, peekable, updatedOpts, ct).ConfigureAwait(false);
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

      if (effectiveMax is not null && content.Length > effectiveMax.Value)
      {
         return new(StorageError.PayloadTooLarge("Upload exceeds store validation limit.", Name, key.Value));
      }

      var header = content.Length > MagicMimeInspector.RecommendedHeaderBytes
         ? content.Span[..MagicMimeInspector.RecommendedHeaderBytes]
         : content.Span;

      var verify = _mimeInspector.Verify(header, key, opts.ContentType);

      if (verify.Failed)
      {
         return new(verify.Error with { StoreName = Name });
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
   public ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(BlobKey sourceKey, BlobKey destinationKey, bool overwrite = true, CancellationToken ct = default)
      => _inner.CopyAsync(sourceKey, destinationKey, overwrite, ct);

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(PresignedUrlRequest request, CancellationToken ct = default)
      => _inner.CreatePresignedUrlAsync(request, ct);

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
      => _inner.CheckHealthAsync(ct);
}
