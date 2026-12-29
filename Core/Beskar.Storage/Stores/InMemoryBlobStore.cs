using System.Buffers;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Writers;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Stores;

/// <summary>
/// Thread-safe, strictly bounded in-memory <see cref="IBlobStore"/> and <see cref="IMultipartBlobStore"/>
/// suitable for deterministic testing, ephemeral caching, and fast local pipelines.
/// </summary>
public sealed class InMemoryBlobStore : IMultipartBlobStore, ISweepableBlobStore
{
   private static readonly IReadOnlyDictionary<string, string> EmptyMap = ReadOnlyDictionary<string, string>.Empty;

   private readonly InMemoryBlobStoreOptions _options;
   private readonly IMimeInspector _mimeInspector;
   private readonly TimeProvider _timeProvider;
   private readonly Lock _sync = new();
   private readonly Dictionary<string, StoredEntry> _entries = new(StringComparer.Ordinal);
   private readonly Dictionary<string, MultipartSessionState> _uploads = new(StringComparer.Ordinal);
   private long _totalBytes;

   /// <summary>Initializes a new <see cref="InMemoryBlobStore"/>.</summary>
   public InMemoryBlobStore(InMemoryBlobStoreOptions? options = null)
   {
      _options = options ?? new InMemoryBlobStoreOptions();
      Name = StoreName.Parse(_options.Name, CultureInfo.InvariantCulture).Value;
      _mimeInspector = _options.MimeInspector ?? new MagicMimeInspector();
      _timeProvider = _options.TimeProvider ?? TimeProvider.System;
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "in-memory";

   /// <inheritdoc />
   public StorageCapability Capabilities
   {
      get
      {
         var caps = StorageCapability.Read
            | StorageCapability.Write
            | StorageCapability.Delete
            | StorageCapability.List
            | StorageCapability.RangeRead
            | StorageCapability.ServerSideCopy
            | StorageCapability.MultipartUpload
            | StorageCapability.ConditionalWrite
            | StorageCapability.ExpirationSweep;

         if (_options.PresignSigner is not null)
         {
            caps |= StorageCapability.SelfHostedPresign;
         }

         return caps;
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      Stream content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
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

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);

      var writer = new ArrayBufferWriter<byte>(4096);
      using var chunkOwner = new MemoryOwner<byte>(16384, clearArray: false);
      long totalRead = 0;

      while (true)
      {
         var read = await content.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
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

      return PutBufferCore(key, writer.WrittenSpan, opts);
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(StorageError.InvalidKey("Blob key must not be empty.")));
      }

      return ValueTask.FromResult(PutBufferCore(key, content.Span, options ?? BlobPutOptions.Default));
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobReadResult, StorageError>> OpenReadAsync(
      BlobKey key,
      BlobReadOptions? options = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      var opts = options ?? BlobReadOptions.Default;
      StoredEntry? entry;

      lock (_sync)
      {
         entry = GetNonExpiredUnderLock(key.Value);
      }

      if (entry is null)
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value)));
      }

      var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
      var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

      if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, entry.Metadata.ETag, strongComparison: true))
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            StorageError.PreconditionFailed("If-Match ETag did not match.", Name, key.Value)));
      }

      var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
         entry.Metadata.LastModifiedUtc,
         opts.IfUnmodifiedSince,
         opts.IfModifiedSince,
         hasIfMatch,
         hasIfNoneMatch);

      if (datePrecondFailed)
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, key.Value)));
      }

      if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, entry.Metadata.ETag))
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            BlobReadResult.CreateNotModified(entry.Metadata)));
      }

      if (dateNotModified)
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
            BlobReadResult.CreateNotModified(entry.Metadata)));
      }

      var rangeResult = StorageHeaderSanitizer.ResolveByteRange(
         entry.Data.Length,
         opts.RangeStart,
         opts.RangeLength,
         Name,
         key.Value,
         opts.SuffixLength);

      if (rangeResult.Failed)
      {
         return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(rangeResult.Error));
      }

      var (start, end, length) = rangeResult.Success;
      var isPartial = opts.RangeStart is not null || opts.RangeLength is not null || opts.SuffixLength is not null;
      var stream = new MemoryStream(entry.Data, (int)start, (int)length, writable: false);

      return ValueTask.FromResult(new Result<BlobReadResult, StorageError>(
         new BlobReadResult(entry.Metadata, stream, isPartial, start, end, entry.Data.Length)));
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      lock (_sync)
      {
         var entry = GetNonExpiredUnderLock(key.Value);

         if (entry is null)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value)));
         }

         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(entry.Metadata));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<bool, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      lock (_sync)
      {
         return ValueTask.FromResult(new Result<bool, StorageError>(GetNonExpiredUnderLock(key.Value) is not null));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<bool, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      lock (_sync)
      {
         var entry = GetNonExpiredUnderLock(key.Value);

         if (entry is null)
         {
            return ValueTask.FromResult(new Result<bool, StorageError>(false));
         }

         if (!string.IsNullOrEmpty(ifMatchETag) && !StorageHeaderSanitizer.ETagMatches(ifMatchETag, entry.Metadata.ETag, strongComparison: true))
         {
            return ValueTask.FromResult(new Result<bool, StorageError>(
               StorageError.PreconditionFailed("If-Match ETag did not match for delete.", Name, key.Value)));
         }

         _entries.Remove(key.Value);
         _totalBytes -= entry.Data.Length;
         return ValueTask.FromResult(new Result<bool, StorageError>(true));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      var normalizedPrefix = prefix ?? string.Empty;

      lock (_sync)
      {
         PurgeExpiredUnderLock();
         var toRemove = new List<string>();

         foreach (var pair in _entries)
         {
            if (pair.Key.StartsWith(normalizedPrefix, StringComparison.Ordinal))
            {
               toRemove.Add(pair.Key);
            }
         }

         for (var i = 0; i < toRemove.Count; i++)
         {
            if (_entries.Remove(toRemove[i], out var removed))
            {
               _totalBytes -= removed.Data.Length;
            }
         }

         return ValueTask.FromResult(new Result<int, StorageError>(toRemove.Count));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      var opts = options ?? BlobListOptions.Default;
      var maxResults = Math.Clamp(opts.MaxResults, 1, 1000);
      var prefix = opts.Prefix ?? string.Empty;
      var delimiter = opts.Delimiter;
      var cursor = opts.ContinuationToken;

      List<BlobMetadata> sorted;

      lock (_sync)
      {
         PurgeExpiredUnderLock();
         sorted = new List<BlobMetadata>(_entries.Count);

         foreach (var entry in _entries.Values)
         {
            if (string.IsNullOrEmpty(prefix) || entry.Metadata.Key.Value.StartsWith(prefix, StringComparison.Ordinal))
            {
               sorted.Add(entry.Metadata);
            }
         }
      }

      sorted.Sort(static (a, b) => string.CompareOrdinal(a.Key.Value, b.Key.Value));

      var items = new List<BlobMetadata>();
      var prefixes = new List<string>();
      var seenPrefixes = string.IsNullOrEmpty(delimiter) ? null : new HashSet<string>(StringComparer.Ordinal);
      string? nextToken = null;
      var hasMore = false;

      for (var i = 0; i < sorted.Count; i++)
      {
         var meta = sorted[i];
         var keyText = meta.Key.Value;

         if (!string.IsNullOrEmpty(delimiter))
         {
            var remainder = keyText.AsSpan(prefix.Length);
            var delimIdx = remainder.IndexOf(delimiter.AsSpan(), StringComparison.Ordinal);

            if (delimIdx >= 0)
            {
               var folderPrefix = string.Concat(prefix, remainder[..(delimIdx + delimiter.Length)]);

               if (cursor is not null && string.CompareOrdinal(folderPrefix, cursor) <= 0)
               {
                  continue;
               }

               if (seenPrefixes is not null && seenPrefixes.Add(folderPrefix))
               {
                  if (items.Count + prefixes.Count >= maxResults)
                  {
                     hasMore = true;
                     break;
                  }

                  prefixes.Add(folderPrefix);
                  nextToken = folderPrefix;
               }

               continue;
            }
         }

         if (cursor is not null && string.CompareOrdinal(keyText, cursor) <= 0)
         {
            continue;
         }

         if (items.Count + prefixes.Count >= maxResults)
         {
            hasMore = true;
            break;
         }

         items.Add(meta);
         nextToken = keyText;
      }

      return ValueTask.FromResult(new Result<BlobListPage, StorageError>(
         new BlobListPage(items, prefixes, hasMore ? nextToken : null, hasMore)));
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobMetadata, StorageError>> CopyAsync(
      BlobKey sourceKey,
      BlobKey destinationKey,
      bool overwrite = true,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (sourceKey.IsEmpty || destinationKey.IsEmpty)
      {
         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
            StorageError.InvalidKey("Source and destination keys must not be empty.")));
      }

      lock (_sync)
      {
         var now = _timeProvider.GetUtcNow();
         var source = GetNonExpiredUnderLock(sourceKey.Value, now);

         if (source is null)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.NotFound($"Source blob '{sourceKey.Value}' was not found.", Name, sourceKey.Value)));
         }

         var existingDest = GetNonExpiredUnderLock(destinationKey.Value, now);

         if (!overwrite && existingDest is not null)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.AlreadyExists($"Destination blob '{destinationKey.Value}' already exists.", Name, destinationKey.Value)));
         }

         var deltaBytes = source.Data.Length - (existingDest?.Data.Length ?? 0);
         var countDelta = existingDest is null ? 1 : 0;
         var stagedBytes = ComputeStagedMultipartBytesUnderLock(excludingUploadId: null);

         if (_totalBytes + stagedBytes + deltaBytes > _options.MaxTotalBytes || _entries.Count + countDelta > _options.MaxBlobCount)
         {
            PurgeExpiredUnderLock(now);
            existingDest = GetNonExpiredUnderLock(destinationKey.Value, now);
            deltaBytes = source.Data.Length - (existingDest?.Data.Length ?? 0);
            countDelta = existingDest is null ? 1 : 0;
            stagedBytes = ComputeStagedMultipartBytesUnderLock(excludingUploadId: null);

            if (_totalBytes + stagedBytes + deltaBytes > _options.MaxTotalBytes || _entries.Count + countDelta > _options.MaxBlobCount)
            {
               return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
                  StorageError.QuotaExceeded("In-memory store quota exceeded.", Name, destinationKey.Value)));
            }
         }

         var copiedData = source.Data.ToArray();
         var copiedMeta = source.Metadata with
         {
            Key = destinationKey,
            CreatedAtUtc = now,
            LastModifiedUtc = now
         };

         _entries[destinationKey.Value] = new StoredEntry(copiedData, copiedMeta);
         _totalBytes += deltaBytes;

         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(copiedMeta));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (_options.PresignSigner is null)
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.Unsupported("No presign signer is configured for this in-memory store.", Name, request.Key.Value)));
      }

      return ValueTask.FromResult(_options.PresignSigner.Sign(Name, request));
   }

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      long count;
      long bytes;

      lock (_sync)
      {
         PurgeExpiredUnderLock();
         count = _entries.Count;
         bytes = _totalBytes;
      }

      return ValueTask.FromResult(new BlobStoreHealth(
         Name,
         ProviderKind,
         IsHealthy: true,
         Capabilities,
         TimeSpan.Zero,
         BlobCountEstimate: count,
         UsedBytesEstimate: bytes));
   }

   /// <inheritdoc />
   public ValueTask<Result<MultipartUploadSession, StorageError>> InitiateMultipartUploadAsync(
      BlobKey key,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<MultipartUploadSession, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.")));
      }

      var opts = options ?? BlobPutOptions.Default;

      if (opts.MaxBytes is <= 0)
      {
         return ValueTask.FromResult(new Result<MultipartUploadSession, StorageError>(
            StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value)));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return ValueTask.FromResult(new Result<MultipartUploadSession, StorageError>(
            StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value)));
      }

      var uploadId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
      var now = _timeProvider.GetUtcNow();
      var session = new MultipartUploadSession(
         uploadId,
         Name,
         key,
         opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan()),
         now,
         now.AddHours(24));

      var maxSessions = Math.Max(1024, _options.MaxBlobCount);

      lock (_sync)
      {
         if (_uploads.Count >= maxSessions)
         {
            PurgeExpiredUnderLock(now);

            if (_uploads.Count >= maxSessions)
            {
               return ValueTask.FromResult(new Result<MultipartUploadSession, StorageError>(
                  StorageError.QuotaExceeded("Maximum concurrent in-memory multipart upload sessions reached.", Name, key.Value)));
            }
         }

         _uploads[uploadId] = new MultipartSessionState(session, opts);
      }

      return ValueTask.FromResult(new Result<MultipartUploadSession, StorageError>(session));
   }

   /// <inheritdoc />
   public async ValueTask<Result<MultipartPartInfo, StorageError>> UploadPartAsync(
      string uploadId,
      BlobKey key,
      int partNumber,
      Stream content,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(content);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      if (string.IsNullOrWhiteSpace(uploadId) || partNumber is < 1 or > 10_000)
      {
         return new(StorageError.InvalidArgument("Invalid multipart upload identifier or part number.", Name, key.Value));
      }

      var now = _timeProvider.GetUtcNow();
      long effectiveMaxPartBytes;

      lock (_sync)
      {
         if (!_uploads.TryGetValue(uploadId, out var existingState) || existingState.Session.Key != key)
         {
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
         }

         if (existingState.Session.ExpiresAtUtc is not null && existingState.Session.ExpiresAtUtc.Value <= now)
         {
            _uploads.Remove(uploadId);
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
         }

         if (existingState.IsCompleting)
         {
            return new(StorageError.Conflict($"Multipart upload '{uploadId}' is already completing.", Name, key.Value));
         }

         effectiveMaxPartBytes = Math.Min(existingState.Options.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);
      }

      var writer = new ArrayBufferWriter<byte>(4096);
      using var chunkOwner = new MemoryOwner<byte>(16384, clearArray: false);
      long totalRead = 0;

      while (true)
      {
         var read = await content.ReadAsync(chunkOwner.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         totalRead += read;

         if (totalRead > effectiveMaxPartBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Multipart part exceeds maximum blob size of {effectiveMaxPartBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         chunkOwner.Span[..read].CopyTo(writer.GetSpan(read));
         writer.Advance(read);
      }

      var bytes = writer.WrittenSpan.ToArray();

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(bytes, digest);
      var shaHex = Convert.ToHexStringLower(digest);
      var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

      lock (_sync)
      {
         if (!_uploads.TryGetValue(uploadId, out var state) || state.Session.Key != key)
         {
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
         }

         if (state.Session.ExpiresAtUtc is not null && state.Session.ExpiresAtUtc.Value <= _timeProvider.GetUtcNow())
         {
            _uploads.Remove(uploadId);
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
         }

         if (state.IsCompleting)
         {
            return new(StorageError.Conflict($"Multipart upload '{uploadId}' is already completing.", Name, key.Value));
         }

         var existingPartLen = state.Parts.TryGetValue(partNumber, out var oldPart) ? oldPart.Data.Length : 0;
         var stagedBytes = ComputeStagedMultipartBytesUnderLock();

         if (_totalBytes + stagedBytes - existingPartLen + bytes.Length > _options.MaxTotalBytes)
         {
            PurgeExpiredUnderLock();
            stagedBytes = ComputeStagedMultipartBytesUnderLock();

            if (_totalBytes + stagedBytes - existingPartLen + bytes.Length > _options.MaxTotalBytes)
            {
               return new(StorageError.QuotaExceeded("In-memory store capacity quota exceeded by multipart upload.", Name, key.Value));
            }
         }

         state.Parts[partNumber] = (bytes, etag, shaHex);
      }

      return new(new MultipartPartInfo(partNumber, etag, bytes.Length, shaHex));
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobMetadata, StorageError>> CompleteMultipartUploadAsync(
      string uploadId,
      BlobKey key,
      IReadOnlyList<MultipartPartInfo> parts,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
            StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      if (string.IsNullOrWhiteSpace(uploadId) || parts is null || parts.Count == 0)
      {
         return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
            StorageError.InvalidArgument("At least one part is required to complete a multipart upload.", Name, key.Value)));
      }

      var ordered = new List<MultipartPartInfo>(parts.Count);

      for (var i = 0; i < parts.Count; i++)
      {
         if (parts[i] is null)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.InvalidArgument("Multipart part entries must not be null.", Name, key.Value)));
         }

         ordered.Add(parts[i]);
      }

      ordered.Sort(static (a, b) => a.PartNumber.CompareTo(b.PartNumber));

      MultipartSessionState? state;
      List<byte[]> partBuffers;
      long totalLength = 0;

      lock (_sync)
      {
         if (!_uploads.TryGetValue(uploadId, out state) || state.Session.Key != key)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value)));
         }

         if (state.Session.ExpiresAtUtc is not null && state.Session.ExpiresAtUtc.Value <= _timeProvider.GetUtcNow())
         {
            _uploads.Remove(uploadId);
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value)));
         }

         if (state.IsCompleting)
         {
            return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
               StorageError.Conflict($"Multipart upload '{uploadId}' is already completing.", Name, key.Value)));
         }

         var effectiveMax = Math.Min(state.Options.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);
         var seenPartNumbers = new HashSet<int>();
         partBuffers = new List<byte[]>(ordered.Count);

         for (var i = 0; i < ordered.Count; i++)
         {
            var part = ordered[i];

            if (!seenPartNumbers.Add(part.PartNumber))
            {
               return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
                  StorageError.InvalidArgument($"Duplicate multipart part number {part.PartNumber.ToString(CultureInfo.InvariantCulture)}.", Name, key.Value)));
            }

            if (!state.Parts.TryGetValue(part.PartNumber, out var storedPart))
            {
               return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
                  StorageError.NotFound($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} was not uploaded.", Name, key.Value)));
            }

            if (!StorageHeaderSanitizer.ExactStrongETagEquals(part.ETag, storedPart.ETag))
            {
               return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
                  StorageError.ChecksumMismatch($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} ETag mismatch.", Name, key.Value)));
            }

            totalLength += storedPart.Data.Length;

            if (totalLength > effectiveMax)
            {
               return ValueTask.FromResult(new Result<BlobMetadata, StorageError>(
                  StorageError.PayloadTooLarge("Assembled multipart payload exceeds maximum blob size.", Name, key.Value)));
            }

            partBuffers.Add(storedPart.Data);
         }

         state.IsCompleting = true;
      }

      try
      {
         var assembled = new byte[totalLength];
         var offset = 0;

         for (var i = 0; i < partBuffers.Count; i++)
         {
            partBuffers[i].CopyTo(assembled, offset);
            offset += partBuffers[i].Length;
         }

         var putResult = PutBufferCore(key, assembled, state.Options, excludingUploadId: uploadId);

         lock (_sync)
         {
            if (putResult.IsSuccess)
            {
               _uploads.Remove(uploadId);
            }
            else
            {
               state.IsCompleting = false;
            }
         }

         return ValueTask.FromResult(putResult);
      }
      catch
      {
         lock (_sync)
         {
            state.IsCompleting = false;
         }

         throw;
      }
   }

   /// <inheritdoc />
   public ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (key.IsEmpty)
      {
         return ValueTask.FromResult(new VoidResult<StorageError>(StorageError.InvalidKey("Blob key must not be empty.", Name)));
      }

      lock (_sync)
      {
         if (_uploads.TryGetValue(uploadId, out var state))
         {
            if (state.Session.Key != key)
            {
               return ValueTask.FromResult(new VoidResult<StorageError>(
                  StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value)));
            }

            if (state.IsCompleting)
            {
               return ValueTask.FromResult(new VoidResult<StorageError>(
                  StorageError.Conflict($"Multipart upload '{uploadId}' is currently completing.", Name, key.Value)));
            }

            _uploads.Remove(uploadId);
         }
      }

      return ValueTask.FromResult(new VoidResult<StorageError>());
   }

   /// <summary>Removes all expired blobs and returns the purged count.</summary>
   public int SweepExpired()
   {
      lock (_sync)
      {
         return PurgeExpiredUnderLock();
      }
   }

   /// <inheritdoc />
   public ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      return ValueTask.FromResult(SweepExpired());
   }

   private Result<BlobMetadata, StorageError> PutBufferCore(BlobKey key, ReadOnlySpan<byte> payload, BlobPutOptions opts, string? excludingUploadId = null)
   {
      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);

      if (payload.Length > maxBytes)
      {
         return new(StorageError.PayloadTooLarge(
            $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
            Name,
            key.Value));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value));
      }

      var headerSlice = payload.Length > MagicMimeInspector.RecommendedHeaderBytes
         ? payload[..MagicMimeInspector.RecommendedHeaderBytes]
         : payload;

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

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(payload, digest);
      var etag = StorageHeaderSanitizer.FormatStrongETagFromSha256(digest, out var shaHex);

      if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex)
         && !StorageHeaderSanitizer.FixedTimeHexEquals(opts.ExpectedSha256Hex.Trim(), shaHex))
      {
         return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
      }

      var copy = payload.ToArray();

      lock (_sync)
      {
         var now = _timeProvider.GetUtcNow();
         var existing = GetNonExpiredUnderLock(key.Value, now);

         if (opts.WriteMode == BlobWriteMode.CreateOnly && existing is not null)
         {
            return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
         }

         if (opts.WriteMode == BlobWriteMode.IfMatch)
         {
            if (existing is null || !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, existing.Metadata.ETag, strongComparison: true))
            {
               return new(StorageError.PreconditionFailed("If-Match ETag precondition failed.", Name, key.Value));
            }
         }

         var deltaBytes = copy.Length - (existing?.Data.Length ?? 0);
         var countDelta = existing is null ? 1 : 0;
         var stagedBytes = ComputeStagedMultipartBytesUnderLock(excludingUploadId);

         if (_totalBytes + stagedBytes + deltaBytes > _options.MaxTotalBytes || _entries.Count + countDelta > _options.MaxBlobCount)
         {
            PurgeExpiredUnderLock(now);
            existing = GetNonExpiredUnderLock(key.Value, now);
            deltaBytes = copy.Length - (existing?.Data.Length ?? 0);
            countDelta = existing is null ? 1 : 0;
            stagedBytes = ComputeStagedMultipartBytesUnderLock(excludingUploadId);

            if (_totalBytes + stagedBytes + deltaBytes > _options.MaxTotalBytes || _entries.Count + countDelta > _options.MaxBlobCount)
            {
               return new(StorageError.QuotaExceeded("In-memory store capacity quota exceeded.", Name, key.Value));
            }
         }

         var meta = new BlobMetadata
         {
            Key = key,
            StoreName = Name,
            ContentLength = copy.Length,
            ContentType = contentType,
            ETag = etag,
            Sha256Hex = shaHex,
            CreatedAtUtc = existing?.Metadata.CreatedAtUtc ?? now,
            LastModifiedUtc = now,
            ExpiresAtUtc = opts.ExpiresAtUtc,
            CacheControl = opts.CacheControl,
            ContentDisposition = opts.ContentDisposition,
            ContentEncoding = opts.ContentEncoding,
            Tier = opts.Tier,
            CustomMetadata = CloneDictionary(opts.CustomMetadata),
            Tags = CloneDictionary(opts.Tags)
         };

         _entries[key.Value] = new StoredEntry(copy, meta);
         _totalBytes += deltaBytes;
         return new(meta);
      }
   }

   private StoredEntry? GetNonExpiredUnderLock(string key, DateTimeOffset? nowOverride = null)
   {
      if (!_entries.TryGetValue(key, out var entry))
      {
         return null;
      }

      var now = nowOverride ?? _timeProvider.GetUtcNow();

      if (entry.Metadata.ExpiresAtUtc is not null && entry.Metadata.ExpiresAtUtc.Value <= now)
      {
         _entries.Remove(key);
         _totalBytes -= entry.Data.Length;
         return null;
      }

      return entry;
   }

   private int PurgeExpiredUnderLock(DateTimeOffset? nowOverride = null)
   {
      var now = nowOverride ?? _timeProvider.GetUtcNow();
      List<string>? expired = null;

      foreach (var pair in _entries)
      {
         if (pair.Value.Metadata.ExpiresAtUtc is not null && pair.Value.Metadata.ExpiresAtUtc.Value <= now)
         {
            expired ??= [];
            expired.Add(pair.Key);
         }
      }

      var expiredUploads = _uploads.Count > 0 ? new List<string>() : null;

      if (expiredUploads is not null)
      {
         foreach (var pair in _uploads)
         {
            if (!pair.Value.IsCompleting && pair.Value.Session.ExpiresAtUtc is not null && pair.Value.Session.ExpiresAtUtc.Value <= now)
            {
               expiredUploads.Add(pair.Key);
            }
         }

         for (var i = 0; i < expiredUploads.Count; i++)
         {
            _uploads.Remove(expiredUploads[i]);
         }
      }

      if (expired is null)
      {
         return 0;
      }

      for (var i = 0; i < expired.Count; i++)
      {
         if (_entries.Remove(expired[i], out var removed))
         {
            _totalBytes -= removed.Data.Length;
         }
      }

      return expired.Count;
   }

   private static IReadOnlyDictionary<string, string> CloneDictionary(IReadOnlyDictionary<string, string>? source)
   {
      if (source is null || source.Count == 0)
      {
         return EmptyMap;
      }

      return new Dictionary<string, string>(source, StringComparer.Ordinal);
   }

   private long ComputeStagedMultipartBytesUnderLock(string? excludingUploadId = null)
   {
      long staged = 0;

      foreach (var pair in _uploads)
      {
         if (excludingUploadId is not null && string.Equals(pair.Key, excludingUploadId, StringComparison.Ordinal))
         {
            continue;
         }

         foreach (var part in pair.Value.Parts.Values)
         {
            staged += part.Data.Length;
         }
      }

      return staged;
   }

   private sealed record StoredEntry(byte[] Data, BlobMetadata Metadata);

   private sealed class MultipartSessionState(MultipartUploadSession session, BlobPutOptions options)
   {
      public MultipartUploadSession Session { get; } = session;

      public BlobPutOptions Options { get; } = options;

      public bool IsCompleting { get; set; }

      public Dictionary<int, (byte[] Data, string ETag, string Sha256Hex)> Parts { get; } = [];
   }
}
