using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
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
/// Enterprise 1-binary local filesystem <see cref="IBlobStore"/> and <see cref="IMultipartBlobStore"/>
/// featuring SHA-256 directory sharding, crash-atomic generation swaps (safe for concurrent Windows/Linux reads),
/// streaming incremental hashing, magic-byte MIME verification, byte-range reads, and HMAC presigned URLs.
/// </summary>
public sealed class LocalDiskBlobStore : IMultipartBlobStore, ISweepableBlobStore, IDisposable
{
   private readonly LocalDiskBlobStoreOptions _options;
   private readonly IMimeInspector _mimeInspector;
   private readonly TimeProvider _timeProvider;
   private readonly KeyedAsyncLockTable _locks = new(128);
   private readonly KeyedAsyncLockTable _multipartLocks = new(64);

   private readonly string _rootDirectory;
   private readonly string _objectsDirectory;
   private readonly string _tempDirectory;
   private readonly string _multipartDirectory;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="LocalDiskBlobStore"/> rooted at <see cref="LocalDiskBlobStoreOptions.RootDirectory"/>.</summary>
   public LocalDiskBlobStore(LocalDiskBlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.RootDirectory);

      _options = options;
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;

      _mimeInspector = options.MimeInspector ?? new MagicMimeInspector();
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      _rootDirectory = Path.GetFullPath(options.RootDirectory);
      _objectsDirectory = Path.Combine(_rootDirectory, "objects");
      _tempDirectory = Path.Combine(_rootDirectory, ".tmp");
      _multipartDirectory = Path.Combine(_rootDirectory, ".multipart");

      Directory.CreateDirectory(_objectsDirectory);
      Directory.CreateDirectory(_tempDirectory);
      Directory.CreateDirectory(_multipartDirectory);

      if (options.CleanupOrphansOnStartup)
      {
         CleanupTempFilesBestEffort();
      }
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "local-disk";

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
            | StorageCapability.Streaming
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

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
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

      var keyHash = key.ComputeSha256Hex();
      var shardDir = GetShardDirectory(keyHash);
      Directory.CreateDirectory(shardDir);

      var generation = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
      var dataFileName = $"{keyHash}_{generation}.blob";
      var tempDataPath = Path.Combine(_tempDirectory, $"{dataFileName}.tmp");
      var finalDataPath = Path.Combine(shardDir, dataFileName);
      var metaPath = Path.Combine(shardDir, $"{keyHash}.meta");
      var tempMetaPath = Path.Combine(_tempDirectory, $"{keyHash}_{generation}.meta.tmp");

      long totalWritten = 0;
      string shaHex;
      var movedFinalData = false;

      try
      {
         using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
         using var copyOwner = new MemoryOwner<byte>(65536, clearArray: false);

         await using (var fs = new FileStream(tempDataPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 0, FileOptions.Asynchronous | FileOptions.SequentialScan))
         {
            while (true)
            {
               var read = await peekable.ReadAsync(copyOwner.Memory, ct).ConfigureAwait(false);

               if (read == 0)
               {
                  break;
               }

               totalWritten += read;

               if (totalWritten > maxBytes)
               {
                  await fs.DisposeAsync().ConfigureAwait(false);
                  TryDeleteFile(tempDataPath);

                  return new(StorageError.PayloadTooLarge(
                     $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                     Name,
                     key.Value));
               }

               hasher.AppendData(copyOwner.Span[..read]);
               await fs.WriteAsync(copyOwner.Memory[..read], ct).ConfigureAwait(false);
            }

            if (_options.FlushToDisk)
            {
               await fs.FlushAsync(ct).ConfigureAwait(false);
               fs.Flush(flushToDisk: true);
            }
         }

         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         hasher.GetHashAndReset(digest);
         shaHex = Convert.ToHexStringLower(digest);

         if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex)
            && !StorageHeaderSanitizer.FixedTimeHexEquals(opts.ExpectedSha256Hex.Trim(), shaHex))
         {
            TryDeleteFile(tempDataPath);
            return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
         }

         using var keyLock = await _locks.AcquireAsync(key.Value, ct).ConfigureAwait(false);
         var hasAnyPrevious = TryReadMetadataRaw(metaPath, out var previousMeta, out var previousDataFile);
         var now = _timeProvider.GetUtcNow();
         var activePrevious = hasAnyPrevious && previousMeta is not null && (previousMeta.ExpiresAtUtc is null || previousMeta.ExpiresAtUtc.Value > now)
            ? previousMeta
            : null;

         if (opts.WriteMode == BlobWriteMode.CreateOnly && activePrevious is not null)
         {
            TryDeleteFile(tempDataPath);
            return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
         }

         if (opts.WriteMode == BlobWriteMode.IfMatch)
         {
            if (activePrevious is null || !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, activePrevious.ETag, strongComparison: true))
            {
               TryDeleteFile(tempDataPath);
               return new(StorageError.PreconditionFailed("If-Match ETag precondition failed.", Name, key.Value));
            }
         }

         var metadata = new BlobMetadata
         {
            Key = key,
            StoreName = Name,
            ContentLength = totalWritten,
            ContentType = contentType,
            ETag = StorageHeaderSanitizer.FormatStrongETag(shaHex),
            Sha256Hex = shaHex,
            CreatedAtUtc = activePrevious?.CreatedAtUtc ?? now,
            LastModifiedUtc = now,
            ExpiresAtUtc = opts.ExpiresAtUtc,
            CacheControl = opts.CacheControl,
            ContentDisposition = opts.ContentDisposition,
            ContentEncoding = opts.ContentEncoding,
            Tier = opts.Tier,
            VersionId = generation,
            CustomMetadata = opts.CustomMetadata is null || opts.CustomMetadata.Count == 0
               ? ReadOnlyDictionary<string, string>.Empty
               : new Dictionary<string, string>(opts.CustomMetadata, StringComparer.Ordinal),
            Tags = opts.Tags is null || opts.Tags.Count == 0
               ? ReadOnlyDictionary<string, string>.Empty
               : new Dictionary<string, string>(opts.Tags, StringComparer.Ordinal)
         };

         File.Move(tempDataPath, finalDataPath, overwrite: true);
         movedFinalData = true;
         await WriteMetadataAtomicAsync(tempMetaPath, metaPath, metadata, dataFileName, ct).ConfigureAwait(false);

         if (hasAnyPrevious && !string.Equals(previousDataFile, dataFileName, StringComparison.Ordinal))
         {
            TryDeleteFile(Path.Combine(shardDir, previousDataFile));
         }

         return new(metadata);
      }
      catch (OperationCanceledException)
      {
         TryDeleteFile(tempDataPath);
         TryDeleteFile(tempMetaPath);

         if (movedFinalData)
         {
            TryDeleteFile(finalDataPath);
         }

         throw;
      }
      catch (Exception ex)
      {
         TryDeleteFile(tempDataPath);
         TryDeleteFile(tempMetaPath);

         if (movedFinalData)
         {
            TryDeleteFile(finalDataPath);
         }

         return new(StorageError.BackendUnavailable("Local disk write failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> PutAsync(
      BlobKey key,
      ReadOnlyMemory<byte> content,
      BlobPutOptions? options = null,
      CancellationToken ct = default)
   {
      using var ms = MemoryMarshal.TryGetArray(content, out var seg) && seg.Array is not null
         ? new MemoryStream(seg.Array, seg.Offset, seg.Count, writable: false)
         : new MemoryStream(content.ToArray(), writable: false);

      return await PutAsync(key, ms, options, ct).ConfigureAwait(false);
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
      var keyHash = key.ComputeSha256Hex();
      var shardDir = GetShardDirectory(keyHash);
      var metaPath = Path.Combine(shardDir, $"{keyHash}.meta");

      BlobMetadata? metadata;
      FileStream? fs = null;

      using (await _locks.AcquireAsync(key.Value, ct).ConfigureAwait(false))
      {
         if (!TryReadActiveMetadata(metaPath, out metadata, out var dataFileName))
         {
            return new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value));
         }

         if (!IsSafeDataFileName(dataFileName))
         {
            return new(StorageError.BackendUnavailable($"Blob metadata for '{key.Value}' references an invalid file name.", Name, key.Value));
         }

         var dataPath = Path.Combine(shardDir, dataFileName);

         if (!File.Exists(dataPath) || IsReparsePoint(dataPath))
         {
            return new(StorageError.NotFound($"Blob payload for '{key.Value}' was not found on disk.", Name, key.Value));
         }

         var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
         var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

         if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, metadata.ETag, strongComparison: true))
         {
            return new(StorageError.PreconditionFailed("If-Match ETag did not match.", Name, key.Value));
         }

         var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
            metadata.LastModifiedUtc,
            opts.IfUnmodifiedSince,
            opts.IfModifiedSince,
            hasIfMatch,
            hasIfNoneMatch);

         if (datePrecondFailed)
         {
            return new(StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, key.Value));
         }

         if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, metadata.ETag))
         {
            return new(BlobReadResult.CreateNotModified(metadata));
         }

         if (dateNotModified)
         {
            return new(BlobReadResult.CreateNotModified(metadata));
         }

         var rangeResult = StorageHeaderSanitizer.ResolveByteRange(
            metadata.ContentLength,
            opts.RangeStart,
            opts.RangeLength,
            Name,
            key.Value,
            opts.SuffixLength);

         if (rangeResult.Failed)
         {
            return new(rangeResult.Error);
         }

         var (start, end, length) = rangeResult.Success;
         var isPartial = opts.RangeStart is not null || opts.RangeLength is not null || opts.SuffixLength is not null;

         try
         {
            var readBufferSize = (int)Math.Clamp(length, 4096, 65536);
            fs = new FileStream(
               dataPath,
               FileMode.Open,
               FileAccess.Read,
               FileShare.Read | FileShare.Delete,
               readBufferSize,
               FileOptions.Asynchronous | FileOptions.SequentialScan);

            if (start > 0)
            {
               fs.Seek(start, SeekOrigin.Begin);
            }

            Stream resultStream = isPartial ? new BoundedReadStream(fs, length, leaveOpen: false) : fs;
            var ownedResult = new BlobReadResult(metadata, resultStream, isPartial, start, end, metadata.ContentLength);
            fs = null;
            return new(ownedResult);
         }
         catch (FileNotFoundException)
         {
            fs?.Dispose();
            return new(StorageError.NotFound($"Blob '{key.Value}' was concurrently deleted.", Name, key.Value));
         }
         catch (Exception ex)
         {
            fs?.Dispose();
            return new(StorageError.BackendUnavailable("Failed to open blob file on disk.", Name, key.Value, ex));
         }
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

      var keyHash = key.ComputeSha256Hex();
      var metaPath = Path.Combine(GetShardDirectory(keyHash), $"{keyHash}.meta");

      using var keyLock = await _locks.AcquireAsync(key.Value, ct).ConfigureAwait(false);

      if (!TryReadActiveMetadata(metaPath, out var metadata, out _))
      {
         return new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value));
      }

      return new(metadata);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      var metaResult = await GetMetadataAsync(key, ct).ConfigureAwait(false);
      return metaResult.IsSuccess ? new(true) : metaResult.Error.Code == StorageErrorCode.NotFound ? new(false) : new(metaResult.Error);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", Name));
      }

      var keyHash = key.ComputeSha256Hex();
      var shardDir = GetShardDirectory(keyHash);
      var metaPath = Path.Combine(shardDir, $"{keyHash}.meta");

      using var keyLock = await _locks.AcquireAsync(key.Value, ct).ConfigureAwait(false);

      if (!TryReadActiveMetadata(metaPath, out var metadata, out var dataFileName))
      {
         return new(false);
      }

      if (!string.IsNullOrEmpty(ifMatchETag) && !StorageHeaderSanitizer.ETagMatches(ifMatchETag, metadata.ETag, strongComparison: true))
      {
         return new(StorageError.PreconditionFailed("If-Match ETag did not match for delete.", Name, key.Value));
      }

      TryDeleteFile(metaPath);
      TryDeleteFile(Path.Combine(shardDir, dataFileName));
      return new(true);
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var normalizedPrefix = prefix ?? string.Empty;
      var deleted = 0;

      if (!Directory.Exists(_objectsDirectory))
      {
         return new(0);
      }

      foreach (var metaPath in Directory.EnumerateFiles(_objectsDirectory, "*.meta", SearchOption.AllDirectories))
      {
         ct.ThrowIfCancellationRequested();

         if (!TryReadMetadataRaw(metaPath, out var meta, out _))
         {
            continue;
         }

         if (meta.Key.Value.StartsWith(normalizedPrefix, StringComparison.Ordinal))
         {
            var result = await DeleteAsync(meta.Key, ct: ct).ConfigureAwait(false);

            if (result.IsSuccess && result.Success)
            {
               deleted++;
            }
         }
      }

      return new(deleted);
   }

   /// <inheritdoc />
   public ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var opts = options ?? BlobListOptions.Default;
      var maxResults = Math.Clamp(opts.MaxResults, 1, 1000);
      var prefix = opts.Prefix ?? string.Empty;
      var delimiter = opts.Delimiter;
      var cursor = opts.ContinuationToken;
      var now = _timeProvider.GetUtcNow();
      var matches = new List<BlobMetadata>();

      if (Directory.Exists(_objectsDirectory))
      {
         foreach (var metaPath in Directory.EnumerateFiles(_objectsDirectory, "*.meta", SearchOption.AllDirectories))
         {
            ct.ThrowIfCancellationRequested();

            if (!TryReadMetadataRaw(metaPath, out var meta, out _))
            {
               continue;
            }

            if (meta.ExpiresAtUtc is not null && meta.ExpiresAtUtc.Value <= now)
            {
               continue;
            }

            if (string.IsNullOrEmpty(prefix) || meta.Key.Value.StartsWith(prefix, StringComparison.Ordinal))
            {
               matches.Add(meta);
            }
         }
      }

      matches.Sort(static (a, b) => string.CompareOrdinal(a.Key.Value, b.Key.Value));

      var items = new List<BlobMetadata>();
      var prefixes = new List<string>();
      var seenPrefixes = string.IsNullOrEmpty(delimiter) ? null : new HashSet<string>(StringComparer.Ordinal);
      string? nextToken = null;
      var hasMore = false;

      for (var i = 0; i < matches.Count; i++)
      {
         var meta = matches[i];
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

      var srcHash = sourceKey.ComputeSha256Hex();
      var srcShard = GetShardDirectory(srcHash);
      var srcMetaPath = Path.Combine(srcShard, $"{srcHash}.meta");

      var dstHash = destinationKey.ComputeSha256Hex();
      var dstShard = GetShardDirectory(dstHash);
      var dstMetaPath = Path.Combine(dstShard, $"{dstHash}.meta");
      Directory.CreateDirectory(dstShard);

      using var dualLock = await _locks.AcquireOrderedAsync(sourceKey.Value, destinationKey.Value, ct).ConfigureAwait(false);

      if (!TryReadActiveMetadata(srcMetaPath, out var srcMeta, out var srcDataFile))
      {
         return new(StorageError.NotFound($"Source blob '{sourceKey.Value}' was not found.", Name, sourceKey.Value));
      }

      var hadRawDst = TryReadMetadataRaw(dstMetaPath, out _, out var rawOldDstDataFile);
      var dstExists = TryReadActiveMetadata(dstMetaPath, out _, out var oldDstDataFile);

      if (!overwrite && dstExists)
      {
         return new(StorageError.AlreadyExists($"Destination blob '{destinationKey.Value}' already exists.", Name, destinationKey.Value));
      }

      if (!IsSafeDataFileName(srcDataFile))
      {
         return new(StorageError.BackendUnavailable($"Source blob metadata for '{sourceKey.Value}' references an invalid file name.", Name, sourceKey.Value));
      }

      var srcDataFullPath = Path.Combine(srcShard, srcDataFile);

      if (IsReparsePoint(srcDataFullPath))
      {
         return new(StorageError.NotFound($"Source blob '{sourceKey.Value}' was not found.", Name, sourceKey.Value));
      }

      if (sourceKey == destinationKey)
      {
         var refreshedGeneration = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
         var selfTempMeta = Path.Combine(_tempDirectory, $"{dstHash}_{refreshedGeneration}.meta.tmp");
         var selfNow = _timeProvider.GetUtcNow();
         var selfMeta = srcMeta with
         {
            LastModifiedUtc = selfNow,
            VersionId = refreshedGeneration
         };

         try
         {
            await WriteMetadataAtomicAsync(selfTempMeta, dstMetaPath, selfMeta, srcDataFile, ct).ConfigureAwait(false);
            return new(selfMeta);
         }
         catch (Exception ex) when (ex is not OperationCanceledException)
         {
            TryDeleteFile(selfTempMeta);
            return new(StorageError.BackendUnavailable("Local disk self-copy failed.", Name, destinationKey.Value, ex));
         }
      }

      var generation = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
      var dstDataFile = $"{dstHash}_{generation}.blob";
      var dstTempData = Path.Combine(_tempDirectory, $"{dstDataFile}.tmp");
      var dstFinalData = Path.Combine(dstShard, dstDataFile);
      var dstTempMeta = Path.Combine(_tempDirectory, $"{dstHash}_{generation}.meta.tmp");

      try
      {
         File.Copy(srcDataFullPath, dstTempData, overwrite: true);
         File.SetLastWriteTimeUtc(dstTempData, DateTime.UtcNow);
         MoveFileWithRetry(dstTempData, dstFinalData);

         var now = _timeProvider.GetUtcNow();
         var dstMeta = srcMeta with
         {
            Key = destinationKey,
            CreatedAtUtc = now,
            LastModifiedUtc = now,
            VersionId = generation
         };

         await WriteMetadataAtomicAsync(dstTempMeta, dstMetaPath, dstMeta, dstDataFile, ct).ConfigureAwait(false);

         var cleanupOldFile = dstExists ? oldDstDataFile : hadRawDst ? rawOldDstDataFile : string.Empty;

         if (!string.IsNullOrEmpty(cleanupOldFile)
            && IsSafeDataFileName(cleanupOldFile)
            && !string.Equals(cleanupOldFile, dstDataFile, StringComparison.Ordinal))
         {
            TryDeleteFile(Path.Combine(dstShard, cleanupOldFile));
         }

         return new(dstMeta);
      }
      catch (OperationCanceledException)
      {
         TryDeleteFile(dstTempData);
         TryDeleteFile(dstTempMeta);
         TryDeleteFile(dstFinalData);
         throw;
      }
      catch (Exception ex)
      {
         TryDeleteFile(dstTempData);
         TryDeleteFile(dstTempMeta);
         TryDeleteFile(dstFinalData);
         return new(StorageError.BackendUnavailable("Local disk copy failed.", Name, destinationKey.Value, ex));
      }
   }

   /// <inheritdoc />
   public ValueTask<Result<PresignedUrlResult, StorageError>> CreatePresignedUrlAsync(
      PresignedUrlRequest request,
      CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ct.ThrowIfCancellationRequested();

      if (_options.PresignSigner is null)
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.Unsupported("No presign signer is configured for this local disk store.", Name, request.Key.Value)));
      }

      return ValueTask.FromResult(_options.PresignSigner.Sign(Name, request));
   }

   /// <inheritdoc />
   public ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ct.ThrowIfCancellationRequested();

      var start = _timeProvider.GetTimestamp();

      try
      {
         var probePath = Path.Combine(_tempDirectory, $".health_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}.tmp");
         File.WriteAllBytes(probePath, "ok"u8);
         TryDeleteFile(probePath);

         long count = 0;
         long bytes = 0;

         if (Directory.Exists(_objectsDirectory))
         {
            var now = _timeProvider.GetUtcNow();

            foreach (var metaPath in Directory.EnumerateFiles(_objectsDirectory, "*.meta", SearchOption.AllDirectories))
            {
               if (TryReadMetadataRaw(metaPath, out var meta, out _)
                  && (meta.ExpiresAtUtc is null || meta.ExpiresAtUtc.Value > now))
               {
                  count++;
                  bytes += meta.ContentLength;
               }
            }
         }

         return ValueTask.FromResult(new BlobStoreHealth(
            Name,
            ProviderKind,
            IsHealthy: true,
            Capabilities,
            _timeProvider.GetElapsedTime(start),
            BlobCountEstimate: count,
            UsedBytesEstimate: bytes));
      }
      catch (OperationCanceledException) when (ct.IsCancellationRequested)
      {
         throw;
      }
      catch
      {
         return ValueTask.FromResult(new BlobStoreHealth(
            Name,
            ProviderKind,
            IsHealthy: false,
            Capabilities,
            _timeProvider.GetElapsedTime(start),
            Message: "Local disk health probe failed."));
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
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      var opts = options ?? BlobPutOptions.Default;

      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("HTTP headers must be valid and header-safe.", Name, key.Value));
      }

      var uploadId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
      var sessionDir = GetSafeMultipartDirectory(uploadId);
      Directory.CreateDirectory(sessionDir);

      var now = _timeProvider.GetUtcNow();
      var explicitContentType = string.IsNullOrWhiteSpace(opts.ContentType) ? string.Empty : opts.ContentType;
      var contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      var session = new MultipartUploadSession(uploadId, Name, key, contentType, now, now.AddHours(24));

      var markerMeta = new BlobMetadata
      {
         Key = key,
         StoreName = Name,
         ContentLength = opts.MaxBytes ?? 0,
         ContentType = explicitContentType,
         ETag = opts.IfMatchETag ?? "\"pending\"",
         Sha256Hex = opts.ExpectedSha256Hex,
         CreatedAtUtc = now,
         LastModifiedUtc = now,
         ExpiresAtUtc = opts.ExpiresAtUtc,
         CacheControl = opts.CacheControl,
         ContentDisposition = opts.ContentDisposition,
         ContentEncoding = opts.ContentEncoding,
         Tier = opts.Tier,
         VersionId = ((byte)opts.WriteMode).ToString(CultureInfo.InvariantCulture),
         CustomMetadata = opts.CustomMetadata is null ? new Dictionary<string, string>(0, StringComparer.Ordinal) : new Dictionary<string, string>(opts.CustomMetadata, StringComparer.Ordinal),
         Tags = opts.Tags is null ? new Dictionary<string, string>(0, StringComparer.Ordinal) : new Dictionary<string, string>(opts.Tags, StringComparer.Ordinal)
      };

      var markerFlag = opts.VerifyMagicBytes ? "verify" : "skip";

      if (opts.AllowedMimeTypes is { Count: > 0 })
      {
         markerFlag = $"{markerFlag}|{string.Join(',', opts.AllowedMimeTypes)}";
      }

      var sessionMetaPath = Path.Combine(sessionDir, "session.meta");
      var tempSessionMetaPath = Path.Combine(sessionDir, $"session.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}.tmp");

      try
      {
         await WriteMetadataAtomicAsync(tempSessionMetaPath, sessionMetaPath, markerMeta, markerFlag, ct).ConfigureAwait(false);
      }
      catch (InvalidOperationException ex)
      {
         TryDeleteFile(tempSessionMetaPath);
         TryDeleteDirectory(sessionDir);
         return new(StorageError.InvalidArgument(ex.Message, Name, key.Value));
      }

      return new(session);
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

      if (partNumber is < 1 or > 10_000 || !IsSafeHexId(uploadId))
      {
         return new(StorageError.InvalidArgument("Invalid multipart upload identifier or part number.", Name, key.Value));
      }

      var sessionDir = GetSafeMultipartDirectory(uploadId);
      var sessionMetaPath = Path.Combine(sessionDir, "session.meta");

      if (!TryReadMetadataRaw(sessionMetaPath, out var sessionMeta, out _) || sessionMeta.Key != key)
      {
         return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
      }

      if (sessionMeta.CreatedAtUtc.AddHours(24) <= _timeProvider.GetUtcNow())
      {
         using var expiredLock = await _multipartLocks.AcquireAsync($"mp:{uploadId}", ct).ConfigureAwait(false);
         TryDeleteDirectory(sessionDir);
         return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
      }

      var effectiveMaxBytes = sessionMeta.ContentLength > 0
         ? Math.Min(sessionMeta.ContentLength, _options.MaxBlobBytes)
         : _options.MaxBlobBytes;

      var partPath = Path.Combine(sessionDir, $"{partNumber.ToString(CultureInfo.InvariantCulture)}.part");
      var tempPath = $"{partPath}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}.tmp";
      var tempEtagPath = $"{partPath}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}.etag.tmp";
      long size = 0;

      try
      {
         using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
         using var bufferOwner = new MemoryOwner<byte>(65536, clearArray: false);

         await using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 0, FileOptions.Asynchronous | FileOptions.SequentialScan))
         {
            while (true)
            {
               var read = await content.ReadAsync(bufferOwner.Memory, ct).ConfigureAwait(false);

               if (read == 0)
               {
                  break;
               }

               size += read;

               if (size > effectiveMaxBytes)
               {
                  await fs.DisposeAsync().ConfigureAwait(false);
                  TryDeleteFile(tempPath);

                  return new(StorageError.PayloadTooLarge(
                     $"Multipart part exceeds maximum blob size of {effectiveMaxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                     Name,
                     key.Value));
               }

               hasher.AppendData(bufferOwner.Span[..read]);
               await fs.WriteAsync(bufferOwner.Memory[..read], ct).ConfigureAwait(false);
            }

            if (_options.FlushToDisk)
            {
               await fs.FlushAsync(ct).ConfigureAwait(false);
               fs.Flush(flushToDisk: true);
            }
         }

         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         hasher.GetHashAndReset(digest);
         var shaHex = Convert.ToHexStringLower(digest);
         var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

         await File.WriteAllTextAsync(tempEtagPath, shaHex, ct).ConfigureAwait(false);

         using var uploadLock = await _multipartLocks.AcquireAsync($"mp:{uploadId}", ct).ConfigureAwait(false);

         if (!Directory.Exists(sessionDir))
         {
            TryDeleteFile(tempPath);
            TryDeleteFile(tempEtagPath);
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' was aborted or completed.", Name, key.Value));
         }

         MoveFileWithRetry(tempPath, partPath);
         MoveFileWithRetry(tempEtagPath, $"{partPath}.etag");

         return new(new MultipartPartInfo(partNumber, etag, size, shaHex));
      }
      catch (OperationCanceledException)
      {
         TryDeleteFile(tempPath);
         TryDeleteFile(tempEtagPath);
         throw;
      }
      catch (Exception ex)
      {
         TryDeleteFile(tempPath);
         TryDeleteFile(tempEtagPath);
         return new(StorageError.BackendUnavailable("Failed to write multipart part.", Name, key.Value, ex));
      }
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

      if (!IsSafeHexId(uploadId) || parts is null || parts.Count == 0)
      {
         return new(StorageError.InvalidArgument("Invalid multipart completion request.", Name, key.Value));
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

      using var uploadLock = await _multipartLocks.AcquireAsync($"mp:{uploadId}", ct).ConfigureAwait(false);
      var sessionDir = GetSafeMultipartDirectory(uploadId);
      var sessionMetaPath = Path.Combine(sessionDir, "session.meta");

      if (!TryReadMetadataRaw(sessionMetaPath, out var sessionMeta, out var verifyMarker) || sessionMeta.Key != key)
      {
         return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
      }

      if (sessionMeta.CreatedAtUtc.AddHours(24) <= _timeProvider.GetUtcNow())
      {
         TryDeleteDirectory(sessionDir);
         return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
      }

      var effectiveMaxBytes = sessionMeta.ContentLength > 0
         ? Math.Min(sessionMeta.ContentLength, _options.MaxBlobBytes)
         : _options.MaxBlobBytes;

      var seenPartNumbers = new HashSet<int>();
      var partPaths = new List<string>(ordered.Count);
      long totalPartBytes = 0;

      for (var i = 0; i < ordered.Count; i++)
      {
         var part = ordered[i];

         if (!seenPartNumbers.Add(part.PartNumber))
         {
            return new(StorageError.InvalidArgument($"Duplicate multipart part number {part.PartNumber.ToString(CultureInfo.InvariantCulture)}.", Name, key.Value));
         }

         var partPath = Path.Combine(sessionDir, $"{part.PartNumber.ToString(CultureInfo.InvariantCulture)}.part");
         var etagPath = $"{partPath}.etag";

         if (!File.Exists(partPath) || !File.Exists(etagPath))
         {
            return new(StorageError.NotFound($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} is missing.", Name, key.Value));
         }

         var expectedHex = (await File.ReadAllTextAsync(etagPath, ct).ConfigureAwait(false)).Trim();

         if (!StorageHeaderSanitizer.ExactStrongETagEquals(part.ETag, StorageHeaderSanitizer.FormatStrongETag(expectedHex)))
         {
            return new(StorageError.ChecksumMismatch($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} ETag mismatch.", Name, key.Value));
         }

         totalPartBytes += new FileInfo(partPath).Length;

         if (totalPartBytes > effectiveMaxBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Assembled multipart payload exceeds maximum size of {effectiveMaxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         partPaths.Add(partPath);
      }

      var assembledTemp = Path.Combine(_tempDirectory, $"mp_{uploadId}_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}.tmp");

      try
      {
         await using (var outStream = new FileStream(assembledTemp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous))
         {
            for (var i = 0; i < partPaths.Count; i++)
            {
               await using var partStream = new FileStream(partPaths[i], FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
               await partStream.CopyToAsync(outStream, ct).ConfigureAwait(false);
            }
         }

         var writeMode = BlobWriteMode.Overwrite;

         if (!string.IsNullOrEmpty(sessionMeta.VersionId)
            && byte.TryParse(sessionMeta.VersionId, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedMode)
            && Enum.IsDefined((BlobWriteMode)parsedMode))
         {
            writeMode = (BlobWriteMode)parsedMode;
         }

         var verifyPipe = verifyMarker.IndexOf('|');
         var verifyFlag = verifyPipe >= 0 ? verifyMarker[..verifyPipe] : verifyMarker;
         IReadOnlyList<string>? allowedMimes = verifyPipe >= 0
            ? verifyMarker[(verifyPipe + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries)
            : null;

         var putOptions = new BlobPutOptions
         {
            ContentType = string.IsNullOrWhiteSpace(sessionMeta.ContentType) ? null : sessionMeta.ContentType,
            ExpectedSha256Hex = sessionMeta.Sha256Hex,
            WriteMode = writeMode,
            IfMatchETag = writeMode == BlobWriteMode.IfMatch ? sessionMeta.ETag : null,
            CacheControl = sessionMeta.CacheControl,
            ContentDisposition = sessionMeta.ContentDisposition,
            ContentEncoding = sessionMeta.ContentEncoding,
            Tier = sessionMeta.Tier,
            ExpiresAtUtc = sessionMeta.ExpiresAtUtc,
            CustomMetadata = sessionMeta.CustomMetadata,
            Tags = sessionMeta.Tags,
            VerifyMagicBytes = string.Equals(verifyFlag, "verify", StringComparison.Ordinal),
            MaxBytes = sessionMeta.ContentLength > 0 ? sessionMeta.ContentLength : null,
            AllowedMimeTypes = allowedMimes
         };

         Result<BlobMetadata, StorageError> result;

         await using (var readStream = new FileStream(assembledTemp, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
         {
            result = await PutAsync(key, readStream, putOptions, ct).ConfigureAwait(false);
         }

         if (result.IsSuccess)
         {
            TryDeleteDirectory(sessionDir);
         }

         return result;
      }
      finally
      {
         TryDeleteFile(assembledTemp);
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

      if (!IsSafeHexId(uploadId))
      {
         return new(StorageError.InvalidArgument("Invalid multipart upload identifier.", Name, key.Value));
      }

      using var uploadLock = await _multipartLocks.AcquireAsync($"mp:{uploadId}", ct).ConfigureAwait(false);
      var sessionDir = GetSafeMultipartDirectory(uploadId);
      var sessionMetaPath = Path.Combine(sessionDir, "session.meta");

      if (!TryReadMetadataRaw(sessionMetaPath, out var sessionMeta, out _))
      {
         return new();
      }

      if (sessionMeta.Key != key)
      {
         return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
      }

      TryDeleteDirectory(sessionDir);
      return new();
   }

   /// <summary>Sweeps expired blobs, expired multipart sessions, and orphaned unreferenced data files from disk.</summary>
   public async ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var removed = 0;
      var now = _timeProvider.GetUtcNow();
      var sweepStartWallUtc = DateTime.UtcNow;
      var activeDataFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      if (Directory.Exists(_objectsDirectory))
      {
         foreach (var metaPath in Directory.EnumerateFiles(_objectsDirectory, "*.meta", SearchOption.AllDirectories))
         {
            ct.ThrowIfCancellationRequested();

            if (!TryReadMetadataRaw(metaPath, out var meta, out var dataFileName))
            {
               continue;
            }

            var metaDir = Path.GetDirectoryName(metaPath);

            if (meta.ExpiresAtUtc is not null && meta.ExpiresAtUtc.Value <= now)
            {
               using var keyLock = await _locks.AcquireAsync(meta.Key.Value, ct).ConfigureAwait(false);

               if (TryReadMetadataRaw(metaPath, out var latestMeta, out var latestDataFile)
                  && latestMeta.ExpiresAtUtc is not null
                  && latestMeta.ExpiresAtUtc.Value <= now)
               {
                  TryDeleteFile(metaPath);

                  if (metaDir is not null)
                  {
                     TryDeleteFile(Path.Combine(metaDir, latestDataFile));
                  }

                  removed++;
               }
            }
            else if (metaDir is not null)
            {
               activeDataFiles.Add(Path.Combine(metaDir, dataFileName));
            }
         }

         var orphanCutoff = sweepStartWallUtc - TimeSpan.FromMinutes(1);

         foreach (var blobPath in Directory.EnumerateFiles(_objectsDirectory, "*.blob", SearchOption.AllDirectories))
         {
            ct.ThrowIfCancellationRequested();

            if (activeDataFiles.Contains(blobPath))
            {
               continue;
            }

            try
            {
               if (File.GetLastWriteTimeUtc(blobPath) >= orphanCutoff)
               {
                  continue;
               }
            }
            catch
            {
               // ignored
               continue;
            }

            var fileName = Path.GetFileName(blobPath);
            var underscore = fileName.IndexOf('_');
            var shardDir = Path.GetDirectoryName(blobPath);

            if (underscore > 0 && shardDir is not null)
            {
               var correspondingMeta = Path.Combine(shardDir, $"{fileName[..underscore]}.meta");

               if (TryReadMetadataRaw(correspondingMeta, out _, out var liveDataFile)
                  && string.Equals(liveDataFile, fileName, StringComparison.OrdinalIgnoreCase))
               {
                  continue;
               }
            }

            TryDeleteFile(blobPath);
         }
      }

      if (Directory.Exists(_multipartDirectory))
      {
         foreach (var sessionDir in Directory.EnumerateDirectories(_multipartDirectory))
         {
            ct.ThrowIfCancellationRequested();
            var sessionMetaPath = Path.Combine(sessionDir, "session.meta");

            if (TryReadMetadataRaw(sessionMetaPath, out var sessMeta, out _)
               && sessMeta.CreatedAtUtc.AddHours(24) <= now)
            {
               var dirUploadId = Path.GetFileName(sessionDir);

               if (IsSafeHexId(dirUploadId))
               {
                  using var sweepMpLock = await _multipartLocks.AcquireAsync($"mp:{dirUploadId}", ct).ConfigureAwait(false);

                  if (TryReadMetadataRaw(sessionMetaPath, out var recheckMeta, out _)
                     && recheckMeta.CreatedAtUtc.AddHours(24) <= now)
                  {
                     TryDeleteDirectory(sessionDir);
                  }
               }
            }
         }
      }

      CleanupTempFilesBestEffort(maxAgeCutoffUtc: sweepStartWallUtc - TimeSpan.FromMinutes(10));
      return removed;
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      _locks.Dispose();
      _multipartLocks.Dispose();
   }

   private string GetShardDirectory(string keyHashHex)
      => Path.Combine(_objectsDirectory, keyHashHex[..2], keyHashHex[2..4]);

   private string GetSafeMultipartDirectory(string uploadId)
      => Path.Combine(_multipartDirectory, uploadId);

   private bool TryReadActiveMetadata(string metaPath, [NotNullWhen(true)] out BlobMetadata? metadata, out string dataFileName)
   {
      if (!TryReadMetadataRaw(metaPath, out metadata, out dataFileName))
      {
         return false;
      }

      if (metadata.ExpiresAtUtc is not null && metadata.ExpiresAtUtc.Value <= _timeProvider.GetUtcNow())
      {
         return false;
      }

      return true;
   }

   private bool TryReadMetadataRaw(string metaPath, [NotNullWhen(true)] out BlobMetadata? metadata, out string dataFileName)
   {
      metadata = null;
      dataFileName = string.Empty;

      if (!File.Exists(metaPath) || IsReparsePoint(metaPath))
      {
         return false;
      }

      try
      {
         using var fs = new FileStream(
            metaPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.SequentialScan);

         var rawLen = fs.Length;

         if (rawLen <= 0 || rawLen > 1024 * 1024)
         {
            return false;
         }

         var len = (int)rawLen;

         var bytes = new byte[len];
         var total = 0;

         while (total < len)
         {
            var read = fs.Read(bytes, total, len - total);

            if (read == 0)
            {
               break;
            }

            total += read;
         }

         return LocalDiskMetadataSerializer.TryDeserialize(bytes.AsSpan(0, total), Name, out metadata, out dataFileName);
      }
      catch
      {
         // ignored
         return false;
      }
   }

   private async ValueTask WriteMetadataAtomicAsync(
      string tempMetaPath,
      string finalMetaPath,
      BlobMetadata metadata,
      string dataFileName,
      CancellationToken ct)
   {
      var bytes = LocalDiskMetadataSerializer.Serialize(metadata, dataFileName);

      await using (var fs = new FileStream(tempMetaPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 0, FileOptions.Asynchronous))
      {
         await fs.WriteAsync(bytes, ct).ConfigureAwait(false);

         if (_options.FlushToDisk)
         {
            await fs.FlushAsync(ct).ConfigureAwait(false);
            fs.Flush(flushToDisk: true);
         }
      }

      MoveFileWithRetry(tempMetaPath, finalMetaPath);
   }

   private static void MoveFileWithRetry(string sourcePath, string destinationPath)
   {
      for (var attempt = 0; attempt < 8; attempt++)
      {
         try
         {
            File.Move(sourcePath, destinationPath, overwrite: true);
            return;
         }
         catch (Exception ex) when (attempt < 7 && ex is IOException or UnauthorizedAccessException)
         {
            Thread.Yield();
         }
      }

      File.Move(sourcePath, destinationPath, overwrite: true);
   }

   private void CleanupTempFilesBestEffort(DateTime? maxAgeCutoffUtc = null)
   {
      if (!Directory.Exists(_tempDirectory))
      {
         return;
      }

      foreach (var file in Directory.EnumerateFiles(_tempDirectory, "*.tmp"))
      {
         if (maxAgeCutoffUtc is not null)
         {
            try
            {
               if (File.GetLastWriteTimeUtc(file) >= maxAgeCutoffUtc.Value)
               {
                  continue;
               }
            }
            catch
            {
               // ignored
               continue;
            }
         }

         TryDeleteFile(file);
      }
   }

   private static bool IsSafeDataFileName(string fileName)
   {
      if (string.IsNullOrEmpty(fileName) || Path.IsPathRooted(fileName))
      {
         return false;
      }

      if (fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains(':') || fileName.Contains("..", StringComparison.Ordinal))
      {
         return false;
      }

      return true;
   }

   private static bool IsReparsePoint(string path)
   {
      try
      {
         return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
      }
      catch
      {
         // ignored
         return false;
      }
   }

   private static bool IsSafeHexId(string id)
   {
      if (string.IsNullOrEmpty(id) || id.Length > 64)
      {
         return false;
      }

      for (var i = 0; i < id.Length; i++)
      {
         var ch = id[i];

         if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
         {
            return false;
         }
      }

      return true;
   }

   private static void TryDeleteFile(string path)
   {
      try
      {
         if (File.Exists(path))
         {
            File.Delete(path);
         }
      }
      catch
      {
         // ignored
      }
   }

   private static void TryDeleteDirectory(string path)
   {
      try
      {
         if (Directory.Exists(path))
         {
            Directory.Delete(path, recursive: true);
         }
      }
      catch
      {
         // ignored
      }
   }
}
