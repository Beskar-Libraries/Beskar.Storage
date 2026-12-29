using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Data;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;
using Microsoft.Data.Sqlite;

namespace Beskar.Storage.Sqlite;

/// <summary>
/// Single-binary chunked SQLite <see cref="IBlobStore"/> and <see cref="IMultipartBlobStore"/>
/// featuring WAL concurrency, chunk-targeted byte-range streaming reads, atomic ETag preconditions,
/// case-sensitive prefix/delimiter pagination, TTL sweeps, and optional HMAC presigned URLs.
/// </summary>
public sealed class SqliteBlobStore : IMultipartBlobStore, ISweepableBlobStore, IDisposable
{
   private const int SpoolMemoryThresholdBytes = 4 * 1024 * 1024;

   private readonly SqliteBlobStoreOptions _options;
   private readonly IMimeInspector _mimeInspector;
   private readonly TimeProvider _timeProvider;
   private readonly int _chunkSize;
   private readonly SemaphoreSlim _writeGate = new(1, 1);
   private readonly ConcurrentDictionary<string, byte> _completingUploads = new(StringComparer.Ordinal);
   private readonly SqliteConnection? _inMemoryKeepAlive;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="SqliteBlobStore"/> and ensures its schema exists when configured.</summary>
   public SqliteBlobStore(SqliteBlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.ConnectionString);

      _options = options;
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;
      _mimeInspector = options.MimeInspector ?? new MagicMimeInspector();
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      _chunkSize = Math.Clamp(options.ChunkSizeBytes, 4096, 4 * 1024 * 1024);

      var csb = new SqliteConnectionStringBuilder(options.ConnectionString);

      if (string.Equals(csb.DataSource, ":memory:", StringComparison.OrdinalIgnoreCase)
         || csb.Mode == SqliteOpenMode.Memory)
      {
         _inMemoryKeepAlive = new SqliteConnection(options.ConnectionString);
         _inMemoryKeepAlive.Open();
      }

      try
      {
         if (options.AutoCreateSchema)
         {
            InitializeSchema();
         }
      }
      catch
      {
         _inMemoryKeepAlive?.Dispose();
         throw;
      }
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "sqlite";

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

      if (!StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition)
         || !StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType))
      {
         return new(StorageError.InvalidArgument("HTTP headers must not contain CR, LF, or invalid control characters.", Name, key.Value));
      }

      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);

      if (maxBytes <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (!SqliteMetadataCodec.TryEncode(opts.CustomMetadata, out var metaBytes, out var metaError))
      {
         return new(StorageError.InvalidArgument(metaError ?? "Invalid custom metadata.", Name, key.Value));
      }

      if (!SqliteMetadataCodec.TryEncode(opts.Tags, out var tagBytes, out var tagError))
      {
         return new(StorageError.InvalidArgument(tagError ?? "Invalid tags.", Name, key.Value));
      }

      using var peekable = await PeekableStream.CreateAsync(content, MagicMimeInspector.RecommendedHeaderBytes, leaveOpen: true, ct).ConfigureAwait(false);

      string contentType;

      if (opts.VerifyMagicBytes)
      {
         var mimeRes = MagicMimeInspector.VerifyForOptions(_mimeInspector, peekable.PeekedSpan, key, opts);

         if (mimeRes.Failed)
         {
            return new(mimeRes.Error with { StoreName = Name });
         }

         contentType = mimeRes.Success.MimeType;
      }
      else
      {
         contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      }

      if (opts.AllowedMimeTypes is not null && !MimePolicy.IsAllowedByList(contentType, opts.AllowedMimeTypes))
      {
         return new(StorageError.DisallowedContentType($"Content type '{contentType}' is not permitted by AllowedMimeTypes.", Name, key.Value));
      }

      List<byte[]>? stagedChunks = [];
      FileStream? spillFile = null;
      long totalBytes = 0;
      string shaHex;

      try
      {
         using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
         using var chunkOwner = new MemoryOwner<byte>(_chunkSize, clearArray: false);

         while (true)
         {
            var filled = await ReadFullChunkAsync(peekable, chunkOwner.Memory, ct).ConfigureAwait(false);

            if (filled == 0)
            {
               break;
            }

            totalBytes += filled;

            if (totalBytes > maxBytes)
            {
               return new(StorageError.PayloadTooLarge(
                  $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                  Name,
                  key.Value));
            }

            hasher.AppendData(chunkOwner.Span[..filled]);

            if (spillFile is null && stagedChunks is not null && totalBytes > SpoolMemoryThresholdBytes)
            {
               var spillPath = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-stage-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}.tmp");
               spillFile = new FileStream(spillPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);

               for (var i = 0; i < stagedChunks.Count; i++)
               {
                  await spillFile.WriteAsync(stagedChunks[i], ct).ConfigureAwait(false);
               }

               stagedChunks = null;
            }

            if (spillFile is not null)
            {
               await spillFile.WriteAsync(chunkOwner.Memory[..filled], ct).ConfigureAwait(false);
            }
            else if (stagedChunks is not null)
            {
               stagedChunks.Add(chunkOwner.Span[..filled].ToArray());
            }
         }

         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         hasher.GetHashAndReset(digest);

         if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex) && !Sha256HexMatches(opts.ExpectedSha256Hex, digest))
         {
            return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
         }

         shaHex = Convert.ToHexStringLower(digest);
         var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

         if (spillFile is not null)
         {
            spillFile.Position = 0;
         }

         await _writeGate.WaitAsync(ct).ConfigureAwait(false);

         try
         {
            await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

            var now = _timeProvider.GetUtcNow();
            var nowTicks = now.UtcTicks;
            var existing = await ReadEntryMetadataAsync(conn, tx, key.Value, nowTicks, ct).ConfigureAwait(false);

            if (opts.WriteMode == BlobWriteMode.CreateOnly && existing is not null)
            {
               await tx.RollbackAsync(ct).ConfigureAwait(false);
               return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
            }

            if (opts.WriteMode == BlobWriteMode.IfMatch)
            {
               if (existing is null || !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, existing.ETag, strongComparison: true))
               {
                  await tx.RollbackAsync(ct).ConfigureAwait(false);
                  return new(StorageError.PreconditionFailed("If-Match ETag precondition failed.", Name, key.Value));
               }
            }

            var versionId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

            await using (var delChunks = conn.CreateCommand())
            {
               delChunks.Transaction = tx;
               delChunks.CommandText = "DELETE FROM beskar_blob_chunks WHERE blob_key = $key;";
               delChunks.Parameters.AddWithValue("$key", key.Value);
               await delChunks.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using (var insertChunk = conn.CreateCommand())
            {
               insertChunk.Transaction = tx;
               insertChunk.CommandText = "INSERT INTO beskar_blob_chunks (blob_key, chunk_index, data) VALUES ($key, $idx, $data);";
               var pKey = insertChunk.Parameters.Add("$key", SqliteType.Text);
               var pIdx = insertChunk.Parameters.Add("$idx", SqliteType.Integer);
               var pData = insertChunk.Parameters.Add("$data", SqliteType.Blob);
               pKey.Value = key.Value;

               if (stagedChunks is not null)
               {
                  for (var i = 0; i < stagedChunks.Count; i++)
                  {
                     pIdx.Value = i;
                     pData.Value = stagedChunks[i];
                     await insertChunk.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                  }
               }
               else if (spillFile is not null)
               {
                  var chunkIndex = 0;

                  while (true)
                  {
                     var filled = await ReadFullChunkAsync(spillFile, chunkOwner.Memory, ct).ConfigureAwait(false);

                     if (filled == 0)
                     {
                        break;
                     }

                     pIdx.Value = chunkIndex++;
                     pData.Value = chunkOwner.Span[..filled].ToArray();
                     await insertChunk.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                  }
               }
            }

            var createdTicks = existing?.CreatedAtUtc.UtcTicks ?? nowTicks;

            await using (var upsert = conn.CreateCommand())
            {
               upsert.Transaction = tx;
               upsert.CommandText = """
                  INSERT INTO beskar_blob_entries
                     (blob_key, content_length, chunk_size, content_type, etag, sha256_hex,
                      created_utc_ticks, modified_utc_ticks, expires_utc_ticks,
                      cache_control, content_disposition, content_encoding, tier,
                      version_id, custom_metadata, tags)
                  VALUES
                     ($key, $len, $chunkSize, $ct, $etag, $sha,
                      $created, $modified, $expires,
                      $cc, $cd, $ce, $tier,
                      $ver, $meta, $tags)
                  ON CONFLICT(blob_key) DO UPDATE SET
                     content_length = excluded.content_length,
                     chunk_size = excluded.chunk_size,
                     content_type = excluded.content_type,
                     etag = excluded.etag,
                     sha256_hex = excluded.sha256_hex,
                     created_utc_ticks = excluded.created_utc_ticks,
                     modified_utc_ticks = excluded.modified_utc_ticks,
                     expires_utc_ticks = excluded.expires_utc_ticks,
                     cache_control = excluded.cache_control,
                     content_disposition = excluded.content_disposition,
                     content_encoding = excluded.content_encoding,
                     tier = excluded.tier,
                     version_id = excluded.version_id,
                     custom_metadata = excluded.custom_metadata,
                     tags = excluded.tags;
                  """;

               upsert.Parameters.AddWithValue("$key", key.Value);
               upsert.Parameters.AddWithValue("$len", totalBytes);
               upsert.Parameters.AddWithValue("$chunkSize", _chunkSize);
               upsert.Parameters.AddWithValue("$ct", contentType);
               upsert.Parameters.AddWithValue("$etag", etag);
               upsert.Parameters.AddWithValue("$sha", shaHex);
               upsert.Parameters.AddWithValue("$created", createdTicks);
               upsert.Parameters.AddWithValue("$modified", nowTicks);
               upsert.Parameters.AddWithValue("$expires", opts.ExpiresAtUtc is null ? DBNull.Value : opts.ExpiresAtUtc.Value.UtcTicks);
               upsert.Parameters.AddWithValue("$cc", (object?)opts.CacheControl ?? DBNull.Value);
               upsert.Parameters.AddWithValue("$cd", (object?)opts.ContentDisposition ?? DBNull.Value);
               upsert.Parameters.AddWithValue("$ce", (int)opts.ContentEncoding);
               upsert.Parameters.AddWithValue("$tier", (int)opts.Tier);
               upsert.Parameters.AddWithValue("$ver", versionId);
               upsert.Parameters.AddWithValue("$meta", metaBytes);
               upsert.Parameters.AddWithValue("$tags", tagBytes);

               await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);

            return new(new BlobMetadata
            {
               Key = key,
               StoreName = Name,
               ContentLength = totalBytes,
               ContentType = contentType,
               ETag = etag,
               Sha256Hex = shaHex,
               CreatedAtUtc = new DateTimeOffset(createdTicks, TimeSpan.Zero),
               LastModifiedUtc = now,
               ExpiresAtUtc = opts.ExpiresAtUtc,
               CacheControl = opts.CacheControl,
               ContentDisposition = opts.ContentDisposition,
               ContentEncoding = opts.ContentEncoding,
               Tier = opts.Tier,
               VersionId = versionId,
               CustomMetadata = opts.CustomMetadata is { Count: > 0 }
                  ? new Dictionary<string, string>(opts.CustomMetadata, StringComparer.Ordinal)
                  : ReadOnlyDictionary<string, string>.Empty,
               Tags = opts.Tags is { Count: > 0 }
                  ? new Dictionary<string, string>(opts.Tags, StringComparer.Ordinal)
                  : ReadOnlyDictionary<string, string>.Empty
            });
         }
         catch (Exception ex) when (ex is not OperationCanceledException)
         {
            return new(StorageError.BackendUnavailable("SQLite blob write failed.", Name, key.Value, ex));
         }
         finally
         {
            _writeGate.Release();
         }
      }
      finally
      {
         if (spillFile is not null)
         {
            await spillFile.DisposeAsync().ConfigureAwait(false);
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
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      var opts = options ?? BlobReadOptions.Default;
      SqliteConnection? conn = null;
      SqliteTransaction? tx = null;
      SqliteCommand? cmd = null;
      SqliteDataReader? reader = null;

      try
      {
         conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         tx = conn.BeginTransaction(IsolationLevel.ReadCommitted, deferred: true);

         var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
         var entry = await ReadEntryWithChunkSizeAsync(conn, tx, key.Value, nowTicks, ct).ConfigureAwait(false);

         if (entry is null)
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value));
         }

         var (meta, storedChunkSize) = entry.Value;

         var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
         var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

         if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, meta.ETag, strongComparison: true))
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Match ETag did not match.", Name, key.Value));
         }

         var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
            meta.LastModifiedUtc,
            opts.IfUnmodifiedSince,
            opts.IfModifiedSince,
            hasIfMatch,
            hasIfNoneMatch);

         if (datePrecondFailed)
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, key.Value));
         }

         if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, meta.ETag))
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(BlobReadResult.CreateNotModified(meta));
         }

         if (dateNotModified)
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(BlobReadResult.CreateNotModified(meta));
         }

         var rangeResult = StorageHeaderSanitizer.ResolveByteRange(
            meta.ContentLength,
            opts.RangeStart,
            opts.RangeLength,
            Name,
            key.Value,
            opts.SuffixLength);

         if (rangeResult.Failed)
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(rangeResult.Error);
         }

         var (start, end, length) = rangeResult.Success;
         var isPartial = opts.RangeStart is not null || opts.RangeLength is not null || opts.SuffixLength is not null;

         if (length == 0)
         {
            await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);
            return new(new BlobReadResult(meta, Stream.Null, isPartial, start, end, meta.ContentLength));
         }

         var firstChunk = (int)(start / storedChunkSize);
         var lastChunk = (int)(end / storedChunkSize);
         var skipInitial = (int)(start % storedChunkSize);

         cmd = conn.CreateCommand();
         cmd.Transaction = tx;
         cmd.CommandText = """
            SELECT data
            FROM beskar_blob_chunks
            WHERE blob_key = $key AND chunk_index BETWEEN $first AND $last
            ORDER BY chunk_index ASC;
            """;

         cmd.Parameters.AddWithValue("$key", key.Value);
         cmd.Parameters.AddWithValue("$first", firstChunk);
         cmd.Parameters.AddWithValue("$last", lastChunk);

         reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
         var stream = new SqliteChunkedReadStream(conn, tx, cmd, reader, length, skipInitial);
         return new(new BlobReadResult(meta, stream, isPartial, start, end, meta.ContentLength));
      }
      catch (Exception ex)
      {
         await DisposeReadResourcesAsync(reader, cmd, tx, conn).ConfigureAwait(false);

         if (ex is OperationCanceledException)
         {
            throw;
         }

         return new(StorageError.BackendUnavailable("SQLite blob read failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobMetadata, StorageError>> GetMetadataAsync(BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         var meta = await ReadEntryMetadataAsync(conn, null, key.Value, _timeProvider.GetUtcNow().UtcTicks, ct).ConfigureAwait(false);

         return meta is null
            ? new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value))
            : new(meta);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite metadata lookup failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      var meta = await GetMetadataAsync(key, ct).ConfigureAwait(false);
      return meta.HasValue ? new(true) : meta.Error.Code == StorageErrorCode.NotFound ? new(false) : new(meta.Error);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var existing = await ReadEntryMetadataAsync(conn, tx, key.Value, _timeProvider.GetUtcNow().UtcTicks, ct).ConfigureAwait(false);

         if (existing is null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(false);
         }

         if (!string.IsNullOrEmpty(ifMatchETag) && !StorageHeaderSanitizer.ETagMatches(ifMatchETag, existing.ETag, strongComparison: true))
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Match ETag did not match for delete.", Name, key.Value));
         }

         await using (var del = conn.CreateCommand())
         {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM beskar_blob_chunks WHERE blob_key = $key; DELETE FROM beskar_blob_entries WHERE blob_key = $key;";
            del.Parameters.AddWithValue("$key", key.Value);
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new(true);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite blob delete failed.", Name, key.Value, ex));
      }
      finally
      {
         _writeGate.Release();
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         var normalized = prefix ?? string.Empty;
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var hasUpper = TryGetExclusivePrefixUpperBound(normalized, out var upperBound);
         var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
         int liveDeleted;

         await using (var countLive = conn.CreateCommand())
         {
            countLive.Transaction = tx;
            ConfigurePrefixWhereCommand(countLive, "SELECT COUNT(*) FROM beskar_blob_entries", normalized, hasUpper, upperBound, liveOnlyNowTicks: nowTicks);
            liveDeleted = Convert.ToInt32(await countLive.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
         }

         await using (var delChunks = conn.CreateCommand())
         {
            delChunks.Transaction = tx;
            ConfigurePrefixWhereCommand(delChunks, "DELETE FROM beskar_blob_chunks", normalized, hasUpper, upperBound);
            await delChunks.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await using (var delEntries = conn.CreateCommand())
         {
            delEntries.Transaction = tx;
            ConfigurePrefixWhereCommand(delEntries, "DELETE FROM beskar_blob_entries", normalized, hasUpper, upperBound);
            await delEntries.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new(liveDeleted);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite prefix delete failed.", Name, prefix, ex));
      }
      finally
      {
         _writeGate.Release();
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<BlobListPage, StorageError>> ListAsync(BlobListOptions? options = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var opts = options ?? BlobListOptions.Default;
      var maxResults = Math.Clamp(opts.MaxResults, 1, 1000);
      var prefix = opts.Prefix ?? string.Empty;
      var delimiter = opts.Delimiter;
      var cursor = opts.ContinuationToken;
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var hasDelimiter = !string.IsNullOrEmpty(delimiter);
      var hasUpper = TryGetExclusivePrefixUpperBound(prefix, out var upperBound);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = conn.CreateCommand();

         var whereClause = BuildListWhereClause(prefix, hasUpper, cursor, hasDelimiter);

         cmd.CommandText = $$"""
            SELECT blob_key, content_length, content_type, etag, sha256_hex,
                   created_utc_ticks, modified_utc_ticks, expires_utc_ticks,
                   cache_control, content_disposition, content_encoding, tier,
                   version_id, custom_metadata, tags
            FROM beskar_blob_entries
            WHERE {{whereClause}}
            ORDER BY blob_key ASC;
            """;

         cmd.Parameters.AddWithValue("$now", nowTicks);

         if (prefix.Length > 0)
         {
            cmd.Parameters.AddWithValue("$prefix", prefix);

            if (hasUpper)
            {
               cmd.Parameters.AddWithValue("$upper", upperBound);
            }
            else
            {
               cmd.Parameters.AddWithValue("$prefixLen", CountUnicodeScalars(prefix));
            }
         }

         if (!hasDelimiter && cursor is not null)
         {
            cmd.Parameters.AddWithValue("$cursor", cursor);
         }

         var items = new List<BlobMetadata>();
         var prefixes = new List<string>();
         var seenPrefixes = hasDelimiter ? new HashSet<string>(StringComparer.Ordinal) : null;
         string? nextToken = null;
         var hasMore = false;

         await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

         while (await reader.ReadAsync(ct).ConfigureAwait(false))
         {
            var meta = ReadMetadataFromReader(reader);
            var keyText = meta.Key.Value;

            if (hasDelimiter && delimiter is not null)
            {
               var remainder = keyText.AsSpan(prefix.Length);
               var delimIdx = remainder.IndexOf(delimiter.AsSpan(), StringComparison.Ordinal);

               if (delimIdx >= 0)
               {
                  var folderPrefix = string.Concat(prefix, remainder[..(delimIdx + delimiter.Length)]);

                  if (cursor is not null && CompareUtf8Ordinal(folderPrefix, cursor) <= 0)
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

            if (cursor is not null && CompareUtf8Ordinal(keyText, cursor) <= 0)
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

         return new(new BlobListPage(items, prefixes, hasMore ? nextToken : null, hasMore));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite list failed.", Name, prefix, ex));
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

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var now = _timeProvider.GetUtcNow();
         var nowTicks = now.UtcTicks;
         var src = await ReadEntryWithChunkSizeAsync(conn, tx, sourceKey.Value, nowTicks, ct).ConfigureAwait(false);

         if (src is null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.NotFound($"Source blob '{sourceKey.Value}' was not found.", Name, sourceKey.Value));
         }

         var existingDst = await ReadEntryMetadataAsync(conn, tx, destinationKey.Value, nowTicks, ct).ConfigureAwait(false);

         if (!overwrite && existingDst is not null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.AlreadyExists($"Destination blob '{destinationKey.Value}' already exists.", Name, destinationKey.Value));
         }

         var newVer = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

         if (sourceKey == destinationKey)
         {
            await using var touchCmd = conn.CreateCommand();
            touchCmd.Transaction = tx;
            touchCmd.CommandText = "UPDATE beskar_blob_entries SET modified_utc_ticks = $now, version_id = $ver WHERE blob_key = $src;";
            touchCmd.Parameters.AddWithValue("$src", sourceKey.Value);
            touchCmd.Parameters.AddWithValue("$now", nowTicks);
            touchCmd.Parameters.AddWithValue("$ver", newVer);
            await touchCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);

            return new(src.Value.Meta with
            {
               LastModifiedUtc = now,
               VersionId = newVer
            });
         }

         await using (var copyCmd = conn.CreateCommand())
         {
            copyCmd.Transaction = tx;
            copyCmd.CommandText = """
               DELETE FROM beskar_blob_chunks WHERE blob_key = $dst;
               INSERT INTO beskar_blob_chunks (blob_key, chunk_index, data)
               SELECT $dst, chunk_index, data FROM beskar_blob_chunks WHERE blob_key = $src;
               DELETE FROM beskar_blob_entries WHERE blob_key = $dst;
               INSERT INTO beskar_blob_entries
                  (blob_key, content_length, chunk_size, content_type, etag, sha256_hex,
                   created_utc_ticks, modified_utc_ticks, expires_utc_ticks,
                   cache_control, content_disposition, content_encoding, tier,
                   version_id, custom_metadata, tags)
               SELECT $dst, content_length, chunk_size, content_type, etag, sha256_hex,
                      $now, $now, expires_utc_ticks,
                      cache_control, content_disposition, content_encoding, tier,
                      $ver, custom_metadata, tags
               FROM beskar_blob_entries WHERE blob_key = $src;
               """;

            copyCmd.Parameters.AddWithValue("$src", sourceKey.Value);
            copyCmd.Parameters.AddWithValue("$dst", destinationKey.Value);
            copyCmd.Parameters.AddWithValue("$now", nowTicks);
            copyCmd.Parameters.AddWithValue("$ver", newVer);
            await copyCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);

         return new(src.Value.Meta with
         {
            Key = destinationKey,
            CreatedAtUtc = now,
            LastModifiedUtc = now,
            VersionId = newVer
         });
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite copy failed.", Name, destinationKey.Value, ex));
      }
      finally
      {
         _writeGate.Release();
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

      if (_options.PresignSigner is null)
      {
         return ValueTask.FromResult(new Result<PresignedUrlResult, StorageError>(
            StorageError.Unsupported("No presign signer is configured for this SQLite store.", Name, request.Key.Value)));
      }

      return ValueTask.FromResult(_options.PresignSigner.Sign(Name, request));
   }

   /// <inheritdoc />
   public async ValueTask<BlobStoreHealth> CheckHealthAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var start = _timeProvider.GetTimestamp();

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = conn.CreateCommand();
         cmd.CommandText = "SELECT COUNT(*), COALESCE(SUM(content_length), 0) FROM beskar_blob_entries WHERE expires_utc_ticks IS NULL OR expires_utc_ticks > $now;";
         cmd.Parameters.AddWithValue("$now", _timeProvider.GetUtcNow().UtcTicks);

         await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
         long count = 0;
         long bytes = 0;

         if (await reader.ReadAsync(ct).ConfigureAwait(false))
         {
            count = reader.GetInt64(0);
            bytes = reader.GetInt64(1);
         }

         return new BlobStoreHealth(Name, ProviderKind, IsHealthy: true, Capabilities, _timeProvider.GetElapsedTime(start), BlobCountEstimate: count, UsedBytesEstimate: bytes);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new BlobStoreHealth(Name, ProviderKind, IsHealthy: false, Capabilities, _timeProvider.GetElapsedTime(start), "SQLite health check failed.");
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

      if (!StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.CacheControl)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition)
         || !StorageHeaderSanitizer.IsSafeOptionalContentType(opts.ContentType))
      {
         return new(StorageError.InvalidArgument("HTTP headers must not contain CR, LF, or invalid control characters.", Name, key.Value));
      }

      if (opts.MaxBytes is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxBytes must be greater than zero.", Name, key.Value));
      }

      if (!SqliteMetadataCodec.TryEncode(opts.CustomMetadata, out var metaBytes, out var metaError))
      {
         return new(StorageError.InvalidArgument(metaError ?? "Invalid custom metadata.", Name, key.Value));
      }

      if (!SqliteMetadataCodec.TryEncode(opts.Tags, out var tagBytes, out var tagError))
      {
         return new(StorageError.InvalidArgument(tagError ?? "Invalid tags.", Name, key.Value));
      }

      if (!SqliteMetadataCodec.TryEncodeStringList(opts.AllowedMimeTypes, out var allowedMimeBytes, out var mimeListError))
      {
         return new(StorageError.InvalidArgument(mimeListError ?? "Invalid AllowedMimeTypes.", Name, key.Value));
      }

      var uploadId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
      var now = _timeProvider.GetUtcNow();
      var expires = now.AddHours(24);
      var storedContentType = opts.ContentType ?? string.Empty;
      var sessionContentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = conn.CreateCommand();
         cmd.CommandText = """
            INSERT INTO beskar_blob_multipart_sessions
               (upload_id, blob_key, content_type, cache_control, content_disposition,
                content_encoding, tier, blob_expires_utc_ticks, custom_metadata, tags,
                verify_magic, initiated_utc_ticks, expires_utc_ticks,
                write_mode, if_match_etag, expected_sha256_hex, max_bytes, allowed_mime_types)
            VALUES ($id, $key, $ct, $cc, $cd, $ce, $tier, $blobExp, $meta, $tags, $verify, $init, $exp, $wm, $im, $sha, $maxBytes, $allowedMimes);
            """;

         cmd.Parameters.AddWithValue("$id", uploadId);
         cmd.Parameters.AddWithValue("$key", key.Value);
         cmd.Parameters.AddWithValue("$ct", storedContentType);
         cmd.Parameters.AddWithValue("$cc", (object?)opts.CacheControl ?? DBNull.Value);
         cmd.Parameters.AddWithValue("$cd", (object?)opts.ContentDisposition ?? DBNull.Value);
         cmd.Parameters.AddWithValue("$ce", (int)opts.ContentEncoding);
         cmd.Parameters.AddWithValue("$tier", (int)opts.Tier);
         cmd.Parameters.AddWithValue("$blobExp", opts.ExpiresAtUtc is null ? DBNull.Value : opts.ExpiresAtUtc.Value.UtcTicks);
         cmd.Parameters.AddWithValue("$meta", metaBytes);
         cmd.Parameters.AddWithValue("$tags", tagBytes);
         cmd.Parameters.AddWithValue("$verify", opts.VerifyMagicBytes ? 1 : 0);
         cmd.Parameters.AddWithValue("$init", now.UtcTicks);
         cmd.Parameters.AddWithValue("$exp", expires.UtcTicks);
         cmd.Parameters.AddWithValue("$wm", (int)opts.WriteMode);
         cmd.Parameters.AddWithValue("$im", (object?)opts.IfMatchETag ?? DBNull.Value);
         cmd.Parameters.AddWithValue("$sha", (object?)opts.ExpectedSha256Hex ?? DBNull.Value);
         cmd.Parameters.AddWithValue("$maxBytes", opts.MaxBytes is null ? DBNull.Value : opts.MaxBytes.Value);
         cmd.Parameters.AddWithValue("$allowedMimes", allowedMimeBytes);
         await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

         return new(new MultipartUploadSession(uploadId, Name, key, sessionContentType, now, expires));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite multipart initiation failed.", Name, key.Value, ex));
      }
      finally
      {
         _writeGate.Release();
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

      if (string.IsNullOrWhiteSpace(uploadId))
      {
         return new(StorageError.InvalidArgument("Upload ID must not be empty.", Name, key.Value));
      }

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      if (partNumber is < 1 or > 10_000)
      {
         return new(StorageError.InvalidArgument("Part number must be between 1 and 10000.", Name, key.Value));
      }

      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
      var effectiveMaxBytes = _options.MaxBlobBytes;

      try
      {
         await using (var preConn = await OpenConnectionAsync(ct).ConfigureAwait(false))
         {
            await using var preCheck = preConn.CreateCommand();
            preCheck.CommandText = "SELECT expires_utc_ticks, max_bytes FROM beskar_blob_multipart_sessions WHERE upload_id = $id AND blob_key = $key;";
            preCheck.Parameters.AddWithValue("$id", uploadId);
            preCheck.Parameters.AddWithValue("$key", key.Value);
            await using var preReader = await preCheck.ExecuteReaderAsync(ct).ConfigureAwait(false);

            if (!await preReader.ReadAsync(ct).ConfigureAwait(false))
            {
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
            }

            if (preReader.GetInt64(0) <= nowTicks)
            {
               await preReader.DisposeAsync().ConfigureAwait(false);
               await preConn.DisposeAsync().ConfigureAwait(false);
               await AbortMultipartUploadAsync(uploadId, key, ct).ConfigureAwait(false);
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
            }

            if (!preReader.IsDBNull(1))
            {
               effectiveMaxBytes = Math.Min(preReader.GetInt64(1), _options.MaxBlobBytes);
            }
         }
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite multipart session lookup failed.", Name, key.Value, ex));
      }

      using var ms = new MemoryStream();
      using var chunkOwner = new MemoryOwner<byte>(65536, clearArray: false);
      long totalRead = 0;

      while (true)
      {
         var remaining = effectiveMaxBytes - totalRead;
         var toRead = remaining >= chunkOwner.Length ? chunkOwner.Length : (int)remaining + 1;
         var read = await content.ReadAsync(chunkOwner.Memory[..toRead], ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         totalRead += read;

         if (totalRead > effectiveMaxBytes)
         {
            return new(StorageError.PayloadTooLarge(
               $"Multipart part exceeds maximum blob size of {effectiveMaxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
               Name,
               key.Value));
         }

         ms.Write(chunkOwner.Span[..read]);
      }

      var bytes = ms.ToArray();

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(bytes, digest);
      var shaHex = Convert.ToHexStringLower(digest);
      var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         await using (var check = conn.CreateCommand())
         {
            check.Transaction = tx;
            check.CommandText = "SELECT COUNT(*) FROM beskar_blob_multipart_sessions WHERE upload_id = $id AND blob_key = $key AND expires_utc_ticks > $now;";
            check.Parameters.AddWithValue("$id", uploadId);
            check.Parameters.AddWithValue("$key", key.Value);
            check.Parameters.AddWithValue("$now", _timeProvider.GetUtcNow().UtcTicks);

            if (Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 0)
            {
               await tx.RollbackAsync(ct).ConfigureAwait(false);
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found or has expired.", Name, key.Value));
            }
         }

         await using (var upsert = conn.CreateCommand())
         {
            upsert.Transaction = tx;
            upsert.CommandText = """
               INSERT INTO beskar_blob_multipart_parts (upload_id, part_number, etag, sha256_hex, data)
               VALUES ($id, $num, $etag, $sha, $data)
               ON CONFLICT(upload_id, part_number) DO UPDATE SET etag = excluded.etag, sha256_hex = excluded.sha256_hex, data = excluded.data;
               """;

            upsert.Parameters.AddWithValue("$id", uploadId);
            upsert.Parameters.AddWithValue("$num", partNumber);
            upsert.Parameters.AddWithValue("$etag", etag);
            upsert.Parameters.AddWithValue("$sha", shaHex);
            upsert.Parameters.AddWithValue("$data", bytes);
            await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new(new MultipartPartInfo(partNumber, etag, bytes.Length, shaHex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite multipart part write failed.", Name, key.Value, ex));
      }
      finally
      {
         _writeGate.Release();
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

      if (string.IsNullOrWhiteSpace(uploadId))
      {
         return new(StorageError.InvalidArgument("Upload ID must not be empty.", Name, key.Value));
      }

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      if (parts is null || parts.Count == 0)
      {
         return new(StorageError.InvalidArgument("At least one part is required.", Name, key.Value));
      }

      for (var i = 0; i < parts.Count; i++)
      {
         if (parts[i] is null || parts[i].PartNumber is < 1 or > 10_000)
         {
            return new(StorageError.InvalidArgument("All multipart part descriptors must be non-null with part numbers between 1 and 10000.", Name, key.Value));
         }
      }

      if (!_completingUploads.TryAdd(uploadId, 0))
      {
         return new(StorageError.Conflict($"Multipart upload '{uploadId}' is already completing.", Name, key.Value));
      }

      string? contentType;
      string? cacheControl;
      string? contentDisposition;
      ContentCompression contentEncoding;
      StorageTier tier;
      DateTimeOffset? blobExpires;
      IReadOnlyDictionary<string, string> customMetadata;
      IReadOnlyDictionary<string, string> tags;
      bool verifyMagic;
      BlobWriteMode writeMode;
      string? ifMatchETag;
      string? expectedSha256Hex;
      long? sessionMaxBytes;
      IReadOnlyList<string>? allowedMimeTypes;
      MemoryStream? memAssembled = new();
      FileStream? spillAssembled = null;
      var nowTicks = _timeProvider.GetUtcNow().UtcTicks;

      try
      {
         try
         {
            await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var sessCmd = conn.CreateCommand();
            sessCmd.CommandText = """
               SELECT content_type, cache_control, content_disposition,
                      content_encoding, tier, blob_expires_utc_ticks, custom_metadata, tags,
                      verify_magic, expires_utc_ticks,
                      write_mode, if_match_etag, expected_sha256_hex, max_bytes, allowed_mime_types
               FROM beskar_blob_multipart_sessions
               WHERE upload_id = $id AND blob_key = $key;
               """;
            sessCmd.Parameters.AddWithValue("$id", uploadId);
            sessCmd.Parameters.AddWithValue("$key", key.Value);

            await using (var sr = await sessCmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            {
               if (!await sr.ReadAsync(ct).ConfigureAwait(false))
               {
                  return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
               }

               if (sr.GetInt64(9) <= nowTicks)
               {
                  await sr.DisposeAsync().ConfigureAwait(false);
                  await conn.DisposeAsync().ConfigureAwait(false);
                  await DeleteMultipartSessionCoreAsync(uploadId, key, ct).ConfigureAwait(false);
                  return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
               }

               var rawContentType = sr.GetString(0);
               contentType = string.IsNullOrEmpty(rawContentType) ? null : rawContentType;
               cacheControl = sr.IsDBNull(1) ? null : sr.GetString(1);
               contentDisposition = sr.IsDBNull(2) ? null : sr.GetString(2);
               contentEncoding = (ContentCompression)sr.GetInt32(3);
               tier = (StorageTier)sr.GetInt32(4);
               blobExpires = sr.IsDBNull(5) ? null : new DateTimeOffset(sr.GetInt64(5), TimeSpan.Zero);
               customMetadata = SqliteMetadataCodec.Decode((byte[])sr.GetValue(6));
               tags = SqliteMetadataCodec.Decode((byte[])sr.GetValue(7));
               verifyMagic = sr.GetInt32(8) == 1;
               writeMode = (BlobWriteMode)sr.GetInt32(10);
               ifMatchETag = sr.IsDBNull(11) ? null : sr.GetString(11);
               expectedSha256Hex = sr.IsDBNull(12) ? null : sr.GetString(12);
               sessionMaxBytes = sr.IsDBNull(13) ? null : sr.GetInt64(13);

               if (!SqliteMetadataCodec.TryDecodeStringList((byte[])sr.GetValue(14), out allowedMimeTypes))
               {
                  return new(StorageError.BackendUnavailable("Stored multipart session MIME allowlist is corrupt.", Name, key.Value));
               }
            }

            var effectiveMaxBytes = Math.Min(sessionMaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);
            var ordered = new List<MultipartPartInfo>(parts);
            ordered.Sort(static (a, b) => a.PartNumber.CompareTo(b.PartNumber));

            var seenPartNumbers = new HashSet<int>();
            long totalAssembled = 0;

            for (var i = 0; i < ordered.Count; i++)
            {
               var part = ordered[i];

               if (!seenPartNumbers.Add(part.PartNumber))
               {
                  return new(StorageError.InvalidArgument($"Duplicate multipart part number {part.PartNumber.ToString(CultureInfo.InvariantCulture)}.", Name, key.Value));
               }

               await using var partCmd = conn.CreateCommand();
               partCmd.CommandText = "SELECT etag, data FROM beskar_blob_multipart_parts WHERE upload_id = $id AND part_number = $num;";
               partCmd.Parameters.AddWithValue("$id", uploadId);
               partCmd.Parameters.AddWithValue("$num", part.PartNumber);

               await using var pr = await partCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

               if (!await pr.ReadAsync(ct).ConfigureAwait(false))
               {
                  return new(StorageError.NotFound($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} is missing.", Name, key.Value));
               }

               var storedEtag = pr.GetString(0);

               if (!StorageHeaderSanitizer.ExactStrongETagEquals(part.ETag, storedEtag))
               {
                  return new(StorageError.ChecksumMismatch($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} ETag mismatch.", Name, key.Value));
               }

               var partData = (byte[])pr.GetValue(1);
               totalAssembled += partData.Length;

               if (totalAssembled > effectiveMaxBytes)
               {
                  return new(StorageError.PayloadTooLarge(
                     $"Assembled multipart payload exceeds maximum size of {effectiveMaxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                     Name,
                     key.Value));
               }

               if (spillAssembled is null && memAssembled is not null && totalAssembled > SpoolMemoryThresholdBytes)
               {
                  var spillPath = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-mp-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}.tmp");
                  spillAssembled = new FileStream(spillPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
                  memAssembled.Position = 0;
                  await memAssembled.CopyToAsync(spillAssembled, ct).ConfigureAwait(false);
                  memAssembled.Dispose();
                  memAssembled = null;
               }

               if (spillAssembled is not null)
               {
                  await spillAssembled.WriteAsync(partData, ct).ConfigureAwait(false);
               }
               else if (memAssembled is not null)
               {
                  memAssembled.Write(partData, 0, partData.Length);
               }
            }
         }
         catch (Exception ex) when (ex is not OperationCanceledException)
         {
            return new(StorageError.BackendUnavailable("SQLite multipart assembly failed.", Name, key.Value, ex));
         }

         Stream assembledStream = spillAssembled is not null
            ? spillAssembled
            : memAssembled is not null
               ? memAssembled
               : Stream.Null;
         assembledStream.Position = 0;

         var putRes = await PutAsync(key, assembledStream, new BlobPutOptions
         {
            ContentType = contentType,
            CacheControl = cacheControl,
            ContentDisposition = contentDisposition,
            ContentEncoding = contentEncoding,
            Tier = tier,
            ExpiresAtUtc = blobExpires,
            CustomMetadata = customMetadata,
            Tags = tags,
            VerifyMagicBytes = verifyMagic,
            WriteMode = writeMode,
            IfMatchETag = ifMatchETag,
            ExpectedSha256Hex = expectedSha256Hex,
            MaxBytes = sessionMaxBytes,
            AllowedMimeTypes = allowedMimeTypes
         }, ct).ConfigureAwait(false);

         if (putRes.HasValue)
         {
            await DeleteMultipartSessionCoreAsync(uploadId, key, CancellationToken.None).ConfigureAwait(false);
         }

         return putRes;
      }
      finally
      {
         _completingUploads.TryRemove(uploadId, out _);
         memAssembled?.Dispose();

         if (spillAssembled is not null)
         {
            await spillAssembled.DisposeAsync().ConfigureAwait(false);
         }
      }
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrWhiteSpace(uploadId))
      {
         return new(StorageError.InvalidArgument("Upload ID must not be empty.", Name, key.Value));
      }

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      if (_completingUploads.ContainsKey(uploadId))
      {
         return new(StorageError.Conflict($"Multipart upload '{uploadId}' is currently completing.", Name, key.Value));
      }

      return await DeleteMultipartSessionCoreAsync(uploadId, key, ct).ConfigureAwait(false);
   }

   private async ValueTask<VoidResult<StorageError>> DeleteMultipartSessionCoreAsync(string uploadId, BlobKey key, CancellationToken ct)
   {
      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
         int deletedSessions;

         await using (var delSession = conn.CreateCommand())
         {
            delSession.Transaction = tx;
            delSession.CommandText = "DELETE FROM beskar_blob_multipart_sessions WHERE upload_id = $id AND blob_key = $key;";
            delSession.Parameters.AddWithValue("$id", uploadId);
            delSession.Parameters.AddWithValue("$key", key.Value);
            deletedSessions = await delSession.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         if (deletedSessions == 0)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found for key '{key.Value}'.", Name, key.Value));
         }

         await using (var delParts = conn.CreateCommand())
         {
            delParts.Transaction = tx;
            delParts.CommandText = "DELETE FROM beskar_blob_multipart_parts WHERE upload_id = $id;";
            delParts.Parameters.AddWithValue("$id", uploadId);
            await delParts.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new();
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("SQLite multipart abort failed.", Name, key.Value, ex));
      }
      finally
      {
         _writeGate.Release();
      }
   }

   /// <summary>Deletes all expired blobs and expired multipart sessions from SQLite.</summary>
   public async ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      await _writeGate.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
         await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         await using (var delChunks = conn.CreateCommand())
         {
            delChunks.Transaction = tx;
            delChunks.CommandText = "DELETE FROM beskar_blob_chunks WHERE blob_key IN (SELECT blob_key FROM beskar_blob_entries WHERE expires_utc_ticks IS NOT NULL AND expires_utc_ticks <= $now);";
            delChunks.Parameters.AddWithValue("$now", nowTicks);
            await delChunks.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         int removed;

         await using (var delEntries = conn.CreateCommand())
         {
            delEntries.Transaction = tx;
            delEntries.CommandText = "DELETE FROM beskar_blob_entries WHERE expires_utc_ticks IS NOT NULL AND expires_utc_ticks <= $now;";
            delEntries.Parameters.AddWithValue("$now", nowTicks);
            removed = await delEntries.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await using (var delMp = conn.CreateCommand())
         {
            delMp.Transaction = tx;
            delMp.CommandText = """
               DELETE FROM beskar_blob_multipart_parts WHERE upload_id IN (SELECT upload_id FROM beskar_blob_multipart_sessions WHERE expires_utc_ticks <= $now);
               DELETE FROM beskar_blob_multipart_sessions WHERE expires_utc_ticks <= $now;
               DELETE FROM beskar_blob_multipart_parts WHERE upload_id NOT IN (SELECT upload_id FROM beskar_blob_multipart_sessions);
               """;
            delMp.Parameters.AddWithValue("$now", nowTicks);
            await delMp.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return removed;
      }
      finally
      {
         _writeGate.Release();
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
      _inMemoryKeepAlive?.Dispose();
      _writeGate.Dispose();
   }

   private void InitializeSchema()
   {
      using var conn = new SqliteConnection(_options.ConnectionString);
      conn.Open();

      using var cmd = conn.CreateCommand();
      var wal = _options.EnableWalMode ? "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" : string.Empty;
      cmd.CommandText = $$"""
         PRAGMA busy_timeout=5000;
         {{wal}}
         CREATE TABLE IF NOT EXISTS beskar_blob_entries (
            blob_key TEXT PRIMARY KEY NOT NULL,
            content_length INTEGER NOT NULL,
            chunk_size INTEGER NOT NULL,
            content_type TEXT NOT NULL,
            etag TEXT NOT NULL,
            sha256_hex TEXT NOT NULL,
            created_utc_ticks INTEGER NOT NULL,
            modified_utc_ticks INTEGER NOT NULL,
            expires_utc_ticks INTEGER NULL,
            cache_control TEXT NULL,
            content_disposition TEXT NULL,
            content_encoding INTEGER NOT NULL,
            tier INTEGER NOT NULL,
            version_id TEXT NOT NULL,
            custom_metadata BLOB NOT NULL,
            tags BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS beskar_blob_chunks (
            blob_key TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            data BLOB NOT NULL,
            PRIMARY KEY (blob_key, chunk_index)
         );
         CREATE INDEX IF NOT EXISTS ix_beskar_blob_entries_expires ON beskar_blob_entries(expires_utc_ticks) WHERE expires_utc_ticks IS NOT NULL;
         CREATE TABLE IF NOT EXISTS beskar_blob_multipart_sessions (
            upload_id TEXT PRIMARY KEY NOT NULL,
            blob_key TEXT NOT NULL,
            content_type TEXT NOT NULL,
            cache_control TEXT NULL,
            content_disposition TEXT NULL,
            content_encoding INTEGER NOT NULL DEFAULT 0,
            tier INTEGER NOT NULL DEFAULT 0,
            blob_expires_utc_ticks INTEGER NULL,
            custom_metadata BLOB NOT NULL DEFAULT X'',
            tags BLOB NOT NULL DEFAULT X'',
            verify_magic INTEGER NOT NULL,
            initiated_utc_ticks INTEGER NOT NULL,
            expires_utc_ticks INTEGER NOT NULL,
            write_mode INTEGER NOT NULL DEFAULT 0,
            if_match_etag TEXT NULL,
            expected_sha256_hex TEXT NULL,
            max_bytes INTEGER NULL,
            allowed_mime_types BLOB NOT NULL DEFAULT X''
         );
         CREATE TABLE IF NOT EXISTS beskar_blob_multipart_parts (
            upload_id TEXT NOT NULL,
            part_number INTEGER NOT NULL,
            etag TEXT NOT NULL,
            sha256_hex TEXT NOT NULL,
            data BLOB NOT NULL,
            PRIMARY KEY (upload_id, part_number)
         );
         """;

      cmd.ExecuteNonQuery();
      EnsureMultipartSessionColumns(conn);
   }

   private static void EnsureMultipartSessionColumns(SqliteConnection conn)
   {
      var existingCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

      using (var info = conn.CreateCommand())
      {
         info.CommandText = "PRAGMA table_info(beskar_blob_multipart_sessions);";
         using var reader = info.ExecuteReader();

         while (reader.Read())
         {
            existingCols.Add(reader.GetString(1));
         }
      }

      Span<(string Name, string Sql)> migrations =
      [
         ("write_mode", "ALTER TABLE beskar_blob_multipart_sessions ADD COLUMN write_mode INTEGER NOT NULL DEFAULT 0;"),
         ("if_match_etag", "ALTER TABLE beskar_blob_multipart_sessions ADD COLUMN if_match_etag TEXT NULL;"),
         ("expected_sha256_hex", "ALTER TABLE beskar_blob_multipart_sessions ADD COLUMN expected_sha256_hex TEXT NULL;"),
         ("max_bytes", "ALTER TABLE beskar_blob_multipart_sessions ADD COLUMN max_bytes INTEGER NULL;"),
         ("allowed_mime_types", "ALTER TABLE beskar_blob_multipart_sessions ADD COLUMN allowed_mime_types BLOB NOT NULL DEFAULT X'';")
      ];

      for (var i = 0; i < migrations.Length; i++)
      {
         if (!existingCols.Contains(migrations[i].Name))
         {
            using var alter = conn.CreateCommand();
            alter.CommandText = migrations[i].Sql;
            alter.ExecuteNonQuery();
         }
      }
   }

   private async ValueTask<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
   {
      var conn = new SqliteConnection(_options.ConnectionString);

      try
      {
         await conn.OpenAsync(ct).ConfigureAwait(false);
         await using var pragma = conn.CreateCommand();
         pragma.CommandText = _options.EnableWalMode
            ? "PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;"
            : "PRAGMA busy_timeout=5000;";
         await pragma.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         return conn;
      }
      catch
      {
         await conn.DisposeAsync().ConfigureAwait(false);
         throw;
      }
   }

   private static async ValueTask DisposeReadResourcesAsync(
      SqliteDataReader? reader,
      SqliteCommand? cmd,
      SqliteTransaction? tx,
      SqliteConnection? conn)
   {
      try
      {
         if (reader is not null)
         {
            await reader.DisposeAsync().ConfigureAwait(false);
         }
      }
      finally
      {
         try
         {
            if (cmd is not null)
            {
               await cmd.DisposeAsync().ConfigureAwait(false);
            }
         }
         finally
         {
            try
            {
               if (tx is not null)
               {
                  await tx.DisposeAsync().ConfigureAwait(false);
               }
            }
            finally
            {
               if (conn is not null)
               {
                  await conn.DisposeAsync().ConfigureAwait(false);
               }
            }
         }
      }
   }

   private async ValueTask<BlobMetadata?> ReadEntryMetadataAsync(
      SqliteConnection conn,
      SqliteTransaction? tx,
      string key,
      long nowTicks,
      CancellationToken ct)
   {
      var entry = await ReadEntryWithChunkSizeAsync(conn, tx, key, nowTicks, ct).ConfigureAwait(false);
      return entry?.Meta;
   }

   private async ValueTask<(BlobMetadata Meta, int ChunkSize)?> ReadEntryWithChunkSizeAsync(
      SqliteConnection conn,
      SqliteTransaction? tx,
      string key,
      long nowTicks,
      CancellationToken ct)
   {
      await using var cmd = conn.CreateCommand();
      cmd.Transaction = tx;
      cmd.CommandText = """
         SELECT blob_key, content_length, content_type, etag, sha256_hex,
                created_utc_ticks, modified_utc_ticks, expires_utc_ticks,
                cache_control, content_disposition, content_encoding, tier,
                version_id, custom_metadata, tags, chunk_size
         FROM beskar_blob_entries
         WHERE blob_key = $key AND (expires_utc_ticks IS NULL OR expires_utc_ticks > $now);
         """;

      cmd.Parameters.AddWithValue("$key", key);
      cmd.Parameters.AddWithValue("$now", nowTicks);

      await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

      if (!await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         return null;
      }

      var meta = ReadMetadataFromReader(reader);
      var chunkSize = reader.GetInt32(15);
      return (meta, chunkSize);
   }

   private BlobMetadata ReadMetadataFromReader(SqliteDataReader reader)
   {
      var customMeta = SqliteMetadataCodec.Decode((byte[])reader.GetValue(13));
      var tags = SqliteMetadataCodec.Decode((byte[])reader.GetValue(14));

      return new BlobMetadata
      {
         Key = BlobKey.Parse(reader.GetString(0), CultureInfo.InvariantCulture),
         StoreName = Name,
         ContentLength = reader.GetInt64(1),
         ContentType = reader.GetString(2),
         ETag = reader.GetString(3),
         Sha256Hex = reader.GetString(4),
         CreatedAtUtc = new DateTimeOffset(reader.GetInt64(5), TimeSpan.Zero),
         LastModifiedUtc = new DateTimeOffset(reader.GetInt64(6), TimeSpan.Zero),
         ExpiresAtUtc = reader.IsDBNull(7) ? null : new DateTimeOffset(reader.GetInt64(7), TimeSpan.Zero),
         CacheControl = reader.IsDBNull(8) ? null : reader.GetString(8),
         ContentDisposition = reader.IsDBNull(9) ? null : reader.GetString(9),
         ContentEncoding = (ContentCompression)reader.GetInt32(10),
         Tier = (StorageTier)reader.GetInt32(11),
         VersionId = reader.GetString(12),
         CustomMetadata = customMeta,
         Tags = tags
      };
   }

   private static async ValueTask<int> ReadFullChunkAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
   {
      var total = 0;

      while (total < buffer.Length)
      {
         var read = await stream.ReadAsync(buffer[total..], ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         total += read;
      }

      return total;
   }

   private static bool Sha256HexMatches(string expectedHex, ReadOnlySpan<byte> actualDigest)
   {
      var trimmed = expectedHex.AsSpan().Trim();

      if (trimmed.Length != SHA256.HashSizeInBytes * 2)
      {
         return false;
      }

      Span<byte> expectedDigest = stackalloc byte[SHA256.HashSizeInBytes];

      return Convert.FromHexString(trimmed, expectedDigest, out _, out var written) == OperationStatus.Done
         && written == SHA256.HashSizeInBytes
         && CryptographicOperations.FixedTimeEquals(expectedDigest, actualDigest);
   }

   private static bool TryGetExclusivePrefixUpperBound(string prefix, out string upperBound)
   {
      if (prefix.Length == 0)
      {
         upperBound = string.Empty;
         return false;
      }

      var lastChar = prefix[^1];

      if (lastChar < '\uD7FF')
      {
         var nextChar = (char)(lastChar + 1);
         upperBound = string.Concat(prefix.AsSpan(0, prefix.Length - 1), new ReadOnlySpan<char>(ref nextChar));
         return true;
      }

      upperBound = string.Empty;
      return false;
   }

   private static void ConfigurePrefixWhereCommand(
      SqliteCommand cmd,
      string statement,
      string prefix,
      bool hasUpper,
      string upperBound,
      long? liveOnlyNowTicks = null)
   {
      var liveClause = liveOnlyNowTicks is not null
         ? "(expires_utc_ticks IS NULL OR expires_utc_ticks > $now)"
         : string.Empty;

      if (liveOnlyNowTicks is not null)
      {
         cmd.Parameters.AddWithValue("$now", liveOnlyNowTicks.Value);
      }

      if (prefix.Length == 0)
      {
         cmd.CommandText = liveClause.Length == 0 ? $"{statement};" : $"{statement} WHERE {liveClause};";
         return;
      }

      var liveAnd = liveClause.Length == 0 ? string.Empty : $"{liveClause} AND ";

      if (hasUpper)
      {
         cmd.CommandText = $"{statement} WHERE {liveAnd}blob_key >= $prefix AND blob_key < $upper;";
         cmd.Parameters.AddWithValue("$prefix", prefix);
         cmd.Parameters.AddWithValue("$upper", upperBound);
      }
      else
      {
         cmd.CommandText = $"{statement} WHERE {liveAnd}blob_key >= $prefix AND substr(blob_key, 1, $prefixLen) = $prefix;";
         cmd.Parameters.AddWithValue("$prefix", prefix);
         cmd.Parameters.AddWithValue("$prefixLen", CountUnicodeScalars(prefix));
      }
   }

   private static int CompareUtf8Ordinal(string a, string b)
   {
      var enumA = a.EnumerateRunes();
      var enumB = b.EnumerateRunes();

      while (true)
      {
         var hasA = enumA.MoveNext();
         var hasB = enumB.MoveNext();

         if (!hasA || !hasB)
         {
            return hasA.CompareTo(hasB);
         }

         var cmp = enumA.Current.Value.CompareTo(enumB.Current.Value);

         if (cmp != 0)
         {
            return cmp;
         }
      }
   }

   private static int CountUnicodeScalars(string value)
   {
      var count = 0;

      foreach (var _ in value.EnumerateRunes())
      {
         count++;
      }

      return count;
   }

   private static string BuildListWhereClause(string prefix, bool hasUpper, string? cursor, bool hasDelimiter)
   {
      var prefixFilter = prefix.Length == 0
         ? string.Empty
         : hasUpper
            ? " AND blob_key >= $prefix AND blob_key < $upper"
            : " AND blob_key >= $prefix AND substr(blob_key, 1, $prefixLen) = $prefix";

      var cursorFilter = !hasDelimiter && cursor is not null
         ? " AND blob_key > $cursor"
         : string.Empty;

      return $"(expires_utc_ticks IS NULL OR expires_utc_ticks > $now){prefixFilter}{cursorFilter}";
   }
}
