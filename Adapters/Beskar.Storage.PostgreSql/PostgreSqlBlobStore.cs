using System.Buffers;
using System.Collections.ObjectModel;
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
using Npgsql;
using NpgsqlTypes;

namespace Beskar.Storage.PostgreSql;

/// <summary>
/// Enterprise chunked PostgreSQL <see cref="IBlobStore"/>, <see cref="IMultipartBlobStore"/>, and
/// <see cref="ISweepableBlobStore"/> featuring validated schema/table identifiers, transactional chunk streaming,
/// ordinal <c>COLLATE "C"</c> indexing, byte-range chunk projection, atomic ETag preconditions, multipart uploads,
/// TTL sweeps, and optional HMAC presigned URLs.
/// </summary>
public sealed class PostgreSqlBlobStore : IMultipartBlobStore, ISweepableBlobStore, IAsyncDisposable, IDisposable
{
   private readonly PostgreSqlBlobStoreOptions _options;
   private readonly NpgsqlDataSource _dataSource;
   private readonly IMimeInspector _mimeInspector;
   private readonly TimeProvider _timeProvider;
   private readonly string _entriesTable;
   private readonly string _chunksTable;
   private readonly string _multipartSessionsTable;
   private readonly string _multipartPartsTable;
   private readonly int _chunkSize;
   private readonly SemaphoreSlim _initLock = new(1, 1);
   private volatile bool _schemaInitialized;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="PostgreSqlBlobStore"/>.</summary>
   public PostgreSqlBlobStore(PostgreSqlBlobStoreOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.ConnectionString);

      _options = options;
      Name = StoreName.Parse(options.Name, CultureInfo.InvariantCulture).Value;
      var schema = PostgreSqlBlobSchema.ValidateIdentifier(options.SchemaName, nameof(options.SchemaName));
      var prefix = PostgreSqlBlobSchema.ValidateIdentifier(options.TablePrefix, nameof(options.TablePrefix));

      _entriesTable = $"\"{schema}\".\"{prefix}_entries\"";
      _chunksTable = $"\"{schema}\".\"{prefix}_chunks\"";
      _multipartSessionsTable = $"\"{schema}\".\"{prefix}_multipart_sessions\"";
      _multipartPartsTable = $"\"{schema}\".\"{prefix}_multipart_parts\"";
      _chunkSize = Math.Clamp(options.ChunkSizeBytes, 4096, 4 * 1024 * 1024);
      _mimeInspector = options.MimeInspector ?? new MagicMimeInspector();
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      _dataSource = NpgsqlDataSource.Create(options.ConnectionString);
      _schemaInitialized = !options.AutoCreateSchema;
   }

   /// <inheritdoc />
   public string Name { get; }

   /// <inheritdoc />
   public string ProviderKind => "postgresql";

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
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("HTTP headers must not contain CR or LF characters.", Name, key.Value));
      }

      var maxBytes = Math.Min(opts.MaxBytes ?? _options.MaxBlobBytes, _options.MaxBlobBytes);
      using var peekable = await PeekableStream.CreateAsync(content, MagicMimeInspector.RecommendedHeaderBytes, leaveOpen: true, ct).ConfigureAwait(false);

      string contentType;

      if (opts.VerifyMagicBytes)
      {
         var mimeRes = _mimeInspector.Verify(peekable.PeekedSpan, key, opts.ContentType);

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

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var now = _timeProvider.GetUtcNow();
         var existing = await ReadEntryAsync(conn, tx, key.Value, now, forUpdate: true, ct).ConfigureAwait(false);

         if (opts.WriteMode == BlobWriteMode.CreateOnly && existing is not null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
         }

         if (opts.WriteMode == BlobWriteMode.IfMatch)
         {
            if (existing is null || !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, existing.Value.Meta.ETag, strongComparison: true))
            {
               await tx.RollbackAsync(ct).ConfigureAwait(false);
               return new(StorageError.PreconditionFailed("If-Match ETag precondition failed.", Name, key.Value));
            }
         }

         var versionId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
         var createdAt = existing?.Meta.CreatedAtUtc ?? now;
         var metaBytes = PostgreSqlMetadataCodec.Encode(opts.CustomMetadata);
         var tagBytes = PostgreSqlMetadataCodec.Encode(opts.Tags);
         var conflictFilter = opts.WriteMode == BlobWriteMode.CreateOnly
            ? $" WHERE {_entriesTable}.expires_utc IS NOT NULL AND {_entriesTable}.expires_utc <= @modified"
            : string.Empty;

         int upsertedRows;

         await using (var upsertEntry = new NpgsqlCommand(
            $"""
            INSERT INTO {_entriesTable}
               (blob_key, content_length, chunk_size, content_type, etag, sha256_hex,
                created_utc, modified_utc, expires_utc, cache_control, content_disposition,
                content_encoding, tier, version_id, custom_metadata, tags)
            VALUES
               (@key, 0, @chunkSize, @ct, '"pending"', '',
                @created, @modified, @expires, @cc, @cd,
                @ce, @tier, @ver, @meta, @tags)
            ON CONFLICT (blob_key) DO UPDATE SET
               chunk_size = EXCLUDED.chunk_size,
               content_type = EXCLUDED.content_type,
               created_utc = EXCLUDED.created_utc,
               modified_utc = EXCLUDED.modified_utc,
               expires_utc = EXCLUDED.expires_utc,
               cache_control = EXCLUDED.cache_control,
               content_disposition = EXCLUDED.content_disposition,
               content_encoding = EXCLUDED.content_encoding,
               tier = EXCLUDED.tier,
               version_id = EXCLUDED.version_id,
               custom_metadata = EXCLUDED.custom_metadata,
               tags = EXCLUDED.tags{conflictFilter};
            """,
            conn,
            tx))
         {
            upsertEntry.Parameters.AddWithValue("@key", key.Value);
            upsertEntry.Parameters.AddWithValue("@chunkSize", _chunkSize);
            upsertEntry.Parameters.AddWithValue("@ct", contentType);
            upsertEntry.Parameters.AddWithValue("@created", createdAt);
            upsertEntry.Parameters.AddWithValue("@modified", now);
            upsertEntry.Parameters.AddWithValue("@expires", (object?)opts.ExpiresAtUtc ?? DBNull.Value);
            upsertEntry.Parameters.AddWithValue("@cc", (object?)opts.CacheControl ?? DBNull.Value);
            upsertEntry.Parameters.AddWithValue("@cd", (object?)opts.ContentDisposition ?? DBNull.Value);
            upsertEntry.Parameters.AddWithValue("@ce", (short)opts.ContentEncoding);
            upsertEntry.Parameters.AddWithValue("@tier", (short)opts.Tier);
            upsertEntry.Parameters.AddWithValue("@ver", versionId);
            upsertEntry.Parameters.AddWithValue("@meta", metaBytes);
            upsertEntry.Parameters.AddWithValue("@tags", tagBytes);
            upsertedRows = await upsertEntry.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         if (opts.WriteMode == BlobWriteMode.CreateOnly && upsertedRows == 0)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.AlreadyExists($"Blob '{key.Value}' already exists.", Name, key.Value));
         }

         await using (var clearChunks = new NpgsqlCommand($"DELETE FROM {_chunksTable} WHERE blob_key = @key;", conn, tx))
         {
            clearChunks.Parameters.AddWithValue("@key", key.Value);
            await clearChunks.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
         using var chunkOwner = new MemoryOwner<byte>(_chunkSize, clearArray: false);
         long totalBytes = 0;
         var chunkIndex = 0;

         await using var insertChunk = new NpgsqlCommand($"INSERT INTO {_chunksTable} (blob_key, chunk_index, data) VALUES (@key, @idx, @data);", conn, tx);
         var pKey = insertChunk.Parameters.Add("@key", NpgsqlDbType.Text);
         var pIdx = insertChunk.Parameters.Add("@idx", NpgsqlDbType.Integer);
         var pData = insertChunk.Parameters.Add("@data", NpgsqlDbType.Bytea);
         pKey.Value = key.Value;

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
               await tx.RollbackAsync(ct).ConfigureAwait(false);
               return new(StorageError.PayloadTooLarge(
                  $"Upload exceeds maximum size of {maxBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                  Name,
                  key.Value));
            }

            hasher.AppendData(chunkOwner.Span[..filled]);
            pIdx.Value = chunkIndex++;
            pData.Value = chunkOwner.Span[..filled].ToArray();
            await insertChunk.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
         hasher.GetHashAndReset(digest);

         if (!string.IsNullOrEmpty(opts.ExpectedSha256Hex) && !Sha256HexMatches(opts.ExpectedSha256Hex, digest))
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.ChecksumMismatch("Computed SHA-256 digest does not match ExpectedSha256Hex.", Name, key.Value));
         }

         var shaHex = Convert.ToHexStringLower(digest);
         var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

         await using (var finalize = new NpgsqlCommand(
            $"UPDATE {_entriesTable} SET content_length = @len, etag = @etag, sha256_hex = @sha WHERE blob_key = @key;",
            conn,
            tx))
         {
            finalize.Parameters.AddWithValue("@len", totalBytes);
            finalize.Parameters.AddWithValue("@etag", etag);
            finalize.Parameters.AddWithValue("@sha", shaHex);
            finalize.Parameters.AddWithValue("@key", key.Value);
            await finalize.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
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
            CreatedAtUtc = createdAt,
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
         return new(StorageError.BackendUnavailable("PostgreSQL blob write failed.", Name, key.Value, ex));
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
      NpgsqlConnection? conn = null;
      NpgsqlCommand? cmd = null;
      NpgsqlDataReader? reader = null;

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);

         var entry = await ReadEntryAsync(conn, null, key.Value, _timeProvider.GetUtcNow(), forUpdate: false, ct).ConfigureAwait(false);

         if (entry is null)
         {
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value));
         }

         var (meta, chunkSize) = entry.Value;

         var hasIfMatch = !string.IsNullOrEmpty(opts.IfMatchETag);
         var hasIfNoneMatch = !string.IsNullOrEmpty(opts.IfNoneMatchETag);

         if (hasIfMatch && !StorageHeaderSanitizer.ETagMatches(opts.IfMatchETag, meta.ETag, strongComparison: true))
         {
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Match ETag did not match.", Name, key.Value));
         }

         if (hasIfNoneMatch && StorageHeaderSanitizer.ETagMatches(opts.IfNoneMatchETag, meta.ETag))
         {
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(BlobReadResult.CreateNotModified(meta));
         }

         var (datePrecondFailed, dateNotModified) = StorageHeaderSanitizer.EvaluateConditionalDates(
            meta.LastModifiedUtc,
            opts.IfUnmodifiedSince,
            opts.IfModifiedSince,
            hasIfMatch,
            hasIfNoneMatch);

         if (datePrecondFailed)
         {
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Unmodified-Since precondition failed.", Name, key.Value));
         }

         if (dateNotModified)
         {
            await conn.DisposeAsync().ConfigureAwait(false);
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
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(rangeResult.Error);
         }

         var (start, end, length) = rangeResult.Success;
         var isPartial = opts.RangeStart is not null || opts.RangeLength is not null || opts.SuffixLength is not null;

         if (length == 0)
         {
            await conn.DisposeAsync().ConfigureAwait(false);
            return new(new BlobReadResult(meta, Stream.Null, isPartial, start, end, meta.ContentLength));
         }

         var firstChunk = (int)(start / chunkSize);
         var lastChunk = (int)(end / chunkSize);
         var skipInitial = (int)(start % chunkSize);

         cmd = new NpgsqlCommand(
            $"SELECT data FROM {_chunksTable} WHERE blob_key = @key AND chunk_index BETWEEN @first AND @last ORDER BY chunk_index ASC;",
            conn);

         cmd.Parameters.AddWithValue("@key", key.Value);
         cmd.Parameters.AddWithValue("@first", firstChunk);
         cmd.Parameters.AddWithValue("@last", lastChunk);

         reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
         var stream = new PostgreSqlChunkedReadStream(conn, cmd, reader, length, skipInitial);
         return new(new BlobReadResult(meta, stream, isPartial, start, end, meta.ContentLength));
      }
      catch (Exception ex)
      {
         if (reader is not null)
         {
            await reader.DisposeAsync().ConfigureAwait(false);
         }

         if (cmd is not null)
         {
            await cmd.DisposeAsync().ConfigureAwait(false);
         }

         if (conn is not null)
         {
            await conn.DisposeAsync().ConfigureAwait(false);
         }

         if (ex is OperationCanceledException)
         {
            throw;
         }

         return new(StorageError.BackendUnavailable("PostgreSQL blob read failed.", Name, key.Value, ex));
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
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         var entry = await ReadEntryAsync(conn, null, key.Value, _timeProvider.GetUtcNow(), forUpdate: false, ct).ConfigureAwait(false);

         return entry is null
            ? new(StorageError.NotFound($"Blob '{key.Value}' was not found.", Name, key.Value))
            : new(entry.Value.Meta);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL metadata lookup failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> ExistsAsync(BlobKey key, CancellationToken ct = default)
   {
      var res = await GetMetadataAsync(key, ct).ConfigureAwait(false);
      return res.HasValue ? new(true) : res.Error.Code == StorageErrorCode.NotFound ? new(false) : new(res.Error);
   }

   /// <inheritdoc />
   public async ValueTask<Result<bool, StorageError>> DeleteAsync(BlobKey key, string? ifMatchETag = null, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var existing = await ReadEntryAsync(conn, tx, key.Value, _timeProvider.GetUtcNow(), forUpdate: true, ct).ConfigureAwait(false);

         if (existing is null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(false);
         }

         if (!string.IsNullOrEmpty(ifMatchETag) && !StorageHeaderSanitizer.ETagMatches(ifMatchETag, existing.Value.Meta.ETag, strongComparison: true))
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.PreconditionFailed("If-Match ETag did not match for delete.", Name, key.Value));
         }

         await using var del = new NpgsqlCommand($"DELETE FROM {_entriesTable} WHERE blob_key = @key;", conn, tx);
         del.Parameters.AddWithValue("@key", key.Value);
         await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new(true);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL delete failed.", Name, key.Value, ex));
      }
   }

   /// <inheritdoc />
   public async ValueTask<Result<int, StorageError>> DeleteByPrefixAsync(string prefix, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         var normalized = prefix ?? string.Empty;

         await using var cmd = normalized.Length == 0
            ? new NpgsqlCommand($"DELETE FROM {_entriesTable};", conn)
            : new NpgsqlCommand($"DELETE FROM {_entriesTable} WHERE blob_key COLLATE \"C\" LIKE @pat ESCAPE '\\';", conn);

         if (normalized.Length > 0)
         {
            cmd.Parameters.AddWithValue("@pat", EscapeLikePattern(normalized) + "%");
         }

         var count = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         return new(count);
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL prefix delete failed.", Name, prefix, ex));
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
      var hasDelimiter = !string.IsNullOrEmpty(delimiter);

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);

         var prefixClause = prefix.Length > 0 ? " AND blob_key COLLATE \"C\" LIKE @pat ESCAPE '\\'" : string.Empty;
         var cursorClause = !hasDelimiter && cursor is not null ? " AND blob_key COLLATE \"C\" > @cursor" : string.Empty;

         await using var cmd = new NpgsqlCommand(
            $"""
            SELECT blob_key, content_length, content_type, etag, sha256_hex,
                   created_utc, modified_utc, expires_utc, cache_control, content_disposition,
                   content_encoding, tier, version_id, custom_metadata, tags
            FROM {_entriesTable}
            WHERE (expires_utc IS NULL OR expires_utc > @now){prefixClause}{cursorClause}
            ORDER BY blob_key COLLATE "C" ASC;
            """,
            conn);

         cmd.Parameters.AddWithValue("@now", _timeProvider.GetUtcNow());

         if (prefix.Length > 0)
         {
            cmd.Parameters.AddWithValue("@pat", EscapeLikePattern(prefix) + "%");
         }

         if (!hasDelimiter && cursor is not null)
         {
            cmd.Parameters.AddWithValue("@cursor", cursor);
         }

         var items = new List<BlobMetadata>();
         var prefixes = new List<string>();
         var seenPrefixes = hasDelimiter ? new HashSet<string>(StringComparer.Ordinal) : null;
         string? nextToken = null;
         var hasMore = false;

         await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

         while (await reader.ReadAsync(ct).ConfigureAwait(false))
         {
            var meta = ReadMetadata(reader);
            var keyText = meta.Key.Value;

            if (hasDelimiter && delimiter is not null)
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

         return new(new BlobListPage(items, prefixes, hasMore ? nextToken : null, hasMore));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL list failed.", Name, prefix, ex));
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

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         var now = _timeProvider.GetUtcNow();
         var src = await ReadEntryAsync(conn, tx, sourceKey.Value, now, forUpdate: false, ct).ConfigureAwait(false);

         if (src is null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.NotFound($"Source blob '{sourceKey.Value}' was not found.", Name, sourceKey.Value));
         }

         var existingDst = await ReadEntryAsync(conn, tx, destinationKey.Value, now, forUpdate: true, ct).ConfigureAwait(false);

         if (!overwrite && existingDst is not null)
         {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new(StorageError.AlreadyExists($"Destination blob '{destinationKey.Value}' already exists.", Name, destinationKey.Value));
         }

         var ver = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

         if (sourceKey == destinationKey)
         {
            await using var touchCmd = new NpgsqlCommand(
               $"UPDATE {_entriesTable} SET modified_utc = @now, version_id = @ver WHERE blob_key = @src;",
               conn,
               tx);

            touchCmd.Parameters.AddWithValue("@src", sourceKey.Value);
            touchCmd.Parameters.AddWithValue("@now", now);
            touchCmd.Parameters.AddWithValue("@ver", ver);
            await touchCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);

            return new(src.Value.Meta with { LastModifiedUtc = now, VersionId = ver });
         }

         await using var copyCmd = new NpgsqlCommand(
            $"""
            DELETE FROM {_entriesTable} WHERE blob_key = @dst;
            INSERT INTO {_entriesTable}
               (blob_key, content_length, chunk_size, content_type, etag, sha256_hex,
                created_utc, modified_utc, expires_utc, cache_control, content_disposition,
                content_encoding, tier, version_id, custom_metadata, tags)
            SELECT @dst, content_length, chunk_size, content_type, etag, sha256_hex,
                   @now, @now, expires_utc, cache_control, content_disposition,
                   content_encoding, tier, @ver, custom_metadata, tags
            FROM {_entriesTable} WHERE blob_key = @src;
            INSERT INTO {_chunksTable} (blob_key, chunk_index, data)
            SELECT @dst, chunk_index, data FROM {_chunksTable} WHERE blob_key = @src;
            """,
            conn,
            tx);

         copyCmd.Parameters.AddWithValue("@src", sourceKey.Value);
         copyCmd.Parameters.AddWithValue("@dst", destinationKey.Value);
         copyCmd.Parameters.AddWithValue("@now", now);
         copyCmd.Parameters.AddWithValue("@ver", ver);
         await copyCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         await tx.CommitAsync(ct).ConfigureAwait(false);

         return new(src.Value.Meta with { Key = destinationKey, CreatedAtUtc = now, LastModifiedUtc = now, VersionId = ver });
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL copy failed.", Name, destinationKey.Value, ex));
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
            StorageError.Unsupported("No presign signer is configured for this PostgreSQL store.", Name, request.Key.Value)));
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
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = new NpgsqlCommand($"SELECT COUNT(*), COALESCE(SUM(content_length), 0) FROM {_entriesTable} WHERE expires_utc IS NULL OR expires_utc > @now;", conn);
         cmd.Parameters.AddWithValue("@now", _timeProvider.GetUtcNow());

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
      catch (Exception ex)
      {
         return new BlobStoreHealth(Name, ProviderKind, IsHealthy: false, Capabilities, _timeProvider.GetElapsedTime(start), ex.Message);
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
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(opts.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("HTTP headers must not contain CR or LF characters.", Name, key.Value));
      }

      var uploadId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
      var now = _timeProvider.GetUtcNow();
      var expires = now.AddHours(24);
      var contentType = opts.ContentType ?? MagicMimeInspector.GetMimeTypeForExtension(key.AsSpan());
      var metaBytes = PostgreSqlMetadataCodec.Encode(opts.CustomMetadata);
      var tagBytes = PostgreSqlMetadataCodec.Encode(opts.Tags);

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = new NpgsqlCommand(
            $"""
            INSERT INTO {_multipartSessionsTable}
               (upload_id, blob_key, content_type, cache_control, content_disposition,
                content_encoding, tier, blob_expires_utc, custom_metadata, tags,
                verify_magic, initiated_utc, expires_utc)
            VALUES (@id, @key, @ct, @cc, @cd, @ce, @tier, @blobExp, @meta, @tags, @verify, @init, @exp);
            """,
            conn);

         cmd.Parameters.AddWithValue("@id", uploadId);
         cmd.Parameters.AddWithValue("@key", key.Value);
         cmd.Parameters.AddWithValue("@ct", contentType);
         cmd.Parameters.AddWithValue("@cc", (object?)opts.CacheControl ?? DBNull.Value);
         cmd.Parameters.AddWithValue("@cd", (object?)opts.ContentDisposition ?? DBNull.Value);
         cmd.Parameters.AddWithValue("@ce", (short)opts.ContentEncoding);
         cmd.Parameters.AddWithValue("@tier", (short)opts.Tier);
         cmd.Parameters.AddWithValue("@blobExp", (object?)opts.ExpiresAtUtc ?? DBNull.Value);
         cmd.Parameters.AddWithValue("@meta", metaBytes);
         cmd.Parameters.AddWithValue("@tags", tagBytes);
         cmd.Parameters.AddWithValue("@verify", opts.VerifyMagicBytes);
         cmd.Parameters.AddWithValue("@init", now);
         cmd.Parameters.AddWithValue("@exp", expires);
         await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

         return new(new MultipartUploadSession(uploadId, Name, key, contentType, now, expires));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL multipart initiation failed.", Name, key.Value, ex));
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

      if (partNumber is < 1 or > 10_000)
      {
         return new(StorageError.InvalidArgument("Part number must be between 1 and 10000.", Name, key.Value));
      }

      var now = _timeProvider.GetUtcNow();

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);

         await using (var preConn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false))
         await using (var preCheck = new NpgsqlCommand(
            $"SELECT expires_utc FROM {_multipartSessionsTable} WHERE upload_id = @id AND blob_key = @key;",
            preConn))
         {
            preCheck.Parameters.AddWithValue("@id", uploadId);
            preCheck.Parameters.AddWithValue("@key", key.Value);
            var expObj = await preCheck.ExecuteScalarAsync(ct).ConfigureAwait(false);

            if (expObj is null or DBNull)
            {
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
            }

            var expiresAt = expObj is DateTimeOffset dto
               ? dto
               : new DateTimeOffset(DateTime.SpecifyKind((DateTime)expObj, DateTimeKind.Utc));

            if (expiresAt <= now)
            {
               await AbortMultipartUploadAsync(uploadId, key, ct).ConfigureAwait(false);
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
            }
         }
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL multipart session lookup failed.", Name, key.Value, ex));
      }

      using var ms = new MemoryStream();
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
               $"Multipart part exceeds maximum blob size of {_options.MaxBlobBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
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

      try
      {
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

         await using (var check = new NpgsqlCommand(
            $"SELECT COUNT(*) FROM {_multipartSessionsTable} WHERE upload_id = @id AND blob_key = @key AND expires_utc > @now;",
            conn,
            tx))
         {
            check.Parameters.AddWithValue("@id", uploadId);
            check.Parameters.AddWithValue("@key", key.Value);
            check.Parameters.AddWithValue("@now", _timeProvider.GetUtcNow());

            if (Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) == 0)
            {
               await tx.RollbackAsync(ct).ConfigureAwait(false);
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found or has expired.", Name, key.Value));
            }
         }

         await using (var upsert = new NpgsqlCommand(
            $"""
            INSERT INTO {_multipartPartsTable} (upload_id, part_number, etag, sha256_hex, data)
            VALUES (@id, @num, @etag, @sha, @data)
            ON CONFLICT (upload_id, part_number) DO UPDATE SET
               etag = EXCLUDED.etag,
               sha256_hex = EXCLUDED.sha256_hex,
               data = EXCLUDED.data;
            """,
            conn,
            tx))
         {
            upsert.Parameters.AddWithValue("@id", uploadId);
            upsert.Parameters.AddWithValue("@num", partNumber);
            upsert.Parameters.AddWithValue("@etag", etag);
            upsert.Parameters.AddWithValue("@sha", shaHex);
            upsert.Parameters.AddWithValue("@data", bytes);
            await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         }

         await tx.CommitAsync(ct).ConfigureAwait(false);
         return new(new MultipartPartInfo(partNumber, etag, bytes.Length, shaHex));
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL multipart part write failed.", Name, key.Value, ex));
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

      if (parts is null || parts.Count == 0)
      {
         return new(StorageError.InvalidArgument("At least one part is required.", Name, key.Value));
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
      using var assembled = new MemoryStream();
      var now = _timeProvider.GetUtcNow();

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);

         await using (var sessCmd = new NpgsqlCommand(
            $"""
            SELECT content_type, cache_control, content_disposition,
                   content_encoding, tier, blob_expires_utc, custom_metadata, tags,
                   verify_magic, expires_utc
            FROM {_multipartSessionsTable}
            WHERE upload_id = @id AND blob_key = @key;
            """,
            conn))
         {
            sessCmd.Parameters.AddWithValue("@id", uploadId);
            sessCmd.Parameters.AddWithValue("@key", key.Value);

            await using var sr = await sessCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

            if (!await sr.ReadAsync(ct).ConfigureAwait(false))
            {
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' was not found.", Name, key.Value));
            }

            if (sr.GetFieldValue<DateTimeOffset>(9) <= now)
            {
               await AbortMultipartUploadAsync(uploadId, key, ct).ConfigureAwait(false);
               return new(StorageError.NotFound($"Multipart upload '{uploadId}' has expired.", Name, key.Value));
            }

            contentType = sr.GetString(0);
            cacheControl = sr.IsDBNull(1) ? null : sr.GetString(1);
            contentDisposition = sr.IsDBNull(2) ? null : sr.GetString(2);
            contentEncoding = (ContentCompression)sr.GetInt16(3);
            tier = (StorageTier)sr.GetInt16(4);
            blobExpires = sr.IsDBNull(5) ? null : sr.GetFieldValue<DateTimeOffset>(5);
            customMetadata = PostgreSqlMetadataCodec.Decode(sr.GetFieldValue<byte[]>(6));
            tags = PostgreSqlMetadataCodec.Decode(sr.GetFieldValue<byte[]>(7));
            verifyMagic = sr.GetBoolean(8);
         }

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

            await using var partCmd = new NpgsqlCommand(
               $"SELECT etag, data FROM {_multipartPartsTable} WHERE upload_id = @id AND part_number = @num;",
               conn);

            partCmd.Parameters.AddWithValue("@id", uploadId);
            partCmd.Parameters.AddWithValue("@num", part.PartNumber);

            await using var pr = await partCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

            if (!await pr.ReadAsync(ct).ConfigureAwait(false))
            {
               return new(StorageError.NotFound($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} is missing.", Name, key.Value));
            }

            var storedEtag = pr.GetString(0);

            if (!StorageHeaderSanitizer.ETagMatches(part.ETag, storedEtag))
            {
               return new(StorageError.ChecksumMismatch($"Part {part.PartNumber.ToString(CultureInfo.InvariantCulture)} ETag mismatch.", Name, key.Value));
            }

            var partData = pr.GetFieldValue<byte[]>(1);
            totalAssembled += partData.Length;

            if (totalAssembled > _options.MaxBlobBytes)
            {
               return new(StorageError.PayloadTooLarge(
                  $"Assembled multipart payload exceeds maximum size of {_options.MaxBlobBytes.ToString(CultureInfo.InvariantCulture)} bytes.",
                  Name,
                  key.Value));
            }

            assembled.Write(partData, 0, partData.Length);
         }
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL multipart assembly failed.", Name, key.Value, ex));
      }

      assembled.Position = 0;

      var putRes = await PutAsync(key, assembled, new BlobPutOptions
      {
         ContentType = contentType,
         CacheControl = cacheControl,
         ContentDisposition = contentDisposition,
         ContentEncoding = contentEncoding,
         Tier = tier,
         ExpiresAtUtc = blobExpires,
         CustomMetadata = customMetadata,
         Tags = tags,
         VerifyMagicBytes = verifyMagic
      }, ct).ConfigureAwait(false);

      if (putRes.HasValue)
      {
         await AbortMultipartUploadAsync(uploadId, key, ct).ConfigureAwait(false);
      }

      return putRes;
   }

   /// <inheritdoc />
   public async ValueTask<VoidResult<StorageError>> AbortMultipartUploadAsync(string uploadId, BlobKey key, CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      try
      {
         await EnsureSchemaAsync(ct).ConfigureAwait(false);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = new NpgsqlCommand($"DELETE FROM {_multipartSessionsTable} WHERE upload_id = @id AND blob_key = @key;", conn);
         cmd.Parameters.AddWithValue("@id", uploadId);
         cmd.Parameters.AddWithValue("@key", key.Value);
         await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         return new();
      }
      catch (Exception ex) when (ex is not OperationCanceledException)
      {
         return new(StorageError.BackendUnavailable("PostgreSQL multipart abort failed.", Name, key.Value, ex));
      }
   }

   /// <summary>Deletes all expired blobs and expired multipart sessions from PostgreSQL.</summary>
   public async ValueTask<int> SweepExpiredAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      await EnsureSchemaAsync(ct).ConfigureAwait(false);

      var now = _timeProvider.GetUtcNow();
      await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
      await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

      int removed;

      await using (var delEntries = new NpgsqlCommand($"DELETE FROM {_entriesTable} WHERE expires_utc IS NOT NULL AND expires_utc <= @now;", conn, tx))
      {
         delEntries.Parameters.AddWithValue("@now", now);
         removed = await delEntries.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await using (var delSessions = new NpgsqlCommand($"DELETE FROM {_multipartSessionsTable} WHERE expires_utc <= @now;", conn, tx))
      {
         delSessions.Parameters.AddWithValue("@now", now);
         await delSessions.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
      }

      await tx.CommitAsync(ct).ConfigureAwait(false);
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
      _initLock.Dispose();
      _dataSource.Dispose();
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      _initLock.Dispose();
      await _dataSource.DisposeAsync().ConfigureAwait(false);
   }

   private async ValueTask EnsureSchemaAsync(CancellationToken ct)
   {
      if (_schemaInitialized)
      {
         return;
      }

      await _initLock.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         if (_schemaInitialized)
         {
            return;
         }

         var ddl = PostgreSqlBlobSchema.BuildCreateSchemaSql(_options.SchemaName, _options.TablePrefix);
         await using var conn = await _dataSource.OpenConnectionAsync(ct).ConfigureAwait(false);
         await using var cmd = new NpgsqlCommand(ddl, conn);
         await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
         _schemaInitialized = true;
      }
      finally
      {
         _initLock.Release();
      }
   }

   private async ValueTask<(BlobMetadata Meta, int ChunkSize)?> ReadEntryAsync(
      NpgsqlConnection conn,
      NpgsqlTransaction? tx,
      string key,
      DateTimeOffset now,
      bool forUpdate,
      CancellationToken ct)
   {
      var lockClause = forUpdate ? " FOR UPDATE" : string.Empty;
      await using var cmd = new NpgsqlCommand(
         $"""
         SELECT blob_key, content_length, content_type, etag, sha256_hex,
                created_utc, modified_utc, expires_utc, cache_control, content_disposition,
                content_encoding, tier, version_id, custom_metadata, tags, chunk_size
         FROM {_entriesTable}
         WHERE blob_key = @key AND (expires_utc IS NULL OR expires_utc > @now){lockClause};
         """,
         conn,
         tx);

      cmd.Parameters.AddWithValue("@key", key);
      cmd.Parameters.AddWithValue("@now", now);

      await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);

      if (!await reader.ReadAsync(ct).ConfigureAwait(false))
      {
         return null;
      }

      var meta = ReadMetadata(reader);
      var chunkSize = reader.GetInt32(15);
      return (meta, chunkSize);
   }

   private BlobMetadata ReadMetadata(NpgsqlDataReader reader)
   {
      var customMeta = PostgreSqlMetadataCodec.Decode(reader.GetFieldValue<byte[]>(13));
      var tags = PostgreSqlMetadataCodec.Decode(reader.GetFieldValue<byte[]>(14));

      return new BlobMetadata
      {
         Key = BlobKey.Parse(reader.GetString(0), CultureInfo.InvariantCulture),
         StoreName = Name,
         ContentLength = reader.GetInt64(1),
         ContentType = reader.GetString(2),
         ETag = reader.GetString(3),
         Sha256Hex = reader.GetString(4),
         CreatedAtUtc = reader.GetFieldValue<DateTimeOffset>(5),
         LastModifiedUtc = reader.GetFieldValue<DateTimeOffset>(6),
         ExpiresAtUtc = reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7),
         CacheControl = reader.IsDBNull(8) ? null : reader.GetString(8),
         ContentDisposition = reader.IsDBNull(9) ? null : reader.GetString(9),
         ContentEncoding = (ContentCompression)reader.GetInt16(10),
         Tier = (StorageTier)reader.GetInt16(11),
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

   private static string EscapeLikePattern(string prefix)
      => prefix.Replace("\\", "\\\\", StringComparison.Ordinal)
         .Replace("%", "\\%", StringComparison.Ordinal)
         .Replace("_", "\\_", StringComparison.Ordinal);
}
