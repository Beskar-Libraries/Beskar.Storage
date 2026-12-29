# SQLite & PostgreSQL Database Adapters

When your deployment prefers keeping blobs inside an existing relational database alongside transactional backups, `Beskar.Storage.Sqlite` and `Beskar.Storage.PostgreSql` store payloads in fixed-size chunks (default `256 KiB`) with full streaming range reads, multipart uploads, conditional writes, and TTL sweeping.

## `Beskar.Storage.Sqlite`

Single-binary embedded database store built on `Microsoft.Data.Sqlite`:

- **WAL concurrency**: Enables `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` and `busy_timeout=5000` for concurrent readers alongside serialized writes.
- **Case-sensitive primary-key prefix scans**: Uses primary-key B-tree range predicates (`blob_key >= $prefix AND blob_key < $upper`) instead of SQLite's case-insensitive `LIKE`, plus direct `blob_key > $cursor` pagination seeking.
- **Chunk-targeted byte-range streaming**: `OpenReadAsync` selects only `chunk_index BETWEEN $first AND $last` and streams chunks sequentially through `SqliteChunkedReadStream` without loading the whole blob into memory.
- **Multipart uploads & sweeps**: Persists multipart sessions and parts in SQLite with full metadata preservation (`ContentEncoding`, `Tier`, `ExpiresAtUtc`, `CustomMetadata`, `Tags`) and cleans expired blobs and abandoned sessions in `SweepExpiredAsync`.

```csharp
using Beskar.Storage.Extensions;
using Beskar.Storage.Sqlite;

builder.Services.AddBeskarStorage(storage => storage
   .AddSqliteStore(new SqliteBlobStoreOptions
   {
      Name = "sqlite",
      ConnectionString = "Data Source=./data/blobs.db",
      ChunkSizeBytes = 256 * 1024,
      EnableWalMode = true,
      AutoCreateSchema = true
   }, isDefault: true));
```

---

## `Beskar.Storage.PostgreSql`

Production PostgreSQL store built on `NpgsqlDataSource`:

- **Validated identifiers & schema isolation**: `PostgreSqlBlobSchema.ValidateIdentifier` enforces strict lowercase ASCII identifiers (`a-z`, `0-9`, `_`, max 48 chars) for `SchemaName` and `TablePrefix`, allowing multiple isolated stores in one database.
- **Ordinal `COLLATE "C"` indexing**: Declares `blob_key TEXT COLLATE "C" PRIMARY KEY` so `ORDER BY`, prefix `LIKE`, and `blob_key > @cursor` pagination match C# `StringComparison.Ordinal` and use the primary-key B-tree index regardless of PostgreSQL server locale.
- **Atomic concurrency**: Enforces `BlobWriteMode.CreateOnly` race-free via conditional `ON CONFLICT ... DO UPDATE ... WHERE expires_utc IS NOT NULL AND expires_utc <= @modified`, and `BlobWriteMode.IfMatch` via `SELECT ... FOR UPDATE`.
- **Full multipart & cascade cleanup**: Supports `IMultipartBlobStore` with `ON DELETE CASCADE` on chunk and multipart part tables, plus transactional `SweepExpiredAsync`.

```csharp
using Beskar.Storage.Extensions;
using Beskar.Storage.PostgreSql;

builder.Services.AddBeskarStorage(storage => storage
   .AddPostgreSqlStore(new PostgreSqlBlobStoreOptions
   {
      Name = "pg",
      ConnectionString = builder.Configuration.GetConnectionString("StorageDb") ?? string.Empty,
      SchemaName = "storage",
      TablePrefix = "app_blob",
      ChunkSizeBytes = 256 * 1024,
      AutoCreateSchema = true
   }, isDefault: true));
```

To manage schema migrations manually instead of auto-creating tables at startup, set `AutoCreateSchema = false` and execute the DDL returned by `PostgreSqlBlobSchema.BuildCreateSchemaSql(schemaName, tablePrefix)`.
