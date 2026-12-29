# Stores, S3 SigV4 & Multi-Store Routing

`Beskar.Storage` unifies local disk, in-memory, S3-compatible object storage, and relational database backends behind `IBlobStore`, `IMultipartBlobStore`, and `ISweepableBlobStore`.

## Core Primitives

- **`BlobKey`**: Validated canonical path using `/` separators (max 1,024 UTF-8 bytes, max 64 segments). Rejects leading/trailing slashes, empty segments (`//`), `.` and `..`, backslashes, control and Unicode bidi override characters, leading/trailing spaces or trailing dots on segments, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`, `LPT1`-`9`). Implements `ISpanParsable<BlobKey>` and `ISpanFormattable`.
- **`StoreName`**: Lowercase ASCII identifier (`1..63` chars, `[a-z0-9]`, `-`, `_`, starting and ending with a letter or digit).
- **`BlobAddress`**: Parsed `store:key` address (`BlobAddress.TryCreate` / `Parse`).
- **`StorageError`**: Structured error record with `[FastEnum]` `StorageErrorCode`, optional `StoreName`, `Key`, and inner exception. Returned via `Result<TSuccess, StorageError>` / `VoidResult<StorageError>` with zero exception-driven control flow.

## Backing Stores in `Beskar.Storage`

### `LocalDiskBlobStore` (1-Binary Local Filesystem)

Persists blobs on disk with zero external services:

- **SHA-256 directory sharding**: Avoids single-directory inode bottlenecks (`objects/{h[0..2]}/{h[2..4]}/`).
- **Crash-atomic generation swaps**: Streams uploads to `.tmp/` with incremental SHA-256 hashing (`bufferSize: 0` over pooled `MemoryOwner<byte>`), moves the generation file into place, atomically replaces the compact binary `BSM1` `.meta` record, and cleans up superseded generations so concurrent Windows and Linux readers never observe torn files or sharing violations.
- **Full feature set**: Byte-range reads (`RangeStart`, `RangeLength`, `SuffixLength`), strong/weak RFC 9110 ETag & HTTP date conditionals, server-side copy, multipart uploads, TTL expiration (`ISweepableBlobStore.SweepExpiredAsync`), and optional `HmacPresignSigner` URLs.

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions
   {
      Name = "local",
      RootDirectory = "./storage/local",
      MaxBlobBytes = 2L * 1024 * 1024 * 1024,
      FlushToDisk = true,
      CleanupOrphansOnStartup = true
   }, isDefault: true));
```

### `InMemoryBlobStore`

Bounded concurrent in-memory store for tests, ephemeral derivative caches, and hot tiers. Enforces `MaxTotalBytes`, `MaxBlobCount`, and `MaxBlobBytes`, supports full byte-range reads, ETag preconditions, multipart uploads, and `SweepExpiredAsync`.

### `S3BlobStore` (Zero-SDK AWS S3 / Cloudflare R2 / MinIO / B2 / SeaweedFS)

Pure-managed S3 client built directly on `HttpClient` and `AwsSigV4Signer` with zero AWS SDK dependency:

- **SigV4 signing & presigning**: Stack-allocated canonical request and string-to-sign encoding, RFC 3986 URI encoding, `UNSIGNED-PAYLOAD`, and STS `X-Amz-Security-Token` support.
- **Automatic multipart uploads**: Streams large payloads across concurrent/sequential `UploadPart` calls when size exceeds `MultipartThresholdBytes` (default `16 MiB`), with automatic `AbortMultipartUpload` on failure.
- **Resilient retries**: Exponential backoff with jitter on `429`, `500`, `502`, `503`, `504`, and transient `HttpRequestException`s.
- **Provider compatibility**: Supports `ForcePathStyle` (`true` for MinIO/LocalStack/SeaweedFS, `false` for virtual-hosted buckets), `encoding-type=url` XML key decoding, `Content-Encoding` metadata round-tripping, `x-amz-meta-*` custom headers, and `KeyPrefix` scoping.

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .AddS3Store(new S3BlobStoreOptions
   {
      Name = "r2",
      Endpoint = new Uri("https://<account>.r2.cloudflarestorage.com"),
      Bucket = "media-prod",
      Region = "auto",
      AccessKeyId = config["R2:AccessKeyId"] ?? string.Empty,
      SecretAccessKey = config["R2:SecretAccessKey"] ?? string.Empty,
      ForcePathStyle = true
   }));
```

## Multi-Store Routing (`BlobStoreRouter`)

`IBlobStoreRouter` manages any number of named `IBlobStore` instances simultaneously:

- **Explicit store targeting**: Pass `storeName: "r2"` or `BlobPutOptions.StoreName` to land a blob on a specific backend.
- **Declarative routing rules**: Match by `KeyPrefix`, `MimePattern` (exact or `image/*` wildcard), `MinBytes`, and `MaxBytes`, ordered by ascending `Priority`.
- **Cross-store streaming transfer**: `CopyAcrossStoresAsync` and `MoveAcrossStoresAsync` stream payloads directly between heterogeneous stores (for example Local Disk to S3 or SQLite to PostgreSQL) with SHA-256 verification before deleting the source on moves.
- **Shielded observers**: Every operation emits a `StorageEvent` to registered `IStorageObserver` instances inside exception-shielded dispatch so failing telemetry never breaks a completed storage operation.

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "hot", RootDirectory = "./data/hot" }, isDefault: true)
   .AddS3Store(s3Options)
   .AddRoutingRule(new StorageRoutingRule { KeyPrefix = "archive/", TargetStoreName = "s3", Priority = 10 })
   .AddRoutingRule(new StorageRoutingRule { MimePattern = "video/*", MinBytes = 10 * 1024 * 1024, TargetStoreName = "s3", Priority = 20 }));
```
