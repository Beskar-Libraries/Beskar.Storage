# Beskar.Storage Documentation

Reference guides for `Beskar.Storage` (`.NET 11`, NativeAOT-ready).

## Core
* [Stores, S3 SigV4 & Multi-Store Routing](Core/Stores-And-Routing.md) - `IBlobStore`, `IMultipartBlobStore`, `ISweepableBlobStore`, `LocalDiskBlobStore`, `InMemoryBlobStore`, zero-SDK `S3BlobStore` (SigV4, `aws-chunked`, flexible checksums), `BlobStoreRouter`, routing rules, and cross-store copy/move.
* [Immutable Static Assets & Responsive Media Pipeline](Core/Static-Assets-And-Media.md) - `StaticAssetRegistry` (Zstd/Brotli/Gzip pre-compression, fingerprinted immutable URLs, directory watching), `ResponsiveMediaPipeline`, `ImageHeaderProber`, signed transform URLs, `<picture>`/`srcset` generation, and custom `IImageProcessor` integration.
* [Source Generator, MIME Security, Presigning & Custom Hosts](Core/Source-Generator-And-Security.md) - `[StorageBucket]`/`[MediaPreset]` codegen (`BSST001`-`BSST010`), `MagicMimeInspector`, `HmacPresignSigner` key rotation, and framework-agnostic `StorageHttpDispatcher`.

## Adapters
* [ASP.NET Core Plugin, 1-Liner Streaming & S3 Gateway (`Beskar.Storage.AspNetCore`)](Adapters/AspNetCore.md) - `MapBeskarStorage`, `BeskarStorageWebHostOptions`, 1-liner website streaming (`BeskarStorageResults.Blob`, `HttpContext.StreamBlobAsync`), REST API, self-hosted S3 SigV4 gateway, health readiness, and `StorageMaintenanceHostedService`.
* [SQLite & PostgreSQL Adapters (`Beskar.Storage.Sqlite`, `Beskar.Storage.PostgreSql`)](Adapters/Databases.md) - chunked database blob storage, WAL concurrency, `COLLATE "C"` ordinal indexing, byte-range chunk projection, multipart uploads, and TTL sweeps.
* [Audit & Distributed Leases (`Beskar.Storage.Audit`, `Beskar.Storage.Leases`)](Adapters/Audit-And-Leases.md) - `BeskarAuditStorageObserver` (`Beskar.Audit` SHA-256 hash-chained trails) and `BeskarLeasesStorageCoordinator` (`Beskar.Leases` single-flight coordination with `LostToken`).
