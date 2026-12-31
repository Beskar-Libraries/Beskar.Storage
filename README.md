<p align="center">
   <img src="https://raw.githubusercontent.com/Beskar-Libraries/Beskar.Storage/main/Resources/banner.png" alt="Beskar.Storage" width="100%" />
</p>
<p align="center">
   Unified <code>.NET 11</code> blob storage, immutable pre-compressed static web assets, and responsive media pipelines.<br/>
   One <code>IBlobStore</code> swapping cleanly between crash-atomic Local Disk (1-binary), zero-SDK S3/R2/MinIO SigV4, chunked SQLite, and PostgreSQL, with magic-byte MIME verification, HMAC &amp; SigV4 presigned URLs, 1-liner ASP.NET Core streaming, self-hosted S3 gateway, and pluggable <code>IImageProcessor</code> derivatives.<br/>
   Zero reflection and NativeAOT-ready from single binaries to multi-store clusters.<br/><br/>
   <a href="#about">About</a>
   ·
   <a href="#nuget-packages-overview">NuGet Packages</a>
   ·
   <a href="#quick-start">Quick Start</a>
   ·
   <a href="#roslyn-source-generator">Source Generator</a>
   ·
   <a href="#security--nativeaot">Security &amp; NativeAOT</a>
   ·
   <a href="#examples">Examples</a>
   ·
   <a href="#documentation">Documentation</a>
   ·
   <a href="#performance-benchmarks">Performance</a>
</p>
<br/>

---
<br/>

![.NET 11](https://img.shields.io/badge/.NET-11.0-blueviolet)
![Code Poetry](https://img.shields.io/badge/code-is_poetry-orange)
![Issues](https://img.shields.io/github/issues/Beskar-Libraries/Beskar.Storage)
![Repo Size](https://img.shields.io/github/repo-size/Beskar-Libraries/Beskar.Storage.svg)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/LICENSE.md)

## About

- Built for **.NET 11**, NativeAOT-ready, and reflection-free on storage, MIME, signing, and asset serving hot paths.
- **One `IBlobStore`, many backends**: Swap cleanly between crash-atomic `LocalDiskBlobStore` (SHA-256 sharded 1-binary disk store), zero-SDK `S3BlobStore` (AWS S3, Cloudflare R2, MinIO, Backblaze B2, SeaweedFS), bounded `InMemoryBlobStore`, chunked `SqliteBlobStore`, and chunked `PostgreSqlBlobStore` behind a single `IBlobStoreRouter` with prefix/MIME/size routing rules and cross-store streaming copy/move.
- **Span-first hot paths**: `3.90 ns` (`0 B`) PNG magic-byte inspection, `11.23 ns` header-only image dimension probing, `37.21 ns` pre-compressed Zstd static asset lookup, `80.99 ns` (`0 B`) RFC 9110 `Accept-Encoding` negotiation, `598.61 ns` (`0 B`) constant-time HMAC presigned URL verification, and `1.65 us` zero-SDK AWS SigV4 presigning.
- **First-class website file backend**: Drop files into any store and stream them straight back out from custom ASP.NET Core routes with a single `BeskarStorageResults.Blob(...)` or `ctx.StreamBlobAsync(...)` call, getting full RFC 9110 `Range`/`206`/`304`/`412`/`416`, `HEAD`, `ETag`, `Last-Modified`, `Content-Encoding`, and sandbox CSP headers automatically.
- **Configurable web host & framework-agnostic core**: Plug into ASP.NET Core in one line (`app.MapBeskarStorage(...)`) with subpath mounting, per-surface auth hooks, and an S3-compatible SigV4 gateway, or run `StorageHttpDispatcher` directly on `HttpListener`, serverless functions, or custom transports with zero ASP.NET Core dependency.
- **Pluggable responsive media pipeline**: Built-in header probing (`PNG`, `JPEG`, `GIF`, `WebP`, `AVIF`, `BMP`), signed transform URLs, derivative caching, `<picture>`/`srcset` generation, and an `IImageProcessor` hook so you can plug in your preferred codec (`SkiaSharp`, `ImageSharp`, `NetVips`, or custom workers) without pulling vulnerable image dependencies into the core library.
- **Native Beskar ecosystem adapters**: Optional packages for ASP.NET Core, SQLite, PostgreSQL, `Beskar.Audit` (SHA-256 hash-chained trails), and `Beskar.Leases` (cluster-wide single-flight coordination).

---

## NuGet Packages Overview

| Package / Project | Description | NuGet Link |
| :--- | :--- | :--- |
| **Beskar.Storage** | Core engine: `LocalDiskBlobStore`, `InMemoryBlobStore`, zero-SDK `S3BlobStore` (SigV4, `aws-chunked`, flexible checksums), `BlobStoreRouter`, `MagicMimeInspector`, `ImageHeaderProber`, `HmacPresignSigner`, `StaticAssetRegistry` (Zstd/Brotli/Gzip), `ResponsiveMediaPipeline`, `StorageHttpDispatcher`, and bundled Roslyn source generator. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.svg)](https://www.nuget.org/packages/Beskar.Storage/) |
| **Beskar.Storage.Contracts** | Lightweight zero-reflection contracts: `IBlobStore`, `IMultipartBlobStore`, `ISweepableBlobStore`, `IBlobStoreRouter`, `IImageProcessor`, `IMediaPipeline`, `IStaticAssetRegistry`, `BlobKey`, `StoreName`, `BlobAddress`, `StorageError`, attributes, and `[FastEnum]` enums. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.Contracts.svg)](https://www.nuget.org/packages/Beskar.Storage.Contracts/) |
| **Beskar.Storage.AspNetCore** | Configurable ASP.NET Core plugin (`MapBeskarStorage`), 1-liner website streaming helpers (`BeskarStorageResults.Blob`, `HttpContext.StreamBlobAsync`), REST API, immutable static assets, responsive media endpoints, self-hosted S3 SigV4 gateway, health probes, and `StorageMaintenanceHostedService`. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.AspNetCore.svg)](https://www.nuget.org/packages/Beskar.Storage.AspNetCore/) |
| **Beskar.Storage.Sqlite** | Single-binary chunked SQLite `IMultipartBlobStore` + `ISweepableBlobStore` with WAL concurrency, case-sensitive primary-key prefix scans, chunk-targeted byte-range streaming, conditional writes, and TTL sweeps. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.Sqlite.svg)](https://www.nuget.org/packages/Beskar.Storage.Sqlite/) |
| **Beskar.Storage.PostgreSql** | Chunked PostgreSQL `IMultipartBlobStore` + `ISweepableBlobStore` with validated schema/table identifiers, `COLLATE "C"` ordinal indexing, race-free `CreateOnly`, byte-range chunk projection, multipart `ON DELETE CASCADE`, and TTL sweeps. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.PostgreSql.svg)](https://www.nuget.org/packages/Beskar.Storage.PostgreSql/) |
| **Beskar.Storage.Audit** | `BeskarAuditStorageObserver` routing blob mutations, presign grants, cross-store moves, maintenance sweeps, and security rejections (`MimeMismatch`, `Unauthorized`, `SignatureInvalid`, `DecompressionBomb`) into `Beskar.Audit` SHA-256 hash chains. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.Audit.svg)](https://www.nuget.org/packages/Beskar.Storage.Audit/) |
| **Beskar.Storage.Leases** | `BeskarLeasesStorageCoordinator` backed by `Beskar.Leases` preventing duplicate concurrent media transcodes or sweeps across cluster nodes with `ILeaseHandle.LostToken` cancellation. | [![NuGet Version](https://img.shields.io/nuget/v/Beskar.Storage.Leases.svg)](https://www.nuget.org/packages/Beskar.Storage.Leases/) |

---

## Quick Start

### 1. Declare a Compile-Time Storage Catalog

```csharp
using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Contracts.Enums;

[StorageBucket("avatars", StoreName = "local", KeyPrefix = "avatars", MaxBytes = 5_242_880, AllowedMimeTypes = ["image/png", "image/webp"])]
[StorageBucket("documents", StoreName = "s3", KeyPrefix = "docs")]
[MediaPreset("avatar", Width = 256, Height = 256, Mode = ImageResizeMode.Cover, Quality = 82, Format = ImageOutputFormat.WebP, ResponsiveWidths = [128, 256], DefaultSizes = "128px", Sharpen = true)]
[MediaPreset("lqip", Width = 32, Mode = ImageResizeMode.ScaleDown, Quality = 60, BlurSigma = 2.5)]
public static partial class AppStorage;
```

At compile time, `Beskar.Storage.Generator` emits strongly-typed `AppStorage.Avatars`, `AppStorage.Documents`, and `AppStorage.Presets` helpers with zero reflection:

```csharp
var putResult = await AppStorage.Avatars.PutAsync(router, "user-42.png", pngBytes, "image/png", ct: ct);

if (putResult.Failed)
{
   Console.WriteLine($"Upload rejected ({putResult.Error.Code}): {putResult.Error.Message}");
   return;
}

Console.WriteLine($"Stored {putResult.Success.Key} (ETag={putResult.Success.ETag})");
```

### 2. Configure Multi-Store Routing & ASP.NET Core Endpoints

```csharp
using System.Globalization;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.S3;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;

builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "local", RootDirectory = "./data/blobs" }, isDefault: true)
   .AddSqliteStore(new SqliteBlobStoreOptions { Name = "db", ConnectionString = "Data Source=./data/blobs.db" })
   .AddS3Store(new S3BlobStoreOptions
   {
      Name = "s3",
      Endpoint = new Uri("https://s3.us-east-1.amazonaws.com"),
      Bucket = "my-bucket",
      Region = "us-east-1",
      AccessKeyId = builder.Configuration["S3:AccessKeyId"] ?? string.Empty,
      SecretAccessKey = builder.Configuration["S3:SecretAccessKey"] ?? string.Empty
   })
   .AddMaintenanceSweeper());

var app = builder.Build();

// Optional one-line plugin for REST API, static assets, media, health, and S3 gateway
app.MapBeskarStorage(host =>
{
   host.BasePath = "/storage";
   host.Api = new StorageApiOptions { ApiKey = builder.Configuration["Storage:ApiKey"] };
});

// Or use Beskar.Storage strictly as your website's file backend with 1-liner streaming
app.MapMethods("/files/{*key}", ["GET", "HEAD"], async (HttpContext ctx, string key) =>
{
   // Perform your own app/tenant authorization here
   var keyResult = BlobKey.TryCreate(key);

   if (keyResult.Failed)
   {
      ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
      return;
   }

   await ctx.StreamBlobAsync(keyResult.Success, storeName: "local", contentDisposition: "inline", ct: ctx.RequestAborted);
});

app.MapGet("/avatars/{userId}", (string userId) =>
   BeskarStorageResults.Blob(BlobKey.Parse($"avatars/{userId}.webp", CultureInfo.InvariantCulture), storeName: "local"));
```

### 3. Plug In a Custom `IImageProcessor` (Optional)

By default, `ResponsiveMediaPipeline` uses `PassthroughImageProcessor` (header-only dimension probing with zero external image codec dependencies). Register your own `IImageProcessor` implementation (`SkiaSharp`, `ImageSharp`, `NetVips`, or an external worker) when you need live pixel resizing or WebP/AVIF transcoding:

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "media", RootDirectory = "./data/media" })
   .UseImageProcessor<MyCustomImageProcessor>());
```

---

## Roslyn Source Generator

`Beskar.Storage.Generator` targets `netstandard2.0` (strictly incremental, value-equatable pipeline specs, zero unpackaged dependencies) and bundles directly into `Beskar.Storage` (flowing transitively through `Beskar.Storage.AspNetCore`).

For every `[StorageBucket]` and `[MediaPreset]` catalog class it emits:

- **Typed Bucket Helpers (`<Catalog>.<BucketName>`)**: `BucketName`, `StoreName`, `KeyPrefix`, `MaxBytes`, `DefaultCacheControl`, `AllowedMimeTypes`, `ResolveKey`, `CreatePutOptions`, `PutAsync` (`ReadOnlyMemory<byte>` and `Stream`), `OpenReadAsync`, `GetMetadataAsync`, `DeleteAsync`, and `CreatePresignedUrlAsync`.
- **Typed Preset Catalog (`<Catalog>.Presets`)**: Strongly-typed `MediaPreset` properties (including `Sharpen`, `BlurSigma`, `ResponsiveWidths`, and `DefaultSizes`) plus `Presets.All`.
- **Compile-time diagnostics `BSST001`-`BSST010`**:
  - `BSST001`: Catalog type or containing type must be declared `partial`.
  - `BSST002` / `BSST003`: Invalid or duplicate bucket name (including collision with `Presets`).
  - `BSST004`: Negative `MaxBytes`.
  - `BSST005` / `BSST006`: Invalid/duplicate preset name or invalid dimensions, `Quality` (`1..100`), `Mode`, `Format`, non-positive `ResponsiveWidths`, or `BlurSigma` (`0..50`).
  - `BSST007` / `BSST008`: Generic or `file`-local catalog type/container not supported.
  - `BSST009` / `BSST010`: Unsafe `KeyPrefix` (traversal, forbidden characters, bidi overrides, Windows reserved device names) or invalid `StoreName`.

---

## Security & NativeAOT

- **Path-traversal-proof keys**: `BlobKey` enforces canonical forward-slash paths, rejects `.`/`..`, backslashes, NUL/control/bidi characters, leading/trailing spaces or trailing dots, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`, `LPT1`-`9`) across POSIX, Windows, SQL, and S3.
- **Magic-byte MIME verification**: `MagicMimeInspector` inspects leading bytes before committing writes, blocks extension/content spoofing, rejects dangerous active web types (`text/html`, `image/svg+xml`, JavaScript) by default, and emits `X-Content-Type-Options: nosniff` + `Content-Security-Policy: default-src 'none'; sandbox` on served active blobs.
- **Constant-time verification & key zeroization**: `HmacPresignSigner`, `AwsSigV4Signer`, `MediaTransformUrlSigner`, `StorageHttpHelpers`, and SHA-256 checksum checks compare digests via `CryptographicOperations.FixedTimeEquals` and zero key material inside `finally` / `Dispose` blocks.
- **Fail-closed defaults**: HTTP write endpoints default to `RequireAuthForWrites = true` (rejecting requests if no API key or `AuthorizeAsync` hook is configured), headers reject CR/LF injection, and streaming uploads enforce hard byte ceilings even on chunked requests without `Content-Length`.
- **Zero-reflection NativeAOT**: All contracts, stores, SigV4 signing, XML/JSON codecs, `FromConfiguration` binding, and source-generated catalogs are reflection-free and verified with `IsAotCompatible=true` and `EnableTrimAnalyzer=true`.

---

## Examples

Runnable end-to-end samples live in [`Examples/`](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples) alongside the self-hosted server in [`Host/Beskar.Storage.Server`](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Host/Beskar.Storage.Server):

- [**Core (`Beskar.Storage.Example.Core`)**](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples/Beskar.Storage.Example.Core): Source-generated `[StorageBucket]`/`[MediaPreset]` catalog, multi-store routing, cross-store copy, magic-byte MIME spoof rejection, suffix byte ranges, HMAC presigned URLs, and pre-compressed Zstd/Brotli static assets.
- [**ASP.NET Core (`Beskar.Storage.Example.AspNetCore`)**](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples/Beskar.Storage.Example.AspNetCore): `MapBeskarStorage` with `BasePath`, custom website routes using `BeskarStorageResults.Blob` (`206`) and `HttpContext.StreamBlobAsync` (`304`), scoped read-only S3 SigV4 gateway, health probes, and immutable static assets.
- [**Custom Host (`Beskar.Storage.Example.CustomHost`)**](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples/Beskar.Storage.Example.CustomHost): Framework-agnostic `StorageHttpDispatcher` invoked directly in-process and hosted on `System.Net.HttpListener` with zero ASP.NET Core dependency.
- [**Audit & Leases (`Beskar.Storage.Example.AuditAndLeases`)**](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples/Beskar.Storage.Example.AuditAndLeases): Chunked `SqliteBlobStore`, tamper-evident `Beskar.Audit` hash-chained trails (`storage.put`, `storage.mime_rejected`), and `Beskar.Leases` exclusive multipart upload coordination.
- [**Media Pipeline (`Beskar.Storage.Example.MediaPipeline`)**](https://github.com/Beskar-Libraries/Beskar.Storage/tree/main/Examples/Beskar.Storage.Example.MediaPipeline): Custom pluggable `IImageProcessor` implementation wired into `ResponsiveMediaPipeline` with derivative caching, signed transform URLs, tamper rejection, and `<picture>` HTML output.

---

## Documentation

Detailed reference guides live in [`Documentation/`](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/README.md):

- **Core Guides**
  - [Stores, S3 SigV4 & Multi-Store Routing](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Core/Stores-And-Routing.md)
  - [Immutable Static Assets & Responsive Media Pipeline](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Core/Static-Assets-And-Media.md)
  - [Source Generator, MIME Security, Presigning & Custom Hosts](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Core/Source-Generator-And-Security.md)
- **Adapter Guides**
  - [ASP.NET Core Plugin, 1-Liner Streaming & S3 Gateway (`Beskar.Storage.AspNetCore`)](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Adapters/AspNetCore.md)
  - [SQLite & PostgreSQL Adapters (`Beskar.Storage.Sqlite`, `Beskar.Storage.PostgreSql`)](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Adapters/Databases.md)
  - [Audit & Distributed Leases (`Beskar.Storage.Audit`, `Beskar.Storage.Leases`)](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/Documentation/Adapters/Audit-And-Leases.md)

---

## Performance Benchmarks

> [!NOTE]
> **Reference Machine:**
> CPU: AMD Ryzen 9 9950X3D2 (16 cores / 32 threads),
> Memory: 64 GB DDR5,
> Runtime: `.NET 11.0.0` (`X64 RyuJIT x86-64-v4`)
>
> **Method:** BenchmarkDotNet `v0.16.0-preview.2` `ShortRun` (`[MemoryDiagnoser]`).
> **Reproduce:** Run `dotnet run -c Release --project Benchmarks/Beskar.Storage.Benchmarks -- --filter "*"`.

### Hot Paths (`StorageHotPathBenchmarks`)

| Operation | Mean | Allocated |
| :--- | ---: | ---: |
| **`MagicByteInspectPng`** | **3.90 ns** | **0 B** |
| **`HeaderProbePng`** | **11.23 ns** | **40 B** |
| **`StaticAssetResolveZstd`** | **37.21 ns** | **48 B** |
| **`BlobKeyValidate`** | **62.70 ns** | **104 B** |
| **`AcceptEncodingNegotiate`** | **80.99 ns** | **0 B** |
| **`MemoryStoreOpenRead4K`** | **108.27 ns** | **128 B** |
| **`HmacPresignGenerate`** | **497.84 ns** | **512 B** |
| **`HmacPresignVerify`** | **598.61 ns** | **0 B** |
| **`SigV4PresignUrl`** | **1.65 us** | **3,408 B** |
| **`SigV4VerifyRequest`** | **1.67 us** | **2,216 B** |
| **`SigV4SignHttpRequest`** | **1.78 us** | **2,104 B** |
| **`MemoryStorePut4K`** | **1.98 us** | **4,632 B** |
| **`S3ChecksumCrc32C4K`** | **5.94 us** | **0 B** |

### Persistent Backends (`StorageBackendBenchmarks`)

| Operation | Mean | Allocated |
| :--- | ---: | ---: |
| **`SqliteOpenRead4K`** | **17.09 us** | **8.73 KB** |
| **`SqliteRangeReadMidChunk4K`** *(offset 200,000 of 512 KiB)* | **19.86 us** | **68.86 KB** |
| **`SqlitePut4K`** *(WAL transactional)* | **102.96 us** | **15.73 KB** |
| **`LocalDiskOpenRead4K`** *(Windows NTFS)* | **360.80 us** | **7.86 KB** |
| **`LocalDiskPut4K`** *(crash-atomic write + metadata swap)* | **1,580.60 us** | **12.51 KB** |

---

## License

Beskar.Storage is free, source-available software licensed under the [MIT + No Capture License (MITNC-1.1)](https://github.com/Beskar-Libraries/Beskar.Storage/blob/main/LICENSE.md).

Disclaimer: Beskar.Storage is an independent, free, source-available software project and is not affiliated with, endorsed by, or sponsored by The Walt Disney Company or Lucasfilm Ltd.
