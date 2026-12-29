# Source Generator, MIME Security, Presigning & Custom Hosts

## Roslyn Source Generator (`Beskar.Storage.Generator`)

Annotate any `partial class` with `[StorageBucket]` and/or `[MediaPreset]` to emit strongly-typed, zero-reflection storage helpers at compile time:

```csharp
using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Contracts.Enums;

[StorageBucket("uploads", StoreName = "local", KeyPrefix = "uploads", MaxBytes = 10_485_760, AllowedMimeTypes = ["image/png", "application/pdf"], DefaultCacheControl = "public, max-age=3600")]
[MediaPreset("hero", Width = 1600, Height = 900, Mode = ImageResizeMode.Cover, Quality = 84, Format = ImageOutputFormat.Avif, ResponsiveWidths = [640, 1280, 1600], DefaultSizes = "100vw", Sharpen = true)]
[MediaPreset("blur-placeholder", Width = 32, Mode = ImageResizeMode.ScaleDown, BlurSigma = 2.5)]
public static partial class SiteStorage;
```

Generated APIs per bucket (`SiteStorage.Uploads`):
- Constants & metadata: `BucketName`, `StoreName`, `KeyPrefix`, `MaxBytes`, `DefaultCacheControl`, `AllowedMimeTypes`.
- Operations: `ResolveKey(relativeKey)`, `CreatePutOptions(...)`, `PutAsync` (`ReadOnlyMemory<byte>` and `Stream`), `OpenReadAsync`, `GetMetadataAsync`, `DeleteAsync`, and `CreatePresignedUrlAsync`.

### Compile-Time Diagnostics

| ID | Severity | Condition |
| :--- | :--- | :--- |
| `BSST001` | Error | Annotated type or enclosing type is not declared `partial`. |
| `BSST002` | Error | Bucket name is empty or contains no alphanumeric characters. |
| `BSST003` | Error | Duplicate bucket identifier (or bucket named `Presets` when presets exist). |
| `BSST004` | Error | Bucket `MaxBytes` is negative. |
| `BSST005` | Error | Preset name is invalid or declared more than once. |
| `BSST006` | Error | Invalid preset dimensions (`Width`/`Height`), `Quality` (`1..100`), `Mode`, `Format`, non-positive `ResponsiveWidths`, or `BlurSigma` (`0..50` / `NaN` / `Infinity`). |
| `BSST007` | Error | Generic catalog type or generic containing type. |
| `BSST008` | Error | `file`-local catalog type or containing type. |
| `BSST009` | Error | Unsafe or invalid `KeyPrefix` (matches `BlobKey` safety rules). |
| `BSST010` | Error | Invalid `StoreName` (matches `StoreName` validation rules). |

---

## Magic-Byte MIME Security (`MagicMimeInspector`)

Every upload inspects leading payload bytes via `PeekableStream` before writing:

- Detects binary signatures (`PNG`, `JPEG`, `GIF`, `WebP`, `AVIF`/`HEIF`, `BMP`, `ICO`, `PDF`, `ZIP`/`Office`, `GZIP`, `ZSTD`, `MP4`, `WebM`, `MP3`, `OGG`, `WAV`, `FLAC`, `WASM`, `PE/MZ`, `ELF`, `Mach-O`) and text/markup (`HTML`, `SVG`, `XML`, `JSON`, `CSS`, `UTF-8` plain text).
- Blocks active web content (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `text/javascript`, `application/javascript`) and executables (`application/x-msdownload`, `application/x-executable`, `application/x-mach-binary`) under `MimePolicy.Default`.
- Rejects declared/extension vs. magic-byte mismatches (`StorageErrorCode.MimeMismatch`) so an attacker cannot disguise HTML or an executable as `.png`.
- Customize rules via `builder.WithMimePolicy(new MimePolicy { ... })` or bypass verification explicitly per upload with `BlobPutOptions.VerifyMagicBytes = false`.

---

## Self-Hosted HMAC Presigned URLs (`HmacPresignSigner`)

`HmacPresignSigner` mints and verifies time-limited, method-bound, store-bound, and optionally `Content-Type` / `Content-Disposition` / `MaxContentLength`-bound URLs for Local Disk, SQLite, PostgreSQL, and In-Memory stores:

- **Key rotation**: Configure multiple `PresignKeyMaterial` entries in `HmacPresignOptions.Keys` with one `ActiveKeyId`; URLs embed `kid=<id>` so old keys continue verifying until retired.
- **Constant-time verification**: `Verify(...)` checks signatures using `CryptographicOperations.FixedTimeEquals` with `0 B` allocation (`598.61 ns`) and millisecond-precision `TimeProvider` expiry checks.
- **Safe key cloning**: DI registrations clone key material per `ServiceProvider` build and zero buffers on disposal.

---

## Framework-Agnostic Custom Hosts (`StorageHttpDispatcher`)

`StorageHttpDispatcher` lives in `Core/Beskar.Storage` with **zero ASP.NET Core dependency**. It accepts a transport-neutral `StorageHttpRequest` and returns a `StorageHttpResponse?` (`null` when a path does not match so your host handles its own routes cleanly).

Use it to embed the storage REST API, presigned execution, responsive media, immutable static assets, and health probes inside `System.Net.HttpListener`, AWS Lambda / Azure Functions, YARP transforms, or custom TCP/HTTP servers. See [Examples/Beskar.Storage.Example.CustomHost](../../Examples/Beskar.Storage.Example.CustomHost/Program.cs) for a complete runnable server.

> **Deployment note:** Like `BeskarStorageWebHostOptions`, `StorageHostOptions.RequireAuthForReads` defaults to `false` and `/health/storage` is unauthenticated. Before exposing any `StorageHttpDispatcher` host to untrusted networks, set `RequireAuthForReads = true`, keep management/health routes internal behind your web app or reverse proxy with TLS and rate limiting, and review the [Production Hosting & Public Exposure Guide](../Adapters/AspNetCore.md#production-hosting--public-exposure-guide).
