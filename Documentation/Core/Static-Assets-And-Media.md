# Immutable Static Assets & Responsive Media Pipeline

## Pre-Compressed Immutable Static Web Assets (`StaticAssetRegistry`)

`IStaticAssetRegistry` indexes static web assets at startup (or live via `FileSystemWatcher`), computes content-hashed fingerprinted URLs (for example `/assets/site.7c95b2cc62c7.css`), and pre-compresses eligible payloads into **Zstandard (`zstd`)**, **Brotli (`br`)**, and **Gzip (`gzip`)**.

### Supported Sources

- `StaticAssetSource.FromDirectory(physicalRoot, routePrefix)` - physical folder on disk (with optional hot reload via `WatchPhysicalDirectories = true`; external symlinks and dot-files blocked by default).
- `StaticAssetSource.FromEmbeddedResources(assembly, resourcePrefix, routePrefix)` - embedded resources compiled into an assembly.
- `StaticAssetSource.FromMemory(filesByRelativePath, routePrefix)` - in-memory dictionary for generated bundles.
- `StaticAssetSource.FromBlobStore(store, blobKeyPrefix, routePrefix)` - loads assets from any `IBlobStore`.

### Content Negotiation & Caching

- `AcceptEncodingNegotiator.Negotiate(...)` parses RFC 9110 `Accept-Encoding` headers with q-values (`q=0` exclusion, `*` wildcard) in `0 B` allocation (`80.99 ns`).
- Requests matching the content-hashed `FingerprintedPath` return `IsImmutableRequest = true` (`Cache-Control: public, max-age=31536000, immutable`).
- Requests to the unhashed logical path return `Cache-Control: public, max-age=0, must-revalidate` with strong `ETag` and `Last-Modified` validation.

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .ConfigureStaticAssets(new StaticAssetOptions
   {
      EnableZstd = true,
      EnableBrotli = true,
      EnableGzip = true,
      WatchPhysicalDirectories = true
   })
   .AddStaticAssets(StaticAssetSource.FromDirectory("./wwwroot/assets", "/assets")));
```

---

## Responsive Media Pipeline (`ResponsiveMediaPipeline`)

`IMediaPipeline` orchestrates on-demand image derivatives, content-addressed derivative caching, format negotiation (`AVIF` / `WebP` / original via `Accept`), signed ad-hoc transform URLs, and HTML `<picture>` + `srcset` generation.

### Header-Only Probing (`ImageHeaderProber`)

`ImageHeaderProber.Probe(ReadOnlySpan<byte>)` extracts intrinsic width, height, format, and alpha presence directly from leading file bytes (`11.23 ns`) for `PNG`, `JPEG`, `GIF`, `WebP` (`VP8`/`VP8L`/`VP8X`), `AVIF`/`HEIF` (`ispe`), and `BMP` without decoding pixel buffers.

### Pluggable `IImageProcessor`

`Beskar.Storage` intentionally keeps full raster pixel codecs out of the core package so applications never inherit heavy native binaries or third-party image CVEs they do not use.

- **Default (`PassthroughImageProcessor`)**: Probes headers accurately and serves original bytes when `Format == ImageOutputFormat.Original`, returning `UnsupportedMediaFormat` for transcode requests until a custom processor is registered.
- **Custom processor**: Implement `IImageProcessor` using `SkiaSharp`, `SixLabors.ImageSharp`, `NetVips`, or an out-of-process worker, and register it via `UseImageProcessor<TProcessor>()` or `UseImageProcessor(instance)`:

```csharp
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;

public sealed class CustomImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original,
      ImageOutputFormat.WebP,
      ImageOutputFormat.Avif,
      ImageOutputFormat.Png,
      ImageOutputFormat.Jpeg
   };

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => ImageHeaderProber.Probe(sourceBytes);

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      // Decode, enforce dimension/pixel decompression-bomb bounds, resize/crop/blur/sharpen,
      // encode to spec.Format, compute SHA-256 + strong ETag, and return ImageTransformOutput.
      throw new NotImplementedException();
   }
}
```

### Signed Transform URLs & `<picture>` Generation

To prevent resize-flood DoS attacks on public media endpoints, set `RequireSignatureForAdHocTransforms = true` and supply `TransformSigningKey`:

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .UseImageProcessor<CustomImageProcessor>()
   .ConfigureMediaPipeline(new MediaPipelineOptions
   {
      MediaRoutePrefix = "/media",
      DerivativeCacheStoreName = "cache",
      RequireSignatureForAdHocTransforms = true,
      TransformSigningKey = new PresignKeyMaterial("m1", signingKeyBytes)
   }));
```

Generate responsive markup for any stored image:

```csharp
var setResult = await mediaPipeline.BuildResponsiveSetAsync("local", key, presetName: "blog-content", ct: ct);

if (setResult.HasValue)
{
   var html = setResult.Success.RenderPictureHtml("Article Cover", cssClass: "hero-img");
}
```
