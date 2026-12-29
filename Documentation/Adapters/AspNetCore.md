# ASP.NET Core Adapter (`Beskar.Storage.AspNetCore`)

`Beskar.Storage.AspNetCore` turns `Beskar.Storage` into a drop-in ASP.NET Core plugin with 1-liner custom website streaming, configurable endpoint groups, a self-hosted S3 SigV4 gateway, health readiness, and background TTL sweeping.

## 1-Liner Blob Streaming for Website Engines

When your website engine manages its own URLs, user sessions, and authorization logic, use `BeskarStorageResults.Blob(...)` or `HttpContext.StreamBlobAsync(...)` to stream files straight from any backing store without buffering full files in memory:

```csharp
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Primitives;

// Minimal API IResult 1-liner
app.MapMethods("/public-files/{*key}", ["GET", "HEAD"], (string key) =>
{
   var keyResult = BlobKey.TryCreate(key);
   return keyResult.Failed
      ? Results.BadRequest(keyResult.Error.Message)
      : BeskarStorageResults.Blob(keyResult.Success, storeName: "local", contentDisposition: "inline");
});

// Custom authorization + HttpContext streaming
app.MapMethods("/tenant/{tenantId}/files/{*key}", ["GET", "HEAD"], async (HttpContext ctx, string tenantId, string key) =>
{
   if (!IsUserAuthorizedForTenant(ctx.User, tenantId))
   {
      ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
      return;
   }

   var keyResult = BlobKey.Combine(tenantId, key);

   if (keyResult.Failed)
   {
      ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
      return;
   }

   await ctx.StreamBlobAsync(keyResult.Success, storeName: "local", contentDisposition: "attachment", ct: ctx.RequestAborted);
});
```

Both helpers automatically handle:
- `HEAD` requests via `GetMetadataAsync` without opening the payload stream.
- Single byte-range requests (`Range: bytes=0-1023`, `bytes=500-`, `bytes=-512`) returning `206 Partial Content` + `Content-Range`, or `416 Range Not Satisfiable` + `Content-Range: bytes */total`.
- RFC 9110 conditional headers (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`) returning `304 Not Modified` or `412 Precondition Failed`.
- Security and caching headers: `ETag`, `Last-Modified`, `Accept-Ranges: bytes`, `Cache-Control`, `Content-Disposition`, `Content-Encoding`, `X-Content-Type-Options: nosniff`, `X-Beskar-Sha256`, and `Content-Security-Policy: default-src 'none'; sandbox` on active web content.

If you already called `store.OpenReadAsync(...)` yourself, call `await ctx.StreamBlobResultAsync(readResult)` to stream and dispose the handle cleanly.

---

## One-Line Host Composition (`MapBeskarStorage`)

Mount any subset of storage endpoints under an optional `BasePath`, bind from `IConfiguration` without reflection, and attach ASP.NET Core conventions (`RequireAuthorization`, `RequireCors`, `RequireRateLimiting`) per surface:

```csharp
var storageGroup = app.MapBeskarStorage(host =>
{
   host.BasePath = "/storage";
   host.EnableApi = true;
   host.EnableMedia = true;
   host.EnableStaticAssets = true;
   host.EnableHealth = true;
   host.EnableS3Gateway = true;

   host.Api = new StorageApiOptions
   {
      RoutePrefix = "/api/storage",
      ApiKey = builder.Configuration["Storage:ApiKey"],
      RequireAuthForWrites = true,
      RequireAuthForReads = false
   };

   host.ConfigureApiEndpoints = api => api.RequireRateLimiting("uploads");
   host.S3Gateway = new S3GatewayOptions
   {
      RoutePrefix = "/s3",
      Region = "us-east-1",
      Credentials =
      [
         new S3GatewayCredential
         {
            AccessKeyId = "svc-reader",
            SecretAccessKey = builder.Configuration["S3Gateway:ReaderSecret"] ?? string.Empty,
            AllowedBuckets = new HashSet<string>(StringComparer.Ordinal) { "local" },
            ReadOnly = true
         }
      ]
   };
});
```

Or bind directly from `appsettings.json` (100% reflection-free):

```csharp
app.MapBeskarStorage(builder.Configuration.GetSection("Storage:WebHost"));
```

Individual surfaces can also be mapped standalone via `MapBeskarStorageApi`, `MapBeskarMedia`, `MapBeskarStaticAssets`, `MapBeskarStorageHealth`, and `MapBeskarS3Gateway`.

---

## Self-Hosted S3 SigV4 Gateway (`MapBeskarS3Gateway`)

Exposes every registered `IBlobStore` as a standard S3-compatible bucket accessible by AWS SDKs, AWS CLI, MinIO `mc`, `rclone`, or `Beskar.Storage`'s own `S3BlobStore`:

- **Authentication & RBAC**: Multi-credential SigV4 verification (headers and query-string presigned URLs), optional STS `SessionToken`, per-credential `AllowedBuckets`, and `ReadOnly` accounts.
- **Operations**: `ListBuckets`, `HeadBucket`, `ListObjectsV2` (`prefix`, `delimiter`, `start-after`, `continuation-token`, `max-keys`, `encoding-type=url`), `PutObject`, `GetObject` (`Range`, `response-content-disposition`, conditionals), `HeadObject`, `DeleteObject`, batch `DeleteObjects`, `CopyObject` (`x-amz-metadata-directive`), and full multipart upload lifecycle.
- **Wire integrity**: Supports `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (`aws-chunked`), `Content-MD5`, and flexible checksums (`CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`).

---

## Background Maintenance Sweeper

Register `StorageMaintenanceHostedService` to periodically invoke `ISweepableBlobStore.SweepExpiredAsync` across all sweepable stores (coordinated across cluster nodes automatically when `Beskar.Storage.Leases` is registered):

```csharp
builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "local", RootDirectory = "./data" })
   .AddMaintenanceSweeper(new StorageMaintenanceOptions
   {
      SweepInterval = TimeSpan.FromMinutes(15)
   }));
```

---

## Production Hosting & Public Exposure Guide

Treat `Beskar.Storage.Server` and `MapBeskarStorage(...)` like a self-hosted object store (such as MinIO or S3): **do not expose the default configuration directly to the public internet.** Keep management and admin surfaces internal behind a real web application, and place a reverse proxy or CDN (Caddy, Nginx, Cloudflare, YARP) in front of any public delivery surface.

### Why Default Settings Should Not Be Exposed Directly

- **Public reads and enumeration by default**: `StorageApiOptions.RequireAuthForReads` (and `StorageHostOptions.RequireAuthForReads`) defaults to `false`. Leaving it unset exposes `GET /api/storage/stores`, `GET /api/storage/list/{store}`, `GET`/`HEAD /api/storage/blobs/{store}/{*key}`, `/api/storage/assets`, and `/api/storage/presets` without authentication.
- **Unauthenticated health diagnostics**: `GET /health/storage` has no built-in authentication and returns store names, provider types, latency, blob counts, byte usage, and backend error messages.
- **Coarse REST API authorization**: `StorageApiOptions.ApiKey` is a single shared admin credential with full access across all stores (including `DELETE /prefix/{store}?confirmAll=true` and `POST /transfer`). Per-user or multi-tenant isolation requires your own application routes or custom `AuthorizeAsync` / ASP.NET Core authorization policies (`ConfigureApiEndpoints`).
- **Edge & DoS hardening lives at the proxy/host layer**: `Host/Beskar.Storage.Server` does not configure TLS termination, HSTS, forwarded headers, or rate limiting, and sets Kestrel's request body limit to `MaxUploadBytes` (`512 MiB` by default).
- **S3 gateway buffers request bodies in memory**: `MapBeskarS3Gateway` reads upload bodies into memory up to `S3GatewayOptions.MaxRequestBodyBytes` (default `256 MiB`) to verify SigV4/checksum integrity. Under untrusted public traffic, concurrent large uploads can exhaust RAM unless `MaxRequestBodyBytes` is lowered and concurrency/rate limits are enforced at the edge.
- **Standalone server media defaults**: Although `MediaPipelineOptions.RequireSignatureForAdHocTransforms` defaults to `true` in C#, `Host/Beskar.Storage.Server/appsettings.json` sets it to `false` and leaves `AllowedStores` unset (denying only `cache`). If a real `IImageProcessor` is registered, public `/media` endpoints without signatures are vulnerable to CPU and derivative-cache amplification DoS.

### Recommended Deployment Topologies

1. **Embed inside your ASP.NET Core web app (recommended for most apps)**
   - Register `AddBeskarStorage(...)` in-process instead of exposing `Beskar.Storage.Server`.
   - Serve private or tenant-scoped files through your own authenticated routes using `ctx.StreamBlobAsync(...)` or `BeskarStorageResults.Blob(...)`.
   - Map only `MapBeskarStaticAssets()` and (if needed) `MapBeskarMedia(...)` with `AllowedStores` and `RequireSignatureForAdHocTransforms = true`, behind a reverse proxy or CDN.

2. **Internal storage service + reverse proxy/CDN for delivery only (recommended for dedicated storage hosts)**
   - Run `Beskar.Storage.Server` on a private network (loopback, VPC, or internal Docker network) with `RequireAuthForReads = true` and strong production secrets.
   - Put your real web application in front to enforce user sessions, tenant prefix boundaries, quotas, and minting of short-lived presigned URLs.
   - If browsers need direct-to-storage uploads or downloads, terminate TLS and enforce rate limits at a reverse proxy/CDN and expose **only** the public delivery paths:
     - `/api/storage/signed/*` (short-lived HMAC presigned URLs over HTTPS; note that presigned URLs are stateless bearer tokens until expiry)
     - `/assets/*` (pre-compressed immutable static assets)
     - `/media/*` (only with `RequireSignatureForAdHocTransforms = true` and an explicit `AllowedStores` allowlist scoped to a dedicated public store)
   - **Block at the reverse proxy**: `/api/storage/stores`, `/api/storage/list/*`, `/api/storage/blobs/*`, `/api/storage/upload/*`, `/api/storage/presign`, `/api/storage/transfer`, `/api/storage/prefix/*`, `/api/storage/multipart/*`, `/health/storage`, and `/s3`.
   - **Serve user-uploaded blobs from a dedicated origin/subdomain** (for example `files.example.com` instead of `app.example.com`) so application cookies and storage tokens are never shared with user uploads.

3. **Public S3 gateway or public API (advanced)**
   - Always place a reverse proxy/WAF with TLS, connection limits, and rate limiting in front.
   - Set `RequireAuthForReads = true`, disable or protect `EnableHealth` (via `ConfigureHealthEndpoints`), wire real authorization on `ConfigureApiEndpoints` or `AuthorizeAsync`, scope S3 accounts via `S3Gateway.Credentials` (`AllowedBuckets`, `ReadOnly`), and lower `S3Gateway.MaxRequestBodyBytes` (for example `16-32 MiB`) to bound per-request memory usage.
