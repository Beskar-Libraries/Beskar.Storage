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
