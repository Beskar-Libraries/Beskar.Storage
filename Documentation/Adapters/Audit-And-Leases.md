# Audit & Distributed Leases Adapters

## Tamper-Evident Audit Logging (`Beskar.Storage.Audit`)

`BeskarAuditStorageObserver` bridges `IStorageObserver` to `Beskar.Audit.Contracts.Interfaces.IAuditRecorder`, recording storage lifecycle events into a SHA-256 hash-chained audit trail without coupling `Beskar.Storage` core to any audit sink.

### Registration

```csharp
using Beskar.Audit.DependencyInjection;
using Beskar.Storage.Audit;
using Beskar.Storage.Extensions;

builder.Services.AddBeskarAudit().AddLiveStream();

builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "local", RootDirectory = "./data" })
   .UseBeskarAudit(recordReads: false));
```

### Event Codes & Severity Mapping

- **Canonical snake_case codes**: `storage.put`, `storage.get`, `storage.head`, `storage.delete`, `storage.copy`, `storage.move`, `storage.presign`, `storage.mime_rejected`, `storage.media_transform`, `storage.static_asset_served`, `storage.delete_by_prefix`, and `storage.sweep`.
- **Severity classification**:
  - `AuditSeverity.Security` for `MimeRejected` and security error codes (`MimeMismatch`, `DisallowedContentType`, `Unauthorized`, `SignatureInvalid`, `SignatureExpired`, `DecompressionBomb`).
  - `AuditSeverity.Info` for successful operations.
  - `AuditSeverity.Warning` for non-security failures (such as `NotFound` or `PreconditionFailed`).
- **Structured fields**: `store`, `key`, `bytes`, `duration_ms`, `succeeded`, plus optional `content_type`, `destination_store`, `destination_key`, `error_code`, and `error_message`. Set `recordReads: false` (default) to skip high-volume `Get`/`Head`/`StaticAssetServed` events while auditing all mutations and security denials.

---

## Cluster Single-Flight Coordination (`Beskar.Storage.Leases`)

`BeskarLeasesStorageCoordinator` implements `IStorageDistributedCoordinator` using `Beskar.Leases.Contracts.Interfaces.ILeaseManager` so multi-node deployments avoid duplicate concurrent image transcodes or overlapping TTL maintenance sweeps.

### Registration

```csharp
using Beskar.Leases.DependencyInjection;
using Beskar.Storage.Extensions;
using Beskar.Storage.Leases;

builder.Services.AddBeskarLeases();

builder.Services.AddBeskarStorage(storage => storage
   .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "media", RootDirectory = "./data/media" })
   .UseBeskarLeasesCoordinator(scope: "beskar-storage"));
```

### Safety Guarantees

- **Lease-loss cancellation**: Links caller `CancellationToken` with `ILeaseHandle.LostToken` so work cancels immediately if a lease is revoked or expires mid-operation.
- **Arbitrary key lengths**: Long `BlobKey` resource strings exceeding `LeaseValidation.MaxSegmentLength` are deterministically hashed into `sha256-<hex>` lease keys using stack-allocated buffers so coordination never fails on deeply nested paths.
- **Fail-fast scope validation**: Validates the lease `scope` against `LeaseValidation` at startup.
