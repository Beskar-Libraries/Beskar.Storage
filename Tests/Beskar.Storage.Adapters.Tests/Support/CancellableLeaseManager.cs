using Beskar.Leases.Contracts.Enums;
using Beskar.Leases.Contracts.Interfaces;
using Beskar.Leases.Contracts.Models;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Leases.Storage;
using Beskar.Memory.Results;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class CancellableLeaseManager : ILeaseManager
{
   public LeaseResource? LastAcquiredResource { get; private set; }

   public CancellableLeaseHandle? LastHandle { get; private set; }

   public string OwnerId => "test-node";

   public ILeaseStore Store { get; } = new InMemoryLeaseStore();

   public LeaseManagerOptions Options { get; } = new();

   public ValueTask<Result<ILeaseHandle, LeaseError>> AcquireAsync(
      LeaseResource resource,
      LeaseMode mode = LeaseMode.Exclusive,
      int maxConcurrency = 1,
      LeaseAcquireOptions options = default,
      CancellationToken ct = default)
   {
      LastAcquiredResource = resource;
      var handle = new CancellableLeaseHandle(resource, options.Ttl ?? TimeSpan.FromSeconds(10));
      LastHandle = handle;
      return ValueTask.FromResult(new Result<ILeaseHandle, LeaseError>(handle));
   }

   public ValueTask<Result<ILeaseHandle, LeaseError>> TryAcquireAsync(
      LeaseResource resource,
      LeaseMode mode = LeaseMode.Exclusive,
      int maxConcurrency = 1,
      LeaseAcquireOptions options = default,
      CancellationToken ct = default)
      => AcquireAsync(resource, mode, maxConcurrency, options, ct);

   public ValueTask<Result<IMultiLeaseHandle, LeaseError>> AcquireAllAsync(
      IReadOnlyList<LeaseResource> resources,
      LeaseAcquireOptions options = default,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask<Result<IReadOnlyList<LeaseSnapshot>, LeaseError>> InspectAsync(
      LeaseResource resource,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask<Result<IReadOnlyList<LeaseSnapshot>, LeaseError>> ListActiveAsync(
      LeaseResourceKind? kindFilter = null,
      string? scopePrefix = null,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask<Result<IReadOnlyList<LeaseSnapshot>, LeaseError>> ListByOwnerAsync(
      string ownerId,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask<Result<int, LeaseError>> ForceRevokeAsync(
      LeaseResource resource,
      string? leaseId = null,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public ValueTask<Result<int, LeaseError>> RevokeByOwnerAsync(
      string ownerId,
      CancellationToken ct = default)
      => throw new NotSupportedException();

   public IDisposable Subscribe(ILeaseObserver observer) => throw new NotSupportedException();

   public ValueTask<Result<int, LeaseError>> PurgeExpiredAsync(CancellationToken ct = default)
      => ValueTask.FromResult(new Result<int, LeaseError>(0));

   public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
