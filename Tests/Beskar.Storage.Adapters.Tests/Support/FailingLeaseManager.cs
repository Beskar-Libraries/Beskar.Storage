using Beskar.Leases.Contracts.Enums;
using Beskar.Leases.Contracts.Interfaces;
using Beskar.Leases.Contracts.Models;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Leases.Storage;
using Beskar.Memory.Results;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class FailingLeaseManager : ILeaseManager
{
   public string OwnerId => "failing-node";

   public ILeaseStore Store { get; } = new InMemoryLeaseStore();

   public LeaseManagerOptions Options { get; } = new();

   public ValueTask<Result<ILeaseHandle, LeaseError>> AcquireAsync(
      LeaseResource resource,
      LeaseMode mode = LeaseMode.Exclusive,
      int maxConcurrency = 1,
      LeaseAcquireOptions options = default,
      CancellationToken ct = default)
      => ValueTask.FromResult(new Result<ILeaseHandle, LeaseError>(LeaseError.Timeout(resource)));

   public ValueTask<Result<ILeaseHandle, LeaseError>> TryAcquireAsync(
      LeaseResource resource,
      LeaseMode mode = LeaseMode.Exclusive,
      int maxConcurrency = 1,
      LeaseAcquireOptions options = default,
      CancellationToken ct = default)
      => ValueTask.FromResult(new Result<ILeaseHandle, LeaseError>(LeaseError.AlreadyHeld(resource)));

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
