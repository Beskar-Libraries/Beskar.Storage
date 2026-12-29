using Beskar.Leases.Contracts.Enums;
using Beskar.Leases.Contracts.Interfaces;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Memory.Results;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class CancellableLeaseHandle : ILeaseHandle
{
   private readonly CancellationTokenSource _lostCts = new();

   public CancellableLeaseHandle(LeaseResource resource, TimeSpan ttl)
   {
      Resource = resource;
      AcquiredAtUtc = DateTimeOffset.UtcNow;
      ExpiresAtUtc = AcquiredAtUtc + ttl;
   }

   public LeaseResource Resource { get; }

   public LeaseMode Mode => LeaseMode.Exclusive;

   public string OwnerId => "test-node";

   public string LeaseId => "lease-1";

   public FencingToken FencingToken => new(1);

   public DateTimeOffset AcquiredAtUtc { get; }

   public DateTimeOffset ExpiresAtUtc { get; }

   public CancellationToken LostToken => _lostCts.Token;

   public bool IsLost => _lostCts.IsCancellationRequested;

   public TimeSpan RemainingTime => IsLost ? TimeSpan.Zero : TimeSpan.FromSeconds(10);

   public void SimulateLoss() => _lostCts.Cancel();

   public bool IsExpiringSoon(TimeSpan margin) => IsLost;

   public ValueTask<VoidResult<LeaseError>> RenewAsync(TimeSpan? extension = null, CancellationToken ct = default)
      => ValueTask.FromResult(new VoidResult<LeaseError>());

   public ValueTask<Result<FencingToken, LeaseError>> UpgradeToWriteAsync(TimeSpan? ttl = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<FencingToken, LeaseError>(FencingToken));

   public ValueTask<Result<FencingToken, LeaseError>> DowngradeToReadAsync(TimeSpan? ttl = null, CancellationToken ct = default)
      => ValueTask.FromResult(new Result<FencingToken, LeaseError>(FencingToken));

   public ValueTask<VoidResult<LeaseError>> ReleaseAsync(CancellationToken ct = default)
      => ValueTask.FromResult(new VoidResult<LeaseError>());

   public ValueTask DisposeAsync()
   {
      _lostCts.Dispose();
      return ValueTask.CompletedTask;
   }
}
