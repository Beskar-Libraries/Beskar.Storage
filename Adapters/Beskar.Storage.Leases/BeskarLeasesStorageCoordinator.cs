using System.Security.Cryptography;
using System.Text;
using Beskar.Leases.Contracts.Enums;
using Beskar.Leases.Contracts.Interfaces;
using Beskar.Leases.Contracts.Models;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Memory.Owners;
using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Leases;

/// <summary>
/// Distributed single-flight coordinator backed by <c>Beskar.Leases</c> ensuring multi-node clusters
/// avoid duplicating expensive media transcodes or maintenance sweeps simultaneously.
/// </summary>
public sealed class BeskarLeasesStorageCoordinator : IStorageDistributedCoordinator
{
   private readonly ILeaseManager _leaseManager;
   private readonly string _scope;

   /// <summary>Initializes a new <see cref="BeskarLeasesStorageCoordinator"/>.</summary>
   public BeskarLeasesStorageCoordinator(ILeaseManager leaseManager, string scope = "beskar-storage")
   {
      ArgumentNullException.ThrowIfNull(leaseManager);
      ArgumentException.ThrowIfNullOrWhiteSpace(scope);

      var scopeCheck = LeaseValidation.ValidateResource(LeaseResource.Custom(scope, "probe"));

      if (scopeCheck.Failed)
      {
         throw new ArgumentException($"Invalid lease scope '{scope}': {scopeCheck.Error.Message}", nameof(scope));
      }

      _leaseManager = leaseManager;
      _scope = scope;
   }

   /// <inheritdoc />
   public async ValueTask<T> ExecuteExclusiveAsync<T>(
      string resourceKey,
      TimeSpan leaseDuration,
      Func<CancellationToken, ValueTask<T>> action,
      CancellationToken ct = default)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
      ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(leaseDuration, TimeSpan.Zero);
      ArgumentNullException.ThrowIfNull(action);

      var resource = BuildValidatedResource(resourceKey);
      var acquireOptions = new LeaseAcquireOptions(
         Ttl: leaseDuration,
         AcquireTimeout: leaseDuration);

      var leaseResult = await _leaseManager.AcquireAsync(
         resource,
         LeaseMode.Exclusive,
         maxConcurrency: 1,
         acquireOptions,
         ct).ConfigureAwait(false);

      if (leaseResult.Failed)
      {
         ct.ThrowIfCancellationRequested();
         throw new InvalidOperationException($"Failed to acquire exclusive storage lease for '{resourceKey}': {leaseResult.Error.Message}");
      }

      await using var handle = leaseResult.Success;

      if (handle.IsLost || handle.LostToken.IsCancellationRequested)
      {
         throw new OperationCanceledException("Distributed storage lease was lost before exclusive execution began.", handle.LostToken);
      }

      using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, handle.LostToken);
      return await action(linkedCts.Token).ConfigureAwait(false);
   }

   private LeaseResource BuildValidatedResource(string resourceKey)
   {
      var byteCount = Encoding.UTF8.GetByteCount(resourceKey);
      Span<byte> stack = stackalloc byte[256];
      using var owner = byteCount <= 256
         ? new SpanOwner<byte>(stack[..byteCount])
         : new SpanOwner<byte>(byteCount, clearArray: false);

      Encoding.UTF8.GetBytes(resourceKey, owner.Span);
      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(owner.Span, digest);
      return LeaseResource.Custom(_scope, $"sha256-{Convert.ToHexStringLower(digest)}");
   }
}
