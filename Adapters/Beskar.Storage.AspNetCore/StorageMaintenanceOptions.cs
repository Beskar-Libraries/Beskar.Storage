namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Configuration options for <see cref="StorageMaintenanceHostedService"/> controlling periodic TTL and orphan sweeps.
/// </summary>
public sealed class StorageMaintenanceOptions
{
   /// <summary>Gets or sets the interval between background expiry and orphan cleanup sweeps (defaults to 15 minutes).</summary>
   public TimeSpan SweepInterval { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets the distributed lock lease duration when <c>IStorageDistributedCoordinator</c> is registered.</summary>
   public TimeSpan DistributedLeaseDuration { get; init; } = TimeSpan.FromMinutes(2);

   /// <summary>Gets or sets the clock used for periodic scheduling.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
