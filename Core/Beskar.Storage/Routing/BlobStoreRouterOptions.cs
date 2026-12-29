using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Routing;

/// <summary>
/// Configuration options for <see cref="BlobStoreRouter"/>.
/// </summary>
public sealed class BlobStoreRouterOptions
{
   /// <summary>Gets or sets the default backing store name used when no explicit store or routing rule matches.</summary>
   public required string DefaultStoreName { get; init; }

   /// <summary>Gets or sets optional declarative routing rules evaluated in ascending <see cref="StorageRoutingRule.Priority"/> order.</summary>
   public IReadOnlyList<StorageRoutingRule> Rules { get; init; } = [];

   /// <summary>Gets or sets optional storage lifecycle observers invoked shielded after every routed operation.</summary>
   public IReadOnlyList<IStorageObserver> Observers { get; init; } = [];

   /// <summary>Gets or sets the clock used for telemetry and durations.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
