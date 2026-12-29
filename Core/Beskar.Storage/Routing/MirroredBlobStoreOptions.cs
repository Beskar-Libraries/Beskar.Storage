namespace Beskar.Storage.Routing;

/// <summary>
/// Options controlling replication and failover behavior for <see cref="MirroredBlobStore"/>.
/// </summary>
public sealed class MirroredBlobStoreOptions
{
   /// <summary>Gets or sets the logical name exposed by the mirrored store.</summary>
   public required string Name { get; init; }

   /// <summary>Gets or sets a value indicating whether secondary replica writes must succeed before returning.</summary>
   public bool RequireAllReplicasOnWrite { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether reads automatically fall back to secondary replicas on primary failure.</summary>
   public bool FailoverOnRead { get; init; } = true;
}
