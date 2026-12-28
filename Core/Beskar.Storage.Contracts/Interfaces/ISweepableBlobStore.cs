namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Optional capability implemented by backing stores supporting periodic expiry and orphan maintenance sweeps.
/// </summary>
public interface ISweepableBlobStore
{
   /// <summary>Gets the logical name of the sweepable backing store.</summary>
   public string Name { get; }

   /// <summary>Removes expired blobs, abandoned multipart sessions, and orphaned payloads, returning the purged blob count.</summary>
   public ValueTask<int> SweepExpiredAsync(CancellationToken ct = default);
}
