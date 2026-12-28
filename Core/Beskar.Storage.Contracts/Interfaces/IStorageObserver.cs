using Beskar.Storage.Contracts.Models;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Observer receiving storage lifecycle telemetry and security events. Implementations are always invoked shielded.
/// </summary>
public interface IStorageObserver
{
   /// <summary>Handles a completed storage event.</summary>
   public ValueTask OnEventAsync(StorageEvent storageEvent, CancellationToken ct = default);
}
