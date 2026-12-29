using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;

namespace Beskar.Storage.Diagnostics;

/// <summary>
/// Broadcasts <see cref="StorageEvent"/> notifications to one or more <see cref="IStorageObserver"/> instances
/// while shielding callers from any observer exception.
/// </summary>
public sealed class ShieldedStorageObserver : IStorageObserver
{
   /// <summary>Gets a no-op observer instance.</summary>
   public static ShieldedStorageObserver Empty { get; } = new([]);

   private readonly IReadOnlyList<IStorageObserver> _observers;

   /// <summary>Initializes a new <see cref="ShieldedStorageObserver"/> wrapping <paramref name="observers"/>.</summary>
   public ShieldedStorageObserver(IReadOnlyList<IStorageObserver> observers)
   {
      ArgumentNullException.ThrowIfNull(observers);
      _observers = observers;
   }

   /// <inheritdoc />
   public async ValueTask OnEventAsync(StorageEvent storageEvent, CancellationToken ct = default)
   {
      for (var i = 0; i < _observers.Count; i++)
      {
         try
         {
            await _observers[i].OnEventAsync(storageEvent, ct).ConfigureAwait(false);
         }
         catch
         {
            // ignored
         }
      }
   }
}
