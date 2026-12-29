using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;

namespace Beskar.Storage.Diagnostics;

/// <summary>
/// Lightweight delegate-backed <see cref="IStorageObserver"/>.
/// </summary>
public sealed class DelegateStorageObserver : IStorageObserver
{
   private readonly Func<StorageEvent, CancellationToken, ValueTask> _handler;

   /// <summary>Initializes a new <see cref="DelegateStorageObserver"/>.</summary>
   public DelegateStorageObserver(Func<StorageEvent, CancellationToken, ValueTask> handler)
   {
      ArgumentNullException.ThrowIfNull(handler);
      _handler = handler;
   }

   /// <summary>Initializes a new synchronous <see cref="DelegateStorageObserver"/>.</summary>
   public DelegateStorageObserver(Action<StorageEvent> handler)
   {
      ArgumentNullException.ThrowIfNull(handler);
      _handler = (evt, _) =>
      {
         handler(evt);
         return ValueTask.CompletedTask;
      };
   }

   /// <inheritdoc />
   public ValueTask OnEventAsync(StorageEvent storageEvent, CancellationToken ct = default)
      => _handler(storageEvent, ct);
}
