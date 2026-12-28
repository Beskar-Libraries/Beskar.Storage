namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Optional distributed single-flight coordinator preventing redundant concurrent work across cluster replicas.
/// </summary>
public interface IStorageDistributedCoordinator
{
   /// <summary>Executes <paramref name="action"/> while holding an exclusive lease scoped to <paramref name="resourceKey"/>.</summary>
   public ValueTask<T> ExecuteExclusiveAsync<T>(
      string resourceKey,
      TimeSpan leaseDuration,
      Func<CancellationToken, ValueTask<T>> action,
      CancellationToken ct = default);
}
