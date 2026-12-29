using Beskar.Storage.Contracts.Interfaces;
using Microsoft.Extensions.Hosting;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Background hosted service periodically sweeping expired blobs, abandoned multipart sessions, and orphaned payloads
/// across every <see cref="ISweepableBlobStore"/> registered in <see cref="IBlobStoreRouter"/>.
/// </summary>
public sealed class StorageMaintenanceHostedService : BackgroundService
{
   private readonly IBlobStoreRouter _router;
   private readonly StorageMaintenanceOptions _options;
   private readonly IStorageDistributedCoordinator? _coordinator;

   /// <summary>Initializes a new <see cref="StorageMaintenanceHostedService"/>.</summary>
   public StorageMaintenanceHostedService(
      IBlobStoreRouter router,
      StorageMaintenanceOptions? options = null,
      IStorageDistributedCoordinator? coordinator = null)
   {
      ArgumentNullException.ThrowIfNull(router);

      _router = router;
      _options = options ?? new StorageMaintenanceOptions();
      _coordinator = coordinator;
   }

   /// <summary>Executes a single maintenance sweep across all sweepable stores and returns the total expired blobs removed.</summary>
   public async ValueTask<int> RunSweepOnceAsync(CancellationToken ct = default)
   {
      if (_coordinator is not null)
      {
         return await _coordinator.ExecuteExclusiveAsync(
            "beskar-storage:maintenance-sweep",
            _options.DistributedLeaseDuration,
            SweepAllStoresCoreAsync,
            ct).ConfigureAwait(false);
      }

      return await SweepAllStoresCoreAsync(ct).ConfigureAwait(false);
   }

   /// <inheritdoc />
   protected override async Task ExecuteAsync(CancellationToken stoppingToken)
   {
      var interval = _options.SweepInterval > TimeSpan.Zero ? _options.SweepInterval : TimeSpan.FromMinutes(15);
      using var timer = new PeriodicTimer(interval, _options.TimeProvider);

      while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
      {
         try
         {
            await RunSweepOnceAsync(stoppingToken).ConfigureAwait(false);
         }
         catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
         {
            break;
         }
         catch
         {
            // ignored
         }
      }
   }

   private async ValueTask<int> SweepAllStoresCoreAsync(CancellationToken ct)
   {
      var totalRemoved = 0;

      foreach (var store in _router.Stores)
      {
         ct.ThrowIfCancellationRequested();

         if (store is ISweepableBlobStore sweepable)
         {
            try
            {
               totalRemoved += await sweepable.SweepExpiredAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
               throw;
            }
            catch
            {
               // ignored
            }
         }
      }

      return totalRemoved;
   }
}
