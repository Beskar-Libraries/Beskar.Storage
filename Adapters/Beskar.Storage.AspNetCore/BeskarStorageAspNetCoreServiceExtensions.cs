using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// C# 14 builder extensions registering ASP.NET Core hosted maintenance services for <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStorageAspNetCoreServiceExtensions
{
   extension(BeskarStorageBuilder builder)
   {
      /// <summary>Registers <see cref="StorageMaintenanceHostedService"/> to sweep expired blobs and abandoned multipart uploads periodically.</summary>
      public BeskarStorageBuilder AddMaintenanceSweeper(StorageMaintenanceOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var captured = options ?? new StorageMaintenanceOptions();
         builder.Services.AddSingleton(captured);
         builder.Services.AddSingleton<StorageMaintenanceHostedService>(sp => new StorageMaintenanceHostedService(
            sp.GetRequiredService<IBlobStoreRouter>(),
            captured,
            sp.GetService<IStorageDistributedCoordinator>()));
         builder.Services.AddHostedService(sp => sp.GetRequiredService<StorageMaintenanceHostedService>());
         return builder;
      }
   }
}
