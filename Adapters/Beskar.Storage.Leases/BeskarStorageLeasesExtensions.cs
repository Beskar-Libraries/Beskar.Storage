using Beskar.Leases.Contracts.Interfaces;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Leases;

/// <summary>
/// Fluent builder extensions wiring <c>Beskar.Leases</c> distributed single-flight coordination into <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStorageLeasesExtensions
{
   extension(BeskarStorageBuilder builder)
   {
      /// <summary>Registers <see cref="BeskarLeasesStorageCoordinator"/> backed by <see cref="ILeaseManager"/>.</summary>
      public BeskarStorageBuilder UseBeskarLeasesCoordinator(string scope = "beskar-storage")
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentException.ThrowIfNullOrWhiteSpace(scope);

         var scopeCheck = LeaseValidation.ValidateResource(LeaseResource.Custom(scope, "probe"));

         if (scopeCheck.Failed)
         {
            throw new ArgumentException($"Invalid lease scope '{scope}': {scopeCheck.Error.Message}", nameof(scope));
         }

         builder.Services.AddSingleton<IStorageDistributedCoordinator>(sp => new BeskarLeasesStorageCoordinator(
            sp.GetRequiredService<ILeaseManager>(),
            scope));

         return builder;
      }
   }
}
