using Beskar.Audit.Contracts.Interfaces;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Beskar.Storage.Audit;

/// <summary>
/// Fluent builder extensions attaching <see cref="BeskarAuditStorageObserver"/> to <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStorageAuditExtensions
{
   extension(BeskarStorageBuilder builder)
   {
      /// <summary>Registers <see cref="BeskarAuditStorageObserver"/> forwarding storage lifecycle events to <see cref="IAuditRecorder"/>.</summary>
      public BeskarStorageBuilder UseBeskarAudit(bool recordReads = false)
      {
         ArgumentNullException.ThrowIfNull(builder);

         var alreadyRegistered = false;

         for (var i = 0; i < builder.Services.Count; i++)
         {
            if (builder.Services[i].ServiceType == typeof(BeskarAuditStorageObserver))
            {
               alreadyRegistered = true;
               break;
            }
         }

         builder.Services.Replace(ServiceDescriptor.Singleton(sp => new BeskarAuditStorageObserver(
            sp.GetRequiredService<IAuditRecorder>(),
            recordReads)));

         if (!alreadyRegistered)
         {
            builder.Services.AddSingleton<IStorageObserver>(sp => sp.GetRequiredService<BeskarAuditStorageObserver>());
         }

         return builder;
      }
   }
}
