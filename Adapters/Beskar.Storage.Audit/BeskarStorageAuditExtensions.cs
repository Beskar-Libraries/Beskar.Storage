using Beskar.Audit.Contracts.Interfaces;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;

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

         builder.Services.AddSingleton<IStorageObserver>(sp => new BeskarAuditStorageObserver(
            sp.GetRequiredService<IAuditRecorder>(),
            recordReads));

         return builder;
      }
   }
}
