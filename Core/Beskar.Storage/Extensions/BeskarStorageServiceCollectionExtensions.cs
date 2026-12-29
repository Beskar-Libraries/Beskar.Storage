using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Extensions;

/// <summary>
/// Dependency injection registration extensions for <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStorageServiceCollectionExtensions
{
   extension(IServiceCollection services)
   {
      /// <summary>Registers <c>Beskar.Storage</c> backing stores, routing rules, static assets, and responsive media services.</summary>
      public IServiceCollection AddBeskarStorage(Action<BeskarStorageBuilder> configure)
      {
         ArgumentNullException.ThrowIfNull(services);
         ArgumentNullException.ThrowIfNull(configure);

         var builder = new BeskarStorageBuilder(services);
         configure(builder);
         builder.Apply();
         return services;
      }
   }
}
