using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.PostgreSql;

/// <summary>
/// Fluent builder extensions registering <see cref="PostgreSqlBlobStore"/> in <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStoragePostgreSqlExtensions
{
   extension(BeskarStorageBuilder builder)
   {
      /// <summary>Registers a chunked PostgreSQL database <see cref="IBlobStore"/>.</summary>
      public BeskarStorageBuilder AddPostgreSqlStore(PostgreSqlBlobStoreOptions options, bool isDefault = false)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(options);

         return builder.AddStore(
            sp => new PostgreSqlBlobStore(new PostgreSqlBlobStoreOptions
            {
               Name = options.Name,
               ConnectionString = options.ConnectionString,
               SchemaName = options.SchemaName,
               TablePrefix = options.TablePrefix,
               ChunkSizeBytes = options.ChunkSizeBytes,
               MaxBlobBytes = options.MaxBlobBytes,
               AutoCreateSchema = options.AutoCreateSchema,
               MimeInspector = options.MimeInspector ?? sp.GetRequiredService<IMimeInspector>(),
               PresignSigner = options.PresignSigner ?? sp.GetService<IBlobPresignSigner>(),
               TimeProvider = options.TimeProvider
            }),
            isDefault,
            options.Name);
      }
   }
}
