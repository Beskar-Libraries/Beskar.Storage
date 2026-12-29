using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Sqlite;

/// <summary>
/// Fluent builder extensions registering <see cref="SqliteBlobStore"/> in <c>Beskar.Storage</c>.
/// </summary>
public static class BeskarStorageSqliteExtensions
{
   extension(BeskarStorageBuilder builder)
   {
      /// <summary>Registers a chunked SQLite database <see cref="IBlobStore"/>.</summary>
      public BeskarStorageBuilder AddSqliteStore(SqliteBlobStoreOptions options, bool isDefault = false)
      {
         ArgumentNullException.ThrowIfNull(builder);
         ArgumentNullException.ThrowIfNull(options);

         return builder.AddStore(
            sp => new SqliteBlobStore(new SqliteBlobStoreOptions
            {
               Name = options.Name,
               ConnectionString = options.ConnectionString,
               ChunkSizeBytes = options.ChunkSizeBytes,
               MaxBlobBytes = options.MaxBlobBytes,
               EnableWalMode = options.EnableWalMode,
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
