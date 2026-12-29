using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.PostgreSql;

/// <summary>
/// Configuration options for <see cref="PostgreSqlBlobStore"/>.
/// </summary>
public sealed class PostgreSqlBlobStoreOptions
{
   /// <summary>Gets or sets the registered backing store name.</summary>
   public string Name { get; init; } = "postgres";

   /// <summary>Gets or sets the PostgreSQL connection string.</summary>
   public required string ConnectionString { get; init; }

   /// <summary>Gets or sets the target PostgreSQL schema name (defaults to <c>public</c>).</summary>
   public string SchemaName { get; init; } = "public";

   /// <summary>Gets or sets the table prefix isolating multiple stores in the same database (defaults to <c>beskar_blob</c>).</summary>
   public string TablePrefix { get; init; } = "beskar_blob";

   /// <summary>Gets or sets the chunk size in bytes per <c>BYTEA</c> row (defaults to 256 KiB).</summary>
   public int ChunkSizeBytes { get; init; } = 256 * 1024;

   /// <summary>Gets or sets the default maximum allowed blob size in bytes.</summary>
   public long MaxBlobBytes { get; init; } = 1024L * 1024 * 1024;

   /// <summary>Gets or sets a value indicating whether tables and indexes are created automatically on first operation.</summary>
   public bool AutoCreateSchema { get; init; } = true;

   /// <summary>Gets or sets an optional magic-byte MIME inspector.</summary>
   public IMimeInspector? MimeInspector { get; init; }

   /// <summary>Gets or sets an optional self-hosted HMAC presigned URL signer.</summary>
   public IBlobPresignSigner? PresignSigner { get; init; }

   /// <summary>Gets or sets the clock used for timestamps and TTL expiration.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
