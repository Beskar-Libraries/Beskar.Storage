using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Sqlite;

/// <summary>
/// Configuration options for <see cref="SqliteBlobStore"/>.
/// </summary>
public sealed class SqliteBlobStoreOptions
{
   /// <summary>Gets or sets the registered backing store name.</summary>
   public string Name { get; init; } = "sqlite";

   /// <summary>Gets or sets the SQLite connection string (for example <c>Data Source=blobs.db</c>).</summary>
   public required string ConnectionString { get; init; }

   /// <summary>Gets or sets the chunk size in bytes used to split stored blobs across rows (defaults to 256 KiB).</summary>
   public int ChunkSizeBytes { get; init; } = 256 * 1024;

   /// <summary>Gets or sets the default maximum allowed blob size in bytes.</summary>
   public long MaxBlobBytes { get; init; } = 512L * 1024 * 1024;

   /// <summary>Gets or sets a value indicating whether WAL journal mode is enabled for concurrent readers.</summary>
   public bool EnableWalMode { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether schema tables are automatically created on initialization.</summary>
   public bool AutoCreateSchema { get; init; } = true;

   /// <summary>Gets or sets an optional magic-byte MIME inspector.</summary>
   public IMimeInspector? MimeInspector { get; init; }

   /// <summary>Gets or sets an optional self-hosted HMAC presigned URL signer.</summary>
   public IBlobPresignSigner? PresignSigner { get; init; }

   /// <summary>Gets or sets the clock used for timestamps and TTL expiration.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
