using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Stores;

/// <summary>
/// Configuration options for <see cref="LocalDiskBlobStore"/>.
/// </summary>
public sealed class LocalDiskBlobStoreOptions
{
   /// <summary>Gets or sets the registered backing store name.</summary>
   public string Name { get; init; } = "local";

   /// <summary>Gets or sets the root filesystem directory where sharded blobs and metadata are persisted.</summary>
   public required string RootDirectory { get; init; }

   /// <summary>Gets or sets the default maximum allowed single-blob upload size in bytes (defaults to 2 GiB).</summary>
   public long MaxBlobBytes { get; init; } = 2L * 1024 * 1024 * 1024;

   /// <summary>Gets or sets a value indicating whether data and metadata files are flushed to disk before atomic swap.</summary>
   public bool FlushToDisk { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether stale temporary files are cleaned up on initialization.</summary>
   public bool CleanupOrphansOnStartup { get; init; } = true;

   /// <summary>Gets or sets the optional magic-byte MIME inspector.</summary>
   public IMimeInspector? MimeInspector { get; init; }

   /// <summary>Gets or sets the optional self-hosted HMAC presigned URL signer.</summary>
   public IBlobPresignSigner? PresignSigner { get; init; }

   /// <summary>Gets or sets the clock used for timestamps and TTL expiration.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
