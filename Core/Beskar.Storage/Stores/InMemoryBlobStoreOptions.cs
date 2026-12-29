using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Stores;

/// <summary>
/// Configuration options for <see cref="InMemoryBlobStore"/>.
/// </summary>
public sealed class InMemoryBlobStoreOptions
{
   /// <summary>Gets or sets the registered store name.</summary>
   public string Name { get; init; } = "memory";

   /// <summary>Gets or sets the maximum total payload bytes retained before writes fail closed with <c>QuotaExceeded</c>.</summary>
   public long MaxTotalBytes { get; init; } = 256L * 1024 * 1024;

   /// <summary>Gets or sets the maximum number of stored blobs before writes fail closed with <c>QuotaExceeded</c>.</summary>
   public int MaxBlobCount { get; init; } = 100_000;

   /// <summary>Gets or sets the default maximum single-blob upload size in bytes.</summary>
   public long MaxBlobBytes { get; init; } = 64L * 1024 * 1024;

   /// <summary>Gets or sets the optional magic-byte MIME inspector.</summary>
   public IMimeInspector? MimeInspector { get; init; }

   /// <summary>Gets or sets the optional self-hosted presigned URL signer.</summary>
   public IBlobPresignSigner? PresignSigner { get; init; }

   /// <summary>Gets or sets the clock used for timestamps and TTL expiration.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
