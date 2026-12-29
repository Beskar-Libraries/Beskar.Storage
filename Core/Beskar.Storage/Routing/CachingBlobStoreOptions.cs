namespace Beskar.Storage.Routing;

/// <summary>
/// Options controlling read-through caching behavior for <see cref="CachingBlobStore"/>.
/// </summary>
public sealed class CachingBlobStoreOptions
{
   /// <summary>Gets or sets the registered store name.</summary>
   public required string Name { get; init; }

   /// <summary>Gets or sets the maximum single-blob byte size eligible for caching.</summary>
   public long MaxCacheableBlobBytes { get; init; } = 16L * 1024 * 1024;

   /// <summary>Gets or sets the optional TTL applied to cached entries.</summary>
   public TimeSpan? CacheTtl { get; init; } = TimeSpan.FromHours(1);

   /// <summary>Gets or sets the clock used for cache expiration calculation.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
