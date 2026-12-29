namespace Beskar.Storage.Assets;

/// <summary>
/// Configuration options for <see cref="StaticAssetRegistry"/> controlling sources, pre-compression, and fingerprinting.
/// </summary>
public sealed class StaticAssetOptions
{
   /// <summary>Gets or sets the ordered list of asset sources indexed into the registry.</summary>
   public IReadOnlyList<StaticAssetSource> Sources { get; init; } = [];

   /// <summary>Gets or sets a value indicating whether pre-compressed Brotli variants are generated.</summary>
   public bool EnableBrotli { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether pre-compressed Zstandard variants are generated.</summary>
   public bool EnableZstd { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether pre-compressed Gzip variants are generated.</summary>
   public bool EnableGzip { get; init; } = true;

   /// <summary>Gets or sets the Brotli compression quality (0 to 11).</summary>
   public int BrotliQuality { get; init; } = 6;

   /// <summary>Gets or sets the Zstandard compression level (1 to 19).</summary>
   public int ZstdLevel { get; init; } = 9;

   /// <summary>Gets or sets the minimum byte threshold required before attempting pre-compression.</summary>
   public int MinimumCompressionBytes { get; init; } = 256;

   /// <summary>Gets or sets the maximum single asset byte size eligible for in-memory pre-compression caching.</summary>
   public long MaxCachedAssetBytes { get; init; } = 16L * 1024 * 1024;

   /// <summary>Gets or sets the hexadecimal fingerprint length embedded into content-hashed URLs.</summary>
   public int FingerprintHexLength { get; init; } = 12;

   /// <summary>Gets or sets a value indicating whether physical disk sources are watched for live hot-reload.</summary>
   public bool WatchPhysicalDirectories { get; init; }

   /// <summary>Gets or sets a value indicating whether physical directory indexing may follow symlinks pointing outside the source root (defaults to <see langword="false"/>).</summary>
   public bool FollowExternalSymlinks { get; init; }

   /// <summary>Gets or sets a value indicating whether dotfiles or dot-directories (for example <c>.env</c>, <c>.git</c>) are indexed from physical disk (defaults to <see langword="false"/>).</summary>
   public bool IncludeDotFiles { get; init; }

   /// <summary>Gets or sets the clock used for timestamps.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
