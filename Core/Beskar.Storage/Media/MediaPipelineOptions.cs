using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Security;

namespace Beskar.Storage.Media;

/// <summary>
/// Configuration options for <see cref="ResponsiveMediaPipeline"/> controlling presets, derivative caching,
/// decompression-bomb guardrails, concurrency limits, and anti-DoS transform URL signing.
/// </summary>
public sealed class MediaPipelineOptions
{
   /// <summary>Gets or sets the base public URL prefix for generated media transform links (for example <c>/media</c>).</summary>
   public string MediaRoutePrefix { get; init; } = "/media";

   /// <summary>Gets or sets the optional store name where generated derivatives are cached. Null uses the router default store.</summary>
   public string? DerivativeCacheStoreName { get; init; }

   /// <summary>Gets or sets the key prefix isolating cached derivatives inside the cache store.</summary>
   public string DerivativeCacheKeyPrefix { get; init; } = ".beskar-media-cache";

   /// <summary>Gets or sets the maximum source image byte size eligible for transformation.</summary>
   public long MaxSourceBytes { get; init; } = 25L * 1024 * 1024;

   /// <summary>Gets or sets the maximum permitted total pixels (<c>width * height</c>) to block decompression bombs.</summary>
   public long MaxSourcePixels { get; init; } = 50_000_000;

   /// <summary>Gets or sets the maximum permitted output width in pixels.</summary>
   public int MaxOutputWidth { get; init; } = 4096;

   /// <summary>Gets or sets the maximum permitted output height in pixels.</summary>
   public int MaxOutputHeight { get; init; } = 4096;

   /// <summary>Gets or sets the maximum number of concurrent CPU-intensive image transformations.</summary>
   public int MaxConcurrentTransforms { get; init; } = Math.Max(2, Environment.ProcessorCount);

   /// <summary>Gets or sets the optional TTL applied to cached derivatives.</summary>
   public TimeSpan? DerivativeCacheTtl { get; init; } = TimeSpan.FromDays(30);

   /// <summary>Gets or sets the optional HMAC key used to sign and verify ad-hoc media transform URLs.</summary>
   public PresignKeyMaterial? TransformSigningKey { get; init; }

   /// <summary>Gets or sets a value indicating whether ad-hoc query transforms require a valid signature when a signing key is configured.</summary>
   public bool RequireSignatureForAdHocTransforms { get; init; } = true;

   /// <summary>Gets or sets optional allowed ad-hoc widths when unsigned transforms are permitted.</summary>
   public IReadOnlySet<int>? AllowedAdHocWidths { get; init; }

   /// <summary>Gets or sets a value indicating whether curated default presets (avatar, thumbnail, blog, portfolio) are included.</summary>
   public bool IncludeDefaultPresets { get; init; } = true;

   /// <summary>Gets or sets additional or overriding named presets.</summary>
   public IReadOnlyList<MediaPreset> CustomPresets { get; init; } = [];

   /// <summary>Gets or sets the clock used for timestamps and signed URL expiry.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

   /// <summary>Creates the built-in curated presets tailored for avatars, thumbnails, blogs, and portfolios.</summary>
   public static IReadOnlyList<MediaPreset> CreateDefaultPresets() =>
   [
      new MediaPreset
      {
         Name = "avatar-sm",
         Transform = new ImageTransformSpec { Width = 64, Height = 64, Mode = ImageResizeMode.Cover, Quality = 82 },
         ResponsiveWidths = [64, 128],
         DefaultSizes = "64px"
      },
      new MediaPreset
      {
         Name = "avatar-md",
         Transform = new ImageTransformSpec { Width = 128, Height = 128, Mode = ImageResizeMode.Cover, Quality = 82 },
         ResponsiveWidths = [128, 256],
         DefaultSizes = "128px"
      },
      new MediaPreset
      {
         Name = "avatar-lg",
         Transform = new ImageTransformSpec { Width = 256, Height = 256, Mode = ImageResizeMode.Cover, Quality = 84 },
         ResponsiveWidths = [256, 512],
         DefaultSizes = "256px"
      },
      new MediaPreset
      {
         Name = "thumbnail",
         Transform = new ImageTransformSpec { Width = 320, Height = 240, Mode = ImageResizeMode.Cover, Quality = 80 },
         ResponsiveWidths = [320, 640],
         DefaultSizes = "(max-width: 640px) 100vw, 320px"
      },
      new MediaPreset
      {
         Name = "blog-content",
         Transform = new ImageTransformSpec { Width = 1200, Mode = ImageResizeMode.ScaleDown, Quality = 82, Sharpen = true },
         ResponsiveWidths = [480, 768, 1024, 1440],
         DefaultSizes = "(max-width: 768px) 100vw, 768px"
      },
      new MediaPreset
      {
         Name = "blog-hero",
         Transform = new ImageTransformSpec { Width = 1920, Mode = ImageResizeMode.ScaleDown, Quality = 84, Sharpen = true },
         ResponsiveWidths = [640, 1024, 1440, 1920],
         DefaultSizes = "100vw"
      },
      new MediaPreset
      {
         Name = "portfolio-card",
         Transform = new ImageTransformSpec { Width = 800, Height = 600, Mode = ImageResizeMode.Cover, Quality = 84 },
         ResponsiveWidths = [400, 800, 1200],
         DefaultSizes = "(max-width: 768px) 100vw, 50vw"
      },
      new MediaPreset
      {
         Name = "portfolio-full",
         Transform = new ImageTransformSpec { Width = 2560, Mode = ImageResizeMode.ScaleDown, Quality = 88 },
         ResponsiveWidths = [800, 1280, 1920, 2560],
         DefaultSizes = "100vw"
      }
   ];
}
