using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Example.Core;

/// <summary>
/// Compile-time source-generated storage catalog demonstrating typed buckets and responsive media presets.
/// </summary>
[StorageBucket("avatars", StoreName = "local", KeyPrefix = "avatars", MaxBytes = 5_242_880, AllowedMimeTypes = ["image/png", "image/webp"])]
[StorageBucket("reports", StoreName = "hot-cache", KeyPrefix = "reports")]
[MediaPreset("avatar", Width = 256, Height = 256, Mode = ImageResizeMode.Cover, Quality = 82, Format = ImageOutputFormat.WebP, ResponsiveWidths = [128, 256], DefaultSizes = "128px", Sharpen = true)]
[MediaPreset("lqip", Width = 32, Mode = ImageResizeMode.ScaleDown, Quality = 60, BlurSigma = 2.5)]
public static partial class AppStorageCatalog
{
}
