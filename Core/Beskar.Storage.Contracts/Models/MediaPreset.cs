using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Named responsive media transformation preset (for example avatars, blog heroes, or portfolio cards).
/// </summary>
public sealed record MediaPreset
{
   /// <summary>Gets the canonical preset name.</summary>
   public required string Name { get; init; }

   /// <summary>Gets the base transformation specification.</summary>
   public required ImageTransformSpec Transform { get; init; }

   /// <summary>Gets optional responsive widths for generating <c>srcset</c> variants.</summary>
   public IReadOnlyList<int> ResponsiveWidths { get; init; } = [];

   /// <summary>Gets optional preferred modern output formats ordered by priority (for example AVIF then WebP).</summary>
   public IReadOnlyList<ImageOutputFormat> PreferredFormats { get; init; } = [ImageOutputFormat.Avif, ImageOutputFormat.WebP];

   /// <summary>Gets the default HTML <c>sizes</c> attribute emitted for responsive sets.</summary>
   public string DefaultSizes { get; init; } = "100vw";
}
