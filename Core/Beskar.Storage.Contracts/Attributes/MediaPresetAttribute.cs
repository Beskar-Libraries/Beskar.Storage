using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Attributes;

/// <summary>
/// Declares a strongly-typed responsive media preset on a partial catalog class for Roslyn source generation.
/// </summary>
[AttributeUsage(AttributeTargets.Class, AllowMultiple = true, Inherited = false)]
public sealed class MediaPresetAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="MediaPresetAttribute"/> with the specified preset name.</summary>
   public MediaPresetAttribute(string name)
   {
      Name = name;
   }

   /// <summary>Gets the canonical preset name.</summary>
   public string Name { get; }

   /// <summary>Gets or sets the target width in pixels.</summary>
   public int Width { get; set; }

   /// <summary>Gets or sets the optional target height in pixels.</summary>
   public int Height { get; set; }

   /// <summary>Gets or sets the resizing mode.</summary>
   public ImageResizeMode Mode { get; set; } = ImageResizeMode.ScaleDown;

   /// <summary>Gets or sets the target encoding quality (1 to 100).</summary>
   public int Quality { get; set; } = 82;

   /// <summary>Gets or sets the preferred output format.</summary>
   public ImageOutputFormat Format { get; set; } = ImageOutputFormat.Original;

   /// <summary>Gets or sets optional responsive widths generated for <c>srcset</c> descriptors.</summary>
   public int[]? ResponsiveWidths { get; set; }

   /// <summary>Gets or sets the default HTML <c>sizes</c> attribute emitted for responsive sets.</summary>
   public string? DefaultSizes { get; set; }

   /// <summary>Gets or sets a value indicating whether subtle output sharpening is applied after downscaling.</summary>
   public bool Sharpen { get; set; }

   /// <summary>Gets or sets an optional Gaussian blur sigma (0.0 to 50.0) for LQIP placeholders or privacy thumbnails.</summary>
   public double BlurSigma { get; set; }
}
