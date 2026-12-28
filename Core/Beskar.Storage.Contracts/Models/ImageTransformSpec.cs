using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Canonical image transformation request parameters for responsive derivatives.
/// </summary>
public sealed record ImageTransformSpec
{
   /// <summary>Gets or sets the target width in pixels.</summary>
   public int? Width { get; init; }

   /// <summary>Gets or sets the target height in pixels.</summary>
   public int? Height { get; init; }

   /// <summary>Gets or sets the output encoding format.</summary>
   public ImageOutputFormat Format { get; init; } = ImageOutputFormat.Original;

   /// <summary>Gets or sets the resize and crop fit strategy.</summary>
   public ImageResizeMode Mode { get; init; } = ImageResizeMode.ScaleDown;

   /// <summary>Gets or sets the output quality (1 to 100).</summary>
   public int Quality { get; init; } = 82;

   /// <summary>Gets or sets the normalized horizontal focal point (0.0 to 1.0) for cover crops.</summary>
   public double FocalX { get; init; } = 0.5;

   /// <summary>Gets or sets the normalized vertical focal point (0.0 to 1.0) for cover crops.</summary>
   public double FocalY { get; init; } = 0.5;

   /// <summary>Gets or sets the device pixel ratio multiplier (1 to 3).</summary>
   public int Dpr { get; init; } = 1;

   /// <summary>Gets or sets a value indicating whether EXIF and non-essential metadata should be stripped.</summary>
   public bool StripMetadata { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether EXIF orientation should be applied automatically.</summary>
   public bool AutoOrient { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether subtle output sharpening should be applied after downscaling.</summary>
   public bool Sharpen { get; init; }

   /// <summary>Gets or sets an optional Gaussian blur sigma (0.0 to 50.0) for blurred LQIP placeholders or privacy thumbnails.</summary>
   public double BlurSigma { get; init; }
}
