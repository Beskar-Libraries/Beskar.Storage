using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Target image encoding format for responsive media transformations.
/// </summary>
[FastEnum]
public enum ImageOutputFormat : byte
{
   /// <summary>Preserves the source image format.</summary>
   Original = 0,

   /// <summary>Encodes the output as JPEG.</summary>
   Jpeg = 1,

   /// <summary>Encodes the output as PNG.</summary>
   Png = 2,

   /// <summary>Encodes the output as WebP.</summary>
   WebP = 3,

   /// <summary>Encodes the output as AVIF.</summary>
   Avif = 4,

   /// <summary>Encodes the output as GIF.</summary>
   Gif = 5
}
