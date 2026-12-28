using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Resizing and cropping fit mode used when producing image derivatives.
/// </summary>
[FastEnum]
public enum ImageResizeMode : byte
{
   /// <summary>Scales proportionally to fit inside the target dimensions without cropping.</summary>
   Contain = 0,

   /// <summary>Scales proportionally to cover the target dimensions and crops around the focal point.</summary>
   Cover = 1,

   /// <summary>Scales proportionally to fit inside target dimensions and pads remaining space.</summary>
   Pad = 2,

   /// <summary>Scales down proportionally without ever upscaling smaller images.</summary>
   ScaleDown = 3,

   /// <summary>Stretches the image to match target width and height exactly.</summary>
   Stretch = 4
}
