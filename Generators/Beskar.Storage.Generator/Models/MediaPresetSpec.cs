using Beskar.Storage.Generator.Helpers.Memory;

namespace Beskar.Storage.Generator.Models;

internal readonly record struct MediaPresetSpec(
   string Name,
   string PascalName,
   int Width,
   int Height,
   byte Mode,
   int Quality,
   byte Format,
   SequenceArray<int> ResponsiveWidths,
   string DefaultSizes,
   bool Sharpen,
   double BlurSigma);
