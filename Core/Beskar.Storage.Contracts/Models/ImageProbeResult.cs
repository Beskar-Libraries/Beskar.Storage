using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Header-only raster image metadata probed without decoding pixel buffers.
/// </summary>
public sealed record ImageProbeResult(
   ImageOutputFormat Format,
   string MimeType,
   int Width,
   int Height,
   bool HasAlpha = false,
   int FrameCount = 1);
