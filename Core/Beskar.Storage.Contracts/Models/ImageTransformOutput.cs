using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Encoded raster image derivative produced by an <c>IImageProcessor</c>.
/// </summary>
public sealed record ImageTransformOutput(
   ReadOnlyMemory<byte> Content,
   string ContentType,
   ImageOutputFormat Format,
   int Width,
   int Height,
   string Sha256Hex,
   string ETag);
