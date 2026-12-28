using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Single width and format entry within a responsive image <c>srcset</c>.
/// </summary>
public sealed record ResponsiveImageVariant(
   int Width,
   int Dpr,
   ImageOutputFormat Format,
   string MimeType,
   string Url);
