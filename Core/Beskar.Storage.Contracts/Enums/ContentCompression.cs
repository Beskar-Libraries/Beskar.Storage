using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// HTTP content-encoding representation applied to a blob or pre-compressed static asset.
/// </summary>
[FastEnum]
public enum ContentCompression : byte
{
   /// <summary>Uncompressed identity encoding.</summary>
   None = 0,

   /// <summary>RFC 1952 gzip compression.</summary>
   Gzip = 1,

   /// <summary>RFC 7932 Brotli compression.</summary>
   Brotli = 2,

   /// <summary>RFC 8878 Zstandard compression.</summary>
   Zstd = 3
}
