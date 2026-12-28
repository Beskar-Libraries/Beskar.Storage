using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Source backing a static web asset entry.
/// </summary>
[FastEnum]
public enum AssetSourceKind : byte
{
   /// <summary>Backed by a physical file on disk.</summary>
   PhysicalDisk = 0,

   /// <summary>Backed by an embedded assembly resource.</summary>
   EmbeddedResource = 1,

   /// <summary>Backed by an <c>IBlobStore</c> entry.</summary>
   BlobStore = 2,

   /// <summary>Backed by an in-memory buffer.</summary>
   InMemory = 3
}
