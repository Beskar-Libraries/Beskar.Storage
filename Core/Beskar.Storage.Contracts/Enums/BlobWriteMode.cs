using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Controls conditional write semantics when storing a blob.
/// </summary>
[FastEnum]
public enum BlobWriteMode : byte
{
   /// <summary>Creates the blob or replaces any existing blob unconditionally.</summary>
   Overwrite = 0,

   /// <summary>Creates the blob only if no blob currently exists at the key.</summary>
   CreateOnly = 1,

   /// <summary>Replaces the blob only if its current ETag matches the supplied precondition.</summary>
   IfMatch = 2
}
