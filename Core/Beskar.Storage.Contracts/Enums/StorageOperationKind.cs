using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Kinds of lifecycle events emitted to storage observers and audit sinks.
/// </summary>
[FastEnum]
public enum StorageOperationKind : byte
{
   /// <summary>A blob was uploaded or overwritten.</summary>
   Put = 0,

   /// <summary>A blob was opened for reading.</summary>
   Get = 1,

   /// <summary>Blob metadata was queried.</summary>
   Head = 2,

   /// <summary>A blob was deleted.</summary>
   Delete = 3,

   /// <summary>A blob was copied within or across stores.</summary>
   Copy = 4,

   /// <summary>A blob was moved across stores.</summary>
   Move = 5,

   /// <summary>A presigned URL was generated.</summary>
   Presign = 6,

   /// <summary>A blob upload was rejected by MIME or magic-byte verification.</summary>
   MimeRejected = 7,

   /// <summary>An encrypted blob was re-wrapped under a newer key version.</summary>
   Rewrap = 8,

   /// <summary>A responsive media derivative was generated or served.</summary>
   MediaTransform = 9,

   /// <summary>A static web asset was served.</summary>
   StaticAssetServed = 10,

   /// <summary>Blobs matching a key prefix were batch-deleted.</summary>
   DeleteByPrefix = 11,

   /// <summary>Expired blobs or orphaned fragments were purged by a maintenance sweep.</summary>
   Sweep = 12
}
