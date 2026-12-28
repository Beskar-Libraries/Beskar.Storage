namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Bitmask advertising runtime capabilities supported by a backing store.
/// </summary>
[Flags]
public enum StorageCapability : uint
{
   /// <summary>No capabilities advertised.</summary>
   None = 0,

   /// <summary>Supports reading blobs and metadata.</summary>
   Read = 1u << 0,

   /// <summary>Supports writing blobs.</summary>
   Write = 1u << 1,

   /// <summary>Supports deleting blobs.</summary>
   Delete = 1u << 2,

   /// <summary>Supports prefix and delimiter listing.</summary>
   List = 1u << 3,

   /// <summary>Supports HTTP byte-range reads.</summary>
   RangeRead = 1u << 4,

   /// <summary>Supports native provider presigned URLs such as S3 SigV4.</summary>
   NativePresign = 1u << 5,

   /// <summary>Supports self-hosted HMAC presigned URLs.</summary>
   SelfHostedPresign = 1u << 6,

   /// <summary>Supports server-side copy without streaming through the client.</summary>
   ServerSideCopy = 1u << 7,

   /// <summary>Supports resumable multipart uploads.</summary>
   MultipartUpload = 1u << 8,

   /// <summary>Supports conditional ETag preconditions such as CreateOnly and IfMatch.</summary>
   ConditionalWrite = 1u << 9,

   /// <summary>Supports streaming reads and writes without full in-memory buffering.</summary>
   Streaming = 1u << 10,

   /// <summary>Applies authenticated encryption at rest.</summary>
   EncryptionAtRest = 1u << 11,

   /// <summary>Replicates writes to multiple backing stores.</summary>
   Replication = 1u << 12,

   /// <summary>Supports periodic expired-blob and orphan maintenance sweeps.</summary>
   ExpirationSweep = 1u << 13
}
