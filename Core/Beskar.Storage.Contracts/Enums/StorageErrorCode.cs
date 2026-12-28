using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Categorized error codes returned by storage, asset, and media operations.
/// </summary>
[FastEnum]
public enum StorageErrorCode : byte
{
   /// <summary>No error occurred.</summary>
   None = 0,

   /// <summary>The requested blob or resource was not found.</summary>
   NotFound = 1,

   /// <summary>A blob already exists at the specified key when create-only semantics were requested.</summary>
   AlreadyExists = 2,

   /// <summary>The provided blob key failed normalization or safety validation.</summary>
   InvalidKey = 3,

   /// <summary>The provided backing store name is invalid.</summary>
   InvalidStoreName = 4,

   /// <summary>No backing store is registered under the requested name.</summary>
   StoreNotFound = 5,

   /// <summary>The declared content type or extension does not match the inspected magic bytes.</summary>
   MimeMismatch = 6,

   /// <summary>The detected or declared media type is blocked by policy.</summary>
   DisallowedContentType = 7,

   /// <summary>The payload exceeds the configured maximum byte limit.</summary>
   PayloadTooLarge = 8,

   /// <summary>The computed cryptographic digest did not match the expected value.</summary>
   ChecksumMismatch = 9,

   /// <summary>An ETag or conditional precondition check failed.</summary>
   PreconditionFailed = 10,

   /// <summary>A concurrent modification or multipart state conflict occurred.</summary>
   Conflict = 11,

   /// <summary>The requested byte range is unsatisfiable or malformed.</summary>
   InvalidRange = 12,

   /// <summary>A presigned or signed media URL failed cryptographic verification.</summary>
   SignatureInvalid = 13,

   /// <summary>A presigned or signed media URL has expired.</summary>
   SignatureExpired = 14,

   /// <summary>The caller is not authorized to perform the requested operation.</summary>
   Unauthorized = 15,

   /// <summary>The operation requires an encryption provider or key that is not configured.</summary>
   EncryptionRequired = 16,

   /// <summary>Encrypting the blob payload failed.</summary>
   EncryptionFailed = 17,

   /// <summary>Authenticating or decrypting the blob payload failed.</summary>
   DecryptionFailed = 18,

   /// <summary>The backing store capacity or object quota was exceeded.</summary>
   QuotaExceeded = 19,

   /// <summary>The target backing store or pipeline does not support the requested operation.</summary>
   UnsupportedOperation = 20,

   /// <summary>The requested image or media format is not supported.</summary>
   UnsupportedMediaFormat = 21,

   /// <summary>Image decoding, transformation, or encoding failed.</summary>
   ImageProcessingFailed = 22,

   /// <summary>The input image exceeded safe pixel or dimension bounds.</summary>
   DecompressionBomb = 23,

   /// <summary>The underlying storage backend is unavailable or returned a transport failure.</summary>
   BackendUnavailable = 24,

   /// <summary>The storage operation timed out.</summary>
   Timeout = 25,

   /// <summary>The storage operation was cancelled by the caller.</summary>
   Cancelled = 26,

   /// <summary>An invalid argument or configuration value was provided.</summary>
   InvalidArgument = 27,

   /// <summary>An unexpected internal failure occurred.</summary>
   InternalError = 28
}
