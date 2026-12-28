using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Primitives;

/// <summary>
/// Structured error value returned by storage, static asset, and media operations.
/// </summary>
/// <param name="Code">Machine-readable storage error category.</param>
/// <param name="Message">Human-readable diagnostic description.</param>
/// <param name="StoreName">Optional backing store name involved in the failure.</param>
/// <param name="Key">Optional blob key involved in the failure.</param>
/// <param name="InnerException">Optional underlying exception for diagnostics.</param>
public readonly record struct StorageError(
   StorageErrorCode Code,
   string Message,
   string? StoreName = null,
   string? Key = null,
   Exception? InnerException = null)
{
   /// <summary>Gets a value indicating whether this instance represents a non-error state.</summary>
   public bool IsNone => Code == StorageErrorCode.None;

   /// <summary>Creates a custom storage error with the specified code and message.</summary>
   public static StorageError Create(
      StorageErrorCode code,
      string message,
      string? storeName = null,
      string? key = null,
      Exception? innerException = null)
      => new(code, message, storeName, key, innerException);

   /// <summary>Creates a not-found error.</summary>
   public static StorageError NotFound(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.NotFound, message, storeName, key);

   /// <summary>Creates an already-exists error for create-only writes.</summary>
   public static StorageError AlreadyExists(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.AlreadyExists, message, storeName, key);

   /// <summary>Creates an invalid-key validation error.</summary>
   public static StorageError InvalidKey(string message, string? key = null)
      => new(StorageErrorCode.InvalidKey, message, null, key);

   /// <summary>Creates an invalid store name error.</summary>
   public static StorageError InvalidStoreName(string message, string? storeName = null)
      => new(StorageErrorCode.InvalidStoreName, message, storeName);

   /// <summary>Creates a store-not-found routing error.</summary>
   public static StorageError StoreNotFound(string storeName)
      => new(StorageErrorCode.StoreNotFound, $"No backing store named '{storeName}' is registered.", storeName);

   /// <summary>Creates a magic-byte MIME mismatch error.</summary>
   public static StorageError MimeMismatch(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.MimeMismatch, message, storeName, key);

   /// <summary>Creates a disallowed content-type policy error.</summary>
   public static StorageError DisallowedContentType(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.DisallowedContentType, message, storeName, key);

   /// <summary>Creates a payload-too-large error.</summary>
   public static StorageError PayloadTooLarge(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.PayloadTooLarge, message, storeName, key);

   /// <summary>Creates a checksum-mismatch error.</summary>
   public static StorageError ChecksumMismatch(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.ChecksumMismatch, message, storeName, key);

   /// <summary>Creates a precondition-failed error for ETag checks.</summary>
   public static StorageError PreconditionFailed(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.PreconditionFailed, message, storeName, key);

   /// <summary>Creates a concurrency or multipart state conflict error.</summary>
   public static StorageError Conflict(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.Conflict, message, storeName, key);

   /// <summary>Creates an invalid byte-range error.</summary>
   public static StorageError InvalidRange(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.InvalidRange, message, storeName, key);

   /// <summary>Creates a signature-invalid error.</summary>
   public static StorageError SignatureInvalid(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.SignatureInvalid, message, storeName, key);

   /// <summary>Creates a signature-expired error.</summary>
   public static StorageError SignatureExpired(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.SignatureExpired, message, storeName, key);

   /// <summary>Creates an unauthorized error.</summary>
   public static StorageError Unauthorized(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.Unauthorized, message, storeName, key);

   /// <summary>Creates an encryption-required error.</summary>
   public static StorageError EncryptionRequired(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.EncryptionRequired, message, storeName, key);

   /// <summary>Creates an encryption-failed error.</summary>
   public static StorageError EncryptionFailed(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.EncryptionFailed, message, storeName, key, innerException);

   /// <summary>Creates a decryption-failed error.</summary>
   public static StorageError DecryptionFailed(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.DecryptionFailed, message, storeName, key, innerException);

   /// <summary>Creates a quota-exceeded error.</summary>
   public static StorageError QuotaExceeded(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.QuotaExceeded, message, storeName, key);

   /// <summary>Creates an unsupported-operation error.</summary>
   public static StorageError Unsupported(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.UnsupportedOperation, message, storeName, key);

   /// <summary>Creates an unsupported-media-format error.</summary>
   public static StorageError UnsupportedMediaFormat(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.UnsupportedMediaFormat, message, storeName, key);

   /// <summary>Creates an image-processing-failed error.</summary>
   public static StorageError ImageProcessingFailed(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.ImageProcessingFailed, message, storeName, key, innerException);

   /// <summary>Creates a decompression-bomb error when image dimensions or pixel count exceed safe bounds.</summary>
   public static StorageError DecompressionBomb(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.DecompressionBomb, message, storeName, key);

   /// <summary>Creates a backend-unavailable error.</summary>
   public static StorageError BackendUnavailable(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.BackendUnavailable, message, storeName, key, innerException);

   /// <summary>Creates a timeout error.</summary>
   public static StorageError Timeout(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.Timeout, message, storeName, key, innerException);

   /// <summary>Creates a cancelled error.</summary>
   public static StorageError Cancelled(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.Cancelled, message, storeName, key);

   /// <summary>Creates an invalid-argument error.</summary>
   public static StorageError InvalidArgument(string message, string? storeName = null, string? key = null)
      => new(StorageErrorCode.InvalidArgument, message, storeName, key);

   /// <summary>Creates an internal-error value for unexpected failures.</summary>
   public static StorageError InternalError(string message, string? storeName = null, string? key = null, Exception? innerException = null)
      => new(StorageErrorCode.InternalError, message, storeName, key, innerException);

   /// <inheritdoc />
   public override string ToString()
      => StoreName is null
         ? $"{Code.ToFastString()}: {Message}"
         : Key is null
            ? $"{Code.ToFastString()} [{StoreName}]: {Message}"
            : $"{Code.ToFastString()} [{StoreName}/{Key}]: {Message}";
}
