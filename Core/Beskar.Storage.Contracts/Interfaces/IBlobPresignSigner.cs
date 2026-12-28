using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Cryptographic signer and verifier for self-hosted presigned storage URLs.
/// </summary>
public interface IBlobPresignSigner
{
   /// <summary>Generates a canonical, time-limited HMAC-signed URL for the specified store and request.</summary>
   public Result<PresignedUrlResult, StorageError> Sign(
      string storeName,
      PresignedUrlRequest request);

   /// <summary>Verifies an incoming presigned request against method, store, key, query signature, expiry, and headers.</summary>
   public Result<VerifiedPresignClaims, StorageError> Verify(
      string storeName,
      BlobKey key,
      PresignMethod method,
      IReadOnlyDictionary<string, string> queryParameters,
      string? requestContentType = null,
      long? requestContentLength = null);
}
