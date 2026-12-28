using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Pluggable authenticated encryption provider for transparent at-rest blob confidentiality and integrity.
/// </summary>
public interface IBlobCryptoProvider
{
   /// <summary>Gets the default key family name used when no explicit key is specified.</summary>
   public string DefaultKeyName { get; }

   /// <summary>Encrypts <paramref name="plaintext"/> to <paramref name="ciphertext"/> bound cryptographically to <paramref name="storeName"/>, <paramref name="key"/>, and <paramref name="contentType"/>.</summary>
   public ValueTask<Result<BlobEncryptionResult, StorageError>> EncryptAsync(
      string storeName,
      BlobKey key,
      string contentType,
      Stream plaintext,
      Stream ciphertext,
      string? keyName = null,
      CancellationToken ct = default);

   /// <summary>Authenticates and decrypts <paramref name="ciphertext"/> to <paramref name="plaintext"/> using the canonical AAD binding.</summary>
   public ValueTask<VoidResult<StorageError>> DecryptAsync(
      string storeName,
      BlobKey key,
      string contentType,
      Stream ciphertext,
      Stream plaintext,
      CancellationToken ct = default);

   /// <summary>Returns <see langword="true"/> when the encrypted header was protected under an older key version than the active primary key.</summary>
   public ValueTask<Result<bool, StorageError>> NeedsRewrapAsync(
      Stream ciphertextHeader,
      CancellationToken ct = default);
}
