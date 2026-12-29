using System.Security.Cryptography;

namespace Beskar.Storage.Security;

/// <summary>
/// Isolated, zeroizable symmetric signing key entry identified by <see cref="KeyId"/>.
/// </summary>
public sealed class PresignKeyMaterial : IDisposable
{
   private readonly byte[] _keyBytes;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="PresignKeyMaterial"/> by cloning <paramref name="keyBytes"/>.</summary>
   public PresignKeyMaterial(string keyId, ReadOnlySpan<byte> keyBytes)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      if (keyBytes.Length < 16)
      {
         throw new ArgumentException("Presign signing key must be at least 16 bytes (128 bits).", nameof(keyBytes));
      }

      KeyId = keyId;
      _keyBytes = keyBytes.ToArray();
   }

   /// <summary>Gets the key identifier embedded in signed URLs for key rotation.</summary>
   public string KeyId { get; }

   /// <summary>Creates a fresh independent clone of this key material so multiple DI providers never share disposable key memory.</summary>
   public PresignKeyMaterial Clone()
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      return new PresignKeyMaterial(KeyId, _keyBytes);
   }

   /// <summary>Gets the key bytes for cryptographic operations.</summary>
   internal ReadOnlySpan<byte> AsSpan()
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      return _keyBytes;
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      CryptographicOperations.ZeroMemory(_keyBytes);
   }
}
