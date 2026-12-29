using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Writers;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Security;

namespace Beskar.Storage.Media;

/// <summary>
/// Canonical HMAC-SHA256 signer and constant-time verifier for responsive media transform URLs
/// protecting image-processing endpoints against arbitrary parameter DoS attacks.
/// </summary>
public sealed class MediaTransformUrlSigner : IDisposable
{
   private readonly PresignKeyMaterial _key;
   private readonly TimeProvider _timeProvider;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="MediaTransformUrlSigner"/> with a cloned copy of <paramref name="key"/>.</summary>
   public MediaTransformUrlSigner(PresignKeyMaterial key, TimeProvider? timeProvider = null)
   {
      ArgumentNullException.ThrowIfNull(key);

      _key = key.Clone();
      _timeProvider = timeProvider ?? TimeProvider.System;
   }

   /// <summary>Computes the canonical 32-character lowercase hex MAC for a transform request.</summary>
   public string ComputeSignature(
      string storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName,
      long? expiresUnixMs)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes];
      ComputeMacBytes(storeName, key, spec, presetName, expiresUnixMs, mac);
      return Convert.ToHexStringLower(mac[..16]);
   }

   /// <summary>Verifies an incoming media transform signature in constant time and checks optional expiry.</summary>
   public VoidResult<StorageError> Verify(
      string storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName,
      string? providedSignature,
      long? expiresUnixMs)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrWhiteSpace(providedSignature) || providedSignature.Length != 32)
      {
         return new(StorageError.SignatureInvalid("Missing or malformed media transform signature.", storeName, key.Value));
      }

      Span<byte> providedBytes = stackalloc byte[16];

      if (Convert.FromHexString(providedSignature, providedBytes, out _, out var written) != System.Buffers.OperationStatus.Done
         || written != 16)
      {
         return new(StorageError.SignatureInvalid("Invalid hex media transform signature.", storeName, key.Value));
      }

      Span<byte> expectedMac = stackalloc byte[HMACSHA256.HashSizeInBytes];
      ComputeMacBytes(storeName, key, spec, presetName, expiresUnixMs, expectedMac);

      if (!CryptographicOperations.FixedTimeEquals(providedBytes, expectedMac[..16]))
      {
         return new(StorageError.SignatureInvalid("Media transform URL signature verification failed.", storeName, key.Value));
      }

      if (expiresUnixMs is not null && _timeProvider.GetUtcNow().ToUnixTimeMilliseconds() > expiresUnixMs.Value)
      {
         return new(StorageError.SignatureExpired("Media transform URL has expired.", storeName, key.Value));
      }

      return new();
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;
      _key.Dispose();
   }

   private void ComputeMacBytes(
      string storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName,
      long? expiresUnixMs,
      Span<byte> destination)
   {
      Span<byte> stack = stackalloc byte[256];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         WriteField(ref writer, "beskar-media-v1");
         WriteField(ref writer, storeName);
         WriteField(ref writer, key.Value);
         WriteField(ref writer, presetName ?? string.Empty);
         WriteField(ref writer, spec.Width?.ToString(CultureInfo.InvariantCulture) ?? string.Empty);
         WriteField(ref writer, spec.Height?.ToString(CultureInfo.InvariantCulture) ?? string.Empty);
         WriteField(ref writer, ((byte)spec.Mode).ToString(CultureInfo.InvariantCulture));
         WriteField(ref writer, ((byte)spec.Format).ToString(CultureInfo.InvariantCulture));
         WriteField(ref writer, spec.Quality.ToString(CultureInfo.InvariantCulture));
         WriteField(ref writer, spec.Dpr.ToString(CultureInfo.InvariantCulture));
         WriteField(ref writer, spec.FocalX.ToString("F3", CultureInfo.InvariantCulture));
         WriteField(ref writer, spec.FocalY.ToString("F3", CultureInfo.InvariantCulture));
         WriteField(ref writer, spec.StripMetadata ? "1" : "0");
         WriteField(ref writer, spec.AutoOrient ? "1" : "0");
         WriteField(ref writer, spec.Sharpen ? "1" : "0");
         WriteField(ref writer, spec.BlurSigma.ToString("F2", CultureInfo.InvariantCulture));
         WriteField(ref writer, expiresUnixMs?.ToString(CultureInfo.InvariantCulture) ?? string.Empty);

         HMACSHA256.HashData(_key.AsSpan(), writer.WrittenSpan, destination);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void WriteField(ref BufferWriter<byte> writer, string value)
   {
      var count = Encoding.UTF8.GetByteCount(value);
      Span<byte> len = stackalloc byte[4];
      System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(len, count);
      writer.Write(len);

      if (count > 0)
      {
         var span = writer.AcquireSpan(count);
         Encoding.UTF8.GetBytes(value, span);
      }
   }
}
