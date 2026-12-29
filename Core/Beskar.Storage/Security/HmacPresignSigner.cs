using System.Buffers.Text;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Writers;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Security;

/// <summary>
/// Stateless, constant-time HMAC-SHA256 signer and verifier for self-hosted presigned storage URLs.
/// Canonically binds method, store, key, millisecond expiry, content-type, max upload bytes, content-disposition, and key ID.
/// </summary>
public sealed class HmacPresignSigner : IBlobPresignSigner, IDisposable
{
   private const string VersionValue = "1";
   private static readonly IReadOnlyDictionary<string, string> EmptyHeaders = ReadOnlyDictionary<string, string>.Empty;

   private readonly string _baseText;
   private readonly string _activeKeyId;
   private readonly string _escapedActiveKeyId;
   private readonly Dictionary<string, PresignKeyMaterial> _keys;
   private readonly TimeSpan _maxLifetime;
   private readonly TimeProvider _timeProvider;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="HmacPresignSigner"/> using cloned copies of the supplied key material.</summary>
   public HmacPresignSigner(HmacPresignOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      ArgumentNullException.ThrowIfNull(options.BaseUri);
      ArgumentException.ThrowIfNullOrWhiteSpace(options.ActiveKeyId);

      if (!options.BaseUri.IsAbsoluteUri
         || (!string.Equals(options.BaseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(options.BaseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
      {
         throw new ArgumentException("Presign BaseUri must be an absolute HTTP or HTTPS URI.", nameof(options));
      }

      if (!string.IsNullOrEmpty(options.BaseUri.Query) || !string.IsNullOrEmpty(options.BaseUri.Fragment))
      {
         throw new ArgumentException("Presign BaseUri must not contain a query string or fragment.", nameof(options));
      }

      if (options.Keys is null || options.Keys.Count == 0)
      {
         throw new ArgumentException("At least one presign key must be configured.", nameof(options));
      }

      _baseText = options.BaseUri.ToString().TrimEnd('/');
      _activeKeyId = options.ActiveKeyId;
      _escapedActiveKeyId = Uri.EscapeDataString(_activeKeyId);
      _maxLifetime = options.MaxLifetime > TimeSpan.Zero ? options.MaxLifetime : TimeSpan.FromDays(7);
      _timeProvider = options.TimeProvider ?? TimeProvider.System;
      _keys = new Dictionary<string, PresignKeyMaterial>(options.Keys.Count, StringComparer.Ordinal);

      try
      {
         foreach (var key in options.Keys)
         {
            ArgumentNullException.ThrowIfNull(key);

            if (_keys.ContainsKey(key.KeyId))
            {
               throw new ArgumentException($"Duplicate presign key identifier '{key.KeyId}'.", nameof(options));
            }

            _keys.Add(key.KeyId, key.Clone());
         }

         if (!_keys.ContainsKey(_activeKeyId))
         {
            throw new ArgumentException($"Active presign key '{_activeKeyId}' was not found in Keys.", nameof(options));
         }
      }
      catch
      {
         Dispose();
         throw;
      }
   }

   /// <inheritdoc />
   public Result<PresignedUrlResult, StorageError> Sign(string storeName, PresignedUrlRequest request)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(request);

      var storeValidation = StoreName.TryCreate(storeName);

      if (storeValidation.Failed)
      {
         return new(storeValidation.Error);
      }

      if (request.Key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty."));
      }

      if (!Enum.IsDefined(request.Method))
      {
         return new(StorageError.InvalidArgument("Unsupported presign HTTP method."));
      }

      if (request.ExpiresIn <= TimeSpan.Zero || request.ExpiresIn > _maxLifetime)
      {
         return new(StorageError.InvalidArgument(
            $"Presigned URL lifetime must be between 1ms and {_maxLifetime.TotalSeconds.ToString(CultureInfo.InvariantCulture)}s."));
      }

      if (!StorageHeaderSanitizer.IsSafeOptionalContentType(request.ContentType)
         || !StorageHeaderSanitizer.IsSafeOptionalHeaderValue(request.ContentDisposition))
      {
         return new(StorageError.InvalidArgument("Header values bound to a presigned URL must be valid and header-safe."));
      }

      if (request.MaxContentLength is <= 0)
      {
         return new(StorageError.InvalidArgument("MaxContentLength must be greater than zero when specified."));
      }

      var now = _timeProvider.GetUtcNow();

      if (request.ExpiresIn > DateTimeOffset.MaxValue - now)
      {
         return new(StorageError.InvalidArgument("Presigned URL expiry overflows DateTimeOffset range."));
      }

      var expiresAt = now + request.ExpiresIn;
      var expMs = expiresAt.ToUnixTimeMilliseconds();
      var keyMaterial = _keys[_activeKeyId];

      Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes];
      ComputeMac(
         keyMaterial.AsSpan(),
         _activeKeyId,
         request.Method,
         storeValidation.Success.Value,
         request.Key.Value,
         expMs,
         request.ContentType,
         request.ContentDisposition,
         request.MaxContentLength,
         mac);

      Span<char> sigChars = stackalloc char[HMACSHA256.HashSizeInBytes * 2];
      Convert.TryToHexStringLower(mac, sigChars, out _);

      Span<char> expChars = stackalloc char[24];
      expMs.TryFormat(expChars, out var expLen, default, CultureInfo.InvariantCulture);

      Span<char> urlStack = stackalloc char[512];
      var urlWriter = new BufferWriter<char>(urlStack);
      string urlString;

      try
      {
         urlWriter.Write(_baseText.AsSpan());
         urlWriter.Add('/');
         urlWriter.Write(storeValidation.Success.Value.AsSpan());
         urlWriter.Add('/');
         WriteEncodedBlobKeyPath(ref urlWriter, request.Key.Value.AsSpan());
         urlWriter.Write("?v=1&kid=".AsSpan());
         urlWriter.Write(_escapedActiveKeyId.AsSpan());
         urlWriter.Write("&m=".AsSpan());
         urlWriter.Write(FormatUpperMethod(request.Method).AsSpan());
         urlWriter.Write("&exp=".AsSpan());
         urlWriter.Write(expChars[..expLen]);

         if (!string.IsNullOrEmpty(request.ContentType))
         {
            urlWriter.Write("&ct=".AsSpan());
            urlWriter.Write(Uri.EscapeDataString(request.ContentType).AsSpan());
         }

         if (!string.IsNullOrEmpty(request.ContentDisposition))
         {
            urlWriter.Write("&cd=".AsSpan());
            urlWriter.Write(Uri.EscapeDataString(request.ContentDisposition).AsSpan());
         }

         if (request.MaxContentLength is > 0)
         {
            Span<char> maxChars = stackalloc char[24];
            request.MaxContentLength.Value.TryFormat(maxChars, out var maxLen, default, CultureInfo.InvariantCulture);
            urlWriter.Write("&max=".AsSpan());
            urlWriter.Write(maxChars[..maxLen]);
         }

         urlWriter.Write("&sig=".AsSpan());
         urlWriter.Write(sigChars);

         urlString = new string(urlWriter.WrittenSpan);
      }
      finally
      {
         urlWriter.Dispose();
      }

      IReadOnlyDictionary<string, string> requiredHeaders = request.Method == PresignMethod.Put && !string.IsNullOrEmpty(request.ContentType)
         ? new Dictionary<string, string>(1, StringComparer.OrdinalIgnoreCase) { ["Content-Type"] = request.ContentType }
         : EmptyHeaders;

      return new(new PresignedUrlResult(
         new Uri(urlString, UriKind.Absolute),
         request.Method,
         expiresAt,
         requiredHeaders,
         IsNativeProviderUrl: false));
   }

   /// <inheritdoc />
   public Result<VerifiedPresignClaims, StorageError> Verify(
      string storeName,
      BlobKey key,
      PresignMethod method,
      IReadOnlyDictionary<string, string> queryParameters,
      string? requestContentType = null,
      long? requestContentLength = null)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(queryParameters);

      if (key.IsEmpty)
      {
         return new(StorageError.InvalidKey("Blob key must not be empty.", storeName));
      }

      var storeValidation = StoreName.TryCreate(storeName);

      if (storeValidation.Failed)
      {
         return new(storeValidation.Error);
      }

      if (!Enum.IsDefined(method))
      {
         return new(StorageError.InvalidArgument("Unsupported presign HTTP method.", storeName, key.Value));
      }

      if (requestContentLength is < 0)
      {
         return new(StorageError.InvalidArgument("Request content length must not be negative.", storeName, key.Value));
      }

      if (!queryParameters.TryGetValue("v", out var version) || !string.Equals(version, VersionValue, StringComparison.Ordinal))
      {
         return new(StorageError.SignatureInvalid("Missing or unsupported presign version.", storeName, key.Value));
      }

      if (!queryParameters.TryGetValue("kid", out var keyId) || !_keys.TryGetValue(keyId, out var keyMaterial))
      {
         return new(StorageError.SignatureInvalid("Unknown presign key identifier.", storeName, key.Value));
      }

      if (!queryParameters.TryGetValue("m", out var methodText)
         || !string.Equals(methodText, FormatUpperMethod(method), StringComparison.OrdinalIgnoreCase))
      {
         return new(StorageError.SignatureInvalid("HTTP method does not match signed presign method.", storeName, key.Value));
      }

      if (!queryParameters.TryGetValue("exp", out var expText)
         || !long.TryParse(expText, NumberStyles.None, CultureInfo.InvariantCulture, out var expMs))
      {
         return new(StorageError.SignatureInvalid("Missing or malformed expiry timestamp.", storeName, key.Value));
      }

      if (!queryParameters.TryGetValue("sig", out var sigHex) || sigHex.Length != HMACSHA256.HashSizeInBytes * 2)
      {
         return new(StorageError.SignatureInvalid("Missing or malformed presign signature.", storeName, key.Value));
      }

      queryParameters.TryGetValue("ct", out var signedContentType);
      queryParameters.TryGetValue("cd", out var signedContentDisposition);

      long? maxBytes = null;

      if (queryParameters.TryGetValue("max", out var maxText))
      {
         if (!long.TryParse(maxText, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedMax) || parsedMax <= 0)
         {
            return new(StorageError.SignatureInvalid("Malformed max length parameter.", storeName, key.Value));
         }

         maxBytes = parsedMax;
      }

      Span<byte> providedMac = stackalloc byte[HMACSHA256.HashSizeInBytes];

      if (Convert.FromHexString(sigHex, providedMac, out _, out var written) != System.Buffers.OperationStatus.Done
         || written != HMACSHA256.HashSizeInBytes)
      {
         return new(StorageError.SignatureInvalid("Invalid hexadecimal presign signature.", storeName, key.Value));
      }

      Span<byte> expectedMac = stackalloc byte[HMACSHA256.HashSizeInBytes];
      ComputeMac(
         keyMaterial.AsSpan(),
         keyId,
         method,
         storeName,
         key.Value,
         expMs,
         signedContentType,
         signedContentDisposition,
         maxBytes,
         expectedMac);

      if (!CryptographicOperations.FixedTimeEquals(providedMac, expectedMac))
      {
         return new(StorageError.SignatureInvalid("Presigned URL signature verification failed.", storeName, key.Value));
      }

      var nowMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();

      if (nowMs > expMs)
      {
         return new(StorageError.SignatureExpired("Presigned URL has expired.", storeName, key.Value));
      }

      if (method == PresignMethod.Put && !string.IsNullOrEmpty(signedContentType))
      {
         var normalizedActual = Mime.MagicMimeInspector.NormalizeMimeType(requestContentType);
         var normalizedSigned = Mime.MagicMimeInspector.NormalizeMimeType(signedContentType);

         if (!string.Equals(normalizedActual, normalizedSigned, StringComparison.OrdinalIgnoreCase))
         {
            return new(StorageError.MimeMismatch(
               "Upload Content-Type does not match presigned Content-Type.",
               storeName,
               key.Value));
         }
      }

      if (method == PresignMethod.Put && maxBytes is not null && requestContentLength is not null && requestContentLength.Value > maxBytes.Value)
      {
         return new(StorageError.PayloadTooLarge(
            $"Upload size exceeds presigned limit of {maxBytes.Value.ToString(CultureInfo.InvariantCulture)} bytes.",
            storeName,
            key.Value));
      }

      return new(new VerifiedPresignClaims(
         storeName,
         key,
         method,
         DateTimeOffset.FromUnixTimeMilliseconds(expMs),
         signedContentType,
         signedContentDisposition,
         maxBytes,
         keyId));
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;

      foreach (var key in _keys.Values)
      {
         key.Dispose();
      }

      _keys.Clear();
   }

   private static void ComputeMac(
      ReadOnlySpan<byte> keyBytes,
      string keyId,
      PresignMethod method,
      string storeName,
      string blobKey,
      long expiresUnixMs,
      string? contentType,
      string? contentDisposition,
      long? maxBytes,
      Span<byte> destination)
   {
      Span<byte> stack = stackalloc byte[256];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         WriteField(ref writer, "beskar-presign-v1"u8);
         WriteField(ref writer, keyId);
         WriteField(ref writer, FormatUpperMethodUtf8(method));
         WriteField(ref writer, storeName);
         WriteField(ref writer, blobKey);

         Span<byte> expUtf8 = stackalloc byte[24];
         Utf8Formatter.TryFormat(expiresUnixMs, expUtf8, out var expBytes);
         WriteField(ref writer, expUtf8[..expBytes]);

         WriteField(ref writer, contentType ?? string.Empty);
         WriteField(ref writer, contentDisposition ?? string.Empty);

         if (maxBytes is not null)
         {
            Span<byte> maxUtf8 = stackalloc byte[24];
            Utf8Formatter.TryFormat(maxBytes.Value, maxUtf8, out var maxLen);
            WriteField(ref writer, maxUtf8[..maxLen]);
         }
         else
         {
            WriteField(ref writer, ReadOnlySpan<byte>.Empty);
         }

         HMACSHA256.HashData(keyBytes, writer.WrittenSpan, destination);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void WriteField(ref BufferWriter<byte> writer, ReadOnlySpan<byte> utf8)
   {
      Span<byte> lenBytes = stackalloc byte[4];
      System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(lenBytes, utf8.Length);
      writer.Write(lenBytes);

      if (!utf8.IsEmpty)
      {
         writer.Write(utf8);
      }
   }

   private static void WriteField(ref BufferWriter<byte> writer, string value)
   {
      var byteCount = Encoding.UTF8.GetByteCount(value);
      Span<byte> lenBytes = stackalloc byte[4];
      System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(lenBytes, byteCount);
      writer.Write(lenBytes);

      if (byteCount > 0)
      {
         var span = writer.AcquireSpan(byteCount);
         Encoding.UTF8.GetBytes(value, span);
      }
   }

   private static string FormatUpperMethod(PresignMethod method)
      => method switch
      {
         PresignMethod.Head => "HEAD",
         PresignMethod.Put => "PUT",
         PresignMethod.Delete => "DELETE",
         _ => "GET"
      };

   private static ReadOnlySpan<byte> FormatUpperMethodUtf8(PresignMethod method)
      => method switch
      {
         PresignMethod.Head => "HEAD"u8,
         PresignMethod.Put => "PUT"u8,
         PresignMethod.Delete => "DELETE"u8,
         _ => "GET"u8
      };

   private static void WriteEncodedBlobKeyPath(ref BufferWriter<char> writer, ReadOnlySpan<char> key)
   {
      var allUnreserved = true;

      for (var i = 0; i < key.Length; i++)
      {
         var ch = key[i];

         if (!((ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch is '/' or '-' or '_' or '.' or '~'))
         {
            allUnreserved = false;
            break;
         }
      }

      if (allUnreserved)
      {
         writer.Write(key);
         return;
      }

      var remaining = key;
      var first = true;

      while (!remaining.IsEmpty)
      {
         if (!first)
         {
            writer.Add('/');
         }

         first = false;
         var slash = remaining.IndexOf('/');
         var seg = slash >= 0 ? remaining[..slash] : remaining;
         remaining = slash >= 0 ? remaining[(slash + 1)..] : [];
         writer.Write(Uri.EscapeDataString(seg.ToString()).AsSpan());
      }
   }
}
