using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Writers;

namespace Beskar.Storage.S3;

/// <summary>
/// Zero-SDK, span-first AWS Signature Version 4 (SigV4) request signer, query-string presigner,
/// and constant-time server-side signature verifier compatible with AWS S3, Cloudflare R2, MinIO, and B2.
/// </summary>
public sealed class AwsSigV4Signer : IDisposable
{
   /// <summary>Lowercase SHA-256 hex digest of an empty byte payload.</summary>
   public const string EmptyPayloadSha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

   /// <summary>Sentinel payload hash value for unsigned/streaming payloads and query-string presigned URLs.</summary>
   public const string UnsignedPayload = "UNSIGNED-PAYLOAD";

   /// <summary>Sentinel payload hash value for <c>aws-chunked</c> unsigned payloads carrying trailing headers (default in AWS CLI v2 / modern SDKs).</summary>
   public const string StreamingUnsignedPayloadTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

   /// <summary>Sentinel payload hash value for <c>aws-chunked</c> SigV4 rolling-signed chunk payloads.</summary>
   public const string StreamingSignedPayload = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";

   /// <summary>Sentinel payload hash value for <c>aws-chunked</c> SigV4 rolling-signed chunk payloads with signed trailers.</summary>
   public const string StreamingSignedPayloadTrailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";

   private static readonly byte[] Aws4Prefix = "AWS4"u8.ToArray();
   private static readonly byte[] RequestTerminator = "aws4_request"u8.ToArray();

   private readonly string _accessKeyId;
   private readonly byte[] _accessKeyHash;
   private readonly byte[] _secretPrefixedBytes;
   private readonly string _region;
   private readonly byte[] _regionBytes;
   private readonly string _service;
   private readonly byte[] _serviceBytes;
   private readonly string _credentialScopeSuffix;
   private readonly string? _sessionToken;
   private readonly byte[]? _sessionTokenHash;
   private readonly Lock _signingKeyCacheLock = new();
   private string? _cachedDateStamp;
   private byte[]? _cachedSigningKey;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="AwsSigV4Signer"/> with cloned, zeroizable key bytes.</summary>
   public AwsSigV4Signer(
      string accessKeyId,
      string secretAccessKey,
      string region,
      string service = "s3",
      string? sessionToken = null)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(accessKeyId);
      ArgumentException.ThrowIfNullOrWhiteSpace(secretAccessKey);
      ArgumentException.ThrowIfNullOrWhiteSpace(region);
      ArgumentException.ThrowIfNullOrWhiteSpace(service);

      _accessKeyId = accessKeyId;
      _accessKeyHash = SHA256.HashData(Encoding.UTF8.GetBytes(accessKeyId));
      _region = region;
      _regionBytes = Encoding.UTF8.GetBytes(region);
      _service = service;
      _serviceBytes = Encoding.UTF8.GetBytes(service);
      _credentialScopeSuffix = $"/{region}/{service}/aws4_request";
      _sessionToken = string.IsNullOrWhiteSpace(sessionToken) ? null : sessionToken;
      _sessionTokenHash = _sessionToken is null ? null : SHA256.HashData(Encoding.UTF8.GetBytes(_sessionToken));

      var secretByteCount = Encoding.UTF8.GetByteCount(secretAccessKey);
      _secretPrefixedBytes = new byte[Aws4Prefix.Length + secretByteCount];
      Aws4Prefix.CopyTo(_secretPrefixedBytes, 0);
      Encoding.UTF8.GetBytes(secretAccessKey, _secretPrefixedBytes.AsSpan(Aws4Prefix.Length));
   }

   /// <summary>Signs an outbound <see cref="HttpRequestMessage"/> in place with AWS SigV4 headers.</summary>
   public void SignRequest(
      HttpRequestMessage request,
      DateTimeOffset utcNow,
      string payloadSha256Hex = EmptyPayloadSha256Hex)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(request);
      ArgumentNullException.ThrowIfNull(request.RequestUri);

      var amzDate = utcNow.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
      var dateStamp = amzDate[..8];
      var hostHeader = FormatHostHeader(request.RequestUri);

      request.Headers.Host = hostHeader;
      request.Headers.Remove("x-amz-date");
      request.Headers.Remove("x-amz-content-sha256");
      request.Headers.Remove("x-amz-security-token");
      request.Headers.Remove("Authorization");

      request.Headers.TryAddWithoutValidation("x-amz-date", amzDate);
      request.Headers.TryAddWithoutValidation("x-amz-content-sha256", payloadSha256Hex);

      if (_sessionToken is not null)
      {
         request.Headers.TryAddWithoutValidation("x-amz-security-token", _sessionToken);
      }

      var headersToSign = CollectSignableHeaders(request, hostHeader);
      var signatureHex = ComputeSignature(
         request.Method.Method,
         request.RequestUri.AbsolutePath,
         request.RequestUri.Query,
         headersToSign,
         payloadSha256Hex,
         amzDate,
         dateStamp,
         out var signedHeadersList);

      var authHeader = $"AWS4-HMAC-SHA256 Credential={_accessKeyId}/{dateStamp}/{_region}/{_service}/aws4_request, SignedHeaders={signedHeadersList}, Signature={signatureHex}";
      request.Headers.TryAddWithoutValidation("Authorization", authHeader);
   }

   /// <summary>Creates a SigV4 query-string presigned URI without performing any network call.</summary>
   public Uri CreatePresignedUri(
      string httpMethod,
      Uri targetUri,
      DateTimeOffset utcNow,
      int expiresSeconds,
      IReadOnlyDictionary<string, string>? extraQueryParams = null,
      IReadOnlyDictionary<string, string>? additionalSignedHeaders = null)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);
      ArgumentNullException.ThrowIfNull(targetUri);

      if (expiresSeconds is < 1 or > 604800)
      {
         throw new ArgumentOutOfRangeException(nameof(expiresSeconds), "SigV4 presigned expiry must be between 1 and 604800 seconds.");
      }

      var amzDate = utcNow.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
      var dateStamp = amzDate[..8];
      var hostHeader = FormatHostHeader(targetUri);

      var signedHeaders = new List<(string Name, string Value)>(additionalSignedHeaders is null ? 1 : additionalSignedHeaders.Count + 1)
      {
         ("host", hostHeader)
      };

      string signedHeadersString;

      if (additionalSignedHeaders is not null && additionalSignedHeaders.Count > 0)
      {
         foreach (var pair in additionalSignedHeaders)
         {
            var lower = pair.Key.Trim().ToLowerInvariant();

            if (!string.Equals(lower, "host", StringComparison.Ordinal))
            {
               signedHeaders.Add((lower, CollapseWhitespace(pair.Value)));
            }
         }

         signedHeaders.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
         signedHeadersString = JoinSignedHeaderNames(signedHeaders);
      }
      else
      {
         signedHeadersString = "host";
      }

      var queryPairs = new List<(string Key, string Value)>
      {
         ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
         ("X-Amz-Credential", $"{_accessKeyId}/{dateStamp}/{_region}/{_service}/aws4_request"),
         ("X-Amz-Date", amzDate),
         ("X-Amz-Expires", expiresSeconds.ToString(CultureInfo.InvariantCulture)),
         ("X-Amz-SignedHeaders", signedHeadersString)
      };

      if (_sessionToken is not null)
      {
         queryPairs.Add(("X-Amz-Security-Token", _sessionToken));
      }

      if (!string.IsNullOrEmpty(targetUri.Query))
      {
         var existingParams = ParseRawQuery(targetUri.Query);

         for (var i = 0; i < existingParams.Count; i++)
         {
            if (!existingParams[i].Key.StartsWith("X-Amz-", StringComparison.OrdinalIgnoreCase))
            {
               queryPairs.Add(existingParams[i]);
            }
         }
      }

      if (extraQueryParams is not null)
      {
         foreach (var pair in extraQueryParams)
         {
            queryPairs.Add((pair.Key, pair.Value));
         }
      }

      var encodedQuery = BuildCanonicalQueryString(queryPairs);
      var signatureHex = ComputeSignatureWithCanonicalQuery(
         httpMethod.ToUpperInvariant(),
         targetUri.AbsolutePath,
         encodedQuery,
         signedHeaders,
         UnsignedPayload,
         amzDate,
         dateStamp,
         out _);

      var basePart = targetUri.GetLeftPart(UriPartial.Path);
      return new Uri($"{basePart}?{encodedQuery}&X-Amz-Signature={signatureHex}", UriKind.Absolute);
   }

   /// <summary>
   /// Verifies an incoming HTTP request's AWS SigV4 <c>Authorization</c> header or query-string presigned signature
   /// in constant time using <see cref="CryptographicOperations.FixedTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
   /// </summary>
   public bool VerifyIncomingRequest(
      string httpMethod,
      string rawAbsolutePath,
      IReadOnlyDictionary<string, string> queryParameters,
      IReadOnlyDictionary<string, string> requestHeaders,
      string payloadSha256Hex,
      DateTimeOffset utcNow,
      TimeSpan? maxClockSkew = null,
      bool pathAlreadyDecoded = false)
      => TryVerifyIncomingRequest(
         httpMethod,
         rawAbsolutePath,
         queryParameters,
         requestHeaders,
         payloadSha256Hex,
         utcNow,
         out _,
         maxClockSkew,
         pathAlreadyDecoded);

   /// <summary>
   /// Verifies an incoming HTTP request's AWS SigV4 <c>Authorization</c> header or query-string presigned signature
   /// and outputs the verified timestamp and seed signature needed for streaming chunk verification.
   /// </summary>
   public bool TryVerifyIncomingRequest(
      string httpMethod,
      string rawAbsolutePath,
      IReadOnlyDictionary<string, string> queryParameters,
      IReadOnlyDictionary<string, string> requestHeaders,
      string payloadSha256Hex,
      DateTimeOffset utcNow,
      out AwsSigV4VerifiedRequest verified,
      TimeSpan? maxClockSkew = null,
      bool pathAlreadyDecoded = false)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      verified = default;
      var skew = maxClockSkew ?? TimeSpan.FromMinutes(15);

      if (queryParameters.TryGetValue("X-Amz-Signature", out var querySignature))
      {
         if (!VerifyPresignedQuery(httpMethod, rawAbsolutePath, queryParameters, requestHeaders, querySignature, utcNow, skew, pathAlreadyDecoded, out var qAmzDate, out var qDateStamp, out var qSignedHeaders))
         {
            return false;
         }

         verified = new AwsSigV4VerifiedRequest(IsPresignedQuery: true, qAmzDate, qDateStamp, querySignature, qSignedHeaders);
         return true;
      }

      if (!TryGetHeaderIgnoreCase(requestHeaders, "Authorization", out var authHeader)
         || !authHeader.StartsWith("AWS4-HMAC-SHA256 ", StringComparison.Ordinal))
      {
         return false;
      }

      if (!TryParseAuthorizationHeader(authHeader, out var credential, out var signedHeadersCsv, out var providedSig))
      {
         return false;
      }

      var credParts = credential.Split('/');

      if (credParts.Length != 5
         || !FixedTimeStringEqualsHash(credParts[0], _accessKeyHash)
         || !string.Equals(credParts[2], _region, StringComparison.Ordinal)
         || !string.Equals(credParts[3], _service, StringComparison.Ordinal)
         || !string.Equals(credParts[4], "aws4_request", StringComparison.Ordinal))
      {
         return false;
      }

      if (!TryGetHeaderIgnoreCase(requestHeaders, "x-amz-date", out var amzDate)
         || !TryParseAmzDate(amzDate, out var requestTime)
         || !string.Equals(amzDate[..8], credParts[1], StringComparison.Ordinal))
      {
         return false;
      }

      if (Math.Abs((utcNow - requestTime).TotalSeconds) > skew.TotalSeconds)
      {
         return false;
      }

      if (_sessionTokenHash is not null)
      {
         if (!TryGetHeaderIgnoreCase(requestHeaders, "x-amz-security-token", out var providedToken)
            || !FixedTimeStringEqualsHash(providedToken, _sessionTokenHash))
         {
            return false;
         }
      }

      var signedHeaders = new List<(string Name, string Value)>(8);
      var hasHost = false;
      var hasAmzDate = false;
      var hasSecurityToken = false;
      var remainingHeaders = signedHeadersCsv.AsSpan();

      while (!remainingHeaders.IsEmpty)
      {
         var semi = remainingHeaders.IndexOf(';');
         var seg = (semi >= 0 ? remainingHeaders[..semi] : remainingHeaders).Trim();
         remainingHeaders = semi >= 0 ? remainingHeaders[(semi + 1)..] : [];

         if (seg.IsEmpty)
         {
            return false;
         }

         if (semi >= 0 && remainingHeaders.IsEmpty)
         {
            return false;
         }

         var name = IsAlreadyLowerAscii(seg) ? seg.ToString() : seg.ToString().ToLowerInvariant();

         for (var j = 0; j < signedHeaders.Count; j++)
         {
            if (string.Equals(signedHeaders[j].Name, name, StringComparison.Ordinal))
            {
               return false;
            }
         }

         if (!TryGetHeaderIgnoreCase(requestHeaders, name, out var headerVal))
         {
            return false;
         }

         if (string.Equals(name, "host", StringComparison.Ordinal))
         {
            hasHost = true;
         }
         else if (string.Equals(name, "x-amz-date", StringComparison.Ordinal))
         {
            hasAmzDate = true;
         }
         else if (string.Equals(name, "x-amz-security-token", StringComparison.Ordinal))
         {
            hasSecurityToken = true;
         }

         signedHeaders.Add((name, CollapseWhitespace(headerVal)));
      }

      if (signedHeaders.Count == 0 || !hasHost || !hasAmzDate || (_sessionTokenHash is not null && !hasSecurityToken))
      {
         return false;
      }

      signedHeaders.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));

      string canonicalQuery;

      if (queryParameters.Count == 0)
      {
         canonicalQuery = string.Empty;
      }
      else
      {
         var queryList = new List<(string Key, string Value)>(queryParameters.Count);

         foreach (var pair in queryParameters)
         {
            queryList.Add((pair.Key, pair.Value));
         }

         canonicalQuery = BuildCanonicalQueryString(queryList);
      }

      if (!TryComputeSignatureWithCanonicalQuery(
         httpMethod.ToUpperInvariant(),
         rawAbsolutePath,
         canonicalQuery,
         signedHeaders,
         payloadSha256Hex,
         amzDate,
         credParts[1],
         out var expectedSig,
         out var verifiedSignedHeaders,
         pathAlreadyDecoded))
      {
         return false;
      }

      if (!FixedTimeHexEquals(providedSig, expectedSig))
      {
         return false;
      }

      verified = new AwsSigV4VerifiedRequest(IsPresignedQuery: false, amzDate, credParts[1], expectedSig, verifiedSignedHeaders);
      return true;
   }

   /// <summary>Computes a SigV4 rolling chunk signature for <c>STREAMING-AWS4-HMAC-SHA256-PAYLOAD</c> uploads.</summary>
   public string ComputeChunkSignature(
      string amzDate,
      string dateStamp,
      string previousSignatureHex,
      ReadOnlySpan<byte> chunkPayload)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      Span<byte> stsStack = stackalloc byte[320];
      var stsWriter = new BufferWriter<byte>(stsStack);
      Span<byte> kSigning = stackalloc byte[HMACSHA256.HashSizeInBytes];
      Span<byte> signature = stackalloc byte[HMACSHA256.HashSizeInBytes];

      try
      {
         WriteAscii(ref stsWriter, "AWS4-HMAC-SHA256-PAYLOAD\n");
         WriteAscii(ref stsWriter, amzDate);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, dateStamp);
         WriteAscii(ref stsWriter, _credentialScopeSuffix);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, previousSignatureHex);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, EmptyPayloadSha256Hex);
         WriteByte(ref stsWriter, (byte)'\n');

         if (chunkPayload.IsEmpty)
         {
            WriteAscii(ref stsWriter, EmptyPayloadSha256Hex);
         }
         else
         {
            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(chunkPayload, hash);
            Span<char> hex = stackalloc char[SHA256.HashSizeInBytes * 2];
            Convert.TryToHexStringLower(hash, hex, out _);
            WriteAscii(ref stsWriter, hex);
         }

         GetOrDeriveSigningKey(dateStamp, kSigning);
         HMACSHA256.HashData(kSigning, stsWriter.WrittenSpan, signature);
         return Convert.ToHexStringLower(signature);
      }
      finally
      {
         stsWriter.Dispose();
         CryptographicOperations.ZeroMemory(kSigning);
      }
   }

   /// <summary>Verifies an incoming SigV4 rolling chunk signature in constant time.</summary>
   public bool VerifyChunkSignature(
      string amzDate,
      string dateStamp,
      string previousSignatureHex,
      ReadOnlySpan<byte> chunkPayload,
      string providedChunkSignatureHex)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrEmpty(amzDate)
         || dateStamp.Length != 8
         || previousSignatureHex.Length != 64
         || providedChunkSignatureHex.Length != 64)
      {
         return false;
      }

      var expected = ComputeChunkSignature(amzDate, dateStamp, previousSignatureHex, chunkPayload);
      return FixedTimeHexEquals(providedChunkSignatureHex, expected);
   }

   /// <summary>Computes a SigV4 trailing-header signature for <c>STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER</c> uploads.</summary>
   public string ComputeTrailerSignature(
      string amzDate,
      string dateStamp,
      string previousSignatureHex,
      IReadOnlyList<(string Name, string Value)> trailers)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var sorted = new List<(string Name, string Value)>(trailers.Count);

      for (var i = 0; i < trailers.Count; i++)
      {
         sorted.Add((trailers[i].Name.Trim().ToLowerInvariant(), CollapseWhitespace(trailers[i].Value)));
      }

      sorted.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));

      Span<byte> canonicalStack = stackalloc byte[256];
      var canonicalWriter = new BufferWriter<byte>(canonicalStack);
      Span<byte> canonicalHash = stackalloc byte[SHA256.HashSizeInBytes];

      try
      {
         for (var i = 0; i < sorted.Count; i++)
         {
            WriteAscii(ref canonicalWriter, sorted[i].Name);
            WriteByte(ref canonicalWriter, (byte)':');
            WriteUtf8(ref canonicalWriter, sorted[i].Value);
            WriteByte(ref canonicalWriter, (byte)'\n');
         }

         SHA256.HashData(canonicalWriter.WrittenSpan, canonicalHash);
      }
      finally
      {
         canonicalWriter.Dispose();
      }

      Span<byte> stsStack = stackalloc byte[256];
      var stsWriter = new BufferWriter<byte>(stsStack);
      Span<byte> kSigning = stackalloc byte[HMACSHA256.HashSizeInBytes];
      Span<byte> signature = stackalloc byte[HMACSHA256.HashSizeInBytes];

      try
      {
         WriteAscii(ref stsWriter, "AWS4-HMAC-SHA256-TRAILER\n");
         WriteAscii(ref stsWriter, amzDate);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, dateStamp);
         WriteAscii(ref stsWriter, _credentialScopeSuffix);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, previousSignatureHex);
         WriteByte(ref stsWriter, (byte)'\n');

         Span<char> hex = stackalloc char[SHA256.HashSizeInBytes * 2];
         Convert.TryToHexStringLower(canonicalHash, hex, out _);
         WriteAscii(ref stsWriter, hex);

         GetOrDeriveSigningKey(dateStamp, kSigning);
         HMACSHA256.HashData(kSigning, stsWriter.WrittenSpan, signature);
         return Convert.ToHexStringLower(signature);
      }
      finally
      {
         stsWriter.Dispose();
         CryptographicOperations.ZeroMemory(kSigning);
      }
   }

   /// <summary>Verifies an incoming SigV4 trailing-header signature in constant time.</summary>
   public bool VerifyTrailerSignature(
      string amzDate,
      string dateStamp,
      string previousSignatureHex,
      IReadOnlyList<(string Name, string Value)> trailers,
      string providedTrailerSignatureHex)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (string.IsNullOrEmpty(amzDate)
         || dateStamp.Length != 8
         || previousSignatureHex.Length != 64
         || providedTrailerSignatureHex.Length != 64)
      {
         return false;
      }

      var expected = ComputeTrailerSignature(amzDate, dateStamp, previousSignatureHex, trailers);
      return FixedTimeHexEquals(providedTrailerSignatureHex, expected);
   }

   /// <summary>Computes the lowercase SHA-256 hex hash of <paramref name="payload"/>.</summary>
   public static string ComputePayloadSha256Hex(ReadOnlySpan<byte> payload)
   {
      if (payload.IsEmpty)
      {
         return EmptyPayloadSha256Hex;
      }

      Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(payload, hash);
      return Convert.ToHexStringLower(hash);
   }

   /// <summary>RFC 3986 percent-encodes a UTF-8 string using uppercase hex digits, optionally preserving <c>'/'</c>.</summary>
   public static void WriteRfc3986Encoded(ref BufferWriter<byte> writer, scoped ReadOnlySpan<char> input, bool encodeSlash)
   {
      if (input.IsEmpty)
      {
         return;
      }

      var utf8Len = Encoding.UTF8.GetByteCount(input);
      Span<byte> stack = stackalloc byte[256];
      byte[]? rented = null;
      var utf8 = utf8Len <= 256 ? stack[..utf8Len] : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(utf8Len)).AsSpan(0, utf8Len);

      try
      {
         Encoding.UTF8.GetBytes(input, utf8);
         WriteRfc3986EncodedBytes(ref writer, utf8, encodeSlash);
      }
      finally
      {
         if (rented is not null)
         {
            System.Buffers.ArrayPool<byte>.Shared.Return(rented);
         }
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      lock (_signingKeyCacheLock)
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;
         CryptographicOperations.ZeroMemory(_secretPrefixedBytes);
         CryptographicOperations.ZeroMemory(_accessKeyHash);

         if (_sessionTokenHash is not null)
         {
            CryptographicOperations.ZeroMemory(_sessionTokenHash);
         }

         if (_cachedSigningKey is not null)
         {
            CryptographicOperations.ZeroMemory(_cachedSigningKey);
            _cachedSigningKey = null;
            _cachedDateStamp = null;
         }
      }
   }

   private bool VerifyPresignedQuery(
      string httpMethod,
      string rawAbsolutePath,
      IReadOnlyDictionary<string, string> queryParameters,
      IReadOnlyDictionary<string, string> requestHeaders,
      string providedSig,
      DateTimeOffset utcNow,
      TimeSpan skew,
      bool pathAlreadyDecoded,
      out string verifiedAmzDate,
      out string verifiedDateStamp,
      out string verifiedSignedHeaders)
   {
      verifiedAmzDate = string.Empty;
      verifiedDateStamp = string.Empty;
      verifiedSignedHeaders = string.Empty;

      if (!queryParameters.TryGetValue("X-Amz-Algorithm", out var alg)
         || !string.Equals(alg, "AWS4-HMAC-SHA256", StringComparison.Ordinal)
         || !queryParameters.TryGetValue("X-Amz-Credential", out var credential)
         || !queryParameters.TryGetValue("X-Amz-Date", out var amzDate)
         || !queryParameters.TryGetValue("X-Amz-Expires", out var expiresText)
         || !queryParameters.TryGetValue("X-Amz-SignedHeaders", out var signedHeadersCsv))
      {
         return false;
      }

      var credParts = credential.Split('/');

      if (credParts.Length != 5
         || !FixedTimeStringEqualsHash(credParts[0], _accessKeyHash)
         || !string.Equals(credParts[2], _region, StringComparison.Ordinal)
         || !string.Equals(credParts[3], _service, StringComparison.Ordinal)
         || !string.Equals(credParts[4], "aws4_request", StringComparison.Ordinal))
      {
         return false;
      }

      if (!TryParseAmzDate(amzDate, out var signedAt)
         || !string.Equals(amzDate[..8], credParts[1], StringComparison.Ordinal)
         || !int.TryParse(expiresText, NumberStyles.None, CultureInfo.InvariantCulture, out var expiresSec)
         || expiresSec is <= 0 or > 604800)
      {
         return false;
      }

      if ((signedAt > utcNow && signedAt - utcNow > skew)
         || (utcNow > signedAt && utcNow - signedAt > TimeSpan.FromSeconds(expiresSec)))
      {
         return false;
      }

      if (_sessionTokenHash is not null)
      {
         if (!queryParameters.TryGetValue("X-Amz-Security-Token", out var providedToken)
            || !FixedTimeStringEqualsHash(providedToken, _sessionTokenHash))
         {
            return false;
         }
      }

      var signedHeaderNames = signedHeadersCsv.Split(';');

      if (signedHeaderNames.Length == 0)
      {
         return false;
      }

      var signedHeaders = new List<(string Name, string Value)>(signedHeaderNames.Length);
      var seenHeaderNames = new HashSet<string>(StringComparer.Ordinal);
      var hasHost = false;

      for (var i = 0; i < signedHeaderNames.Length; i++)
      {
         var name = signedHeaderNames[i].Trim().ToLowerInvariant();

         if (name.Length == 0 || !seenHeaderNames.Add(name))
         {
            return false;
         }

         if (!TryGetHeaderIgnoreCase(requestHeaders, name, out var headerVal))
         {
            return false;
         }

         if (string.Equals(name, "host", StringComparison.Ordinal))
         {
            hasHost = true;
         }

         signedHeaders.Add((name, CollapseWhitespace(headerVal)));
      }

      if (!hasHost)
      {
         return false;
      }

      signedHeaders.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));

      var filteredQuery = new List<(string Key, string Value)>(queryParameters.Count);

      foreach (var pair in queryParameters)
      {
         if (!string.Equals(pair.Key, "X-Amz-Signature", StringComparison.Ordinal))
         {
            filteredQuery.Add((pair.Key, pair.Value));
         }
      }

      var canonicalQuery = BuildCanonicalQueryString(filteredQuery);

      if (!TryComputeSignatureWithCanonicalQuery(
         httpMethod.ToUpperInvariant(),
         rawAbsolutePath,
         canonicalQuery,
         signedHeaders,
         UnsignedPayload,
         amzDate,
         credParts[1],
         out var expectedSig,
         out var querySignedHeadersList,
         pathAlreadyDecoded))
      {
         return false;
      }

      if (!FixedTimeHexEquals(providedSig, expectedSig))
      {
         return false;
      }

      verifiedAmzDate = amzDate;
      verifiedDateStamp = credParts[1];
      verifiedSignedHeaders = querySignedHeadersList;
      return true;
   }

   private string ComputeSignature(
      string httpMethod,
      string rawAbsolutePath,
      string rawQuery,
      List<(string Name, string Value)> sortedHeaders,
      string payloadSha256Hex,
      string amzDate,
      string dateStamp,
      out string signedHeadersList)
   {
      var queryPairs = ParseRawQuery(rawQuery);
      var canonicalQuery = BuildCanonicalQueryString(queryPairs);

      return ComputeSignatureWithCanonicalQuery(
         httpMethod,
         rawAbsolutePath,
         canonicalQuery,
         sortedHeaders,
         payloadSha256Hex,
         amzDate,
         dateStamp,
         out signedHeadersList);
   }

   private bool TryComputeSignatureWithCanonicalQuery(
      string httpMethod,
      string rawAbsolutePath,
      string canonicalQueryString,
      List<(string Name, string Value)> sortedHeaders,
      string payloadSha256Hex,
      string amzDate,
      string dateStamp,
      out string signatureHex,
      out string signedHeadersList,
      bool pathAlreadyDecoded = false)
   {
      try
      {
         signatureHex = ComputeSignatureWithCanonicalQuery(
            httpMethod,
            rawAbsolutePath,
            canonicalQueryString,
            sortedHeaders,
            payloadSha256Hex,
            amzDate,
            dateStamp,
            out signedHeadersList,
            pathAlreadyDecoded);
         return true;
      }
      catch (UriFormatException)
      {
         signatureHex = string.Empty;
         signedHeadersList = string.Empty;
         return false;
      }
   }

   private string ComputeSignatureWithCanonicalQuery(
      string httpMethod,
      string rawAbsolutePath,
      string canonicalQueryString,
      List<(string Name, string Value)> sortedHeaders,
      string payloadSha256Hex,
      string amzDate,
      string dateStamp,
      out string signedHeadersList,
      bool pathAlreadyDecoded = false)
   {
      Span<byte> canonicalStack = stackalloc byte[512];
      var canonicalWriter = new BufferWriter<byte>(canonicalStack);
      Span<byte> canonicalHash = stackalloc byte[SHA256.HashSizeInBytes];

      try
      {
         WriteAscii(ref canonicalWriter, httpMethod);
         WriteByte(ref canonicalWriter, (byte)'\n');

         WriteCanonicalUri(ref canonicalWriter, rawAbsolutePath, pathAlreadyDecoded);
         WriteByte(ref canonicalWriter, (byte)'\n');

         WriteAscii(ref canonicalWriter, canonicalQueryString);
         WriteByte(ref canonicalWriter, (byte)'\n');

         for (var i = 0; i < sortedHeaders.Count; i++)
         {
            var (name, val) = sortedHeaders[i];
            WriteAscii(ref canonicalWriter, name);
            WriteByte(ref canonicalWriter, (byte)':');
            WriteUtf8(ref canonicalWriter, val);
            WriteByte(ref canonicalWriter, (byte)'\n');
         }

         WriteByte(ref canonicalWriter, (byte)'\n');
         signedHeadersList = JoinSignedHeaderNames(sortedHeaders);
         WriteAscii(ref canonicalWriter, signedHeadersList);
         WriteByte(ref canonicalWriter, (byte)'\n');
         WriteAscii(ref canonicalWriter, payloadSha256Hex);

         SHA256.HashData(canonicalWriter.WrittenSpan, canonicalHash);
      }
      finally
      {
         canonicalWriter.Dispose();
      }

      Span<byte> stsStack = stackalloc byte[256];
      var stsWriter = new BufferWriter<byte>(stsStack);

      Span<byte> kSigning = stackalloc byte[HMACSHA256.HashSizeInBytes];
      Span<byte> signature = stackalloc byte[HMACSHA256.HashSizeInBytes];

      try
      {
         WriteAscii(ref stsWriter, "AWS4-HMAC-SHA256\n");
         WriteAscii(ref stsWriter, amzDate);
         WriteByte(ref stsWriter, (byte)'\n');
         WriteAscii(ref stsWriter, dateStamp);
         WriteAscii(ref stsWriter, _credentialScopeSuffix);
         WriteByte(ref stsWriter, (byte)'\n');

         Span<char> hexChars = stackalloc char[SHA256.HashSizeInBytes * 2];
         Convert.TryToHexStringLower(canonicalHash, hexChars, out _);
         WriteAscii(ref stsWriter, hexChars);

         GetOrDeriveSigningKey(dateStamp, kSigning);
         HMACSHA256.HashData(kSigning, stsWriter.WrittenSpan, signature);

         return Convert.ToHexStringLower(signature);
      }
      finally
      {
         stsWriter.Dispose();
         CryptographicOperations.ZeroMemory(kSigning);
      }
   }

   private static void WriteCanonicalUri(ref BufferWriter<byte> writer, string rawAbsolutePath, bool pathAlreadyDecoded)
   {
      if (string.IsNullOrEmpty(rawAbsolutePath))
      {
         WriteByte(ref writer, (byte)'/');
         return;
      }

      if (pathAlreadyDecoded)
      {
         WriteRfc3986Encoded(ref writer, rawAbsolutePath, encodeSlash: false);
         return;
      }

      var pos = 0;

      while (pos <= rawAbsolutePath.Length)
      {
         var slash = rawAbsolutePath.IndexOf('/', pos);
         var segEnd = slash >= 0 ? slash : rawAbsolutePath.Length;
         var segment = rawAbsolutePath[pos..segEnd];

         if (segment.Length > 0)
         {
            var decodedSegment = Uri.UnescapeDataString(segment);
            WriteRfc3986Encoded(ref writer, decodedSegment, encodeSlash: true);
         }

         if (slash < 0)
         {
            break;
         }

         WriteByte(ref writer, (byte)'/');
         pos = slash + 1;
      }
   }

   private void GetOrDeriveSigningKey(string dateStamp, Span<byte> destination)
   {
      lock (_signingKeyCacheLock)
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (_cachedSigningKey is not null && string.Equals(_cachedDateStamp, dateStamp, StringComparison.Ordinal))
         {
            _cachedSigningKey.CopyTo(destination);
            return;
         }

         Span<byte> dateBytes = stackalloc byte[8];
         Span<byte> kDate = stackalloc byte[HMACSHA256.HashSizeInBytes];
         Span<byte> kRegion = stackalloc byte[HMACSHA256.HashSizeInBytes];
         Span<byte> kService = stackalloc byte[HMACSHA256.HashSizeInBytes];

         try
         {
            Encoding.ASCII.GetBytes(dateStamp, dateBytes);
            HMACSHA256.HashData(_secretPrefixedBytes, dateBytes, kDate);
            HMACSHA256.HashData(kDate, _regionBytes, kRegion);
            HMACSHA256.HashData(kRegion, _serviceBytes, kService);
            HMACSHA256.HashData(kService, RequestTerminator, destination);

            if (_cachedSigningKey is null)
            {
               _cachedSigningKey = new byte[HMACSHA256.HashSizeInBytes];
            }

            destination.CopyTo(_cachedSigningKey);
            _cachedDateStamp = dateStamp;
         }
         finally
         {
            CryptographicOperations.ZeroMemory(kDate);
            CryptographicOperations.ZeroMemory(kRegion);
            CryptographicOperations.ZeroMemory(kService);
         }
      }
   }

   private static List<(string Name, string Value)> CollectSignableHeaders(HttpRequestMessage request, string hostHeader)
   {
      var map = new Dictionary<string, string>(StringComparer.Ordinal)
      {
         ["host"] = hostHeader
      };

      foreach (var header in request.Headers)
      {
         var lower = header.Key.ToLowerInvariant();

         if (ShouldSignHeader(lower))
         {
            map[lower] = CollapseWhitespace(string.Join(',', header.Value));
         }
      }

      if (request.Content is not null)
      {
         foreach (var header in request.Content.Headers)
         {
            var lower = header.Key.ToLowerInvariant();

            if (ShouldSignHeader(lower))
            {
               map[lower] = CollapseWhitespace(string.Join(',', header.Value));
            }
         }
      }

      var list = new List<(string Name, string Value)>(map.Count);

      foreach (var pair in map)
      {
         list.Add((pair.Key, pair.Value));
      }

      list.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
      return list;
   }

   private static bool ShouldSignHeader(string lowerName)
      => lowerName is "host" or "content-type" or "content-md5" or "range" or "if-match" or "if-none-match" or "cache-control" or "content-disposition" or "content-encoding"
         || lowerName.StartsWith("x-amz-", StringComparison.Ordinal);

   private static string FormatHostHeader(Uri uri)
      => uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port.ToString(CultureInfo.InvariantCulture)}";

   private static bool IsAlreadyLowerAscii(ReadOnlySpan<char> value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         if (value[i] is >= 'A' and <= 'Z')
         {
            return false;
         }
      }

      return true;
   }

   private static string JoinSignedHeaderNames(List<(string Name, string Value)> sortedHeaders)
   {
      if (sortedHeaders.Count == 1)
      {
         return sortedHeaders[0].Name;
      }

      Span<char> stack = stackalloc char[128];
      var writer = new BufferWriter<char>(stack);

      try
      {
         for (var i = 0; i < sortedHeaders.Count; i++)
         {
            if (i > 0)
            {
               writer.Write(';');
            }

            writer.Write(sortedHeaders[i].Name.AsSpan());
         }

         return new string(writer.WrittenSpan);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static List<(string Key, string Value)> ParseRawQuery(string rawQuery)
   {
      var list = new List<(string Key, string Value)>();

      if (string.IsNullOrEmpty(rawQuery))
      {
         return list;
      }

      var span = rawQuery.AsSpan();

      if (span[0] == '?')
      {
         span = span[1..];
      }

      while (!span.IsEmpty)
      {
         var amp = span.IndexOf('&');
         var pair = amp >= 0 ? span[..amp] : span;
         span = amp >= 0 ? span[(amp + 1)..] : [];

         if (pair.IsEmpty)
         {
            continue;
         }

         var eq = pair.IndexOf('=');

         if (eq < 0)
         {
            list.Add((Uri.UnescapeDataString(pair.ToString()), string.Empty));
         }
         else
         {
            var k = Uri.UnescapeDataString(pair[..eq].ToString());
            var v = Uri.UnescapeDataString(pair[(eq + 1)..].ToString());
            list.Add((k, v));
         }
      }

      return list;
   }

   private static string BuildCanonicalQueryString(List<(string Key, string Value)> pairs)
   {
      if (pairs.Count == 0)
      {
         return string.Empty;
      }

      var encoded = new List<(string Key, string Value)>(pairs.Count);

      for (var i = 0; i < pairs.Count; i++)
      {
         encoded.Add((EncodeRfc3986String(pairs[i].Key, encodeSlash: true), EncodeRfc3986String(pairs[i].Value, encodeSlash: true)));
      }

      encoded.Sort(static (a, b) =>
      {
         var keyCmp = string.CompareOrdinal(a.Key, b.Key);
         return keyCmp != 0 ? keyCmp : string.CompareOrdinal(a.Value, b.Value);
      });

      var sb = new StringBuilder(encoded.Count * 24);

      for (var i = 0; i < encoded.Count; i++)
      {
         if (i > 0)
         {
            sb.Append('&');
         }

         sb.Append(encoded[i].Key);
         sb.Append('=');
         sb.Append(encoded[i].Value);
      }

      return sb.ToString();
   }

   private static string EncodeRfc3986String(string value, bool encodeSlash)
   {
      Span<byte> stack = stackalloc byte[128];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         WriteRfc3986Encoded(ref writer, value, encodeSlash);
         return Encoding.ASCII.GetString(writer.WrittenSpan);
      }
      finally
      {
         writer.Dispose();
      }
   }

   private static void WriteRfc3986EncodedBytes(ref BufferWriter<byte> writer, scoped ReadOnlySpan<byte> utf8, bool encodeSlash)
   {
      const string Hex = "0123456789ABCDEF";

      for (var i = 0; i < utf8.Length; i++)
      {
         var b = utf8[i];

         if ((b >= (byte)'A' && b <= (byte)'Z')
            || (b >= (byte)'a' && b <= (byte)'z')
            || (b >= (byte)'0' && b <= (byte)'9')
            || b is (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~'
            || (!encodeSlash && b == (byte)'/'))
         {
            WriteByte(ref writer, b);
         }
         else
         {
            var span = writer.AcquireSpan(3);
            span[0] = (byte)'%';
            span[1] = (byte)Hex[b >> 4];
            span[2] = (byte)Hex[b & 0xF];
         }
      }
   }

   private static string CollapseWhitespace(string value)
   {
      if (value.Length == 0)
      {
         return string.Empty;
      }

      var needsRewrite = char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]);

      if (!needsRewrite)
      {
         var prevWs = false;

         for (var i = 0; i < value.Length; i++)
         {
            var ch = value[i];

            if (ch == '\t' || (ch == ' ' && prevWs))
            {
               needsRewrite = true;
               break;
            }

            prevWs = ch == ' ';
         }
      }

      if (!needsRewrite)
      {
         return value;
      }

      var trimmed = value.AsSpan().Trim();

      if (trimmed.IsEmpty)
      {
         return string.Empty;
      }

      var sb = new StringBuilder(trimmed.Length);
      var prevSpace = false;

      for (var i = 0; i < trimmed.Length; i++)
      {
         var ch = trimmed[i];

         if (ch is ' ' or '\t')
         {
            if (!prevSpace)
            {
               sb.Append(' ');
               prevSpace = true;
            }
         }
         else
         {
            sb.Append(ch);
            prevSpace = false;
         }
      }

      return sb.ToString();
   }

   private static bool TryParseAuthorizationHeader(string header, out string credential, out string signedHeaders, out string signature)
   {
      credential = string.Empty;
      signedHeaders = string.Empty;
      signature = string.Empty;

      var body = header["AWS4-HMAC-SHA256 ".Length..];
      var parts = body.Split(',', StringSplitOptions.TrimEntries);

      for (var i = 0; i < parts.Length; i++)
      {
         var part = parts[i];

         if (part.Length == 0)
         {
            return false;
         }

         if (part.StartsWith("Credential=", StringComparison.Ordinal))
         {
            if (credential.Length > 0)
            {
               return false;
            }

            credential = part["Credential=".Length..];
         }
         else if (part.StartsWith("SignedHeaders=", StringComparison.Ordinal))
         {
            if (signedHeaders.Length > 0)
            {
               return false;
            }

            signedHeaders = part["SignedHeaders=".Length..];
         }
         else if (part.StartsWith("Signature=", StringComparison.Ordinal))
         {
            if (signature.Length > 0)
            {
               return false;
            }

            signature = part["Signature=".Length..];
         }
         else
         {
            return false;
         }
      }

      return !string.IsNullOrEmpty(credential) && !string.IsNullOrEmpty(signedHeaders) && signature.Length == 64;
   }

   private static bool TryParseAmzDate(string amzDate, out DateTimeOffset utc)
      => DateTimeOffset.TryParseExact(
         amzDate,
         "yyyyMMdd'T'HHmmss'Z'",
         CultureInfo.InvariantCulture,
         DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
         out utc);

   private static bool TryGetHeaderIgnoreCase(IReadOnlyDictionary<string, string> headers, string name, out string value)
   {
      if (headers.TryGetValue(name, out var exact))
      {
         value = exact;
         return true;
      }

      foreach (var pair in headers)
      {
         if (string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase))
         {
            value = pair.Value;
            return true;
         }
      }

      value = string.Empty;
      return false;
   }

   private static bool FixedTimeStringEqualsHash(string candidate, byte[] expectedSha256)
   {
      var byteCount = Encoding.UTF8.GetByteCount(candidate);
      Span<byte> stack = stackalloc byte[128];
      byte[]? rented = null;
      var buf = byteCount <= 128
         ? stack[..byteCount]
         : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(byteCount)).AsSpan(0, byteCount);

      try
      {
         Encoding.UTF8.GetBytes(candidate, buf);
         Span<byte> candidateHash = stackalloc byte[SHA256.HashSizeInBytes];
         SHA256.HashData(buf, candidateHash);
         return CryptographicOperations.FixedTimeEquals(candidateHash, expectedSha256);
      }
      finally
      {
         if (rented is not null)
         {
            CryptographicOperations.ZeroMemory(buf);
            System.Buffers.ArrayPool<byte>.Shared.Return(rented);
         }
         else
         {
            CryptographicOperations.ZeroMemory(buf);
         }
      }
   }

   private static bool FixedTimeHexEquals(string providedHex, string expectedHex)
   {
      if (providedHex.Length != expectedHex.Length || providedHex.Length != 64)
      {
         return false;
      }

      Span<byte> a = stackalloc byte[32];
      Span<byte> b = stackalloc byte[32];

      if (Convert.FromHexString(providedHex, a, out _, out var wA) != System.Buffers.OperationStatus.Done
         || Convert.FromHexString(expectedHex, b, out _, out var wB) != System.Buffers.OperationStatus.Done
         || wA != 32 || wB != 32)
      {
         return false;
      }

      return CryptographicOperations.FixedTimeEquals(a, b);
   }

   private static void WriteByte(ref BufferWriter<byte> writer, byte value) => writer.Add(value);

   private static void WriteAscii(ref BufferWriter<byte> writer, scoped ReadOnlySpan<char> value)
   {
      if (value.IsEmpty)
      {
         return;
      }

      var span = writer.AcquireSpan(value.Length);
      Encoding.ASCII.GetBytes(value, span);
   }

   private static void WriteUtf8(ref BufferWriter<byte> writer, string value)
   {
      if (string.IsNullOrEmpty(value))
      {
         return;
      }

      var count = Encoding.UTF8.GetByteCount(value);
      var span = writer.AcquireSpan(count);
      Encoding.UTF8.GetBytes(value, span);
   }
}
