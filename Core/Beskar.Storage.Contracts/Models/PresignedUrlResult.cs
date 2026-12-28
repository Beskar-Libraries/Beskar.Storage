using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Generated time-limited presigned URL along with required request headers and expiry timestamp.
/// </summary>
public sealed record PresignedUrlResult(
   Uri Uri,
   PresignMethod Method,
   DateTimeOffset ExpiresAtUtc,
   IReadOnlyDictionary<string, string> RequiredHeaders,
   bool IsNativeProviderUrl);
