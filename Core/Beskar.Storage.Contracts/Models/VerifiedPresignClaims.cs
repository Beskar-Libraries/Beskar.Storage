using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Validated claims extracted from a verified self-hosted presigned URL.
/// </summary>
public sealed record VerifiedPresignClaims(
   string StoreName,
   BlobKey Key,
   PresignMethod Method,
   DateTimeOffset ExpiresAtUtc,
   string? RequiredContentType,
   string? ContentDisposition,
   long? MaxContentLength,
   string KeyId);
