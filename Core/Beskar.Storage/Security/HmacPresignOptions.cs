namespace Beskar.Storage.Security;

/// <summary>
/// Configuration for <see cref="HmacPresignSigner"/> controlling base endpoint, key ring, and maximum TTL bounds.
/// </summary>
public sealed class HmacPresignOptions
{
   /// <summary>Gets or sets the base public URL used for self-hosted signed blob routes (for example <c>https://media.example.com/api/storage/signed</c>).</summary>
   public required Uri BaseUri { get; init; }

   /// <summary>Gets or sets the active signing key identifier.</summary>
   public required string ActiveKeyId { get; init; }

   /// <summary>Gets or sets all accepted signing keys keyed by identifier (enabling zero-downtime key rotation).</summary>
   public required IReadOnlyList<PresignKeyMaterial> Keys { get; init; }

   /// <summary>Gets or sets the maximum permitted presigned URL lifetime.</summary>
   public TimeSpan MaxLifetime { get; init; } = TimeSpan.FromDays(7);

   /// <summary>Gets or sets an optional <see cref="TimeProvider"/> for deterministic expiry calculation.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
