using System.Collections.ObjectModel;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Immutable metadata describing a stored blob and its integrity, caching, and encryption attributes.
/// </summary>
public sealed record BlobMetadata
{
   /// <summary>Gets the canonical blob key.</summary>
   public required BlobKey Key { get; init; }

   /// <summary>Gets the name of the backing store holding this blob.</summary>
   public required string StoreName { get; init; }

   /// <summary>Gets the plaintext content length in bytes.</summary>
   public required long ContentLength { get; init; }

   /// <summary>Gets the verified MIME content type.</summary>
   public required string ContentType { get; init; }

   /// <summary>Gets the strong ETag identifier for conditional requests.</summary>
   public required string ETag { get; init; }

   /// <summary>Gets the lowercase hexadecimal SHA-256 digest of the blob content, when available.</summary>
   public string? Sha256Hex { get; init; }

   /// <summary>Gets the UTC creation timestamp.</summary>
   public DateTimeOffset CreatedAtUtc { get; init; }

   /// <summary>Gets the UTC last-modified timestamp.</summary>
   public DateTimeOffset LastModifiedUtc { get; init; }

   /// <summary>Gets the optional UTC expiration timestamp after which the blob is eligible for cleanup.</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }

   /// <summary>Gets the optional HTTP <c>Cache-Control</c> header value.</summary>
   public string? CacheControl { get; init; }

   /// <summary>Gets the optional HTTP <c>Content-Disposition</c> header value.</summary>
   public string? ContentDisposition { get; init; }

   /// <summary>Gets the content encoding applied to stored bytes.</summary>
   public ContentCompression ContentEncoding { get; init; }

   /// <summary>Gets the storage temperature tier.</summary>
   public StorageTier Tier { get; init; }

   /// <summary>Gets a value indicating whether the stored payload is encrypted at rest.</summary>
   public bool IsEncrypted { get; init; }

   /// <summary>Gets the encryption key family name when <see cref="IsEncrypted"/> is <see langword="true"/>.</summary>
   public string? EncryptionKeyName { get; init; }

   /// <summary>Gets the encryption key version when <see cref="IsEncrypted"/> is <see langword="true"/>.</summary>
   public uint? EncryptionKeyVersion { get; init; }

   /// <summary>Gets the optional backend-specific version identifier.</summary>
   public string? VersionId { get; init; }

   /// <summary>Gets user-defined custom metadata key-value pairs.</summary>
   public IReadOnlyDictionary<string, string> CustomMetadata { get; init; } = ReadOnlyDictionary<string, string>.Empty;

   /// <summary>Gets optional classification tags associated with the blob.</summary>
   public IReadOnlyDictionary<string, string> Tags { get; init; } = ReadOnlyDictionary<string, string>.Empty;
}
