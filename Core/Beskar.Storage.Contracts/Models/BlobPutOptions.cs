using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Options controlling upload validation, conditional preconditions, encryption, and store targeting.
/// </summary>
public sealed record BlobPutOptions
{
   /// <summary>Gets a shared default instance.</summary>
   public static BlobPutOptions Default { get; } = new();

   /// <summary>Gets or sets the declared MIME content type. When null, inferred from magic bytes and key extension.</summary>
   public string? ContentType { get; init; }

   /// <summary>Gets or sets an optional expected lowercase hexadecimal SHA-256 checksum verified during upload.</summary>
   public string? ExpectedSha256Hex { get; init; }

   /// <summary>Gets or sets the conditional write mode.</summary>
   public BlobWriteMode WriteMode { get; init; } = BlobWriteMode.Overwrite;

   /// <summary>Gets or sets the ETag precondition required when <see cref="WriteMode"/> is <see cref="BlobWriteMode.IfMatch"/>.</summary>
   public string? IfMatchETag { get; init; }

   /// <summary>Gets or sets the optional HTTP <c>Cache-Control</c> header.</summary>
   public string? CacheControl { get; init; }

   /// <summary>Gets or sets the optional HTTP <c>Content-Disposition</c> header.</summary>
   public string? ContentDisposition { get; init; }

   /// <summary>Gets or sets the content encoding of the uploaded bytes.</summary>
   public ContentCompression ContentEncoding { get; init; } = ContentCompression.None;

   /// <summary>Gets or sets the storage temperature tier.</summary>
   public StorageTier Tier { get; init; } = StorageTier.Hot;

   /// <summary>Gets or sets the optional UTC expiration time for automatic retention cleanup.</summary>
   public DateTimeOffset? ExpiresAtUtc { get; init; }

   /// <summary>Gets or sets optional custom metadata key-value pairs.</summary>
   public IReadOnlyDictionary<string, string>? CustomMetadata { get; init; }

   /// <summary>Gets or sets optional tag key-value pairs.</summary>
   public IReadOnlyDictionary<string, string>? Tags { get; init; }

   /// <summary>Gets or sets a value indicating whether magic-byte MIME verification is enforced on this upload.</summary>
   public bool VerifyMagicBytes { get; init; } = true;

   /// <summary>Gets or sets an optional per-upload maximum size limit in bytes.</summary>
   public long? MaxBytes { get; init; }

   /// <summary>Gets or sets an explicit override enabling or disabling encryption at rest.</summary>
   public bool? Encrypt { get; init; }

   /// <summary>Gets or sets an explicit encryption key family name.</summary>
   public string? EncryptionKeyName { get; init; }

   /// <summary>Gets or sets an explicit target backing store name when writing through <c>IBlobStoreRouter</c>.</summary>
   public string? StoreName { get; init; }

   /// <summary>Gets or sets an optional actor identifier propagated to storage observers and audit sinks.</summary>
   public string? ActorId { get; init; }
}
