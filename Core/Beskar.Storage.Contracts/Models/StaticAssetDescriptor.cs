using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Descriptor for a fingerprinted static web asset with optional pre-compressed Brotli, Zstd, and Gzip variants.
/// </summary>
public sealed record StaticAssetDescriptor
{
   /// <summary>Gets the logical request path without content hash (for example <c>/assets/app.css</c>).</summary>
   public required string LogicalPath { get; init; }

   /// <summary>Gets the content-hashed immutable URL path (for example <c>/assets/app.a1b2c3d4e5f6.css</c>).</summary>
   public required string FingerprintedPath { get; init; }

   /// <summary>Gets the full lowercase SHA-256 content digest.</summary>
   public required string Sha256Hex { get; init; }

   /// <summary>Gets the strong HTTP ETag header value.</summary>
   public required string ETag { get; init; }

   /// <summary>Gets the MIME content type.</summary>
   public required string ContentType { get; init; }

   /// <summary>Gets the uncompressed byte length.</summary>
   public required long RawLength { get; init; }

   /// <summary>Gets the UTC last-modified timestamp.</summary>
   public required DateTimeOffset LastModifiedUtc { get; init; }

   /// <summary>Gets the backing source kind.</summary>
   public required AssetSourceKind SourceKind { get; init; }

   /// <summary>Gets a value indicating whether a pre-compressed Gzip variant is available.</summary>
   public bool HasGzip { get; init; }

   /// <summary>Gets the Gzip compressed byte length when available.</summary>
   public long GzipLength { get; init; }

   /// <summary>Gets a value indicating whether a pre-compressed Brotli variant is available.</summary>
   public bool HasBrotli { get; init; }

   /// <summary>Gets the Brotli compressed byte length when available.</summary>
   public long BrotliLength { get; init; }

   /// <summary>Gets a value indicating whether a pre-compressed Zstandard variant is available.</summary>
   public bool HasZstd { get; init; }

   /// <summary>Gets the Zstandard compressed byte length when available.</summary>
   public long ZstdLength { get; init; }
}
