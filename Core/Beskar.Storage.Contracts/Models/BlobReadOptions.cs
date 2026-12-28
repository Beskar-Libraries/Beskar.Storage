namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Options controlling conditional and byte-range blob reads.
/// </summary>
public sealed record BlobReadOptions
{
   /// <summary>Gets a shared default instance.</summary>
   public static BlobReadOptions Default { get; } = new();

   /// <summary>Gets or sets the optional zero-based inclusive byte offset to start reading from.</summary>
   public long? RangeStart { get; init; }

   /// <summary>Gets or sets the optional number of bytes to read starting at <see cref="RangeStart"/>.</summary>
   public long? RangeLength { get; init; }

   /// <summary>Gets or sets an optional RFC 9110 suffix byte length to read from the end of the blob (for example <c>bytes=-500</c>).</summary>
   public long? SuffixLength { get; init; }

   /// <summary>Gets or sets an optional ETag that must match the stored blob to proceed.</summary>
   public string? IfMatchETag { get; init; }

   /// <summary>Gets or sets an optional ETag that short-circuits with <c>NotModified</c> when matching.</summary>
   public string? IfNoneMatchETag { get; init; }

   /// <summary>Gets or sets an optional RFC 9110 <c>If-Modified-Since</c> timestamp returning <c>NotModified</c> when the blob has not changed since.</summary>
   public DateTimeOffset? IfModifiedSince { get; init; }

   /// <summary>Gets or sets an optional RFC 9110 <c>If-Unmodified-Since</c> timestamp returning <c>PreconditionFailed</c> when the blob was modified after.</summary>
   public DateTimeOffset? IfUnmodifiedSince { get; init; }

   /// <summary>Gets or sets an optional actor identifier propagated to storage observers.</summary>
   public string? ActorId { get; init; }
}
