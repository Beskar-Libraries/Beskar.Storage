namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Options controlling paginated prefix and hierarchical delimiter blob listing.
/// </summary>
public sealed record BlobListOptions
{
   /// <summary>Gets a shared default instance.</summary>
   public static BlobListOptions Default { get; } = new();

   /// <summary>Gets or sets an optional key prefix filter.</summary>
   public string? Prefix { get; init; }

   /// <summary>Gets or sets an optional hierarchy delimiter (typically <c>"/"</c>) to group folder prefixes.</summary>
   public string? Delimiter { get; init; }

   /// <summary>Gets or sets the maximum number of items returned in a single page.</summary>
   public int MaxResults { get; init; } = 100;

   /// <summary>Gets or sets the opaque continuation token returned by the previous page.</summary>
   public string? ContinuationToken { get; init; }
}
