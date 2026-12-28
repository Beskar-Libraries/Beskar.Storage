namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Paginated listing result containing matched blobs, grouped folder prefixes, and optional cursor.
/// </summary>
public sealed record BlobListPage(
   IReadOnlyList<BlobMetadata> Items,
   IReadOnlyList<string> CommonPrefixes,
   string? ContinuationToken,
   bool HasMore)
{
   /// <summary>Gets a reusable empty page instance.</summary>
   public static BlobListPage Empty { get; } = new([], [], null, false);
}
