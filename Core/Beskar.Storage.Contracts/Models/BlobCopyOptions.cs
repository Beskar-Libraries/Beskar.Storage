using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Options for copying or moving a blob within or across backing stores.
/// </summary>
public sealed record BlobCopyOptions
{
   /// <summary>Gets or sets the source backing store name. Null uses the default store.</summary>
   public string? SourceStore { get; init; }

   /// <summary>Gets or sets the source blob key.</summary>
   public required BlobKey SourceKey { get; init; }

   /// <summary>Gets or sets the destination backing store name. Null uses the source or default store.</summary>
   public string? DestinationStore { get; init; }

   /// <summary>Gets or sets the destination blob key.</summary>
   public required BlobKey DestinationKey { get; init; }

   /// <summary>Gets or sets a value indicating whether an existing destination blob may be overwritten.</summary>
   public bool Overwrite { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether metadata and headers are preserved on copy.</summary>
   public bool PreserveMetadata { get; init; } = true;

   /// <summary>Gets or sets optional explicit put options overriding destination settings.</summary>
   public BlobPutOptions? OverridePutOptions { get; init; }
}
