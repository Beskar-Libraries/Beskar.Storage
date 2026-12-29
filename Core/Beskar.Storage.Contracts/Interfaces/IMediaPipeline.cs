using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Cached responsive image transformation pipeline with single-flight coalescing, content negotiation,
/// signed transform URLs, and HTML responsive set generation.
/// </summary>
public interface IMediaPipeline
{
   /// <summary>Gets all registered named media presets.</summary>
   public IReadOnlyDictionary<string, MediaPreset> Presets { get; }

   /// <summary>Gets a value indicating whether transform URL signing or signature enforcement is enabled on this pipeline.</summary>
   public bool IsSigningEnabled => false;

   /// <summary>Returns a cached or freshly transformed image derivative for the specified source blob and transform spec.</summary>
   public ValueTask<Result<ImageTransformOutput, StorageError>> GetOrCreateAsync(
      string? storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? acceptHeader = null,
      CancellationToken ct = default);

   /// <summary>Returns a cached or freshly transformed image derivative using a registered named preset.</summary>
   public ValueTask<Result<ImageTransformOutput, StorageError>> GetOrCreatePresetAsync(
      string? storeName,
      BlobKey key,
      string presetName,
      string? acceptHeader = null,
      CancellationToken ct = default);

   /// <summary>Builds a signed or canonical URL for an image transformation request.</summary>
   public Result<string, StorageError> BuildTransformUrl(
      string? storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName = null,
      TimeSpan? expiresIn = null);

   /// <summary>Verifies an incoming signed image transformation URL.</summary>
   public VoidResult<StorageError> VerifyTransformSignature(
      string storeName,
      BlobKey key,
      ImageTransformSpec spec,
      string? presetName,
      string? signature,
      long? expiresUnixMs);

   /// <summary>Generates a full <see cref="ResponsiveImageSet"/> with AVIF/WebP <c>srcset</c> variants for a named preset.</summary>
   public ValueTask<Result<ResponsiveImageSet, StorageError>> BuildResponsiveSetAsync(
      string? storeName,
      BlobKey key,
      string presetName,
      string? sizesAttribute = null,
      TimeSpan? expiresIn = null,
      CancellationToken ct = default);

   /// <summary>Purges all cached derivatives associated with the specified source store and key.</summary>
   public ValueTask<Result<int, StorageError>> PurgeDerivativesAsync(
      string? storeName,
      BlobKey key,
      CancellationToken ct = default);
}
