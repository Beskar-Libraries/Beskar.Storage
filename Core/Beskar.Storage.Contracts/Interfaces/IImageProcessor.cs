using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Pluggable raster image processor supporting probing, resizing, cropping, WebP, and AVIF transcoding.
/// </summary>
public interface IImageProcessor
{
   /// <summary>Gets the set of output image formats supported by this processor.</summary>
   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats { get; }

   /// <summary>Probes image dimensions and format without full pixel decoding.</summary>
   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes);

   /// <summary>Transforms <paramref name="sourceBytes"/> according to <paramref name="spec"/> while enforcing decompression-bomb limits.</summary>
   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default);
}
