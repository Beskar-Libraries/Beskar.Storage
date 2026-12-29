using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Media;

/// <summary>
/// Zero-dependency fallback <see cref="IImageProcessor"/> that probes raster headers accurately and
/// serves unmodified source bytes when image resizing or transcoding is disabled.
/// </summary>
public sealed class PassthroughImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original
   };

   /// <inheritdoc />
   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   /// <inheritdoc />
   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => ImageHeaderProber.Probe(sourceBytes);

   /// <inheritdoc />
   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (spec.Format != ImageOutputFormat.Original)
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(
            StorageError.UnsupportedMediaFormat(
               $"Transcoding to '{spec.Format.ToFastString()}' requires registering a custom IImageProcessor (for example via UseImageProcessor).")));
      }

      var probe = ImageHeaderProber.Probe(sourceBytes.Span);

      if (probe.Failed)
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(probe.Error));
      }

      Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(sourceBytes.Span, hash);
      var shaHex = Convert.ToHexStringLower(hash);

      return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(
         new ImageTransformOutput(
            sourceBytes,
            probe.Success.MimeType,
            probe.Success.Format,
            probe.Success.Width,
            probe.Success.Height,
            shaHex,
            StorageHeaderSanitizer.FormatStrongETag(shaHex))));
   }
}
