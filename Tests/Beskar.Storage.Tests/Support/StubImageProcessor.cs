using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Tests.Support;

internal sealed class StubImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original,
      ImageOutputFormat.WebP,
      ImageOutputFormat.Avif
   };

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => ImageHeaderProber.Probe(sourceBytes);

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(sourceBytes.Span, hash);
      var shaHex = Convert.ToHexStringLower(hash);

      var mime = spec.Format switch
      {
         ImageOutputFormat.WebP => "image/webp",
         ImageOutputFormat.Avif => "image/avif",
         _ => "image/png"
      };

      var output = new ImageTransformOutput(
         sourceBytes,
         mime,
         spec.Format,
         spec.Width ?? 128,
         spec.Height ?? 128,
         shaHex,
         StorageHeaderSanitizer.FormatStrongETag(shaHex));

      return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(output));
   }
}
