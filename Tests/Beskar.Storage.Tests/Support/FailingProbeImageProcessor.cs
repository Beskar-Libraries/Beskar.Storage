using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Security;

namespace Beskar.Storage.Tests.Support;

internal sealed class FailingProbeImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original,
      ImageOutputFormat.WebP,
      ImageOutputFormat.Png
   };

   public int TransformCallCount { get; private set; }

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => new(StorageError.Create(StorageErrorCode.UnsupportedMediaFormat, "Header probe failed."));

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      TransformCallCount++;
      Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(sourceBytes.Span, hash);
      var shaHex = Convert.ToHexStringLower(hash);

      var output = new ImageTransformOutput(
         sourceBytes,
         "image/png",
         spec.Format,
         spec.Width ?? 64,
         spec.Height ?? 64,
         shaHex,
         StorageHeaderSanitizer.FormatStrongETag(shaHex));

      return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(output));
   }
}
