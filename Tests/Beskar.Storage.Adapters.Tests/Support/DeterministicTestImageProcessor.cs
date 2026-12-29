using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class DeterministicTestImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original,
      ImageOutputFormat.Png
   };

   public ImageTransformSpec? LastSpec { get; private set; }

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => ImageHeaderProber.Probe(sourceBytes);

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();
      LastSpec = spec;

      var probe = ImageHeaderProber.Probe(sourceBytes.Span);

      if (probe.Failed)
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(probe.Error));
      }

      var (targetWidth, targetHeight) = ComputeTargetDimensions(probe.Success.Width, probe.Success.Height, spec);
      var outputBytes = TestPngFactory.CreateMinimalPng(targetWidth, targetHeight);

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(outputBytes, digest);
      var shaHex = Convert.ToHexStringLower(digest);

      var result = new ImageTransformOutput(
         outputBytes,
         "image/png",
         ImageOutputFormat.Png,
         targetWidth,
         targetHeight,
         shaHex,
         StorageHeaderSanitizer.FormatStrongETag(shaHex));

      return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(result));
   }

   private static (int Width, int Height) ComputeTargetDimensions(int srcW, int srcH, ImageTransformSpec spec)
   {
      if (spec.Width is null && spec.Height is null)
      {
         return (srcW, srcH);
      }

      var dpr = Math.Clamp(spec.Dpr, 1, 3);
      var reqW = spec.Width.HasValue ? spec.Width.Value * dpr : (int)Math.Round(srcW * (double)(spec.Height.GetValueOrDefault(srcH) * dpr) / srcH);
      var reqH = spec.Height.HasValue ? spec.Height.Value * dpr : (int)Math.Round(srcH * (double)(spec.Width.GetValueOrDefault(srcW) * dpr) / srcW);

      if (spec.Mode is ImageResizeMode.Cover or ImageResizeMode.Stretch && spec.Width.HasValue && spec.Height.HasValue)
      {
         return (Math.Max(1, reqW), Math.Max(1, reqH));
      }

      var scaleW = (double)reqW / srcW;
      var scaleH = (double)reqH / srcH;
      var scale = Math.Min(scaleW, scaleH);

      if (spec.Mode == ImageResizeMode.ScaleDown && scale > 1.0)
      {
         scale = 1.0;
      }

      return (Math.Max(1, (int)Math.Round(srcW * scale)), Math.Max(1, (int)Math.Round(srcH * scale)));
   }
}
