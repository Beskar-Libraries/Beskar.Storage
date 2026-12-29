using System.Buffers.Binary;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Example.MediaPipeline;

/// <summary>
/// Minimal custom <see cref="IImageProcessor"/> demonstrating how an application integrates its own image
/// resizing/transcoding engine (for example SkiaSharp, SixLabors.ImageSharp, or NetVips) with
/// <c>Beskar.Storage</c>'s cached <c>ResponsiveMediaPipeline</c>.
/// </summary>
internal sealed class DemoCustomImageProcessor : IImageProcessor
{
   private static readonly IReadOnlySet<ImageOutputFormat> Supported = new HashSet<ImageOutputFormat>
   {
      ImageOutputFormat.Original,
      ImageOutputFormat.Png
   };

   private int _transformCount;

   public int TransformCount => Volatile.Read(ref _transformCount);

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => Supported;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => ImageHeaderProber.Probe(sourceBytes);

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      ct.ThrowIfCancellationRequested();

      if (spec.Format is not (ImageOutputFormat.Original or ImageOutputFormat.Png))
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(
            StorageError.UnsupportedMediaFormat($"Demo processor supports Original and Png only (requested {spec.Format.ToFastString()}).")));
      }

      var probeResult = ImageHeaderProber.Probe(sourceBytes.Span);

      if (probeResult.Failed)
      {
         return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(probeResult.Error));
      }

      Interlocked.Increment(ref _transformCount);

      var source = probeResult.Success;
      var (targetWidth, targetHeight) = ComputeTargetDimensions(source.Width, source.Height, spec);

      // Replace this stub call with your preferred image library (SkiaSharp, ImageSharp, NetVips, etc.).
      var outputBytes = CreateMinimalPng(targetWidth, targetHeight);

      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(outputBytes, digest);
      var shaHex = Convert.ToHexStringLower(digest);

      var output = new ImageTransformOutput(
         outputBytes,
         "image/png",
         ImageOutputFormat.Png,
         targetWidth,
         targetHeight,
         shaHex,
         StorageHeaderSanitizer.FormatStrongETag(shaHex));

      return ValueTask.FromResult(new Result<ImageTransformOutput, StorageError>(output));
   }

   public static byte[] CreateMinimalPng(int width, int height)
   {
      var png = new byte[45];
      ReadOnlySpan<byte> sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
      sig.CopyTo(png);
      BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(8, 4), 13);
      png[12] = (byte)'I';
      png[13] = (byte)'H';
      png[14] = (byte)'D';
      png[15] = (byte)'R';
      BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(16, 4), width);
      BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(20, 4), height);
      png[24] = 8;
      png[25] = 6;
      png[37] = (byte)'I';
      png[38] = (byte)'E';
      png[39] = (byte)'N';
      png[40] = (byte)'D';
      return png;
   }

   private static (int Width, int Height) ComputeTargetDimensions(int srcWidth, int srcHeight, ImageTransformSpec spec)
   {
      var dpr = Math.Clamp(spec.Dpr, 1, 3);
      var reqWidth = spec.Width.HasValue ? spec.Width.Value * dpr : (int?)null;
      var reqHeight = spec.Height.HasValue ? spec.Height.Value * dpr : (int?)null;

      if (reqWidth is null && reqHeight is null)
      {
         return (srcWidth, srcHeight);
      }

      if (spec.Mode == ImageResizeMode.Cover && reqWidth.HasValue && reqHeight.HasValue)
      {
         return (Math.Max(1, reqWidth.Value), Math.Max(1, reqHeight.Value));
      }

      var scaleX = reqWidth.HasValue ? (double)reqWidth.Value / srcWidth : double.PositiveInfinity;
      var scaleY = reqHeight.HasValue ? (double)reqHeight.Value / srcHeight : double.PositiveInfinity;
      var scale = Math.Min(scaleX, scaleY);

      if (spec.Mode == ImageResizeMode.ScaleDown)
      {
         scale = Math.Min(scale, 1.0);
      }

      return (Math.Max(1, (int)Math.Round(srcWidth * scale)), Math.Max(1, (int)Math.Round(srcHeight * scale)));
   }
}
