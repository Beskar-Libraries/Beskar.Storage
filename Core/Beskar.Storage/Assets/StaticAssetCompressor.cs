using System.Buffers;
using System.IO.Compression;
using ZstdSharp;

namespace Beskar.Storage.Assets;

/// <summary>
/// Pre-compresses compressible web static assets with Brotli, Zstandard, and Gzip using pooled scratch buffers,
/// retaining compressed variants only when they genuinely reduce transfer size.
/// </summary>
public static class StaticAssetCompressor
{
   /// <summary>Determines whether a MIME type benefits from lossless HTTP transfer compression.</summary>
   public static bool IsCompressibleMimeType(string contentType)
   {
      if (string.IsNullOrWhiteSpace(contentType))
      {
         return false;
      }

      var span = contentType.AsSpan().Trim();
      var semi = span.IndexOf(';');

      if (semi >= 0)
      {
         span = span[..semi].Trim();
      }

      return span.StartsWith("text/", StringComparison.OrdinalIgnoreCase)
         || span.Equals("application/javascript", StringComparison.OrdinalIgnoreCase)
         || span.Equals("application/json", StringComparison.OrdinalIgnoreCase)
         || span.Equals("application/xml", StringComparison.OrdinalIgnoreCase)
         || span.Equals("application/wasm", StringComparison.OrdinalIgnoreCase)
         || span.Equals("application/manifest+json", StringComparison.OrdinalIgnoreCase)
         || span.Equals("image/svg+xml", StringComparison.OrdinalIgnoreCase)
         || span.Equals("image/x-icon", StringComparison.OrdinalIgnoreCase)
         || span.Equals("font/ttf", StringComparison.OrdinalIgnoreCase)
         || span.Equals("font/otf", StringComparison.OrdinalIgnoreCase);
   }

   /// <summary>Compresses <paramref name="raw"/> using Brotli if it reduces byte size.</summary>
   public static byte[]? TryCompressBrotli(ReadOnlySpan<byte> raw, int quality = 6, int window = 22)
   {
      if (raw.Length < 64)
      {
         return null;
      }

      var clampedQuality = Math.Clamp(quality, 0, 11);
      var clampedWindow = Math.Clamp(window, 10, 24);
      var maxLen = BrotliEncoder.GetMaxCompressedLength(raw.Length);
      var rented = ArrayPool<byte>.Shared.Rent(maxLen);

      try
      {
         if (!BrotliEncoder.TryCompress(raw, rented, out var written, clampedQuality, clampedWindow) || written >= raw.Length)
         {
            return null;
         }

         var result = new byte[written];
         rented.AsSpan(0, written).CopyTo(result);
         return result;
      }
      finally
      {
         ArrayPool<byte>.Shared.Return(rented);
      }
   }

   /// <summary>Compresses <paramref name="raw"/> using Zstandard if it reduces byte size.</summary>
   public static byte[]? TryCompressZstd(ReadOnlySpan<byte> raw, int level = 9)
   {
      if (raw.Length < 64)
      {
         return null;
      }

      var clampedLevel = Math.Clamp(level, 1, 22);
      var maxLen = Compressor.GetCompressBound(raw.Length);
      var rented = ArrayPool<byte>.Shared.Rent(maxLen);

      try
      {
         using var compressor = new Compressor(clampedLevel);
         var written = compressor.Wrap(raw, rented.AsSpan(0, maxLen));

         if (written >= raw.Length)
         {
            return null;
         }

         var result = new byte[written];
         rented.AsSpan(0, written).CopyTo(result);
         return result;
      }
      finally
      {
         ArrayPool<byte>.Shared.Return(rented);
      }
   }

   /// <summary>Compresses <paramref name="raw"/> using Gzip if it reduces byte size.</summary>
   public static byte[]? TryCompressGzip(ReadOnlySpan<byte> raw)
   {
      if (raw.Length < 64)
      {
         return null;
      }

      using var output = new MemoryStream(raw.Length);

      using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
      {
         gzip.Write(raw);
      }

      if (output.Length >= raw.Length)
      {
         return null;
      }

      return output.ToArray();
   }
}
