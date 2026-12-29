using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Mime;

/// <summary>
/// Zero-allocation header-only raster image dimension and format prober supporting PNG, JPEG, GIF,
/// WebP (VP8, VP8L, VP8X), AVIF/HEIF ISOBMFF (<c>ispe</c>), and BMP without decoding pixel buffers.
/// </summary>
public static class ImageHeaderProber
{
   /// <summary>Probes image dimensions and format from leading file bytes.</summary>
   public static Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> data)
   {
      if (data.Length < 10)
      {
         return new(StorageError.UnsupportedMediaFormat("Image header is too short."));
      }

      if (TryProbePng(data, out var result)
         || TryProbeJpeg(data, out result)
         || TryProbeGif(data, out result)
         || TryProbeWebP(data, out result)
         || TryProbeAvif(data, out result)
         || TryProbeBmp(data, out result))
      {
         return new(result);
      }

      return new(StorageError.UnsupportedMediaFormat("Unrecognized or unsupported raster image format."));
   }

   private static bool TryProbePng(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 29
         || data[0] != 0x89 || data[1] != 0x50 || data[2] != 0x4E || data[3] != 0x47
         || data[4] != 0x0D || data[5] != 0x0A || data[6] != 0x1A || data[7] != 0x0A
         || data[12] != 'I' || data[13] != 'H' || data[14] != 'D' || data[15] != 'R')
      {
         return false;
      }

      var width = BinaryPrimitives.ReadInt32BigEndian(data[16..20]);
      var height = BinaryPrimitives.ReadInt32BigEndian(data[20..24]);
      var colorType = data[25];

      if (width <= 0 || height <= 0)
      {
         return false;
      }

      var hasAlpha = colorType is 4 or 6;
      result = new ImageProbeResult(ImageOutputFormat.Png, "image/png", width, height, hasAlpha);
      return true;
   }

   private static bool TryProbeGif(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 10
         || data[0] != 'G' || data[1] != 'I' || data[2] != 'F' || data[3] != '8'
         || (data[4] != '7' && data[4] != '9') || data[5] != 'a')
      {
         return false;
      }

      var width = BinaryPrimitives.ReadUInt16LittleEndian(data[6..8]);
      var height = BinaryPrimitives.ReadUInt16LittleEndian(data[8..10]);

      if (width == 0 || height == 0)
      {
         return false;
      }

      result = new ImageProbeResult(ImageOutputFormat.Gif, "image/gif", width, height, HasAlpha: true);
      return true;
   }

   private static bool TryProbeJpeg(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
      {
         return false;
      }

      var offset = 2;

      while (offset + 4 <= data.Length)
      {
         if (data[offset] != 0xFF)
         {
            return false;
         }

         while (offset < data.Length && data[offset] == 0xFF)
         {
            offset++;
         }

         if (offset >= data.Length)
         {
            return false;
         }

         var marker = data[offset++];

         if (marker is 0xD8 or 0x01 or (>= 0xD0 and <= 0xD7))
         {
            continue;
         }

         if (marker is 0xD9 or 0xDA)
         {
            return false;
         }

         if (offset + 2 > data.Length)
         {
            return false;
         }

         var segmentLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));

         if (segmentLength < 2 || offset + segmentLength > data.Length)
         {
            return false;
         }

         var isSof = marker is 0xC0 or 0xC1 or 0xC2 or 0xC3 or 0xC5 or 0xC6 or 0xC7 or 0xC9 or 0xCA or 0xCB or 0xCD or 0xCE or 0xCF;

         if (isSof && segmentLength >= 7)
         {
            var height = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 3, 2));
            var width = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 5, 2));

            if (width > 0 && height > 0)
            {
               result = new ImageProbeResult(ImageOutputFormat.Jpeg, "image/jpeg", width, height, HasAlpha: false);
               return true;
            }
         }

         offset += segmentLength;
      }

      return false;
   }

   private static bool TryProbeWebP(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 25
         || !data[..4].SequenceEqual("RIFF"u8)
         || !data[8..12].SequenceEqual("WEBP"u8))
      {
         return false;
      }

      var chunk = data[12..16];

      if (chunk.SequenceEqual("VP8X"u8) && data.Length >= 30)
      {
         var flags = data[20];
         var hasAlpha = (flags & 0x10) != 0;
         var width = 1 + (data[24] | (data[25] << 8) | (data[26] << 16));
         var height = 1 + (data[27] | (data[28] << 8) | (data[29] << 16));
         result = new ImageProbeResult(ImageOutputFormat.WebP, "image/webp", width, height, hasAlpha);
         return true;
      }

      if (chunk.SequenceEqual("VP8L"u8) && data.Length >= 25 && data[20] == 0x2F)
      {
         var bits = BinaryPrimitives.ReadUInt32LittleEndian(data[21..25]);
         var width = (int)(bits & 0x3FFF) + 1;
         var height = (int)((bits >> 14) & 0x3FFF) + 1;
         var hasAlpha = ((bits >> 28) & 1) != 0;
         result = new ImageProbeResult(ImageOutputFormat.WebP, "image/webp", width, height, hasAlpha);
         return true;
      }

      if (chunk.SequenceEqual("VP8 "u8) && data.Length >= 30 && data[23] == 0x9D && data[24] == 0x01 && data[25] == 0x2A)
      {
         var width = BinaryPrimitives.ReadUInt16LittleEndian(data[26..28]) & 0x3FFF;
         var height = BinaryPrimitives.ReadUInt16LittleEndian(data[28..30]) & 0x3FFF;

         if (width > 0 && height > 0)
         {
            result = new ImageProbeResult(ImageOutputFormat.WebP, "image/webp", width, height, HasAlpha: false);
            return true;
         }
      }

      return false;
   }

   private static bool TryProbeAvif(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 24 || !data[4..8].SequenceEqual("ftyp"u8))
      {
         return false;
      }

      var isAvif = data[8..12].SequenceEqual("avif"u8) || data[8..12].SequenceEqual("avis"u8);

      if (!isAvif)
      {
         var ftypSize = (int)Math.Min((uint)data.Length, BinaryPrimitives.ReadUInt32BigEndian(data[..4]));

         for (var i = 16; i + 4 <= ftypSize; i += 4)
         {
            if (data.Slice(i, 4).SequenceEqual("avif"u8) || data.Slice(i, 4).SequenceEqual("avis"u8))
            {
               isAvif = true;
               break;
            }
         }
      }

      if (!isAvif)
      {
         return false;
      }

      var maxWidth = 0;
      var maxHeight = 0;
      var offset = 0;

      while (TryReadIsoBox(data, offset, out var boxType, out var payloadStart, out var boxEnd))
      {
         if (boxType.SequenceEqual("meta"u8) && boxEnd - payloadStart >= 4)
         {
            ScanMetaBoxForIspe(data[..boxEnd], payloadStart + 4, ref maxWidth, ref maxHeight);
         }

         if (boxEnd <= offset)
         {
            break;
         }

         offset = boxEnd;
      }

      if (maxWidth > 0 && maxHeight > 0)
      {
         result = new ImageProbeResult(ImageOutputFormat.Avif, "image/avif", maxWidth, maxHeight, HasAlpha: true);
         return true;
      }

      return false;
   }

   private static void ScanMetaBoxForIspe(ReadOnlySpan<byte> metaSlice, int childOffset, ref int maxWidth, ref int maxHeight)
   {
      var offset = childOffset;

      while (TryReadIsoBox(metaSlice, offset, out var boxType, out var payloadStart, out var boxEnd))
      {
         if (boxType.SequenceEqual("iprp"u8))
         {
            ScanIprpBoxForIspe(metaSlice[..boxEnd], payloadStart, ref maxWidth, ref maxHeight);
         }

         if (boxEnd <= offset)
         {
            break;
         }

         offset = boxEnd;
      }
   }

   private static void ScanIprpBoxForIspe(ReadOnlySpan<byte> iprpSlice, int childOffset, ref int maxWidth, ref int maxHeight)
   {
      var offset = childOffset;

      while (TryReadIsoBox(iprpSlice, offset, out var boxType, out var payloadStart, out var boxEnd))
      {
         if (boxType.SequenceEqual("ipco"u8))
         {
            ScanIpcoBoxForIspe(iprpSlice[..boxEnd], payloadStart, ref maxWidth, ref maxHeight);
         }

         if (boxEnd <= offset)
         {
            break;
         }

         offset = boxEnd;
      }
   }

   private static void ScanIpcoBoxForIspe(ReadOnlySpan<byte> ipcoSlice, int childOffset, ref int maxWidth, ref int maxHeight)
   {
      var offset = childOffset;

      while (TryReadIsoBox(ipcoSlice, offset, out var boxType, out var payloadStart, out var boxEnd))
      {
         if (boxType.SequenceEqual("ispe"u8) && boxEnd - payloadStart >= 12)
         {
            var width = BinaryPrimitives.ReadInt32BigEndian(ipcoSlice.Slice(payloadStart + 4, 4));
            var height = BinaryPrimitives.ReadInt32BigEndian(ipcoSlice.Slice(payloadStart + 8, 4));

            if (width > 0 && height > 0)
            {
               if ((long)width * height > (long)maxWidth * maxHeight)
               {
                  maxWidth = width;
                  maxHeight = height;
               }
            }
         }

         if (boxEnd <= offset)
         {
            break;
         }

         offset = boxEnd;
      }
   }

   private static bool TryReadIsoBox(
      ReadOnlySpan<byte> data,
      int offset,
      out ReadOnlySpan<byte> boxType,
      out int payloadStart,
      out int boxEnd)
   {
      boxType = default;
      payloadStart = 0;
      boxEnd = 0;

      if (offset < 0 || offset + 8 > data.Length)
      {
         return false;
      }

      var size32 = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
      boxType = data.Slice(offset + 4, 4);
      long boxSize;

      if (size32 == 1)
      {
         if (offset + 16 > data.Length)
         {
            return false;
         }

         var size64 = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset + 8, 8));

         if (size64 < 16 || size64 > (ulong)(data.Length - offset))
         {
            return false;
         }

         boxSize = (long)size64;
         payloadStart = offset + 16;
      }
      else if (size32 == 0)
      {
         boxSize = data.Length - offset;
         payloadStart = offset + 8;
      }
      else
      {
         if (size32 < 8 || size32 > (uint)(data.Length - offset))
         {
            return false;
         }

         boxSize = size32;
         payloadStart = offset + 8;
      }

      boxEnd = offset + (int)boxSize;
      return boxEnd > payloadStart || boxEnd == offset + 8;
   }

   private static bool TryProbeBmp(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ImageProbeResult? result)
   {
      result = null;

      if (data.Length < 26
         || data[0] != 'B'
         || data[1] != 'M'
         || data[6] != 0 || data[7] != 0 || data[8] != 0 || data[9] != 0)
      {
         return false;
      }

      var dibHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(data[14..18]);

      if (dibHeaderSize is not (12 or 40 or 52 or 56 or 64 or 108 or 124))
      {
         return false;
      }

      int width;
      int height;

      if (dibHeaderSize == 12)
      {
         width = BinaryPrimitives.ReadUInt16LittleEndian(data[18..20]);
         height = BinaryPrimitives.ReadUInt16LittleEndian(data[20..22]);
      }
      else
      {
         width = BinaryPrimitives.ReadInt32LittleEndian(data[18..22]);
         var rawHeight = BinaryPrimitives.ReadInt32LittleEndian(data[22..26]);
         height = rawHeight == int.MinValue ? 0 : Math.Abs(rawHeight);
      }

      if (width <= 0 || height <= 0)
      {
         return false;
      }

      result = new ImageProbeResult(ImageOutputFormat.Original, "image/bmp", width, height, HasAlpha: false);
      return true;
   }
}
