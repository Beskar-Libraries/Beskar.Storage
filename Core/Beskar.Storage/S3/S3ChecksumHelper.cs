using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Beskar.Storage.S3;

/// <summary>
/// Pure-managed, span-first AWS S3 flexible checksum calculator and constant-time verifier supporting
/// <c>CRC32</c>, <c>CRC32C</c>, <c>CRC64NVME</c>, <c>SHA1</c>, and <c>SHA256</c>.
/// </summary>
public static class S3ChecksumHelper
{
   /// <summary>Header name for Base64-encoded big-endian IEEE CRC-32 checksum.</summary>
   public const string HeaderCrc32 = "x-amz-checksum-crc32";

   /// <summary>Header name for Base64-encoded big-endian Castagnoli CRC-32C checksum.</summary>
   public const string HeaderCrc32C = "x-amz-checksum-crc32c";

   /// <summary>Header name for Base64-encoded big-endian NVMe CRC-64-NVME checksum.</summary>
   public const string HeaderCrc64Nvme = "x-amz-checksum-crc64nvme";

   /// <summary>Header name for Base64-encoded SHA-1 checksum.</summary>
   public const string HeaderSha1 = "x-amz-checksum-sha1";

   /// <summary>Header name for Base64-encoded SHA-256 checksum.</summary>
   public const string HeaderSha256 = "x-amz-checksum-sha256";

   private static readonly uint[] Crc32Table = BuildCrc32Table(0xEDB88320u);
   private static readonly uint[] Crc32CTable = BuildCrc32Table(0x82F63B78u);
   private static readonly ulong[] Crc64NvmeTable = BuildCrc64Table(0x9A6C9329AC4BC9B5UL);

   /// <summary>Returns true when <paramref name="headerName"/> is a recognized S3 checksum header.</summary>
   public static bool IsChecksumHeader(string headerName)
      => string.Equals(headerName, HeaderCrc32, StringComparison.OrdinalIgnoreCase)
         || string.Equals(headerName, HeaderCrc32C, StringComparison.OrdinalIgnoreCase)
         || string.Equals(headerName, HeaderCrc64Nvme, StringComparison.OrdinalIgnoreCase)
         || string.Equals(headerName, HeaderSha1, StringComparison.OrdinalIgnoreCase)
         || string.Equals(headerName, HeaderSha256, StringComparison.OrdinalIgnoreCase);

   /// <summary>Computes the IEEE CRC-32 value of <paramref name="data"/>.</summary>
   public static uint ComputeCrc32(ReadOnlySpan<byte> data)
   {
      var crc = 0xFFFFFFFFu;
      var table = Crc32Table;

      for (var i = 0; i < data.Length; i++)
      {
         crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
      }

      return ~crc;
   }

   /// <summary>Computes the Castagnoli CRC-32C value of <paramref name="data"/>.</summary>
   public static uint ComputeCrc32C(ReadOnlySpan<byte> data)
   {
      var crc = 0xFFFFFFFFu;
      var table = Crc32CTable;

      for (var i = 0; i < data.Length; i++)
      {
         crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
      }

      return ~crc;
   }

   /// <summary>Computes the NVMe CRC-64-NVME value of <paramref name="data"/>.</summary>
   public static ulong ComputeCrc64Nvme(ReadOnlySpan<byte> data)
   {
      var crc = 0xFFFFFFFFFFFFFFFFUL;
      var table = Crc64NvmeTable;

      for (var i = 0; i < data.Length; i++)
      {
         crc = table[(crc ^ data[i]) & 0xFFUL] ^ (crc >> 8);
      }

      return ~crc;
   }

   /// <summary>
   /// Computes the Base64-encoded S3 wire checksum for <paramref name="headerName"/> over <paramref name="data"/>.
   /// Returns false when <paramref name="headerName"/> is not a supported S3 checksum header.
   /// </summary>
   public static bool TryComputeBase64(string headerName, ReadOnlySpan<byte> data, out string base64Value)
   {
      if (string.Equals(headerName, HeaderCrc32, StringComparison.OrdinalIgnoreCase))
      {
         Span<byte> buf = stackalloc byte[4];
         BinaryPrimitives.WriteUInt32BigEndian(buf, ComputeCrc32(data));
         base64Value = Convert.ToBase64String(buf);
         return true;
      }

      if (string.Equals(headerName, HeaderCrc32C, StringComparison.OrdinalIgnoreCase))
      {
         Span<byte> buf = stackalloc byte[4];
         BinaryPrimitives.WriteUInt32BigEndian(buf, ComputeCrc32C(data));
         base64Value = Convert.ToBase64String(buf);
         return true;
      }

      if (string.Equals(headerName, HeaderCrc64Nvme, StringComparison.OrdinalIgnoreCase))
      {
         Span<byte> buf = stackalloc byte[8];
         BinaryPrimitives.WriteUInt64BigEndian(buf, ComputeCrc64Nvme(data));
         base64Value = Convert.ToBase64String(buf);
         return true;
      }

      if (string.Equals(headerName, HeaderSha1, StringComparison.OrdinalIgnoreCase))
      {
         Span<byte> buf = stackalloc byte[SHA1.HashSizeInBytes];
#pragma warning disable CA5350 // AWS S3 optional x-amz-checksum-sha1 wire integrity header
         SHA1.HashData(data, buf);
#pragma warning restore CA5350
         base64Value = Convert.ToBase64String(buf);
         return true;
      }

      if (string.Equals(headerName, HeaderSha256, StringComparison.OrdinalIgnoreCase))
      {
         Span<byte> buf = stackalloc byte[SHA256.HashSizeInBytes];
         SHA256.HashData(data, buf);
         base64Value = Convert.ToBase64String(buf);
         return true;
      }

      base64Value = string.Empty;
      return false;
   }

   /// <summary>
   /// Verifies a Base64-encoded S3 checksum value against <paramref name="data"/> in constant time.
   /// </summary>
   public static bool VerifyHeader(string headerName, string providedBase64, ReadOnlySpan<byte> data)
   {
      if (string.IsNullOrWhiteSpace(providedBase64))
      {
         return false;
      }

      Span<byte> expected = stackalloc byte[32];
      Span<byte> actual = stackalloc byte[32];
      int length;

      if (string.Equals(headerName, HeaderCrc32, StringComparison.OrdinalIgnoreCase))
      {
         length = 4;
         BinaryPrimitives.WriteUInt32BigEndian(actual[..4], ComputeCrc32(data));
      }
      else if (string.Equals(headerName, HeaderCrc32C, StringComparison.OrdinalIgnoreCase))
      {
         length = 4;
         BinaryPrimitives.WriteUInt32BigEndian(actual[..4], ComputeCrc32C(data));
      }
      else if (string.Equals(headerName, HeaderCrc64Nvme, StringComparison.OrdinalIgnoreCase))
      {
         length = 8;
         BinaryPrimitives.WriteUInt64BigEndian(actual[..8], ComputeCrc64Nvme(data));
      }
      else if (string.Equals(headerName, HeaderSha1, StringComparison.OrdinalIgnoreCase))
      {
         length = SHA1.HashSizeInBytes;
#pragma warning disable CA5350 // AWS S3 optional x-amz-checksum-sha1 wire integrity header
         SHA1.HashData(data, actual[..length]);
#pragma warning restore CA5350
      }
      else if (string.Equals(headerName, HeaderSha256, StringComparison.OrdinalIgnoreCase))
      {
         length = SHA256.HashSizeInBytes;
         SHA256.HashData(data, actual[..length]);
      }
      else
      {
         return false;
      }

      if (!Convert.TryFromBase64String(providedBase64.Trim(), expected, out var written) || written != length)
      {
         return false;
      }

      return CryptographicOperations.FixedTimeEquals(actual[..length], expected[..length]);
   }

   private static uint[] BuildCrc32Table(uint reflectedPolynomial)
   {
      var table = new uint[256];

      for (uint i = 0; i < 256; i++)
      {
         var crc = i;

         for (var bit = 0; bit < 8; bit++)
         {
            crc = (crc & 1u) != 0 ? (crc >> 1) ^ reflectedPolynomial : crc >> 1;
         }

         table[i] = crc;
      }

      return table;
   }

   private static ulong[] BuildCrc64Table(ulong reflectedPolynomial)
   {
      var table = new ulong[256];

      for (ulong i = 0; i < 256; i++)
      {
         var crc = i;

         for (var bit = 0; bit < 8; bit++)
         {
            crc = (crc & 1UL) != 0 ? (crc >> 1) ^ reflectedPolynomial : crc >> 1;
         }

         table[i] = crc;
      }

      return table;
   }
}
