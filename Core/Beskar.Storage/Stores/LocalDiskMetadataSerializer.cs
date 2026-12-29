using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Beskar.Memory.Writers;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Stores;

/// <summary>
/// Zero-reflection binary serializer for local-disk blob metadata sidecars (<c>BSM1</c> format).
/// </summary>
internal static class LocalDiskMetadataSerializer
{
   private const uint Magic = 0x42534D31;
   private const byte Version = 1;

   public static byte[] Serialize(BlobMetadata metadata, string dataFileName)
   {
      Span<byte> stack = stackalloc byte[512];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         WriteUInt32(ref writer, Magic);
         WriteByte(ref writer, Version);
         WriteString(ref writer, metadata.Key.Value);
         WriteString(ref writer, metadata.StoreName);
         WriteString(ref writer, dataFileName);
         WriteInt64(ref writer, metadata.ContentLength);
         WriteString(ref writer, metadata.ContentType);
         WriteString(ref writer, metadata.ETag);
         WriteNullableString(ref writer, metadata.Sha256Hex);
         WriteInt64(ref writer, metadata.CreatedAtUtc.UtcTicks);
         WriteInt64(ref writer, metadata.LastModifiedUtc.UtcTicks);
         WriteNullableInt64(ref writer, metadata.ExpiresAtUtc?.UtcTicks);
         WriteNullableString(ref writer, metadata.CacheControl);
         WriteNullableString(ref writer, metadata.ContentDisposition);
         WriteByte(ref writer, (byte)metadata.ContentEncoding);
         WriteByte(ref writer, (byte)metadata.Tier);
         WriteByte(ref writer, metadata.IsEncrypted ? (byte)1 : (byte)0);
         WriteNullableString(ref writer, metadata.EncryptionKeyName);
         WriteNullableUInt32(ref writer, metadata.EncryptionKeyVersion);
         WriteNullableString(ref writer, metadata.VersionId);
         WriteDictionary(ref writer, metadata.CustomMetadata);
         WriteDictionary(ref writer, metadata.Tags);

         return writer.WrittenSpan.ToArray();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static bool TryDeserialize(ReadOnlySpan<byte> bytes, string expectedStoreName, [NotNullWhen(true)] out BlobMetadata? metadata, out string dataFileName)
   {
      metadata = null;
      dataFileName = string.Empty;

      if (bytes.Length < 5)
      {
         return false;
      }

      var offset = 0;

      if (!TryReadUInt32(bytes, ref offset, out var magic) || magic != Magic)
      {
         return false;
      }

      if (!TryReadByte(bytes, ref offset, out var version) || version != Version)
      {
         return false;
      }

      if (!TryReadString(bytes, ref offset, out var keyText)
         || !BlobKey.TryParse(keyText, out var key)
         || !TryReadString(bytes, ref offset, out _)
         || !TryReadString(bytes, ref offset, out dataFileName)
         || !TryReadInt64(bytes, ref offset, out var contentLength)
         || contentLength < 0
         || !TryReadString(bytes, ref offset, out var contentType)
         || !TryReadString(bytes, ref offset, out var etag)
         || !TryReadNullableString(bytes, ref offset, out var sha256Hex)
         || !TryReadInt64(bytes, ref offset, out var createdTicks)
         || !IsValidUtcTicks(createdTicks)
         || !TryReadInt64(bytes, ref offset, out var modifiedTicks)
         || !IsValidUtcTicks(modifiedTicks)
         || !TryReadNullableInt64(bytes, ref offset, out var expiresTicks)
         || (expiresTicks is not null && !IsValidUtcTicks(expiresTicks.Value))
         || !TryReadNullableString(bytes, ref offset, out var cacheControl)
         || !TryReadNullableString(bytes, ref offset, out var contentDisposition)
         || !TryReadByte(bytes, ref offset, out var encodingByte)
         || !TryReadByte(bytes, ref offset, out var tierByte)
         || !TryReadByte(bytes, ref offset, out var encryptedByte)
         || !TryReadNullableString(bytes, ref offset, out var encKeyName)
         || !TryReadNullableUInt32(bytes, ref offset, out var encKeyVersion)
         || !TryReadNullableString(bytes, ref offset, out var versionId)
         || !TryReadDictionary(bytes, ref offset, out var customMeta)
         || !TryReadDictionary(bytes, ref offset, out var tags))
      {
         return false;
      }

      metadata = new BlobMetadata
      {
         Key = key,
         StoreName = expectedStoreName,
         ContentLength = contentLength,
         ContentType = contentType,
         ETag = etag,
         Sha256Hex = sha256Hex,
         CreatedAtUtc = new DateTimeOffset(createdTicks, TimeSpan.Zero),
         LastModifiedUtc = new DateTimeOffset(modifiedTicks, TimeSpan.Zero),
         ExpiresAtUtc = expiresTicks is null ? null : new DateTimeOffset(expiresTicks.Value, TimeSpan.Zero),
         CacheControl = cacheControl,
         ContentDisposition = contentDisposition,
         ContentEncoding = (ContentCompression)encodingByte,
         Tier = (StorageTier)tierByte,
         IsEncrypted = encryptedByte == 1,
         EncryptionKeyName = encKeyName,
         EncryptionKeyVersion = encKeyVersion,
         VersionId = versionId,
         CustomMetadata = customMeta,
         Tags = tags
      };

      return true;
   }

   private static void WriteByte(ref BufferWriter<byte> writer, byte value) => writer.Add(value);

   private static void WriteUInt32(ref BufferWriter<byte> writer, uint value)
   {
      var span = writer.AcquireSpan(4);
      BinaryPrimitives.WriteUInt32BigEndian(span, value);
   }

   private static void WriteInt32(ref BufferWriter<byte> writer, int value)
   {
      var span = writer.AcquireSpan(4);
      BinaryPrimitives.WriteInt32BigEndian(span, value);
   }

   private static void WriteInt64(ref BufferWriter<byte> writer, long value)
   {
      var span = writer.AcquireSpan(8);
      BinaryPrimitives.WriteInt64BigEndian(span, value);
   }

   private static void WriteNullableInt64(ref BufferWriter<byte> writer, long? value)
   {
      if (value is null)
      {
         WriteByte(ref writer, 0);
         return;
      }

      WriteByte(ref writer, 1);
      WriteInt64(ref writer, value.Value);
   }

   private static void WriteNullableUInt32(ref BufferWriter<byte> writer, uint? value)
   {
      if (value is null)
      {
         WriteByte(ref writer, 0);
         return;
      }

      WriteByte(ref writer, 1);
      WriteUInt32(ref writer, value.Value);
   }

   private static void WriteString(ref BufferWriter<byte> writer, string value)
   {
      var count = Encoding.UTF8.GetByteCount(value);
      WriteInt32(ref writer, count);

      if (count > 0)
      {
         var span = writer.AcquireSpan(count);
         Encoding.UTF8.GetBytes(value, span);
      }
   }

   private static void WriteNullableString(ref BufferWriter<byte> writer, string? value)
   {
      if (value is null)
      {
         WriteInt32(ref writer, -1);
         return;
      }

      WriteString(ref writer, value);
   }

   private static void WriteDictionary(ref BufferWriter<byte> writer, IReadOnlyDictionary<string, string>? dict)
   {
      if (dict is null || dict.Count == 0)
      {
         WriteInt32(ref writer, 0);
         return;
      }

      WriteInt32(ref writer, dict.Count);

      foreach (var pair in dict)
      {
         WriteString(ref writer, pair.Key);
         WriteString(ref writer, pair.Value);
      }
   }

   private static bool TryReadByte(ReadOnlySpan<byte> bytes, ref int offset, out byte value)
   {
      if (offset + 1 > bytes.Length)
      {
         value = 0;
         return false;
      }

      value = bytes[offset++];
      return true;
   }

   private static bool TryReadUInt32(ReadOnlySpan<byte> bytes, ref int offset, out uint value)
   {
      if (offset + 4 > bytes.Length)
      {
         value = 0;
         return false;
      }

      value = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(offset, 4));
      offset += 4;
      return true;
   }

   private static bool TryReadInt32(ReadOnlySpan<byte> bytes, ref int offset, out int value)
   {
      if (offset + 4 > bytes.Length)
      {
         value = 0;
         return false;
      }

      value = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(offset, 4));
      offset += 4;
      return true;
   }

   private static bool TryReadInt64(ReadOnlySpan<byte> bytes, ref int offset, out long value)
   {
      if (offset + 8 > bytes.Length)
      {
         value = 0;
         return false;
      }

      value = BinaryPrimitives.ReadInt64BigEndian(bytes.Slice(offset, 8));
      offset += 8;
      return true;
   }

   private static bool TryReadNullableInt64(ReadOnlySpan<byte> bytes, ref int offset, out long? value)
   {
      if (!TryReadByte(bytes, ref offset, out var flag))
      {
         value = null;
         return false;
      }

      if (flag == 0)
      {
         value = null;
         return true;
      }

      if (!TryReadInt64(bytes, ref offset, out var raw))
      {
         value = null;
         return false;
      }

      value = raw;
      return true;
   }

   private static bool TryReadNullableUInt32(ReadOnlySpan<byte> bytes, ref int offset, out uint? value)
   {
      if (!TryReadByte(bytes, ref offset, out var flag))
      {
         value = null;
         return false;
      }

      if (flag == 0)
      {
         value = null;
         return true;
      }

      if (!TryReadUInt32(bytes, ref offset, out var raw))
      {
         value = null;
         return false;
      }

      value = raw;
      return true;
   }

   private static bool IsValidUtcTicks(long ticks)
      => ticks >= DateTimeOffset.MinValue.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks;

   private static bool TryReadString(ReadOnlySpan<byte> bytes, ref int offset, out string value)
   {
      if (!TryReadInt32(bytes, ref offset, out var len) || len < 0 || (uint)len > (uint)(bytes.Length - offset))
      {
         value = string.Empty;
         return false;
      }

      value = len == 0 ? string.Empty : Encoding.UTF8.GetString(bytes.Slice(offset, len));
      offset += len;
      return true;
   }

   private static bool TryReadNullableString(ReadOnlySpan<byte> bytes, ref int offset, out string? value)
   {
      if (!TryReadInt32(bytes, ref offset, out var len) || len < -1)
      {
         value = null;
         return false;
      }

      if (len == -1)
      {
         value = null;
         return true;
      }

      if ((uint)len > (uint)(bytes.Length - offset))
      {
         value = null;
         return false;
      }

      value = len == 0 ? string.Empty : Encoding.UTF8.GetString(bytes.Slice(offset, len));
      offset += len;
      return true;
   }

   private static bool TryReadDictionary(ReadOnlySpan<byte> bytes, ref int offset, out IReadOnlyDictionary<string, string> value)
   {
      if (!TryReadInt32(bytes, ref offset, out var count) || count < 0 || count > 4096)
      {
         value = ReadOnlyDictionary<string, string>.Empty;
         return false;
      }

      if (count == 0)
      {
         value = ReadOnlyDictionary<string, string>.Empty;
         return true;
      }

      var dict = new Dictionary<string, string>(count, StringComparer.Ordinal);

      for (var i = 0; i < count; i++)
      {
         if (!TryReadString(bytes, ref offset, out var k) || !TryReadString(bytes, ref offset, out var v))
         {
            value = dict;
            return false;
         }

         dict[k] = v;
      }

      value = dict;
      return true;
   }
}
