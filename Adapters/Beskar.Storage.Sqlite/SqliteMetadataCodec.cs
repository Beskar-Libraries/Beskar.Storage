using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Text;
using Beskar.Memory.Writers;

namespace Beskar.Storage.Sqlite;

/// <summary>
/// Zero-reflection length-prefixed UTF-8 dictionary serializer for SQLite metadata columns.
/// </summary>
internal static class SqliteMetadataCodec
{
   public static byte[] Encode(IReadOnlyDictionary<string, string>? dictionary)
   {
      if (dictionary is null || dictionary.Count == 0)
      {
         return [];
      }

      Span<byte> stack = stackalloc byte[256];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         WriteInt32(ref writer, dictionary.Count);

         foreach (var pair in dictionary)
         {
            WriteString(ref writer, pair.Key);
            WriteString(ref writer, pair.Value);
         }

         return writer.WrittenSpan.ToArray();
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static IReadOnlyDictionary<string, string> Decode(ReadOnlySpan<byte> bytes)
   {
      if (bytes.Length < 4)
      {
         return ReadOnlyDictionary<string, string>.Empty;
      }

      var offset = 0;
      var count = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(offset, 4));
      offset += 4;

      if (count <= 0 || count > 4096)
      {
         return ReadOnlyDictionary<string, string>.Empty;
      }

      var dict = new Dictionary<string, string>(count, StringComparer.Ordinal);

      for (var i = 0; i < count; i++)
      {
         if (!TryReadString(bytes, ref offset, out var key) || !TryReadString(bytes, ref offset, out var val))
         {
            break;
         }

         dict[key] = val;
      }

      return dict.Count == 0 ? ReadOnlyDictionary<string, string>.Empty : dict;
   }

   private static void WriteInt32(ref BufferWriter<byte> writer, int value)
   {
      var span = writer.AcquireSpan(4);
      BinaryPrimitives.WriteInt32BigEndian(span, value);
   }

   private static void WriteString(ref BufferWriter<byte> writer, string value)
   {
      var len = Encoding.UTF8.GetByteCount(value);
      WriteInt32(ref writer, len);

      if (len > 0)
      {
         var span = writer.AcquireSpan(len);
         Encoding.UTF8.GetBytes(value, span);
      }
   }

   private static bool TryReadString(ReadOnlySpan<byte> bytes, ref int offset, out string value)
   {
      if (offset + 4 > bytes.Length)
      {
         value = string.Empty;
         return false;
      }

      var len = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(offset, 4));
      offset += 4;

      if (len < 0 || (uint)len > (uint)(bytes.Length - offset))
      {
         value = string.Empty;
         return false;
      }

      value = len == 0 ? string.Empty : Encoding.UTF8.GetString(bytes.Slice(offset, len));
      offset += len;
      return true;
   }
}
