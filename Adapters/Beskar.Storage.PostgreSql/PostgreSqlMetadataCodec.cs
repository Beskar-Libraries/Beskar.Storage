using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Beskar.Memory.Writers;

namespace Beskar.Storage.PostgreSql;

/// <summary>
/// Zero-reflection length-prefixed UTF-8 dictionary serializer for PostgreSQL <c>BYTEA</c> metadata columns.
/// </summary>
internal static class PostgreSqlMetadataCodec
{
   public const int MaxEntries = 4096;

   public static bool TryEncode(IReadOnlyDictionary<string, string>? dictionary, out byte[] encoded, out string? error)
   {
      if (dictionary is null || dictionary.Count == 0)
      {
         encoded = [];
         error = null;
         return true;
      }

      if (dictionary.Count > MaxEntries)
      {
         encoded = [];
         error = $"Metadata dictionary exceeds the maximum limit of {MaxEntries.ToString(CultureInfo.InvariantCulture)} entries.";
         return false;
      }

      Span<byte> stack = stackalloc byte[256];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         var countSpan = writer.AcquireSpan(4);
         BinaryPrimitives.WriteInt32BigEndian(countSpan, dictionary.Count);

         foreach (var pair in dictionary)
         {
            if (pair.Key is null || pair.Value is null)
            {
               encoded = [];
               error = "Metadata keys and values must not be null.";
               return false;
            }

            WriteString(ref writer, pair.Key);
            WriteString(ref writer, pair.Value);
         }

         encoded = writer.WrittenSpan.ToArray();
         error = null;
         return true;
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static byte[] Encode(IReadOnlyDictionary<string, string>? dictionary)
   {
      if (!TryEncode(dictionary, out var encoded, out var error))
      {
         throw new ArgumentException(error, nameof(dictionary));
      }

      return encoded;
   }

   public static bool TryEncodeStringList(IReadOnlyList<string>? values, out byte[] encoded, out string? error)
   {
      if (values is null || values.Count == 0)
      {
         encoded = [];
         error = null;
         return true;
      }

      if (values.Count > MaxEntries)
      {
         encoded = [];
         error = $"String list exceeds the maximum limit of {MaxEntries.ToString(CultureInfo.InvariantCulture)} entries.";
         return false;
      }

      Span<byte> stack = stackalloc byte[256];
      var writer = new BufferWriter<byte>(stack);

      try
      {
         var countSpan = writer.AcquireSpan(4);
         BinaryPrimitives.WriteInt32BigEndian(countSpan, values.Count);

         for (var i = 0; i < values.Count; i++)
         {
            WriteString(ref writer, values[i] ?? string.Empty);
         }

         encoded = writer.WrittenSpan.ToArray();
         error = null;
         return true;
      }
      finally
      {
         writer.Dispose();
      }
   }

   public static bool TryDecodeStringList(ReadOnlySpan<byte> bytes, out IReadOnlyList<string>? values)
   {
      if (bytes.IsEmpty)
      {
         values = null;
         return true;
      }

      if (bytes.Length < 4)
      {
         values = null;
         return false;
      }

      var offset = 0;
      var count = BinaryPrimitives.ReadInt32BigEndian(bytes.Slice(offset, 4));
      offset += 4;

      if (count <= 0 || count > MaxEntries)
      {
         values = null;
         return false;
      }

      var list = new List<string>(count);

      for (var i = 0; i < count; i++)
      {
         if (!TryReadString(bytes, ref offset, out var item))
         {
            values = null;
            return false;
         }

         list.Add(item);
      }

      if (offset != bytes.Length)
      {
         values = null;
         return false;
      }

      values = list;
      return true;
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

   private static void WriteString(ref BufferWriter<byte> writer, string value)
   {
      var len = Encoding.UTF8.GetByteCount(value);
      var lenSpan = writer.AcquireSpan(4);
      BinaryPrimitives.WriteInt32BigEndian(lenSpan, len);

      if (len > 0)
      {
         var dst = writer.AcquireSpan(len);
         Encoding.UTF8.GetBytes(value, dst);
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
