using System.Buffers.Binary;

namespace Beskar.Storage.Adapters.Tests.Support;

internal static class TestPngFactory
{
   public static byte[] CreateMinimalPng(int width, int height, byte colorType = 6)
   {
      var bytes = new byte[45];
      bytes[0] = 0x89;
      bytes[1] = 0x50;
      bytes[2] = 0x4E;
      bytes[3] = 0x47;
      bytes[4] = 0x0D;
      bytes[5] = 0x0A;
      bytes[6] = 0x1A;
      bytes[7] = 0x0A;
      BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(8, 4), 13);
      bytes[12] = (byte)'I';
      bytes[13] = (byte)'H';
      bytes[14] = (byte)'D';
      bytes[15] = (byte)'R';
      BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(16, 4), width);
      BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(20, 4), height);
      bytes[24] = 8;
      bytes[25] = colorType;
      bytes[37] = (byte)'I';
      bytes[38] = (byte)'E';
      bytes[39] = (byte)'N';
      bytes[40] = (byte)'D';
      return bytes;
   }
}
