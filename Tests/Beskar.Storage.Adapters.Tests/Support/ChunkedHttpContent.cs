using System.Net;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class ChunkedHttpContent : HttpContent
{
   private readonly Func<Stream, Task> _writer;

   public ChunkedHttpContent(Func<Stream, Task> writer)
   {
      _writer = writer;
   }

   protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
      => _writer(stream);

   protected override bool TryComputeLength(out long length)
   {
      length = -1;
      return false;
   }
}
