namespace Beskar.Storage.Hosting;

/// <summary>
/// Read-only wrapper stream enforcing a hard byte budget on framework-agnostic incoming HTTP request bodies.
/// </summary>
internal sealed class BoundedRequestStream : Stream
{
   private readonly Stream _inner;
   private readonly long _maxBytes;
   private long _totalRead;

   public BoundedRequestStream(Stream inner, long maxBytes)
   {
      _inner = inner;
      _maxBytes = maxBytes;
   }

   public override bool CanRead => _inner.CanRead;

   public override bool CanSeek => false;

   public override bool CanWrite => false;

   public override long Length => throw new NotSupportedException();

   public override long Position
   {
      get => _totalRead;
      set => throw new NotSupportedException();
   }

   public override void Flush() => throw new NotSupportedException();

   public override int Read(byte[] buffer, int offset, int count)
   {
      var read = _inner.Read(buffer, offset, count);
      Track(read);
      return read;
   }

   public override int Read(Span<byte> buffer)
   {
      var read = _inner.Read(buffer);
      Track(read);
      return read;
   }

   public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      var read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
      Track(read);
      return read;
   }

   public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      var read = await _inner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
      Track(read);
      return read;
   }

   public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

   public override void SetLength(long value) => throw new NotSupportedException();

   public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

   private void Track(int bytesRead)
   {
      if (bytesRead <= 0)
      {
         return;
      }

      _totalRead += bytesRead;

      if (_totalRead > _maxBytes)
      {
         throw new InvalidDataException("Request body exceeds configured maximum byte limit.");
      }
   }
}
