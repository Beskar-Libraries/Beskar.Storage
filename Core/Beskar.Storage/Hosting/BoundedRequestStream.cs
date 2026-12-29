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

   public bool LimitExceeded { get; private set; }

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
      var capped = CapReadLength(count);
      var read = _inner.Read(buffer, offset, capped);
      Track(read);
      return read;
   }

   public override int Read(Span<byte> buffer)
   {
      var capped = CapReadLength(buffer.Length);
      var read = _inner.Read(buffer[..capped]);
      Track(read);
      return read;
   }

   public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      var capped = CapReadLength(buffer.Length);
      var read = await _inner.ReadAsync(buffer[..capped], cancellationToken).ConfigureAwait(false);
      Track(read);
      return read;
   }

   public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      var capped = CapReadLength(count);
      var read = await _inner.ReadAsync(buffer.AsMemory(offset, capped), cancellationToken).ConfigureAwait(false);
      Track(read);
      return read;
   }

   public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

   public override void SetLength(long value) => throw new NotSupportedException();

   public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

   private int CapReadLength(int requested)
   {
      if (requested <= 0)
      {
         return 0;
      }

      var remaining = _maxBytes - _totalRead;

      if (remaining < 0)
      {
         LimitExceeded = true;
         throw new InvalidDataException("Request body exceeds configured maximum byte limit.");
      }

      var budget = remaining == long.MaxValue ? long.MaxValue : remaining + 1;
      return (int)Math.Min(requested, budget);
   }

   private void Track(int bytesRead)
   {
      if (bytesRead <= 0)
      {
         return;
      }

      _totalRead += bytesRead;

      if (_totalRead > _maxBytes)
      {
         LimitExceeded = true;
         throw new InvalidDataException("Request body exceeds configured maximum byte limit.");
      }
   }
}
