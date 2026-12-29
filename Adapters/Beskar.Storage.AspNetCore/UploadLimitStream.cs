namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Streaming read wrapper enforcing a hard maximum byte limit even on chunked HTTP requests without <c>Content-Length</c>.
/// </summary>
internal sealed class UploadLimitStream(Stream inner, long maxBytes) : Stream
{
   private long _totalRead;

   public override bool CanRead => inner.CanRead;

   public override bool CanSeek => false;

   public override bool CanWrite => false;

   public override long Length => throw new NotSupportedException();

   public override long Position
   {
      get => _totalRead;
      set => throw new NotSupportedException();
   }

   public override int Read(byte[] buffer, int offset, int count)
   {
      ValidateBufferArguments(buffer, offset, count);
      return Read(buffer.AsSpan(offset, count));
   }

   public override int Read(Span<byte> buffer)
   {
      var read = inner.Read(buffer);
      TrackBytes(read);
      return read;
   }

   public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      var read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
      TrackBytes(read);
      return read;
   }

   public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      ValidateBufferArguments(buffer, offset, count);
      return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
   }

   public override void Flush()
   {
   }

   public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

   public override void SetLength(long value) => throw new NotSupportedException();

   public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

   private void TrackBytes(int read)
   {
      if (read <= 0)
      {
         return;
      }

      _totalRead += read;

      if (_totalRead > maxBytes)
      {
         throw new UploadLimitExceededException(maxBytes);
      }
   }
}
