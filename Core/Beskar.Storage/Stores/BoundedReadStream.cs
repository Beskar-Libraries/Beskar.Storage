namespace Beskar.Storage.Stores;

/// <summary>
/// Read-only stream slice that limits reads to an exact byte count from an underlying stream without over-reading.
/// </summary>
public sealed class BoundedReadStream : Stream
{
   private readonly Stream _inner;
   private readonly long _length;
   private readonly bool _leaveOpen;
   private long _remaining;
   private bool _disposed;

   /// <summary>Initializes a new <see cref="BoundedReadStream"/> capped at <paramref name="length"/> bytes.</summary>
   public BoundedReadStream(Stream inner, long length, bool leaveOpen = false)
   {
      ArgumentNullException.ThrowIfNull(inner);
      ArgumentOutOfRangeException.ThrowIfNegative(length);

      _inner = inner;
      _length = length;
      _remaining = length;
      _leaveOpen = leaveOpen;
   }

   /// <inheritdoc />
   public override bool CanRead => !_disposed;

   /// <inheritdoc />
   public override bool CanSeek => false;

   /// <inheritdoc />
   public override bool CanWrite => false;

   /// <inheritdoc />
   public override long Length => _length;

   /// <inheritdoc />
   public override long Position
   {
      get => _length - _remaining;
      set => throw new NotSupportedException();
   }

   /// <inheritdoc />
   public override int Read(byte[] buffer, int offset, int count)
   {
      ValidateBufferArguments(buffer, offset, count);
      return Read(buffer.AsSpan(offset, count));
   }

   /// <inheritdoc />
   public override int Read(Span<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_remaining <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      var maxRead = (int)Math.Min(buffer.Length, _remaining);
      var read = _inner.Read(buffer[..maxRead]);
      _remaining -= read;
      return read;
   }

   /// <inheritdoc />
   public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_remaining <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      var maxRead = (int)Math.Min(buffer.Length, _remaining);
      var read = await _inner.ReadAsync(buffer[..maxRead], cancellationToken).ConfigureAwait(false);
      _remaining -= read;
      return read;
   }

   /// <inheritdoc />
   public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      ValidateBufferArguments(buffer, offset, count);
      return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
   }

   /// <inheritdoc />
   public override void Flush()
   {
   }

   /// <inheritdoc />
   public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

   /// <inheritdoc />
   public override void SetLength(long value) => throw new NotSupportedException();

   /// <inheritdoc />
   public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

   /// <inheritdoc />
   protected override void Dispose(bool disposing)
   {
      if (!_disposed)
      {
         _disposed = true;

         if (disposing && !_leaveOpen)
         {
            _inner.Dispose();
         }
      }

      base.Dispose(disposing);
   }

   /// <inheritdoc />
   public override async ValueTask DisposeAsync()
   {
      if (!_disposed)
      {
         _disposed = true;

         if (!_leaveOpen)
         {
            await _inner.DisposeAsync().ConfigureAwait(false);
         }
      }

      await base.DisposeAsync().ConfigureAwait(false);
   }
}
