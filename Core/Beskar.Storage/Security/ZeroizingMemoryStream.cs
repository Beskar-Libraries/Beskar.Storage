using System.Security.Cryptography;

namespace Beskar.Storage.Security;

/// <summary>
/// Read-only in-memory stream that deterministically zeroizes its plaintext buffer on disposal.
/// </summary>
internal sealed class ZeroizingMemoryStream : Stream
{
   private readonly byte[] _buffer;
   private readonly int _offset;
   private readonly int _length;
   private int _position;
   private bool _disposed;

   public ZeroizingMemoryStream(byte[] buffer, int offset, int length)
   {
      ArgumentNullException.ThrowIfNull(buffer);

      _buffer = buffer;
      _offset = offset;
      _length = length;
   }

   public override bool CanRead => !_disposed;

   public override bool CanSeek => !_disposed;

   public override bool CanWrite => false;

   public override long Length
   {
      get
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _length;
      }
   }

   public override long Position
   {
      get
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _position;
      }
      set
      {
         ObjectDisposedException.ThrowIf(_disposed, this);

         if (value < 0 || value > _length)
         {
            throw new ArgumentOutOfRangeException(nameof(value));
         }

         _position = (int)value;
      }
   }

   public override int Read(byte[] buffer, int offset, int count)
      => Read(buffer.AsSpan(offset, count));

   public override int Read(Span<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var remaining = _length - _position;

      if (remaining <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      var toCopy = Math.Min(remaining, buffer.Length);
      _buffer.AsSpan(_offset + _position, toCopy).CopyTo(buffer);
      _position += toCopy;
      return toCopy;
   }

   public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      if (cancellationToken.IsCancellationRequested)
      {
         return ValueTask.FromCanceled<int>(cancellationToken);
      }

      return ValueTask.FromResult(Read(buffer.Span));
   }

   public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      if (cancellationToken.IsCancellationRequested)
      {
         return Task.FromCanceled<int>(cancellationToken);
      }

      return Task.FromResult(Read(buffer.AsSpan(offset, count)));
   }

   public override long Seek(long offset, SeekOrigin origin)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var target = origin switch
      {
         SeekOrigin.Begin => offset,
         SeekOrigin.Current => _position + offset,
         SeekOrigin.End => _length + offset,
         _ => throw new ArgumentOutOfRangeException(nameof(origin))
      };

      if (target < 0 || target > _length)
      {
         throw new IOException("Seek offset is outside the stream bounds.");
      }

      _position = (int)target;
      return _position;
   }

   public override void Flush()
   {
   }

   public override void SetLength(long value) => throw new NotSupportedException();

   public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

   protected override void Dispose(bool disposing)
   {
      if (!_disposed)
      {
         _disposed = true;
         CryptographicOperations.ZeroMemory(_buffer);
      }

      base.Dispose(disposing);
   }

   public override ValueTask DisposeAsync()
   {
      Dispose(disposing: true);
      GC.SuppressFinalize(this);
      return ValueTask.CompletedTask;
   }
}
