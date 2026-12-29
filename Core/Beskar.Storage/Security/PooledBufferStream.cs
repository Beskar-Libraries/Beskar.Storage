using System.Buffers;
using System.Security.Cryptography;

namespace Beskar.Storage.Security;

/// <summary>
/// Seekable in-memory <see cref="Stream"/> backed by <see cref="ArrayPool{T}.Shared"/> that avoids LOH/Gen0
/// temporary buffer churn during streaming encryption/decryption and deterministically zeroizes sensitive bytes on disposal.
/// </summary>
internal sealed class PooledBufferStream : Stream
{
   private readonly bool _zeroOnDispose;
   private byte[] _buffer;
   private int _length;
   private int _position;
   private bool _disposed;

   public PooledBufferStream(int initialCapacity = 4096, bool zeroOnDispose = false)
   {
      _zeroOnDispose = zeroOnDispose;
      _buffer = ArrayPool<byte>.Shared.Rent(Math.Max(256, initialCapacity));
   }

   public ReadOnlyMemory<byte> WrittenMemory => new(_buffer, 0, _length);

   public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _length);

   public override bool CanRead => !_disposed;

   public override bool CanSeek => !_disposed;

   public override bool CanWrite => !_disposed;

   public override long Length => _length;

   public override long Position
   {
      get => _position;
      set
      {
         if (value < 0 || value > _length)
         {
            throw new ArgumentOutOfRangeException(nameof(value));
         }

         _position = (int)value;
      }
   }

   public override void Flush()
   {
   }

   public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

   public override int Read(byte[] buffer, int offset, int count)
      => Read(buffer.AsSpan(offset, count));

   public override int Read(Span<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var available = _length - _position;

      if (available <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      var toCopy = Math.Min(available, buffer.Length);
      _buffer.AsSpan(_position, toCopy).CopyTo(buffer);
      _position += toCopy;
      return toCopy;
   }

   public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      cancellationToken.ThrowIfCancellationRequested();
      return ValueTask.FromResult(Read(buffer.Span));
   }

   public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      cancellationToken.ThrowIfCancellationRequested();
      return Task.FromResult(Read(buffer.AsSpan(offset, count)));
   }

   public override void Write(byte[] buffer, int offset, int count)
      => Write(buffer.AsSpan(offset, count));

   public override void Write(ReadOnlySpan<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (buffer.IsEmpty)
      {
         return;
      }

      EnsureCapacity(_position + buffer.Length);
      buffer.CopyTo(_buffer.AsSpan(_position));
      _position += buffer.Length;

      if (_position > _length)
      {
         _length = _position;
      }
   }

   public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
   {
      cancellationToken.ThrowIfCancellationRequested();
      Write(buffer.Span);
      return ValueTask.CompletedTask;
   }

   public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
   {
      cancellationToken.ThrowIfCancellationRequested();
      Write(buffer.AsSpan(offset, count));
      return Task.CompletedTask;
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
         throw new IOException("Seek position is outside the buffer bounds.");
      }

      _position = (int)target;
      return _position;
   }

   public override void SetLength(long value)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (value < 0 || value > Array.MaxLength)
      {
         throw new ArgumentOutOfRangeException(nameof(value));
      }

      var newLen = (int)value;
      EnsureCapacity(newLen);
      _length = newLen;

      if (_position > _length)
      {
         _position = _length;
      }
   }

   protected override void Dispose(bool disposing)
   {
      if (!_disposed)
      {
         _disposed = true;
         var buf = _buffer;
         _buffer = [];

         if (_zeroOnDispose && _length > 0)
         {
            CryptographicOperations.ZeroMemory(buf.AsSpan(0, _length));
         }

         if (buf.Length > 0)
         {
            ArrayPool<byte>.Shared.Return(buf, clearArray: false);
         }
      }

      base.Dispose(disposing);
   }

   private void EnsureCapacity(int required)
   {
      if (required <= _buffer.Length)
      {
         return;
      }

      var newSize = Math.Max(required, Math.Min(_buffer.Length * 2, Array.MaxLength));
      var next = ArrayPool<byte>.Shared.Rent(newSize);
      _buffer.AsSpan(0, _length).CopyTo(next);

      if (_zeroOnDispose && _length > 0)
      {
         CryptographicOperations.ZeroMemory(_buffer.AsSpan(0, _length));
      }

      ArrayPool<byte>.Shared.Return(_buffer, clearArray: false);
      _buffer = next;
   }
}
