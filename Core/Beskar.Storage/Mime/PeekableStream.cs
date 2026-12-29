using Beskar.Memory.Owners;

namespace Beskar.Storage.Mime;

/// <summary>
/// Non-allocating rewindable stream wrapper that buffers only the leading header window needed for
/// magic-byte MIME inspection while streaming the remainder directly from the inner stream.
/// </summary>
public sealed class PeekableStream : Stream
{
   private readonly Stream _inner;
   private readonly MemoryOwner<byte> _prefixOwner;
   private readonly int _prefixLength;
   private readonly bool _leaveOpen;
   private int _prefixPosition;
   private bool _disposed;

   private PeekableStream(Stream inner, MemoryOwner<byte> prefixOwner, int prefixLength, bool leaveOpen)
   {
      _inner = inner;
      _prefixOwner = prefixOwner;
      _prefixLength = prefixLength;
      _leaveOpen = leaveOpen;
   }

   /// <summary>Gets the leading bytes already peeked from the stream.</summary>
   public ReadOnlySpan<byte> PeekedSpan
   {
      get
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _prefixOwner.Span[.._prefixLength];
      }
   }

   /// <summary>Gets the leading bytes already peeked from the stream as memory.</summary>
   public ReadOnlyMemory<byte> PeekedMemory
   {
      get
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _prefixOwner.Memory[.._prefixLength];
      }
   }

   /// <summary>Reads up to <paramref name="maxPeekBytes"/> from <paramref name="source"/> and returns a replayable stream.</summary>
   public static async ValueTask<PeekableStream> CreateAsync(
      Stream source,
      int maxPeekBytes = MagicMimeInspector.RecommendedHeaderBytes,
      bool leaveOpen = true,
      CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(source);
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxPeekBytes);

      var owner = new MemoryOwner<byte>(maxPeekBytes, clearArray: false);
      var totalRead = 0;

      try
      {
         while (totalRead < maxPeekBytes)
         {
            var read = await source.ReadAsync(owner.Memory[totalRead..maxPeekBytes], ct).ConfigureAwait(false);

            if (read == 0)
            {
               break;
            }

            totalRead += read;
         }

         return new PeekableStream(source, owner, totalRead, leaveOpen);
      }
      catch
      {
         owner.Dispose();
         throw;
      }
   }

   /// <inheritdoc />
   public override bool CanRead => !_disposed;

   /// <inheritdoc />
   public override bool CanSeek => false;

   /// <inheritdoc />
   public override bool CanWrite => false;

   /// <inheritdoc />
   public override long Length => throw new NotSupportedException();

   /// <inheritdoc />
   public override long Position
   {
      get => throw new NotSupportedException();
      set => throw new NotSupportedException();
   }

   /// <inheritdoc />
   public override int Read(byte[] buffer, int offset, int count)
      => Read(buffer.AsSpan(offset, count));

   /// <inheritdoc />
   public override int Read(Span<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_prefixPosition < _prefixLength)
      {
         var available = _prefixLength - _prefixPosition;
         var toCopy = Math.Min(available, buffer.Length);
         _prefixOwner.Span.Slice(_prefixPosition, toCopy).CopyTo(buffer);
         _prefixPosition += toCopy;
         return toCopy;
      }

      return _inner.Read(buffer);
   }

   /// <inheritdoc />
   public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_prefixPosition < _prefixLength)
      {
         var available = _prefixLength - _prefixPosition;
         var toCopy = Math.Min(available, buffer.Length);
         _prefixOwner.Span.Slice(_prefixPosition, toCopy).CopyTo(buffer.Span);
         _prefixPosition += toCopy;
         return ValueTask.FromResult(toCopy);
      }

      return _inner.ReadAsync(buffer, cancellationToken);
   }

   /// <inheritdoc />
   public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
      => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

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
   public override async ValueTask DisposeAsync()
   {
      if (!_disposed)
      {
         _disposed = true;
         _prefixOwner.Dispose();

         if (!_leaveOpen)
         {
            await _inner.DisposeAsync().ConfigureAwait(false);
         }
      }

      GC.SuppressFinalize(this);
   }

   /// <inheritdoc />
   protected override void Dispose(bool disposing)
   {
      if (!_disposed)
      {
         _disposed = true;
         _prefixOwner.Dispose();

         if (disposing && !_leaveOpen)
         {
            _inner.Dispose();
         }
      }

      base.Dispose(disposing);
   }
}
