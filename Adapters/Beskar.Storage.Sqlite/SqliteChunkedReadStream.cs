using Microsoft.Data.Sqlite;

namespace Beskar.Storage.Sqlite;

/// <summary>
/// Streaming read-only stream fetching only the targeted byte-range chunks sequentially from SQLite.
/// </summary>
internal sealed class SqliteChunkedReadStream : Stream
{
   private readonly SqliteConnection _connection;
   private readonly SqliteTransaction? _transaction;
   private readonly SqliteCommand _command;
   private readonly SqliteDataReader _reader;
   private readonly long _length;
   private long _remaining;
   private int _skipInitialBytes;
   private byte[]? _currentChunk;
   private int _currentOffset;
   private bool _disposed;

   public SqliteChunkedReadStream(
      SqliteConnection connection,
      SqliteTransaction? transaction,
      SqliteCommand command,
      SqliteDataReader reader,
      long length,
      int skipInitialBytes)
   {
      _connection = connection;
      _transaction = transaction;
      _command = command;
      _reader = reader;
      _length = length;
      _remaining = length;
      _skipInitialBytes = skipInitialBytes;
   }

   public override bool CanRead => !_disposed;

   public override bool CanSeek => false;

   public override bool CanWrite => false;

   public override long Length => _length;

   public override long Position
   {
      get => _length - _remaining;
      set => throw new NotSupportedException();
   }

   public override int Read(byte[] buffer, int offset, int count)
   {
      ValidateBufferArguments(buffer, offset, count);
      return Read(buffer.AsSpan(offset, count));
   }

   public override int Read(Span<byte> buffer)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_remaining <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      while (_currentChunk is null || _currentOffset >= _currentChunk.Length)
      {
         if (!_reader.Read())
         {
            throw new EndOfStreamException("Unexpected end of SQLite blob chunk stream.");
         }

         _currentChunk = (byte[])_reader.GetValue(0);
         _currentOffset = _skipInitialBytes;
         _skipInitialBytes = 0;
      }

      var available = _currentChunk.Length - _currentOffset;
      var toCopy = (int)Math.Min(Math.Min(available, buffer.Length), _remaining);
      _currentChunk.AsSpan(_currentOffset, toCopy).CopyTo(buffer);
      _currentOffset += toCopy;
      _remaining -= toCopy;
      return toCopy;
   }

   public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      if (_remaining <= 0 || buffer.IsEmpty)
      {
         return 0;
      }

      while (_currentChunk is null || _currentOffset >= _currentChunk.Length)
      {
         if (!await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
         {
            throw new EndOfStreamException("Unexpected end of SQLite blob chunk stream.");
         }

         _currentChunk = (byte[])_reader.GetValue(0);
         _currentOffset = _skipInitialBytes;
         _skipInitialBytes = 0;
      }

      var available = _currentChunk.Length - _currentOffset;
      var toCopy = (int)Math.Min(Math.Min(available, buffer.Length), _remaining);
      _currentChunk.AsSpan(_currentOffset, toCopy).CopyTo(buffer.Span);
      _currentOffset += toCopy;
      _remaining -= toCopy;
      return toCopy;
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

   protected override void Dispose(bool disposing)
   {
      if (!_disposed)
      {
         _disposed = true;

         if (disposing)
         {
            try
            {
               _reader.Dispose();
            }
            finally
            {
               try
               {
                  _command.Dispose();
               }
               finally
               {
                  try
                  {
                     _transaction?.Dispose();
                  }
                  finally
                  {
                     _connection.Dispose();
                  }
               }
            }
         }
      }

      base.Dispose(disposing);
   }

   public override async ValueTask DisposeAsync()
   {
      if (!_disposed)
      {
         _disposed = true;

         try
         {
            await _reader.DisposeAsync().ConfigureAwait(false);
         }
         finally
         {
            try
            {
               await _command.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
               try
               {
                  if (_transaction is not null)
                  {
                     await _transaction.DisposeAsync().ConfigureAwait(false);
                  }
               }
               finally
               {
                  await _connection.DisposeAsync().ConfigureAwait(false);
               }
            }
         }
      }

      await base.DisposeAsync().ConfigureAwait(false);
   }
}
