using System.Globalization;
using BenchmarkDotNet.Attributes;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.Data.Sqlite;

namespace Beskar.Storage.Benchmarks;

[MemoryDiagnoser]
public class StorageBackendBenchmarks
{
   private readonly byte[] _payload4K;
   private readonly byte[] _payload512K;
   private readonly byte[] _drainBuffer;
   private readonly BlobKey _smallKey;
   private readonly BlobKey _largeKey;

   private string _tempDir = string.Empty;
   private LocalDiskBlobStore? _localDisk;
   private SqliteBlobStore? _sqlite;

   public StorageBackendBenchmarks()
   {
      _payload4K = new byte[4096];
      _payload512K = new byte[512 * 1024];
      _drainBuffer = new byte[4096];
      Array.Fill(_payload4K, (byte)'A');
      Array.Fill(_payload512K, (byte)'B');

      _smallKey = BlobKey.Parse("bench/small-4k.txt", CultureInfo.InvariantCulture);
      _largeKey = BlobKey.Parse("bench/large-512k.txt", CultureInfo.InvariantCulture);
   }

   [GlobalSetup]
   public async Task SetupAsync()
   {
      _tempDir = Path.Combine(Path.GetTempPath(), $"beskar-storage-bench-{Guid.NewGuid():N}");
      Directory.CreateDirectory(_tempDir);

      _localDisk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
      {
         Name = "local",
         RootDirectory = Path.Combine(_tempDir, "local"),
         FlushToDisk = false
      });

      _sqlite = new SqliteBlobStore(new SqliteBlobStoreOptions
      {
         Name = "sqlite",
         ConnectionString = $"Data Source={Path.Combine(_tempDir, "bench.db")}",
         ChunkSizeBytes = 64 * 1024
      });

      var putOpts = new BlobPutOptions { ContentType = "text/plain" };
      var r1 = await _localDisk.PutAsync(_smallKey, _payload4K, putOpts).ConfigureAwait(false);
      var r2 = await _sqlite.PutAsync(_smallKey, _payload4K, putOpts).ConfigureAwait(false);
      var r3 = await _sqlite.PutAsync(_largeKey, _payload512K, putOpts).ConfigureAwait(false);

      if (r1.Failed || r2.Failed || r3.Failed)
      {
         throw new InvalidOperationException("Failed to seed benchmark stores.");
      }
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      _localDisk?.Dispose();
      _sqlite?.Dispose();
      SqliteConnection.ClearAllPools();

      if (!string.IsNullOrEmpty(_tempDir) && Directory.Exists(_tempDir))
      {
         Directory.Delete(_tempDir, recursive: true);
      }
   }

   [Benchmark]
   public async ValueTask<long> LocalDiskPut4K()
   {
      var store = _localDisk ?? throw new InvalidOperationException("Store not initialized.");
      var res = await store.PutAsync(_smallKey, _payload4K, new BlobPutOptions { ContentType = "text/plain" }).ConfigureAwait(false);
      return res.HasValue ? res.Success.ContentLength : 0;
   }

   [Benchmark]
   public async ValueTask<int> LocalDiskOpenRead4K()
   {
      var store = _localDisk ?? throw new InvalidOperationException("Store not initialized.");
      var res = await store.OpenReadAsync(_smallKey).ConfigureAwait(false);

      if (res.Failed)
      {
         return 0;
      }

      await using var handle = res.Success;
      return await handle.Content.ReadAsync(_drainBuffer).ConfigureAwait(false);
   }

   [Benchmark]
   public async ValueTask<long> SqlitePut4K()
   {
      var store = _sqlite ?? throw new InvalidOperationException("Store not initialized.");
      var res = await store.PutAsync(_smallKey, _payload4K, new BlobPutOptions { ContentType = "text/plain" }).ConfigureAwait(false);
      return res.HasValue ? res.Success.ContentLength : 0;
   }

   [Benchmark]
   public async ValueTask<int> SqliteOpenRead4K()
   {
      var store = _sqlite ?? throw new InvalidOperationException("Store not initialized.");
      var res = await store.OpenReadAsync(_smallKey).ConfigureAwait(false);

      if (res.Failed)
      {
         return 0;
      }

      await using var handle = res.Success;
      return await handle.Content.ReadAsync(_drainBuffer).ConfigureAwait(false);
   }

   [Benchmark]
   public async ValueTask<int> SqliteRangeReadMidChunk4K()
   {
      var store = _sqlite ?? throw new InvalidOperationException("Store not initialized.");
      var res = await store.OpenReadAsync(_largeKey, new BlobReadOptions { RangeStart = 200_000, RangeLength = 4096 }).ConfigureAwait(false);

      if (res.Failed)
      {
         return 0;
      }

      await using var handle = res.Success;
      var total = 0;

      while (true)
      {
         var read = await handle.Content.ReadAsync(_drainBuffer).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         total += read;
      }

      return total;
   }
}
