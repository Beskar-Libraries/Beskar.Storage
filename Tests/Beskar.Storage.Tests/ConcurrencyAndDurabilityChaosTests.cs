using System.Globalization;
using System.Text;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Routing;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;

namespace Beskar.Storage.Tests;

public sealed class ConcurrencyAndDurabilityChaosTests
{
   [Test]
   public async Task LocalDiskHandlesConcurrentReadsWritesSelfCopiesAndLiveSweepWithoutDataLoss()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-chaos-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));

      try
      {
         var clock = new FakeClock();
         using var store = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
         {
            Name = "chaos-disk",
            RootDirectory = tempRoot,
            FlushToDisk = false,
            TimeProvider = clock
         });

         var stableKey = BlobKey.Parse("stable/anchor.txt");
         await store.PutAsync(stableKey, "anchor-payload"u8.ToArray());

         var tasks = new List<Task>();

         for (var worker = 0; worker < 16; worker++)
         {
            var workerId = worker;
            tasks.Add(Task.Run(async () =>
            {
               for (var iter = 0; iter < 15; iter++)
               {
                  var key = BlobKey.Parse($"chaos/w{workerId % 4}/item-{iter % 5}.txt");
                  var text = $"worker-{workerId}-iter-{iter}";
                  var put = await store.PutAsync(key, Encoding.UTF8.GetBytes(text));
                  await Assert.That(put.IsSuccess).IsTrue();

                  var read = await store.OpenReadAsync(key);

                  if (read.HasValue)
                  {
                     await using var handle = read.Success;
                     using var sr = new StreamReader(handle.Content, Encoding.UTF8);
                     var readText = await sr.ReadToEndAsync();
                     await Assert.That(readText).StartsWith("worker-");
                  }

                  if (iter % 5 == 0)
                  {
                     await store.CopyAsync(stableKey, stableKey, overwrite: true);
                  }

                  if (iter % 7 == 0)
                  {
                     await store.SweepExpiredAsync();
                  }
               }
            }));
         }

         await Task.WhenAll(tasks);

         var anchorRead = await store.OpenReadAsync(stableKey);
         await using (var h = ResultAssert.RequireSuccess(anchorRead))
         {
            using var sr = new StreamReader(h.Content, Encoding.UTF8);
            await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("anchor-payload");
         }
      }
      finally
      {
         if (Directory.Exists(tempRoot))
         {
            Directory.Delete(tempRoot, recursive: true);
         }
      }
   }

   [Test]
   public async Task LocalDiskAndInMemoryEnforceMultipartExpiryPartBoundsAndDuplicatePartRejection()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-mp-hard-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));

      try
      {
         var clock = new FakeClock();
         using var disk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
         {
            Name = "disk",
            RootDirectory = tempRoot,
            MaxBlobBytes = 32,
            TimeProvider = clock
         });

         var mem = new InMemoryBlobStore(new InMemoryBlobStoreOptions
         {
            Name = "mem",
            MaxBlobBytes = 32,
            TimeProvider = clock
         });

         IMultipartBlobStore[] stores = [disk, mem];

         foreach (var mp in stores)
         {
            var key = BlobKey.Parse("mp/doc.txt");
            var init = ResultAssert.RequireSuccess(await mp.InitiateMultipartUploadAsync(key));
            var uploadId = init.UploadId;

            using var hugePart = new MemoryStream(new byte[64]);
            var tooLarge = await mp.UploadPartAsync(uploadId, key, 1, hugePart);
            await Assert.That(tooLarge.Failed).IsTrue();
            await Assert.That(tooLarge.Error.Code).IsEqualTo(StorageErrorCode.PayloadTooLarge);

            using var p1Stream = new MemoryStream("hello"u8.ToArray());
            var p1 = ResultAssert.RequireSuccess(await mp.UploadPartAsync(uploadId, key, 1, p1Stream));

            var dupComplete = await mp.CompleteMultipartUploadAsync(uploadId, key, [p1, p1]);
            await Assert.That(dupComplete.Failed).IsTrue();
            await Assert.That(dupComplete.Error.Code).IsEqualTo(StorageErrorCode.InvalidArgument);

            clock.Advance(TimeSpan.FromHours(25));

            var expiredComplete = await mp.CompleteMultipartUploadAsync(uploadId, key, [p1]);
            await Assert.That(expiredComplete.Failed).IsTrue();
            await Assert.That(expiredComplete.Error.Code).IsEqualTo(StorageErrorCode.NotFound);
         }
      }
      finally
      {
         if (Directory.Exists(tempRoot))
         {
            Directory.Delete(tempRoot, recursive: true);
         }
      }
   }

   [Test]
   public async Task MirroredBlobStoreEnforcesStreamMaxBytesAndFailsOverOnRead()
   {
      var primary = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "p" });
      var replica = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "r" });
      var mirrored = new MirroredBlobStore(primary, [replica], new MirroredBlobStoreOptions
      {
         Name = "mirror",
         RequireAllReplicasOnWrite = true,
         FailoverOnRead = true
      });

      var key = BlobKey.Parse("doc/small.txt");
      using var bigStream = new MemoryStream(new byte[512]);
      var rejected = await mirrored.PutAsync(key, bigStream, new BlobPutOptions { MaxBytes = 128 });
      await Assert.That(rejected.Failed).IsTrue();
      await Assert.That(rejected.Error.Code).IsEqualTo(StorageErrorCode.PayloadTooLarge);

      await mirrored.PutAsync(key, "replicated-body"u8.ToArray());
      await primary.DeleteAsync(key);

      var failoverRead = await mirrored.OpenReadAsync(key);
      await using var handle = ResultAssert.RequireSuccess(failoverRead);
      await Assert.That(handle.Metadata.StoreName).IsEqualTo("mirror");
      using var sr = new StreamReader(handle.Content, Encoding.UTF8);
      await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("replicated-body");
   }
}
