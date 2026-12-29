using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Tests;

public sealed class LocalDiskAndInMemoryStoreTests
{
   [Test]
   public async Task LocalDiskStoreSupportsAtomicCrudRangesConditionalsMultipartAndExpiry()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), $"beskar-storage-test-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      var clock = new FakeClock();
      using var presignKey = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));
      using var signer = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://media.beskar.dev/api/storage/signed"),
         ActiveKeyId = "v1",
         Keys = [presignKey],
         TimeProvider = clock
      });

      try
      {
         using var store = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
         {
            Name = "local",
            RootDirectory = tempRoot,
            PresignSigner = signer,
            TimeProvider = clock
         });

         await Assert.That((store.Capabilities & StorageCapability.ExpirationSweep) != 0).IsTrue();

         var key = BlobKey.Parse("docs/guide.txt");
         var payload = Encoding.UTF8.GetBytes("Hello Beskar Storage Local Disk Engine!");
         var putRes = await store.PutAsync(key, payload, new BlobPutOptions
         {
            WriteMode = BlobWriteMode.CreateOnly,
            CacheControl = "public, max-age=3600",
            CustomMetadata = new Dictionary<string, string> { ["author"] = "marvin" }
         });

         var putMeta = ResultAssert.RequireSuccess(putRes);
         await Assert.That(putMeta.ContentLength).IsEqualTo(payload.Length);
         await Assert.That(putMeta.CustomMetadata["author"]).IsEqualTo("marvin");

         var duplicateCreate = await store.PutAsync(key, payload, new BlobPutOptions { WriteMode = BlobWriteMode.CreateOnly });
         await Assert.That(duplicateCreate.Failed).IsTrue();
         await Assert.That(duplicateCreate.Error.Code).IsEqualTo(StorageErrorCode.AlreadyExists);

         var wrongIfMatch = await store.PutAsync(key, payload, new BlobPutOptions
         {
            WriteMode = BlobWriteMode.IfMatch,
            IfMatchETag = "\"wrong-etag\""
         });

         await Assert.That(wrongIfMatch.Failed).IsTrue();
         await Assert.That(wrongIfMatch.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

         var notModRes = await store.OpenReadAsync(key, new BlobReadOptions { IfNoneMatchETag = putMeta.ETag });
         await using (var notModHandle = ResultAssert.RequireSuccess(notModRes))
         {
            await Assert.That(notModHandle.NotModified).IsTrue();
            await Assert.That(notModHandle.Length).IsEqualTo(0);
         }

         var rangeRes = await store.OpenReadAsync(key, new BlobReadOptions { RangeStart = 6, RangeLength = 6 });
         await using (var handle = ResultAssert.RequireSuccess(rangeRes))
         {
            using var sr = new StreamReader(handle.Content, Encoding.UTF8);
            var text = await sr.ReadToEndAsync();
            await Assert.That(text).IsEqualTo("Beskar");
            await Assert.That(handle.IsPartialContent).IsTrue();
            await Assert.That(handle.RangeStart).IsEqualTo(6);
            await Assert.That(handle.RangeEnd).IsEqualTo(11);
            await Assert.That(handle.Length).IsEqualTo(6);
         }

         var copyKey = BlobKey.Parse("docs/guide-copy.txt");
         var copyRes = await store.CopyAsync(key, copyKey, overwrite: false);
         await Assert.That(copyRes.IsSuccess).IsTrue();

         var listPage = await store.ListAsync(new BlobListOptions { Prefix = "docs/", Delimiter = "/" });
         var listed = ResultAssert.RequireSuccess(listPage);
         await Assert.That(listed.Items.Count).IsEqualTo(2);

         var mpKey = BlobKey.Parse("uploads/multipart.txt");
         var session = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(mpKey));

         using var part1Stream = new MemoryStream(Encoding.UTF8.GetBytes("PartOne-"));
         using var part2Stream = new MemoryStream(Encoding.UTF8.GetBytes("PartTwo!"));
         var p1 = ResultAssert.RequireSuccess(await store.UploadPartAsync(session.UploadId, mpKey, 1, part1Stream));
         var p2 = ResultAssert.RequireSuccess(await store.UploadPartAsync(session.UploadId, mpKey, 2, part2Stream));
         var completed = await store.CompleteMultipartUploadAsync(session.UploadId, mpKey, [p2, p1]);

         await Assert.That(completed.IsSuccess).IsTrue();

         var mpRead = await store.OpenReadAsync(mpKey);
         await using (var mpHandle = ResultAssert.RequireSuccess(mpRead))
         {
            using var sr = new StreamReader(mpHandle.Content, Encoding.UTF8);
            await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("PartOne-PartTwo!");
         }

         var expKey = BlobKey.Parse("temp/ephemeral.txt");
         await store.PutAsync(expKey, "temp-data"u8.ToArray(), new BlobPutOptions
         {
            ExpiresAtUtc = clock.GetUtcNow().AddMinutes(5)
         });

         await Assert.That(ResultAssert.RequireSuccess(await store.ExistsAsync(expKey))).IsTrue();
         clock.Advance(TimeSpan.FromMinutes(6));
         await Assert.That(ResultAssert.RequireSuccess(await store.ExistsAsync(expKey))).IsFalse();

         var swept = await store.SweepExpiredAsync();
         await Assert.That(swept).IsEqualTo(1);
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
   public async Task LocalDiskSupportsConcurrentReadsDuringAtomicOverwrite()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), $"beskar-storage-conc-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");

      try
      {
         using var store = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
         {
            Name = "local",
            RootDirectory = tempRoot,
            FlushToDisk = false
         });

         var key = BlobKey.Parse("concurrent/data.txt");
         var v1 = Encoding.UTF8.GetBytes(new string('A', 4096));
         var v2 = Encoding.UTF8.GetBytes(new string('B', 4096));

         await store.PutAsync(key, v1);

         var openRes = await store.OpenReadAsync(key);
         await using (var readerHandle = ResultAssert.RequireSuccess(openRes))
         {
            var overwriteRes = await store.PutAsync(key, v2);
            await Assert.That(overwriteRes.IsSuccess).IsTrue();

            using var ms = new MemoryStream();
            await readerHandle.Content.CopyToAsync(ms);
            await Assert.That(ms.ToArray().SequenceEqual(v1)).IsTrue();
         }

         var latestRes = await store.OpenReadAsync(key);
         await using (var latest = ResultAssert.RequireSuccess(latestRes))
         {
            using var ms = new MemoryStream();
            await latest.Content.CopyToAsync(ms);
            await Assert.That(ms.ToArray().SequenceEqual(v2)).IsTrue();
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
   public async Task InMemoryStoreEnforcesQuotasAndDelimiterPagination()
   {
      var clock = new FakeClock();
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions
      {
         Name = "mem",
         MaxTotalBytes = 100,
         MaxBlobCount = 3,
         TimeProvider = clock
      });

      await Assert.That((store.Capabilities & StorageCapability.ExpirationSweep) != 0).IsTrue();

      var r1 = await store.PutAsync(BlobKey.Parse("a/1.txt"), new byte[40]);
      var r2 = await store.PutAsync(BlobKey.Parse("a/2.txt"), new byte[40]);
      var r3 = await store.PutAsync(BlobKey.Parse("b/1.txt"), new byte[30]);

      await Assert.That(r1.IsSuccess).IsTrue();
      await Assert.That(r2.IsSuccess).IsTrue();
      await Assert.That(r3.Failed).IsTrue();
      await Assert.That(r3.Error.Code).IsEqualTo(StorageErrorCode.QuotaExceeded);

      var page = ResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Delimiter = "/" }));
      await Assert.That(page.CommonPrefixes.Count).IsEqualTo(1);
      await Assert.That(page.CommonPrefixes[0]).IsEqualTo("a/");
   }

   [Test]
   public async Task BuilderRegistersPassthroughDefaultAndSupportsCustomImageProcessorAndDefaultStoreOverride()
   {
      var defaultServices = new ServiceCollection();
      defaultServices.AddBeskarStorage(s =>
      {
         s.AddStore(new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "first" }));
         s.AddStore(new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "second" }), isDefault: true);
      });

      using var spDefault = defaultServices.BuildServiceProvider();
      await Assert.That(spDefault.GetRequiredService<IImageProcessor>()).IsTypeOf<PassthroughImageProcessor>();
      await Assert.That(spDefault.GetRequiredService<IBlobStoreRouter>().DefaultStoreName).IsEqualTo("second");

      var customServices = new ServiceCollection();
      customServices.AddBeskarStorage(s =>
      {
         s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "main" }, isDefault: true);
         s.UseImageProcessor<StubImageProcessor>();
      });

      using var spCustom = customServices.BuildServiceProvider();
      await Assert.That(spCustom.GetRequiredService<IImageProcessor>()).IsTypeOf<StubImageProcessor>();
   }
}
