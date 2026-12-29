using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.PostgreSql;
using Beskar.Storage.Sqlite;
using Microsoft.Data.Sqlite;

namespace Beskar.Storage.Adapters.Tests;

public sealed class SqliteAndPostgreSqlTests
{
   [Test]
   public async Task SqliteBlobStoreStreamsMultiChunkBlobsRangesConditionalsMultipartAndCopy()
   {
      var dbPath = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}.db");

      try
      {
         using var store = new SqliteBlobStore(new SqliteBlobStoreOptions
         {
            Name = "sqlite",
            ConnectionString = $"Data Source={dbPath}",
            ChunkSizeBytes = 4096
         });

         await Assert.That((store.Capabilities & StorageCapability.ExpirationSweep) != 0).IsTrue();
         await Assert.That((store.Capabilities & StorageCapability.MultipartUpload) != 0).IsTrue();

         var payload = new byte[11_000];
         RandomNumberGenerator.Fill(payload);
         var key = BlobKey.Parse("binary/large-chunked.bin");

         var putMeta = AdapterResultAssert.RequireSuccess(await store.PutAsync(key, payload, new BlobPutOptions
         {
            WriteMode = BlobWriteMode.CreateOnly,
            VerifyMagicBytes = false,
            CustomMetadata = new Dictionary<string, string> { ["tier"] = "db" }
         }));

         await Assert.That(putMeta.ContentLength).IsEqualTo(payload.Length);

         var crossChunkRange = await store.OpenReadAsync(key, new BlobReadOptions { RangeStart = 3900, RangeLength = 500 });

         await using (var h = AdapterResultAssert.RequireSuccess(crossChunkRange))
         {
            using var ms = new MemoryStream();
            await h.Content.CopyToAsync(ms);
            await Assert.That(ms.ToArray().SequenceEqual(payload.AsSpan(3900, 500).ToArray())).IsTrue();
            await Assert.That(h.IsPartialContent).IsTrue();
            await Assert.That(h.RangeStart).IsEqualTo(3900);
            await Assert.That(h.RangeEnd).IsEqualTo(4399);
            await Assert.That(h.Length).IsEqualTo(500);
         }

         var copyKey = BlobKey.Parse("binary/copied.bin");
         var copyRes = await store.CopyAsync(key, copyKey, overwrite: false);
         await Assert.That(copyRes.IsSuccess).IsTrue();

         var listRes = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Prefix = "binary/", Delimiter = "/" }));
         await Assert.That(listRes.Items.Count).IsEqualTo(2);

         var mpKey = BlobKey.Parse("mp/assembled.txt");
         var init = AdapterResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(mpKey, new BlobPutOptions
         {
            ContentType = "text/plain",
            CacheControl = "public, max-age=120",
            ContentEncoding = ContentCompression.Gzip,
            CustomMetadata = new Dictionary<string, string> { ["origin"] = "multipart" }
         }));

         using var s1 = new MemoryStream("Hello "u8.ToArray());
         using var s2 = new MemoryStream("SQLite!"u8.ToArray());
         var p1 = AdapterResultAssert.RequireSuccess(await store.UploadPartAsync(init.UploadId, mpKey, 1, s1));
         var p2 = AdapterResultAssert.RequireSuccess(await store.UploadPartAsync(init.UploadId, mpKey, 2, s2));
         var done = AdapterResultAssert.RequireSuccess(await store.CompleteMultipartUploadAsync(init.UploadId, mpKey, [p1, p2]));

         await Assert.That(done.CacheControl).IsEqualTo("public, max-age=120");
         await Assert.That(done.ContentEncoding).IsEqualTo(ContentCompression.Gzip);
         await Assert.That(done.CustomMetadata["origin"]).IsEqualTo("multipart");

         await using (var mph = AdapterResultAssert.RequireSuccess(await store.OpenReadAsync(mpKey)))
         {
            using var sr = new StreamReader(mph.Content, Encoding.UTF8);
            await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("Hello SQLite!");
            await Assert.That(mph.Metadata.CacheControl).IsEqualTo("public, max-age=120");
            await Assert.That(mph.Metadata.ContentEncoding).IsEqualTo(ContentCompression.Gzip);
            await Assert.That(mph.Metadata.CustomMetadata["origin"]).IsEqualTo("multipart");
         }

         var health = await store.CheckHealthAsync();
         await Assert.That(health.IsHealthy).IsTrue();
         await Assert.That(health.BlobCountEstimate).IsEqualTo(3L);
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         string[] suffixes = ["", "-wal", "-shm"];

         foreach (var suffix in suffixes)
         {
            var path = dbPath + suffix;

            if (File.Exists(path))
            {
               File.Delete(path);
            }
         }
      }
   }

   [Test]
   public async Task SqliteBlobStoreUsesCaseSensitivePrefixRangesAndUpdatesCreatedAtOnExpiredOverwrite()
   {
      var dbPath = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-case-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}.db");
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 9, 1, 8, 0, 0, TimeSpan.Zero));

      try
      {
         using var store = new SqliteBlobStore(new SqliteBlobStoreOptions
         {
            Name = "sqlite-case",
            ConnectionString = $"Data Source={dbPath}",
            TimeProvider = clock
         });

         await store.PutAsync(BlobKey.Parse("Alpha/one.txt"), "upper-1"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" });
         await store.PutAsync(BlobKey.Parse("Alpha/two.txt"), "upper-2"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" });
         await store.PutAsync(BlobKey.Parse("alpha/one.txt"), "lower-1"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" });

         var upperOnly = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Prefix = "Alpha/" }));
         await Assert.That(upperOnly.Items.Count).IsEqualTo(2);
         await Assert.That(upperOnly.Items.All(static item => item.Key.Value.StartsWith("Alpha/", StringComparison.Ordinal))).IsTrue();

         var lowerOnly = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Prefix = "alpha/" }));
         await Assert.That(lowerOnly.Items.Count).IsEqualTo(1);
         await Assert.That(lowerOnly.Items[0].Key.Value).IsEqualTo("alpha/one.txt");

         var page1 = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Prefix = "Alpha/", MaxResults = 1 }));
         await Assert.That(page1.Items.Count).IsEqualTo(1);
         await Assert.That(page1.HasMore).IsTrue();

         var page2 = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions
         {
            Prefix = "Alpha/",
            MaxResults = 1,
            ContinuationToken = page1.ContinuationToken
         }));
         await Assert.That(page2.Items.Count).IsEqualTo(1);
         await Assert.That(page2.Items[0].Key).IsNotEqualTo(page1.Items[0].Key);

         var deletedUpper = AdapterResultAssert.RequireSuccess(await store.DeleteByPrefixAsync("Alpha/"));
         await Assert.That(deletedUpper).IsEqualTo(2);
         await Assert.That(AdapterResultAssert.RequireSuccess(await store.ExistsAsync(BlobKey.Parse("alpha/one.txt")))).IsTrue();

         var expKey = BlobKey.Parse("ttl/renew.txt");
         var firstPut = AdapterResultAssert.RequireSuccess(await store.PutAsync(expKey, "first"u8.ToArray(), new BlobPutOptions
         {
            ContentType = "text/plain",
            WriteMode = BlobWriteMode.CreateOnly,
            ExpiresAtUtc = clock.GetUtcNow().AddMinutes(1)
         }));

         clock.Advance(TimeSpan.FromMinutes(5));

         var secondPut = AdapterResultAssert.RequireSuccess(await store.PutAsync(expKey, "second"u8.ToArray(), new BlobPutOptions
         {
            ContentType = "text/plain",
            WriteMode = BlobWriteMode.CreateOnly
         }));

         await Assert.That(secondPut.CreatedAtUtc).IsGreaterThan(firstPut.CreatedAtUtc);
         await Assert.That(secondPut.CreatedAtUtc).IsEqualTo(clock.GetUtcNow());
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         string[] suffixes = ["", "-wal", "-shm"];

         foreach (var suffix in suffixes)
         {
            var path = dbPath + suffix;

            if (File.Exists(path))
            {
               File.Delete(path);
            }
         }
      }
   }

   [Test]
   public async Task SqliteStorePreservesDataOnSelfCopySupportsSuffixRangeAndLiteralWildcardPrefixes()
   {
      var dbPath = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-hard-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}.db");

      try
      {
         using var sqlite = new SqliteBlobStore(new SqliteBlobStoreOptions
         {
            Name = "db",
            ConnectionString = $"Data Source={dbPath}",
            ChunkSizeBytes = 4096,
            MaxBlobBytes = 128 * 1024
         });

         var payload = new byte[10_000];

         for (var i = 0; i < payload.Length; i++)
         {
            payload[i] = (byte)('A' + (i % 26));
         }

         var key = BlobKey.Parse("wild/100%_report.txt");
         var otherKey = BlobKey.Parse("wild/100XXreport.txt");
         await sqlite.PutAsync(key, payload);
         await sqlite.PutAsync(otherKey, "other"u8.ToArray());

         var selfCopyBlocked = await sqlite.CopyAsync(key, key, overwrite: false);
         await Assert.That(selfCopyBlocked.Failed).IsTrue();
         await Assert.That(selfCopyBlocked.Error.Code).IsEqualTo(StorageErrorCode.AlreadyExists);

         var selfCopy = await sqlite.CopyAsync(key, key, overwrite: true);
         await Assert.That(selfCopy.IsSuccess).IsTrue();

         await using (var h = AdapterResultAssert.RequireSuccess(await sqlite.OpenReadAsync(key)))
         {
            using var ms = new MemoryStream();
            await h.Content.CopyToAsync(ms);
            await Assert.That(ms.ToArray().SequenceEqual(payload)).IsTrue();
         }

         await using (var h = AdapterResultAssert.RequireSuccess(await sqlite.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 5000 })))
         {
            using var ms = new MemoryStream();
            await h.Content.CopyToAsync(ms);
            await Assert.That(ms.ToArray().SequenceEqual(payload.AsSpan(5000, 5000).ToArray())).IsTrue();
         }

         var wildList = AdapterResultAssert.RequireSuccess(await sqlite.ListAsync(new BlobListOptions { Prefix = "wild/100%_" }));
         await Assert.That(wildList.Items.Count).IsEqualTo(1);
         await Assert.That(wildList.Items[0].Key).IsEqualTo(key);
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         string[] suffixes = ["", "-wal", "-shm"];

         foreach (var suffix in suffixes)
         {
            var path = dbPath + suffix;

            if (File.Exists(path))
            {
               File.Delete(path);
            }
         }
      }
   }

   [Test]
   public async Task PostgreSqlSchemaRejectsSqlInjectionIdentifiersAndGeneratesOrdinalCollationAndMultipartDdl()
   {
      var ddl = PostgreSqlBlobSchema.BuildCreateSchemaSql("storage_app", "media_blobs");
      await Assert.That(ddl).Contains("\"storage_app\".\"media_blobs_entries\"");
      await Assert.That(ddl).Contains("\"storage_app\".\"media_blobs_chunks\"");
      await Assert.That(ddl).Contains("\"storage_app\".\"media_blobs_multipart_sessions\"");
      await Assert.That(ddl).Contains("\"storage_app\".\"media_blobs_multipart_parts\"");
      await Assert.That(ddl).Contains("COLLATE \"C\"");
      await Assert.That(ddl).Contains("ON DELETE CASCADE");
      await Assert.That(ddl).Contains("ix_media_blobs_mp_sessions_expires");

      await Assert.That(() => PostgreSqlBlobSchema.ValidateIdentifier("public; DROP TABLE users;--", "schemaName"))
         .Throws<ArgumentException>();
      await Assert.That(() => PostgreSqlBlobSchema.ValidateIdentifier("UpperCase", "schemaName"))
         .Throws<ArgumentException>();
      await Assert.That(() => PostgreSqlBlobSchema.ValidateIdentifier(new string('a', 49), "schemaName"))
         .Throws<ArgumentException>();
   }
}
