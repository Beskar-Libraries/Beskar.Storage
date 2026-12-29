using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.PostgreSql;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.Data.Sqlite;

namespace Beskar.Storage.Adapters.Tests;

public sealed class DockerIntegrationTests
{
   private const string S3Endpoint = "http://127.0.0.1:19000";
   private const string S3AccessKey = "beskaradmin";
   private const string S3SecretKey = "beskarsecret123";
   private const string S3Region = "us-east-1";
   private const string PgConn = "Host=127.0.0.1;Port=15432;Database=beskar_storage_it;Username=beskar;Password=beskarpass";

   [Test]
   public async Task RealS3ServerFullProtocolRoundTripMultipartPresignSpecialKeysAndConditionals()
   {
      if (!IsDockerIntegrationEnabled())
      {
         return;
      }

      var bucket = $"beskar-it-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}"[..24];
      await CreateS3BucketAsync(bucket);

      using var s3 = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "real-s3",
         Endpoint = new Uri(S3Endpoint),
         Bucket = bucket,
         Region = S3Region,
         AccessKeyId = S3AccessKey,
         SecretAccessKey = S3SecretKey,
         ForcePathStyle = true,
         MultipartThresholdBytes = 5 * 1024 * 1024,
         MultipartPartSizeBytes = 5 * 1024 * 1024
      });

      var health = await s3.CheckHealthAsync();
      await Assert.That(health.IsHealthy).IsTrue();

      var key = BlobKey.Parse("docs/hello.txt");
      var meta = AdapterResultAssert.RequireSuccess(await s3.PutAsync(key, "0123456789ABCDEF"u8.ToArray(), new BlobPutOptions
      {
         ContentType = "text/plain",
         CacheControl = "public, max-age=300",
         ContentDisposition = "inline; filename=\"hello.txt\"",
         CustomMetadata = new Dictionary<string, string> { ["author"] = "beskar-it" },
         WriteMode = BlobWriteMode.CreateOnly
      }));

      await Assert.That(meta.ContentLength).IsEqualTo(16);

      var createOnlyDup = await s3.PutAsync(key, "duplicate"u8.ToArray(), new BlobPutOptions
      {
         ContentType = "text/plain",
         WriteMode = BlobWriteMode.CreateOnly
      });
      await Assert.That(createOnlyDup.Failed).IsTrue();

      var fetchedMeta = AdapterResultAssert.RequireSuccess(await s3.GetMetadataAsync(key));
      await Assert.That(fetchedMeta.ContentType).Contains("text/plain");
      await Assert.That(fetchedMeta.CustomMetadata["author"]).IsEqualTo("beskar-it");

      await using (var rh = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(key, new BlobReadOptions { RangeStart = 4, RangeLength = 6 })))
      {
         await Assert.That(rh.IsPartialContent).IsTrue();
         using var sr = new StreamReader(rh.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("456789");
      }

      await using (var sh = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 6 })))
      {
         using var sr = new StreamReader(sh.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("ABCDEF");
      }

      await using (var notMod = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(key, new BlobReadOptions { IfNoneMatchETag = fetchedMeta.ETag })))
      {
         await Assert.That(notMod.NotModified).IsTrue();
      }

      var badIfMatch = await s3.OpenReadAsync(key, new BlobReadOptions { IfMatchETag = "\"00000000000000000000000000000000\"" });
      await Assert.That(badIfMatch.Failed).IsTrue();
      await Assert.That(badIfMatch.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

      var trickyKey = BlobKey.Parse("café/report (2026) & R's 100%20final.txt");
      AdapterResultAssert.RequireSuccess(await s3.PutAsync(trickyKey, "tricky-key-payload"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));

      await using (var th = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(trickyKey)))
      {
         using var sr = new StreamReader(th.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("tricky-key-payload");
      }

      var copyKey = BlobKey.Parse("docs/hello-copy.txt");
      AdapterResultAssert.RequireSuccess(await s3.CopyAsync(key, copyKey, overwrite: true));
      await Assert.That(AdapterResultAssert.RequireSuccess(await s3.ExistsAsync(copyKey))).IsTrue();

      var presignedGet = AdapterResultAssert.RequireSuccess(await s3.CreatePresignedUrlAsync(new PresignedUrlRequest
      {
         Key = trickyKey,
         Method = PresignMethod.Get,
         ExpiresIn = TimeSpan.FromMinutes(5)
      }));

      using var rawHttp = new HttpClient();
      var presignGetResp = await rawHttp.GetAsync(presignedGet.Uri);
      await Assert.That(presignGetResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(await presignGetResp.Content.ReadAsStringAsync()).IsEqualTo("tricky-key-payload");

      var presignPutKey = BlobKey.Parse("presigned/direct-upload.txt");
      var presignedPut = AdapterResultAssert.RequireSuccess(await s3.CreatePresignedUrlAsync(new PresignedUrlRequest
      {
         Key = presignPutKey,
         Method = PresignMethod.Put,
         ExpiresIn = TimeSpan.FromMinutes(5),
         ContentType = "text/plain"
      }));

      using var putReq = new HttpRequestMessage(HttpMethod.Put, presignedPut.Uri)
      {
         Content = new ByteArrayContent("uploaded-via-real-s3-presign"u8.ToArray())
      };
      putReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      var presignPutResp = await rawHttp.SendAsync(putReq);
      await Assert.That(presignPutResp.StatusCode).IsEqualTo(HttpStatusCode.OK);

      await using (var pRead = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(presignPutKey)))
      {
         using var sr = new StreamReader(pRead.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("uploaded-via-real-s3-presign");
      }

      var part1Size = (5 * 1024 * 1024) + 123;
      var part2Size = 128 * 1024;
      var bigPayload = new byte[part1Size + part2Size];
      RandomNumberGenerator.Fill(bigPayload);
      var expectedBigSha = Convert.ToHexStringLower(SHA256.HashData(bigPayload));

      var mpKey = BlobKey.Parse("multipart/large.bin");
      var mpSession = AdapterResultAssert.RequireSuccess(await s3.InitiateMultipartUploadAsync(mpKey, new BlobPutOptions { ContentType = "application/octet-stream", VerifyMagicBytes = false }));
      using var s1 = new MemoryStream(bigPayload, 0, part1Size, writable: false);
      using var s2 = new MemoryStream(bigPayload, part1Size, part2Size, writable: false);
      var p1 = AdapterResultAssert.RequireSuccess(await s3.UploadPartAsync(mpSession.UploadId, mpKey, 1, s1));
      var p2 = AdapterResultAssert.RequireSuccess(await s3.UploadPartAsync(mpSession.UploadId, mpKey, 2, s2));
      var mpDone = AdapterResultAssert.RequireSuccess(await s3.CompleteMultipartUploadAsync(mpSession.UploadId, mpKey, [p1, p2]));
      await Assert.That(mpDone.ContentLength).IsEqualTo(bigPayload.Length);

      await using (var bigRead = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(mpKey)))
      {
         var actualSha = Convert.ToHexStringLower(await SHA256.HashDataAsync(bigRead.Content));
         await Assert.That(actualSha).IsEqualTo(expectedBigSha);
      }

      var autoMpKey = BlobKey.Parse("multipart/auto-stream.bin");
      using var autoStream = new MemoryStream(bigPayload, writable: false);
      var autoPut = AdapterResultAssert.RequireSuccess(await s3.PutAsync(autoMpKey, autoStream, new BlobPutOptions { ContentType = "application/octet-stream", VerifyMagicBytes = false }));
      await Assert.That(autoPut.ContentLength).IsEqualTo(bigPayload.Length);

      await using (var autoRead = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(autoMpKey)))
      {
         var actualSha = Convert.ToHexStringLower(await SHA256.HashDataAsync(autoRead.Content));
         await Assert.That(actualSha).IsEqualTo(expectedBigSha);
      }

      var abortKey = BlobKey.Parse("multipart/aborted.bin");
      var abortSession = AdapterResultAssert.RequireSuccess(await s3.InitiateMultipartUploadAsync(abortKey, new BlobPutOptions { ContentType = "application/octet-stream", VerifyMagicBytes = false }));
      var abortRes = await s3.AbortMultipartUploadAsync(abortSession.UploadId, abortKey);
      await Assert.That(abortRes.IsSuccess).IsTrue();

      var page1 = AdapterResultAssert.RequireSuccess(await s3.ListAsync(new BlobListOptions { MaxResults = 2 }));
      await Assert.That(page1.Items.Count).IsEqualTo(2);
      await Assert.That(page1.HasMore).IsTrue();

      var page2 = AdapterResultAssert.RequireSuccess(await s3.ListAsync(new BlobListOptions { MaxResults = 10, ContinuationToken = page1.ContinuationToken }));
      await Assert.That(page2.Items.Count).IsGreaterThanOrEqualTo(3);

      var delimList = AdapterResultAssert.RequireSuccess(await s3.ListAsync(new BlobListOptions { Delimiter = "/" }));
      await Assert.That(delimList.CommonPrefixes.Count).IsGreaterThanOrEqualTo(3);

      var deletedPrefix = AdapterResultAssert.RequireSuccess(await s3.DeleteByPrefixAsync("multipart/"));
      await Assert.That(deletedPrefix).IsEqualTo(2);
      await Assert.That(AdapterResultAssert.RequireSuccess(await s3.ExistsAsync(mpKey))).IsFalse();
   }

   [Test]
   public async Task RealPostgreSqlFullRoundTripChunkedRangesMultipartCasWildcardsSweepAndCrossStoreTransferWithRealS3()
   {
      if (!IsDockerIntegrationEnabled())
      {
         return;
      }

      var tablePrefix = $"it_{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}"[..16];
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero));
      await using var pg = new PostgreSqlBlobStore(new PostgreSqlBlobStoreOptions
      {
         Name = "pg",
         ConnectionString = PgConn,
         TablePrefix = tablePrefix,
         ChunkSizeBytes = 16384,
         TimeProvider = clock
      });

      var health = await pg.CheckHealthAsync();
      await Assert.That(health.IsHealthy).IsTrue();

      var payload = new byte[50_000];
      RandomNumberGenerator.Fill(payload);
      var key = BlobKey.Parse("chunks/multi.bin");

      var putMeta = AdapterResultAssert.RequireSuccess(await pg.PutAsync(key, payload, new BlobPutOptions
      {
         ContentType = "application/octet-stream",
         VerifyMagicBytes = false,
         WriteMode = BlobWriteMode.CreateOnly,
         CustomMetadata = new Dictionary<string, string> { ["tier"] = "pg-it" }
      }));

      await Assert.That(putMeta.ContentLength).IsEqualTo(payload.Length);

      var createOnlyFail = await pg.PutAsync(key, payload, new BlobPutOptions { VerifyMagicBytes = false, WriteMode = BlobWriteMode.CreateOnly });
      await Assert.That(createOnlyFail.Failed).IsTrue();
      await Assert.That(createOnlyFail.Error.Code).IsEqualTo(StorageErrorCode.AlreadyExists);

      var weakCasFail = await pg.PutAsync(key, payload, new BlobPutOptions
      {
         VerifyMagicBytes = false,
         WriteMode = BlobWriteMode.IfMatch,
         IfMatchETag = $"W/{putMeta.ETag}"
      });
      await Assert.That(weakCasFail.Failed).IsTrue();
      await Assert.That(weakCasFail.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

      await using (var crossChunk = AdapterResultAssert.RequireSuccess(await pg.OpenReadAsync(key, new BlobReadOptions { RangeStart = 15_000, RangeLength = 22_000 })))
      {
         await Assert.That(crossChunk.IsPartialContent).IsTrue();
         using var ms = new MemoryStream();
         await crossChunk.Content.CopyToAsync(ms);
         await Assert.That(ms.ToArray().SequenceEqual(payload.AsSpan(15_000, 22_000).ToArray())).IsTrue();
      }

      await using (var suffix = AdapterResultAssert.RequireSuccess(await pg.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 5_000 })))
      {
         using var ms = new MemoryStream();
         await suffix.Content.CopyToAsync(ms);
         await Assert.That(ms.ToArray().SequenceEqual(payload.AsSpan(45_000, 5_000).ToArray())).IsTrue();
      }

      await using (var ims = AdapterResultAssert.RequireSuccess(await pg.OpenReadAsync(key, new BlobReadOptions { IfModifiedSince = clock.GetUtcNow() })))
      {
         await Assert.That(ims.NotModified).IsTrue();
      }

      var iusFail = await pg.OpenReadAsync(key, new BlobReadOptions { IfUnmodifiedSince = clock.GetUtcNow().AddSeconds(-5) });
      await Assert.That(iusFail.Failed).IsTrue();
      await Assert.That(iusFail.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

      var selfCopy = AdapterResultAssert.RequireSuccess(await pg.CopyAsync(key, key, overwrite: true));
      await Assert.That(selfCopy.ContentLength).IsEqualTo(payload.Length);

      var mpKey = BlobKey.Parse("pg-mp/joined.txt");
      var mpInit = AdapterResultAssert.RequireSuccess(await pg.InitiateMultipartUploadAsync(mpKey, new BlobPutOptions { ContentType = "text/plain" }));
      using var mpPart1 = new MemoryStream("Hello "u8.ToArray());
      using var mpPart2 = new MemoryStream("PostgreSQL!"u8.ToArray());
      var p1 = AdapterResultAssert.RequireSuccess(await pg.UploadPartAsync(mpInit.UploadId, mpKey, 1, mpPart1));
      var p2 = AdapterResultAssert.RequireSuccess(await pg.UploadPartAsync(mpInit.UploadId, mpKey, 2, mpPart2));
      AdapterResultAssert.RequireSuccess(await pg.CompleteMultipartUploadAsync(mpInit.UploadId, mpKey, [p1, p2]));

      await using (var mpRead = AdapterResultAssert.RequireSuccess(await pg.OpenReadAsync(mpKey)))
      {
         using var sr = new StreamReader(mpRead.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("Hello PostgreSQL!");
      }

      var wild1 = BlobKey.Parse("wild/100%_report.txt");
      var wild2 = BlobKey.Parse("wild/100XXreport.txt");
      AdapterResultAssert.RequireSuccess(await pg.PutAsync(wild1, "wild-match"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));
      AdapterResultAssert.RequireSuccess(await pg.PutAsync(wild2, "wild-other"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));

      var wildList = AdapterResultAssert.RequireSuccess(await pg.ListAsync(new BlobListOptions { Prefix = "wild/100%_" }));
      await Assert.That(wildList.Items.Count).IsEqualTo(1);
      await Assert.That(wildList.Items[0].Key).IsEqualTo(wild1);

      var expKey = BlobKey.Parse("ttl/expiring.txt");
      AdapterResultAssert.RequireSuccess(await pg.PutAsync(expKey, "bye"u8.ToArray(), new BlobPutOptions
      {
         ContentType = "text/plain",
         ExpiresAtUtc = clock.GetUtcNow().AddMinutes(2)
      }));

      clock.Advance(TimeSpan.FromMinutes(5));
      var swept = await pg.SweepExpiredAsync();
      await Assert.That(swept).IsEqualTo(1);

      var bucket = $"beskar-x-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}"[..24];
      await CreateS3BucketAsync(bucket);
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-it-xstore-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         using var local = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "local", RootDirectory = Path.Combine(tempDir, "local") });
         using var sqlite = new SqliteBlobStore(new SqliteBlobStoreOptions { Name = "sqlite", ConnectionString = $"Data Source={Path.Combine(tempDir, "b.db")}" });
         using var s3Raw = new S3BlobStore(new S3BlobStoreOptions
         {
            Name = "s3",
            Endpoint = new Uri(S3Endpoint),
            Bucket = bucket,
            Region = S3Region,
            AccessKeyId = S3AccessKey,
            SecretAccessKey = S3SecretKey,
            ForcePathStyle = true
         });

         var router = new BlobStoreRouter([local, sqlite, pg, s3Raw], new BlobStoreRouterOptions { DefaultStoreName = "local" });
         var pngBytes = TestPngFactory.CreateMinimalPng(128, 96);
         var picKey = BlobKey.Parse("pipeline/photo.png");

         AdapterResultAssert.RequireSuccess(await router.PutAsync(picKey, pngBytes, new BlobPutOptions { ContentType = "image/png" }, "local"));
         AdapterResultAssert.RequireSuccess(await router.CopyAcrossStoresAsync(new BlobCopyOptions { SourceStore = "local", SourceKey = picKey, DestinationStore = "pg", DestinationKey = picKey }));
         AdapterResultAssert.RequireSuccess(await router.CopyAcrossStoresAsync(new BlobCopyOptions { SourceStore = "pg", SourceKey = picKey, DestinationStore = "sqlite", DestinationKey = picKey }));
         AdapterResultAssert.RequireSuccess(await router.CopyAcrossStoresAsync(new BlobCopyOptions { SourceStore = "sqlite", SourceKey = picKey, DestinationStore = "s3", DestinationKey = picKey }));

         await using var finalHandle = AdapterResultAssert.RequireSuccess(await router.OpenReadAsync(picKey, storeName: "s3"));
         using var finalMs = new MemoryStream();
         await finalHandle.Content.CopyToAsync(finalMs);
         await Assert.That(finalMs.ToArray().SequenceEqual(pngBytes)).IsTrue();
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task RealS3KeyPrefixEmptyBlobsContentEncodingAndPostgresEmptyBlobRoundTrip()
   {
      if (!IsDockerIntegrationEnabled())
      {
         return;
      }

      var bucket = $"beskar-kp-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}"[..24];
      await CreateS3BucketAsync(bucket);

      using var tenantA = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3-tenant-a",
         Endpoint = new Uri(S3Endpoint),
         Bucket = bucket,
         Region = S3Region,
         AccessKeyId = S3AccessKey,
         SecretAccessKey = S3SecretKey,
         KeyPrefix = "tenant-a",
         ForcePathStyle = true
      });

      using var tenantB = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3-tenant-b",
         Endpoint = new Uri(S3Endpoint),
         Bucket = bucket,
         Region = S3Region,
         AccessKeyId = S3AccessKey,
         SecretAccessKey = S3SecretKey,
         KeyPrefix = "tenant-b",
         ForcePathStyle = true
      });

      var emptyKey = BlobKey.Parse("empty/zero.bin");
      var emptyMeta = AdapterResultAssert.RequireSuccess(await tenantA.PutAsync(emptyKey, ReadOnlyMemory<byte>.Empty, new BlobPutOptions
      {
         ContentType = "application/octet-stream",
         VerifyMagicBytes = false
      }));
      await Assert.That(emptyMeta.ContentLength).IsEqualTo(0);

      await using (var emptyRead = AdapterResultAssert.RequireSuccess(await tenantA.OpenReadAsync(emptyKey)))
      {
         using var ms = new MemoryStream();
         await emptyRead.Content.CopyToAsync(ms);
         await Assert.That(ms.Length).IsEqualTo(0);
      }

      var gzKey = BlobKey.Parse("assets/app.js");
      var gzMeta = AdapterResultAssert.RequireSuccess(await tenantA.PutAsync(gzKey, "console.log(1);"u8.ToArray(), new BlobPutOptions
      {
         ContentType = "text/javascript",
         ContentEncoding = ContentCompression.Gzip,
         VerifyMagicBytes = false
      }));
      await Assert.That(gzMeta.ContentEncoding).IsEqualTo(ContentCompression.Gzip);

      var fetchedGz = AdapterResultAssert.RequireSuccess(await tenantA.GetMetadataAsync(gzKey));
      await Assert.That(fetchedGz.ContentEncoding).IsEqualTo(ContentCompression.Gzip);

      var bKey = BlobKey.Parse("assets/other.txt");
      AdapterResultAssert.RequireSuccess(await tenantB.PutAsync(bKey, "tenant-b-secret"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));

      var aCopyKey = BlobKey.Parse("assets/app-copy.js");
      AdapterResultAssert.RequireSuccess(await tenantA.CopyAsync(gzKey, aCopyKey, overwrite: true));

      var aList = AdapterResultAssert.RequireSuccess(await tenantA.ListAsync(new BlobListOptions { Delimiter = "/" }));
      await Assert.That(aList.CommonPrefixes.Contains("assets/")).IsTrue();
      await Assert.That(aList.CommonPrefixes.Contains("empty/")).IsTrue();

      var aPresign = AdapterResultAssert.RequireSuccess(await tenantA.CreatePresignedUrlAsync(new PresignedUrlRequest
      {
         Key = aCopyKey,
         Method = PresignMethod.Get,
         ExpiresIn = TimeSpan.FromMinutes(2)
      }));

      using var rawHttp = new HttpClient();
      var presignResp = await rawHttp.GetAsync(aPresign.Uri);
      await Assert.That(presignResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(await presignResp.Content.ReadAsStringAsync()).IsEqualTo("console.log(1);");

      var delCountA = AdapterResultAssert.RequireSuccess(await tenantA.DeleteByPrefixAsync(string.Empty));
      await Assert.That(delCountA).IsEqualTo(3);
      await Assert.That(AdapterResultAssert.RequireSuccess(await tenantB.ExistsAsync(bKey))).IsTrue();

      var tablePrefix = $"it_{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}"[..16];
      await using var pg = new PostgreSqlBlobStore(new PostgreSqlBlobStoreOptions
      {
         Name = "pg-empty",
         ConnectionString = PgConn,
         TablePrefix = tablePrefix
      });

      var pgEmptyMeta = AdapterResultAssert.RequireSuccess(await pg.PutAsync(emptyKey, ReadOnlyMemory<byte>.Empty, new BlobPutOptions
      {
         ContentType = "application/octet-stream",
         VerifyMagicBytes = false
      }));
      await Assert.That(pgEmptyMeta.ContentLength).IsEqualTo(0);

      await using (var pgEmptyRead = AdapterResultAssert.RequireSuccess(await pg.OpenReadAsync(emptyKey)))
      {
         using var ms = new MemoryStream();
         await pgEmptyRead.Content.CopyToAsync(ms);
         await Assert.That(ms.Length).IsEqualTo(0);
      }

      var pgCopyEmpty = AdapterResultAssert.RequireSuccess(await pg.CopyAsync(emptyKey, BlobKey.Parse("empty/zero-copy.bin")));
      await Assert.That(pgCopyEmpty.ContentLength).IsEqualTo(0);
   }

   private static bool IsDockerIntegrationEnabled()
      => string.Equals(Environment.GetEnvironmentVariable("BESKAR_STORAGE_DOCKER_IT"), "1", StringComparison.Ordinal);

   private static async Task CreateS3BucketAsync(string bucket)
   {
      using var signer = new AwsSigV4Signer(S3AccessKey, S3SecretKey, S3Region, "s3");
      using var http = new HttpClient();
      using var req = new HttpRequestMessage(HttpMethod.Put, $"{S3Endpoint}/{bucket}");
      signer.SignRequest(req, DateTimeOffset.UtcNow, AwsSigV4Signer.EmptyPayloadSha256Hex);
      using var resp = await http.SendAsync(req);

      if (!resp.IsSuccessStatusCode && resp.StatusCode != HttpStatusCode.Conflict)
      {
         var body = await resp.Content.ReadAsStringAsync();
         throw new InvalidOperationException($"Failed to create S3 bucket '{bucket}': HTTP {(int)resp.StatusCode} {body}");
      }
   }
}
