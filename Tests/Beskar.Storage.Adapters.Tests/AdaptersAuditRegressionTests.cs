using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Audit;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Leases;
using Beskar.Storage.Media;
using Beskar.Storage.PostgreSql;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Adapters.Tests;

public sealed class AdaptersAuditRegressionTests
{
   [Test]
   public async Task LeasesCoordinatorFailsClosedOnLeaseAcquireFailureAndAvoidsKeyHashCollision()
   {
      await using var failingManager = new FailingLeaseManager();
      var failCoordinator = new BeskarLeasesStorageCoordinator(failingManager, "storage-lock");
      var actionInvoked = false;

      await Assert.That(async () => await failCoordinator.ExecuteExclusiveAsync(
         "critical-job",
         TimeSpan.FromSeconds(5),
         _ =>
         {
            actionInvoked = true;
            return ValueTask.FromResult(1);
         })).Throws<InvalidOperationException>();

      await Assert.That(actionInvoked).IsFalse();

      await using var captureManager = new CancellableLeaseManager();
      var collisionCoordinator = new BeskarLeasesStorageCoordinator(captureManager, "storage-lock");
      const string specialKey = "store:bucket/file with space";
      await collisionCoordinator.ExecuteExclusiveAsync(specialKey, TimeSpan.FromSeconds(5), _ => ValueTask.FromResult(1));
      var firstLeaseKey = AdapterResultAssert.RequireNotNull(captureManager.LastAcquiredResource?.Key, "firstLeaseKey");

      await collisionCoordinator.ExecuteExclusiveAsync(firstLeaseKey, TimeSpan.FromSeconds(5), _ => ValueTask.FromResult(2));
      var secondLeaseKey = AdapterResultAssert.RequireNotNull(captureManager.LastAcquiredResource?.Key, "secondLeaseKey");

      await Assert.That(secondLeaseKey).IsNotEqualTo(firstLeaseKey);
   }

   [Test]
   public async Task AuditObserverRecordsSecurityReadFailuresAndSurvivesCallerCancellation()
   {
      var captured = new List<AuditRecord>();
      var services = new ServiceCollection();
      services.AddBeskarAudit().AddSink(new CaptureAuditSink(captured));

      using var sp = services.BuildServiceProvider();
      var recorder = sp.GetRequiredService<IAuditRecorder>();
      var observer = new BeskarAuditStorageObserver(recorder, recordReads: false);

      var now = new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero);

      await observer.OnEventAsync(new StorageEvent
      {
         Operation = StorageOperationKind.Get,
         StoreName = "private",
         Key = "secrets/key.pem",
         Succeeded = false,
         ErrorCode = StorageErrorCode.Unauthorized,
         ErrorMessage = "Denied",
         TimestampUtc = now
      });

      await Assert.That(captured.Count).IsEqualTo(1);
      await Assert.That(captured[0].Severity).IsEqualTo(AuditSeverity.Security);

      using var canceledCts = new CancellationTokenSource();
      await canceledCts.CancelAsync();

      await observer.OnEventAsync(
         new StorageEvent
         {
            Operation = StorageOperationKind.Delete,
            StoreName = "private",
            Key = "secrets/key.pem",
            Succeeded = true,
            TimestampUtc = now
         },
         canceledCts.Token);

      await Assert.That(captured.Count).IsEqualTo(2);
   }

   [Test]
   public async Task WebHostFromConfigurationFailsClosedWithoutApiKeyAndEndpointsDefendAgainstBypasses()
   {
      var emptyConfig = new ConfigurationBuilder()
         .AddInMemoryCollection(new Dictionary<string, string?>())
         .Build();

      var bound = BeskarStorageWebHostOptions.FromConfiguration(emptyConfig);
      await Assert.That(bound.Api.RequireAuthForWrites).IsTrue();

      using var mediaKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .UseImageProcessor<DeterministicTestImageProcessor>()
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "public" }, isDefault: true)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "private" })
         .ConfigureMediaPipeline(new MediaPipelineOptions
         {
            TransformSigningKey = mediaKey,
            RequireSignatureForAdHocTransforms = true
         }));

      await using var app = builder.Build();
      app.MapBeskarStorageApi(new StorageApiOptions
      {
         ApiKey = "secret",
         RequireAuthForWrites = true,
         MaxUploadBytes = 512
      });
      app.MapBeskarMedia(new MediaEndpointOptions
      {
         RoutePrefix = "/media",
         ApiKey = "secret",
         DeniedStores = new HashSet<string>(StringComparer.Ordinal) { "private" }
      });
      app.MapBeskarMedia(new MediaEndpointOptions
      {
         RoutePrefix = "/media-auth",
         ApiKey = "secret",
         RequireAuth = true
      });
      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var png = TestPngFactory.CreateMinimalPng(64, 64);
      await router.PutAsync(BlobKey.Parse("p/a.png"), png, new BlobPutOptions { ContentType = "image/png" }, "public");
      await router.PutAsync(BlobKey.Parse("p/s.png"), png, new BlobPutOptions { ContentType = "image/png" }, "private");

      using var client = app.GetTestClient();

      var wsDenied = await client.GetAsync("/media/%20private/p/s.png?preset=avatar-sm");
      await Assert.That(wsDenied.StatusCode).IsEqualTo(HttpStatusCode.Forbidden).Or.IsEqualTo(HttpStatusCode.BadRequest);

      var unauthMediaSet = await client.GetAsync("/media-set/public/p/a.png?preset=blog-content");
      await Assert.That(unauthMediaSet.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var authedMedia = new HttpRequestMessage(HttpMethod.Get, "/media-auth/public/p/a.png?preset=avatar-sm");
      authedMedia.Headers.Add("X-Api-Key", "secret");
      var authedMediaResp = await client.SendAsync(authedMedia);
      await Assert.That(authedMediaResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var cc = authedMediaResp.Headers.CacheControl?.ToString() ?? string.Empty;
      await Assert.That(cc).DoesNotContain("public");
      await Assert.That(cc).Contains("private");

      using var chunkedOversizedPut = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/public/chunked-too-big.bin")
      {
         Content = new ChunkedHttpContent(static async stream =>
         {
            var chunk = new byte[400];
            await stream.WriteAsync(chunk);
            await stream.WriteAsync(chunk);
         })
      };
      chunkedOversizedPut.Headers.Add("X-Api-Key", "secret");
      var chunkedPutResp = await client.SendAsync(chunkedOversizedPut);
      await Assert.That(chunkedPutResp.StatusCode).IsEqualTo(HttpStatusCode.RequestEntityTooLarge);

      using var wrongTypeTransfer = new HttpRequestMessage(HttpMethod.Post, "/api/storage/transfer")
      {
         Content = new StringContent("""{"sourceStore":123,"sourceKey":"a.txt","destinationStore":"public","destinationKey":"b.txt"}""", Encoding.UTF8, "application/json")
      };
      wrongTypeTransfer.Headers.Add("X-Api-Key", "secret");
      var wrongTypeResp = await client.SendAsync(wrongTypeTransfer);
      await Assert.That(wrongTypeResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
   }

   [Test]
   public async Task S3GatewayAuthenticatesBeforeBufferingAndBlocksNonMultipartFallthrough()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddStore(new NonMultipartBlobStore("plain"), isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = "ak",
         SecretAccessKey = "sk-secret",
         Region = "us-east-1",
         MaxRequestBodyBytes = 1024
      });
      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var key = BlobKey.Parse("keep/precious.txt");
      await router.PutAsync(key, "original-content"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }, "plain");

      using var client = app.GetTestClient();

      using var unauthOversizedPut = new HttpRequestMessage(HttpMethod.Put, "/s3/plain/unauth-huge.bin")
      {
         Content = new ByteArrayContent(new byte[4096])
      };
      var unauthResp = await client.SendAsync(unauthOversizedPut);
      await Assert.That(unauthResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var signer = new AwsSigV4Signer("ak", "sk-secret", "us-east-1");
      var now = DateTimeOffset.UtcNow;

      using var abortOnNonMultipart = new HttpRequestMessage(HttpMethod.Delete, "http://localhost/s3/plain/keep/precious.txt?uploadId=fake-upload");
      signer.SignRequest(abortOnNonMultipart, now, AwsSigV4Signer.EmptyPayloadSha256Hex);
      var abortResp = await client.SendAsync(abortOnNonMultipart);
      await Assert.That(abortResp.StatusCode).IsEqualTo(HttpStatusCode.NotImplemented);
      var metaCheck = await router.GetMetadataAsync(key, "plain");
      await Assert.That(metaCheck.IsSuccess).IsTrue();

      using var partOnNonMultipart = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/plain/keep/precious.txt?uploadId=fake-upload&partNumber=1")
      {
         Content = new ByteArrayContent("corrupted"u8.ToArray())
      };
      signer.SignRequest(partOnNonMultipart, now, AwsSigV4Signer.ComputePayloadSha256Hex("corrupted"u8));
      var partResp = await client.SendAsync(partOnNonMultipart);
      await Assert.That(partResp.StatusCode).IsEqualTo(HttpStatusCode.NotImplemented);

      await using (var readBack = AdapterResultAssert.RequireSuccess(await router.OpenReadAsync(key, storeName: "plain")))
      {
         using var sr = new StreamReader(readBack.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("original-content");
      }
   }

   [Test]
   public async Task SqliteStorePreventsCrossKeyAbortWildcardETagUnicodePrefixMismatchAndCrlfContentType()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-sqlite-audit-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         using var store = new SqliteBlobStore(new SqliteBlobStoreOptions
         {
            Name = "sqlite",
            ConnectionString = $"Data Source={Path.Combine(tempDir, "audit.db")}",
            ChunkSizeBytes = 4096
         });

         var keyA = BlobKey.Parse("mp/a.txt");
         var keyB = BlobKey.Parse("mp/b.txt");
         var init = AdapterResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(keyA));
         using var p1Stream = new MemoryStream("sqlite-part"u8.ToArray());
         var p1 = AdapterResultAssert.RequireSuccess(await store.UploadPartAsync(init.UploadId, keyA, 1, p1Stream));

         var wrongAbort = await store.AbortMultipartUploadAsync(init.UploadId, keyB);
         await Assert.That(wrongAbort.Failed).IsTrue();

         var wildcardComplete = await store.CompleteMultipartUploadAsync(init.UploadId, keyA, [new MultipartPartInfo(1, "*", 11)]);
         await Assert.That(wildcardComplete.Failed).IsTrue();
         await Assert.That(wildcardComplete.Error.Code).IsEqualTo(StorageErrorCode.ChecksumMismatch);

         var validComplete = await store.CompleteMultipartUploadAsync(init.UploadId, keyA, [p1]);
         await Assert.That(validComplete.IsSuccess).IsTrue();

         await store.PutAsync(BlobKey.Parse("🎉/sub/file.txt"), "emoji"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" });
         var emojiList = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions { Prefix = "🎉/", Delimiter = "/" }));
         await Assert.That(emojiList.CommonPrefixes.Count).IsEqualTo(1);
         await Assert.That(emojiList.CommonPrefixes[0]).IsEqualTo("🎉/sub/");

         var crlfPut = await store.PutAsync(
            BlobKey.Parse("sec/crlf.txt"),
            "hello"u8.ToArray(),
            new BlobPutOptions { ContentType = "text/plain\r\nX-Bad: 1", VerifyMagicBytes = false });
         await Assert.That(crlfPut.Failed).IsTrue();

         var manyMeta = new Dictionary<string, string>(StringComparer.Ordinal);

         for (var i = 0; i < 4100; i++)
         {
            manyMeta[$"k{i.ToString(CultureInfo.InvariantCulture)}"] = "v";
         }

         var tooManyMetaRes = await store.PutAsync(
            BlobKey.Parse("sec/many-meta.txt"),
            "x"u8.ToArray(),
            new BlobPutOptions { CustomMetadata = manyMeta });

         await Assert.That(tooManyMetaRes.Failed).IsTrue();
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
   public async Task PostgreSqlStoreRejectsTablePrefixOverflowingIdentifierLimit()
   {
      var fortyFiveChars = new string('a', 45);

      await Assert.That(() => new PostgreSqlBlobStore(new PostgreSqlBlobStoreOptions
      {
         Name = "pg",
         ConnectionString = "Host=localhost;Database=test;Username=test;Password=test",
         TablePrefix = fortyFiveChars
      })).Throws<ArgumentException>();
   }
}
