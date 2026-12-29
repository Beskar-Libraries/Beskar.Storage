using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Leases.Contracts.Primitives;
using Beskar.Leases.Execution;
using Beskar.Leases.Storage;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Assets;
using Beskar.Storage.Audit;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Leases;
using Beskar.Storage.Media;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using ZstdSharp;

namespace Beskar.Storage.Adapters.Tests;

public sealed class MediaAuditLeasesAndAspNetCoreTests
{
   [Test]
   public async Task CustomImageProcessorAndMediaPipelineProduceCachedResizedDerivatives()
   {
      var sourcePng = TestPngFactory.CreateMinimalPng(640, 480);
      var mediaStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "media" });
      var cacheStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache" });
      var router = new BlobStoreRouter([mediaStore, cacheStore], new BlobStoreRouterOptions { DefaultStoreName = "media" });
      var processor = new DeterministicTestImageProcessor();

      await using var leaseManager = new LeaseManager(new InMemoryLeaseStore());
      var coordinator = new BeskarLeasesStorageCoordinator(leaseManager);
      using var signingKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));

      using var pipeline = new ResponsiveMediaPipeline(
         router,
         processor,
         new MediaPipelineOptions
         {
            DerivativeCacheStoreName = "cache",
            TransformSigningKey = signingKey,
            RequireSignatureForAdHocTransforms = true
         },
         coordinator);

      var key = BlobKey.Parse("blog/hero.png");
      await router.PutAsync(key, sourcePng, storeName: "media");

      var avatarRes = AdapterResultAssert.RequireSuccess(await pipeline.GetOrCreatePresetAsync("media", key, "avatar-md", "image/webp,image/png"));
      await Assert.That(avatarRes.Format).IsEqualTo(ImageOutputFormat.Png);
      await Assert.That(avatarRes.ContentType).IsEqualTo("image/png");
      await Assert.That(avatarRes.Width).IsEqualTo(128);
      await Assert.That(avatarRes.Height).IsEqualTo(128);

      var thumbRes = AdapterResultAssert.RequireSuccess(await pipeline.GetOrCreatePresetAsync("media", key, "thumbnail", "image/avif, image/webp, image/png"));
      await Assert.That(thumbRes.Format).IsEqualTo(ImageOutputFormat.Png);
      await Assert.That(thumbRes.ContentType).IsEqualTo("image/png");
      await Assert.That(thumbRes.Width).IsEqualTo(320);
      await Assert.That(thumbRes.Height).IsEqualTo(240);

      var cacheCountBefore = AdapterResultAssert.RequireSuccess(await cacheStore.ListAsync()).Items.Count;
      await Assert.That(cacheCountBefore).IsEqualTo(2);

      var cachedThumbAgain = AdapterResultAssert.RequireSuccess(await pipeline.GetOrCreatePresetAsync("media", key, "thumbnail", "image/png"));
      await Assert.That(cachedThumbAgain.ETag).IsEqualTo(thumbRes.ETag);

      var responsiveSet = AdapterResultAssert.RequireSuccess(await pipeline.BuildResponsiveSetAsync("media", key, "blog-content"));
      await Assert.That(responsiveSet.SrcSetByMimeType.ContainsKey("image/png")).IsTrue();
      await Assert.That(responsiveSet.IntrinsicWidth).IsEqualTo(640);

      var purged = AdapterResultAssert.RequireSuccess(await pipeline.PurgeDerivativesAsync("media", key));
      await Assert.That(purged).IsEqualTo(2);
   }

   [Test]
   public async Task AuditObserverRecordsCanonicalSnakeCaseEventCodesSecuritySeverityAndDuration()
   {
      var captured = new List<AuditRecord>();
      var services = new ServiceCollection();
      services.AddBeskarAudit().AddSink(new CaptureAuditSink(captured));

      using var sp = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
      var recorder = sp.GetRequiredService<IAuditRecorder>();

      var observer = new BeskarAuditStorageObserver(recorder);
      var router = new BlobStoreRouter(
         [new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "local" })],
         new BlobStoreRouterOptions
         {
            DefaultStoreName = "local",
            Observers = [observer]
         });

      await router.PutAsync(BlobKey.Parse("notes/a.txt"), "hello"u8.ToArray(), new BlobPutOptions { ActorId = "user-7" });
      var bad = await router.PutAsync(BlobKey.Parse("evil/payload.png"), Encoding.UTF8.GetBytes("<!doctype html><html></html>"), new BlobPutOptions { ActorId = "attacker" });
      await observer.OnEventAsync(new StorageEvent
      {
         Operation = StorageOperationKind.DeleteByPrefix,
         StoreName = "local",
         Key = "notes/",
         Succeeded = true,
         Bytes = 1,
         Duration = TimeSpan.FromMilliseconds(12),
         TimestampUtc = new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero)
      });

      await Assert.That(bad.Failed).IsTrue();
      await Assert.That(captured.Count).IsEqualTo(3);
      await Assert.That(captured[0].EventCode).IsEqualTo("storage.put");
      await Assert.That(captured[0].Severity).IsEqualTo(AuditSeverity.Info);
      await Assert.That(captured[0].PayloadJson).Contains("\"duration_ms\"");
      await Assert.That(captured[1].EventCode).IsEqualTo("storage.mime_rejected");
      await Assert.That(captured[1].Severity).IsEqualTo(AuditSeverity.Security);
      await Assert.That(captured[2].EventCode).IsEqualTo("storage.delete_by_prefix");
   }

   [Test]
   public async Task LeasesCoordinatorValidatesScopeHashesLongKeysAndPropagatesLeaseLoss()
   {
      await using var fakeManager = new CancellableLeaseManager();

      await Assert.That(() => new BeskarLeasesStorageCoordinator(fakeManager, "bad:scope"))
         .Throws<ArgumentException>();
      await Assert.That(() => new BeskarLeasesStorageCoordinator(fakeManager, "bad\nscope"))
         .Throws<ArgumentException>();

      var coordinator = new BeskarLeasesStorageCoordinator(fakeManager, "storage-sync");

      await Assert.That(async () => await coordinator.ExecuteExclusiveAsync("k", TimeSpan.Zero, _ => ValueTask.FromResult(1)))
         .Throws<ArgumentOutOfRangeException>();

      var longKey = new string('x', LeaseValidation.MaxSegmentLength + 40);
      var result = await coordinator.ExecuteExclusiveAsync(longKey, TimeSpan.FromSeconds(5), _ => ValueTask.FromResult(42));
      await Assert.That(result).IsEqualTo(42);
      await Assert.That(fakeManager.LastAcquiredResource.HasValue).IsTrue();

      if (fakeManager.LastAcquiredResource.HasValue)
      {
         await Assert.That(fakeManager.LastAcquiredResource.Value.Key).StartsWith("sha256-");
         await Assert.That(fakeManager.LastAcquiredResource.Value.Key.Length).IsEqualTo(71);
      }

      var specialKeyResult = await coordinator.ExecuteExclusiveAsync("store:folder/photo with spaces?w=320", TimeSpan.FromSeconds(5), _ => ValueTask.FromResult(7));
      await Assert.That(specialKeyResult).IsEqualTo(7);

      if (fakeManager.LastAcquiredResource.HasValue)
      {
         await Assert.That(fakeManager.LastAcquiredResource.Value.Key).StartsWith("sha256-");
      }

      var observedCancellation = false;

      await coordinator.ExecuteExclusiveAsync("loss-test", TimeSpan.FromSeconds(10), async linkedToken =>
      {
         fakeManager.LastHandle?.SimulateLoss();
         await Task.Yield();
         observedCancellation = linkedToken.IsCancellationRequested;
         return true;
      });

      await Assert.That(observedCancellation).IsTrue();
   }

   [Test]
   public async Task AspNetCoreFullStackRestPresignMediaStaticAssetsAndS3GatewayClientRoundTrip()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-aspnetcore-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);
      var sqlitePath = Path.Combine(tempDir, "blobs.db");

      try
      {
         using var presignKey = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));
         var cssText = string.Concat(Enumerable.Repeat(".beskar { display: grid; gap: 12px; }\n", 60));

         var builder = WebApplication.CreateBuilder();
         builder.WebHost.UseTestServer();
         builder.Services.AddBeskarStorage(storage =>
         {
            storage
               .WithHmacPresign(new HmacPresignOptions
               {
                  BaseUri = new Uri("http://localhost/api/storage/signed"),
                  ActiveKeyId = "v1",
                  Keys = [presignKey]
               })
               .UseImageProcessor<DeterministicTestImageProcessor>()
               .AddLocalDiskStore(new LocalDiskBlobStoreOptions
               {
                  Name = "local",
                  RootDirectory = Path.Combine(tempDir, "local")
               }, isDefault: true)
               .AddSqliteStore(new SqliteBlobStoreOptions
               {
                  Name = "sqlite",
                  ConnectionString = $"Data Source={sqlitePath}"
               })
               .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "cache" })
               .AddStaticAssets(StaticAssetSource.FromMemory(new Dictionary<string, byte[]>
               {
                  ["app.css"] = Encoding.UTF8.GetBytes(cssText)
               }, "/assets"))
               .ConfigureMediaPipeline(new MediaPipelineOptions
               {
                  DerivativeCacheStoreName = "cache",
                  RequireSignatureForAdHocTransforms = false
               });
         });

         await using var app = builder.Build();
         app.MapBeskarStorageApi(new StorageApiOptions { ApiKey = "super-secret-api-key", RequireAuthForWrites = true });
         app.MapBeskarMedia("/media");
         app.MapBeskarStaticAssets("/assets");
         app.MapBeskarS3Gateway(new S3GatewayOptions
         {
            RoutePrefix = "/s3",
            AccessKeyId = "test-access",
            SecretAccessKey = "test-secret-key-for-sigv4",
            Region = "us-east-1"
         });

         await app.StartAsync();
         using var client = app.GetTestClient();

         var unauthPut = await client.PutAsync("/api/storage/blobs/local/blocked.txt", new ByteArrayContent("nope"u8.ToArray()));
         await Assert.That(unauthPut.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

         var pngBytes = TestPngFactory.CreateMinimalPng(320, 240);
         using var uploadReq = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/local/gallery/photo.png")
         {
            Content = new ByteArrayContent(pngBytes)
         };
         uploadReq.Content.Headers.ContentType = new MediaTypeHeaderValue("image/png");
         uploadReq.Headers.Add("X-Api-Key", "super-secret-api-key");

         var uploadResp = await client.SendAsync(uploadReq);
         await Assert.That(uploadResp.StatusCode).IsEqualTo(HttpStatusCode.Created);

         using var moveReq = new HttpRequestMessage(HttpMethod.Post, "/api/storage/transfer")
         {
            Content = new StringContent("""{"sourceStore":"local","sourceKey":"gallery/photo.png","destinationStore":"sqlite","destinationKey":"db/photo.png","move":false}""", Encoding.UTF8, "application/json")
         };
         moveReq.Headers.Add("X-Api-Key", "super-secret-api-key");
         var moveResp = await client.SendAsync(moveReq);
         await Assert.That(moveResp.StatusCode).IsEqualTo(HttpStatusCode.OK);

         using var mediaReq = new HttpRequestMessage(HttpMethod.Get, "/media/sqlite/db/photo.png?preset=avatar-sm");
         mediaReq.Headers.Accept.ParseAdd("image/webp, image/png");
         var mediaResp = await client.SendAsync(mediaReq);
         await Assert.That(mediaResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(mediaResp.Content.Headers.ContentType?.MediaType).IsEqualTo("image/png");
         await Assert.That(mediaResp.Headers.GetValues("X-Beskar-Dimensions").Single()).IsEqualTo("64x64");

         using var presignReq = new HttpRequestMessage(HttpMethod.Post, "/api/storage/presign")
         {
            Content = new StringContent("""{"store":"sqlite","key":"db/photo.png","method":"GET","expiresSeconds":300}""", Encoding.UTF8, "application/json")
         };
         presignReq.Headers.Add("X-Api-Key", "super-secret-api-key");
         var presignResp = await client.SendAsync(presignReq);
         await Assert.That(presignResp.StatusCode).IsEqualTo(HttpStatusCode.OK);

         using var presignDoc = JsonDocument.Parse(await presignResp.Content.ReadAsStringAsync());
         var signedUrlStr = AdapterResultAssert.RequireNotNull(presignDoc.RootElement.GetProperty("url").GetString(), "signedUrl");
         var signedUrl = new Uri(signedUrlStr);
         var signedGet = await client.GetAsync(signedUrl.PathAndQuery);
         await Assert.That(signedGet.StatusCode).IsEqualTo(HttpStatusCode.OK);
         var downloadedBytes = await signedGet.Content.ReadAsByteArrayAsync();
         await Assert.That(downloadedBytes.SequenceEqual(pngBytes)).IsTrue();

         var assetsRegistry = app.Services.GetRequiredService<IStaticAssetRegistry>();
         var hashedCss = AdapterResultAssert.RequireNotNull(assetsRegistry.GetFingerprintedPath("/assets/app.css"), "hashedCss");
         using var zstdReq = new HttpRequestMessage(HttpMethod.Get, hashedCss);
         zstdReq.Headers.AcceptEncoding.ParseAdd("zstd, br, gzip");
         var zstdResp = await client.SendAsync(zstdReq);
         await Assert.That(zstdResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(zstdResp.Content.Headers.ContentEncoding.Single()).IsEqualTo("zstd");
         await Assert.That(zstdResp.Headers.CacheControl?.ToString()).Contains("immutable");

         using var decomp = new Decompressor();
         var rawCss = decomp.Unwrap(await zstdResp.Content.ReadAsByteArrayAsync()).ToArray();
         await Assert.That(Encoding.UTF8.GetString(rawCss)).IsEqualTo(cssText);

         using var s3ClientStore = new S3BlobStore(new S3BlobStoreOptions
         {
            Name = "remote-s3",
            Endpoint = new Uri("http://localhost/s3"),
            Bucket = "local",
            Region = "us-east-1",
            AccessKeyId = "test-access",
            SecretAccessKey = "test-secret-key-for-sigv4",
            ForcePathStyle = true,
            HttpClient = client
         });

         var s3Key = BlobKey.Parse("s3-protocol/hello.txt");
         var s3Put = await s3ClientStore.PutAsync(s3Key, "SigV4 S3 Wire Roundtrip Works!"u8.ToArray(), new BlobPutOptions
         {
            CustomMetadata = new Dictionary<string, string> { ["origin"] = "s3-client" }
         });
         await Assert.That(s3Put.IsSuccess).IsTrue();

         await using (var rh = AdapterResultAssert.RequireSuccess(await s3ClientStore.OpenReadAsync(s3Key, new BlobReadOptions { RangeStart = 6, RangeLength = 7 })))
         {
            using var sr = new StreamReader(rh.Content, Encoding.UTF8);
            await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("S3 Wire");
         }

         var s3List = AdapterResultAssert.RequireSuccess(await s3ClientStore.ListAsync(new BlobListOptions { Prefix = "s3-protocol/", Delimiter = "/" }));
         await Assert.That(s3List.Items.Count).IsEqualTo(1);

         var s3Copy = await s3ClientStore.CopyAsync(s3Key, BlobKey.Parse("s3-protocol/hello-copy.txt"));
         await Assert.That(s3Copy.IsSuccess).IsTrue();

         var s3Presign = AdapterResultAssert.RequireSuccess(await s3ClientStore.CreatePresignedUrlAsync(new PresignedUrlRequest
         {
            Key = s3Key,
            Method = PresignMethod.Get,
            ExpiresIn = TimeSpan.FromMinutes(5)
         }));
         await Assert.That(s3Presign.IsNativeProviderUrl).IsTrue();

         var presignedS3Fetch = await client.GetAsync(s3Presign.Uri.PathAndQuery);
         await Assert.That(presignedS3Fetch.StatusCode).IsEqualTo(HttpStatusCode.OK);
         await Assert.That(await presignedS3Fetch.Content.ReadAsStringAsync()).IsEqualTo("SigV4 S3 Wire Roundtrip Works!");

         var mpKey = BlobKey.Parse("s3-protocol/mp.txt");
         var mpInit = AdapterResultAssert.RequireSuccess(await s3ClientStore.InitiateMultipartUploadAsync(mpKey));
         using var mpPart1 = new MemoryStream("Alpha-"u8.ToArray());
         using var mpPart2 = new MemoryStream("Omega"u8.ToArray());
         var p1 = AdapterResultAssert.RequireSuccess(await s3ClientStore.UploadPartAsync(mpInit.UploadId, mpKey, 1, mpPart1));
         var p2 = AdapterResultAssert.RequireSuccess(await s3ClientStore.UploadPartAsync(mpInit.UploadId, mpKey, 2, mpPart2));
         var mpDone = await s3ClientStore.CompleteMultipartUploadAsync(mpInit.UploadId, mpKey, [p1, p2]);
         await Assert.That(mpDone.IsSuccess).IsTrue();

         var batchDeleted = AdapterResultAssert.RequireSuccess(await s3ClientStore.DeleteByPrefixAsync("s3-protocol/"));
         await Assert.That(batchDeleted).IsEqualTo(3);

         var s3Health = await s3ClientStore.CheckHealthAsync();
         await Assert.That(s3Health.IsHealthy).IsTrue();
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
   public async Task AspNetCoreWebsiteBlobStreamingOneLinersHandleRangesConditionalsHeadEncodingAndSandboxCsp()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 8, 15, 14, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "site", TimeProvider = clock }, isDefault: true)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "private", TimeProvider = clock }));

      await using var app = builder.Build();

      app.MapMethods("/site-result/{**key}", ["GET", "HEAD"], (string key) =>
         BeskarStorageResults.Blob(BlobKey.Parse(key), storeName: "site", contentDisposition: "inline; filename=\"custom.bin\""));

      app.MapMethods("/site-ctx/{**key}", ["GET", "HEAD"], (HttpContext ctx, string key) =>
         ctx.StreamBlobAsync(BlobKey.Parse(key), storeName: "private"));

      app.MapGet("/site-handle/{**key}", async (HttpContext ctx, IBlobStoreRouter router, string key) =>
      {
         var opened = await router.OpenReadAsync(BlobKey.Parse(key), storeName: "site", ct: ctx.RequestAborted);

         if (opened.Failed)
         {
            ctx.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
         }

         await ctx.StreamBlobResultAsync(opened.Success, contentDisposition: "attachment; filename=\"direct.txt\"");
      });

      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var textMeta = AdapterResultAssert.RequireSuccess(await router.PutAsync(
         BlobKey.Parse("docs/article.txt"),
         "0123456789ABCDEF"u8.ToArray(),
         new BlobPutOptions { ContentType = "text/plain", ContentEncoding = ContentCompression.Brotli },
         storeName: "site"));

      AdapterResultAssert.RequireSuccess(await router.PutAsync(
         BlobKey.Parse("xml/feed.xml"),
         "<?xml version=\"1.0\"?><feed>hello</feed>"u8.ToArray(),
         new BlobPutOptions { ContentType = "application/xml" },
         storeName: "private"));

      using var client = app.GetTestClient();

      var fullRes = await client.GetAsync("/site-result/docs/article.txt");
      await Assert.That(fullRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(await fullRes.Content.ReadAsStringAsync()).IsEqualTo("0123456789ABCDEF");
      await Assert.That(fullRes.Content.Headers.ContentEncoding.Single()).IsEqualTo("br");
      await Assert.That(fullRes.Content.Headers.ContentDisposition?.ToString()).Contains("custom.bin");

      using var headReq = new HttpRequestMessage(HttpMethod.Head, "/site-result/docs/article.txt");
      var headRes = await client.SendAsync(headReq);
      await Assert.That(headRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(headRes.Content.Headers.ContentLength).IsEqualTo(16);
      await Assert.That((await headRes.Content.ReadAsByteArrayAsync()).Length).IsEqualTo(0);

      using var rangeReq = new HttpRequestMessage(HttpMethod.Get, "/site-result/docs/article.txt");
      rangeReq.Headers.TryAddWithoutValidation("Range", "bytes=10-15");
      var rangeRes = await client.SendAsync(rangeReq);
      await Assert.That(rangeRes.StatusCode).IsEqualTo(HttpStatusCode.PartialContent);
      await Assert.That(rangeRes.Content.Headers.ContentRange?.ToString()).IsEqualTo("bytes 10-15/16");
      await Assert.That(await rangeRes.Content.ReadAsStringAsync()).IsEqualTo("ABCDEF");

      using var badRangeReq = new HttpRequestMessage(HttpMethod.Get, "/site-result/docs/article.txt");
      badRangeReq.Headers.TryAddWithoutValidation("Range", "bytes=999-");
      var badRangeRes = await client.SendAsync(badRangeReq);
      await Assert.That(badRangeRes.StatusCode).IsEqualTo(HttpStatusCode.RequestedRangeNotSatisfiable);
      await Assert.That(badRangeRes.Content.Headers.ContentRange?.ToString()).IsEqualTo("bytes */16");

      using var notModReq = new HttpRequestMessage(HttpMethod.Get, "/site-result/docs/article.txt");
      notModReq.Headers.TryAddWithoutValidation("If-None-Match", textMeta.ETag);
      var notModRes = await client.SendAsync(notModReq);
      await Assert.That(notModRes.StatusCode).IsEqualTo(HttpStatusCode.NotModified);

      using var weakPrecondReq = new HttpRequestMessage(HttpMethod.Get, "/site-result/docs/article.txt");
      weakPrecondReq.Headers.TryAddWithoutValidation("If-Match", $"W/{textMeta.ETag}");
      var weakPrecondRes = await client.SendAsync(weakPrecondReq);
      await Assert.That(weakPrecondRes.StatusCode).IsEqualTo(HttpStatusCode.PreconditionFailed);

      var xmlRes = await client.GetAsync("/site-ctx/xml/feed.xml");
      await Assert.That(xmlRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(xmlRes.Headers.TryGetValues("Content-Security-Policy", out var cspValues)).IsTrue();
      await Assert.That(string.Join(",", cspValues ?? [])).Contains("sandbox");

      var missingRes = await client.GetAsync("/site-ctx/does/not-exist.txt");
      await Assert.That(missingRes.StatusCode).IsEqualTo(HttpStatusCode.NotFound);

      var handleRes = await client.GetAsync("/site-handle/docs/article.txt");
      await Assert.That(handleRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(handleRes.Content.Headers.ContentDisposition?.ToString()).Contains("direct.txt");
      await Assert.That(await handleRes.Content.ReadAsStringAsync()).IsEqualTo("0123456789ABCDEF");
   }

   [Test]
   public async Task ServiceProviderValidatesScopesAndSupportsMultipleBuildsWithClonedKeys()
   {
      using var key = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));
      var services = new ServiceCollection();
      services.AddBeskarStorage(s =>
      {
         s.WithHmacPresign(new HmacPresignOptions
         {
            BaseUri = new Uri("https://example.com/signed"),
            ActiveKeyId = "v1",
            Keys = [key]
         });
         s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "mem" }, isDefault: true);
      });

      var opts = new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true };

      using (var sp1 = services.BuildServiceProvider(opts))
      {
         var signer1 = sp1.GetRequiredService<IBlobPresignSigner>();
         var res1 = signer1.Sign("mem", new PresignedUrlRequest { Key = BlobKey.Parse("a.txt") });
         await Assert.That(res1.IsSuccess).IsTrue();
      }

      using (var sp2 = services.BuildServiceProvider(opts))
      {
         var signer2 = sp2.GetRequiredService<IBlobPresignSigner>();
         var res2 = signer2.Sign("mem", new PresignedUrlRequest { Key = BlobKey.Parse("a.txt") });
         await Assert.That(res2.IsSuccess).IsTrue();
      }
   }
}
