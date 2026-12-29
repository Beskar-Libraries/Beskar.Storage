using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.S3;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Adapters.Tests;

public sealed class EnterpriseFeaturesAndSecurityTests
{
   [Test]
   public async Task MediaEndpointEnforcesStoreDenylistAuthFailClosedBlurAndEscapedPictureHtml()
   {
      var processor = new DeterministicTestImageProcessor();
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .UseImageProcessor(processor)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "cache" })
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "restricted" })
         .ConfigureMediaPipeline(new MediaPipelineOptions
         {
            MediaRoutePrefix = "/media",
            DerivativeCacheStoreName = "cache",
            RequireSignatureForAdHocTransforms = false
         }));

      await using var app = builder.Build();
      app.MapBeskarMedia(new MediaEndpointOptions
      {
         RoutePrefix = "/media",
         DeniedStores = new HashSet<string>(StringComparer.Ordinal) { "restricted" }
      });
      app.MapBeskarMedia(new MediaEndpointOptions { RoutePrefix = "/media-locked", RequireAuth = true });
      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var pngBytes = TestPngFactory.CreateMinimalPng(120, 80);
      await router.PutAsync(BlobKey.Parse("photos/hero.png"), pngBytes, new BlobPutOptions { ContentType = "image/png" }, "local");
      await router.PutAsync(BlobKey.Parse("private/secret.png"), pngBytes, new BlobPutOptions { ContentType = "image/png" }, "restricted");

      using var client = app.GetTestClient();

      var deniedMediaRes = await client.GetAsync("/media/restricted/private/secret.png?w=60");
      await Assert.That(deniedMediaRes.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var deniedSetRes = await client.GetAsync("/media-set/restricted/private/secret.png?preset=blog-content");
      await Assert.That(deniedSetRes.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var failClosedAuthRes = await client.GetAsync("/media-locked/local/photos/hero.png?w=60");
      await Assert.That(failClosedAuthRes.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var blurRes = await client.GetAsync("/media/local/photos/hero.png?w=60&blur=3.5");
      await Assert.That(blurRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(blurRes.Content.Headers.ContentType?.MediaType).IsEqualTo("image/png");
      await Assert.That(processor.LastSpec?.BlurSigma).IsEqualTo(3.5);
      var blurBytes = await blurRes.Content.ReadAsByteArrayAsync();
      await Assert.That(blurBytes.Length).IsGreaterThan(33);

      var setRes = await client.GetAsync("/media-set/local/photos/hero.png?preset=blog-content&alt=%3Cscript%3E");
      await Assert.That(setRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      using var setDoc = JsonDocument.Parse(await setRes.Content.ReadAsStringAsync());
      var pictureHtml = AdapterResultAssert.RequireNotNull(setDoc.RootElement.GetProperty("pictureHtml").GetString(), "pictureHtml");
      await Assert.That(pictureHtml).Contains("<picture>");
      await Assert.That(pictureHtml).DoesNotContain("<script>");
      await Assert.That(pictureHtml).Contains("&lt;script&gt;");
   }

   [Test]
   public async Task StorageApiFailsClosedWithoutKeyEnforcesChunkedAndContentLengthLimitsAndSupportsPrefixDeleteAndConditionals()
   {
      var lockedBuilder = WebApplication.CreateBuilder();
      lockedBuilder.WebHost.UseTestServer();
      lockedBuilder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true));

      await using var lockedApp = lockedBuilder.Build();
      lockedApp.MapBeskarStorageApi(new StorageApiOptions { RequireAuthForWrites = true });
      await lockedApp.StartAsync();

      using (var lockedClient = lockedApp.GetTestClient())
      {
         using var req = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/local/blocked.txt")
         {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes("nope"))
         };
         req.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
         var resp = await lockedClient.SendAsync(req);
         await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
      }

      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local", TimeProvider = clock }, isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarStorageApi(new StorageApiOptions
      {
         ApiKey = "api-key-1",
         RequireAuthForWrites = true,
         MaxUploadBytes = 512
      });
      await app.StartAsync();

      using var client = app.GetTestClient();
      client.DefaultRequestHeaders.Add("X-Api-Key", "api-key-1");

      using var oversizedPut = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/local/too-big.bin")
      {
         Content = new ByteArrayContent(new byte[600])
      };
      var oversizedPutRes = await client.SendAsync(oversizedPut);
      await Assert.That(oversizedPutRes.StatusCode).IsEqualTo(HttpStatusCode.RequestEntityTooLarge);

      var initRes = await client.PostAsync("/api/storage/multipart/local/init/big.bin", null);
      await Assert.That(initRes.StatusCode).IsEqualTo(HttpStatusCode.Created);
      using var initDoc = JsonDocument.Parse(await initRes.Content.ReadAsStringAsync());
      var uploadId = AdapterResultAssert.RequireNotNull(initDoc.RootElement.GetProperty("uploadId").GetString(), "uploadId");

      using var chunkedReq = new HttpRequestMessage(HttpMethod.Put, $"/api/storage/multipart/local/{uploadId}/parts/1/big.bin")
      {
         Content = new ChunkedHttpContent(static async stream =>
         {
            var chunk = new byte[300];
            await stream.WriteAsync(chunk);
            await stream.WriteAsync(chunk);
         })
      };

      var oversizedChunkedRes = await client.SendAsync(chunkedReq);
      await Assert.That(oversizedChunkedRes.StatusCode).IsEqualTo(HttpStatusCode.RequestEntityTooLarge);

      await PutTextAsync(client, "/api/storage/blobs/local/tmp/a.txt", "alpha");
      await PutTextAsync(client, "/api/storage/blobs/local/tmp/b.txt", "beta");
      var putKeep = await PutTextAsync(client, "/api/storage/blobs/local/keep/c.txt", "gamma");
      var keepETag = AdapterResultAssert.RequireNotNull(putKeep.Headers.ETag, "ETag").ToString();

      var missingPrefixDel = await client.DeleteAsync("/api/storage/prefix/local");
      await Assert.That(missingPrefixDel.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      var prefixDel = await client.DeleteAsync("/api/storage/prefix/local?prefix=tmp/");
      await Assert.That(prefixDel.StatusCode).IsEqualTo(HttpStatusCode.OK);
      using var prefixDoc = JsonDocument.Parse(await prefixDel.Content.ReadAsStringAsync());
      await Assert.That(prefixDoc.RootElement.GetProperty("deletedCount").GetInt32()).IsEqualTo(2);

      var headNotMod = new HttpRequestMessage(HttpMethod.Head, "/api/storage/blobs/local/keep/c.txt");
      headNotMod.Headers.IfModifiedSince = clock.GetUtcNow();
      var headNotModRes = await client.SendAsync(headNotMod);
      await Assert.That(headNotModRes.StatusCode).IsEqualTo(HttpStatusCode.NotModified);

      var headPrecond = new HttpRequestMessage(HttpMethod.Head, "/api/storage/blobs/local/keep/c.txt");
      headPrecond.Headers.TryAddWithoutValidation("If-Match", $"W/{keepETag}");
      var headPrecondRes = await client.SendAsync(headPrecond);
      await Assert.That(headPrecondRes.StatusCode).IsEqualTo(HttpStatusCode.PreconditionFailed);

      var getIusFail = new HttpRequestMessage(HttpMethod.Get, "/api/storage/blobs/local/keep/c.txt");
      getIusFail.Headers.IfUnmodifiedSince = clock.GetUtcNow().AddSeconds(-10);
      var getIusFailRes = await client.SendAsync(getIusFail);
      await Assert.That(getIusFailRes.StatusCode).IsEqualTo(HttpStatusCode.PreconditionFailed);

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      AdapterResultAssert.RequireSuccess(await router.PutAsync(
         BlobKey.Parse("encoded/sample.txt"),
         "compressed-bytes"u8.ToArray(),
         new BlobPutOptions { ContentType = "text/plain", ContentEncoding = ContentCompression.Gzip },
         storeName: "local"));

      var encodedGet = await client.GetAsync("/api/storage/blobs/local/encoded/sample.txt");
      await Assert.That(encodedGet.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(encodedGet.Content.Headers.ContentEncoding.Single()).IsEqualTo("gzip");
   }

   [Test]
   public async Task S3GatewayEnforcesMultiCredentialRbacContentMd5StartAfterAndCopyReplace()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "public", TimeProvider = clock }, isDefault: true)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "secret", TimeProvider = clock }));

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         Region = "us-east-1",
         TimeProvider = clock,
         AccessKeyId = "admin-key",
         SecretAccessKey = "admin-secret",
         Credentials =
         [
            new S3GatewayCredential
            {
               AccessKeyId = "ro-public",
               SecretAccessKey = "ro-secret",
               AllowedBuckets = new HashSet<string>(StringComparer.Ordinal) { "public" },
               ReadOnly = true
            },
            new S3GatewayCredential
            {
               AccessKeyId = "rw-public",
               SecretAccessKey = "rw-secret",
               AllowedBuckets = new HashSet<string>(StringComparer.Ordinal) { "public" },
               ReadOnly = false
            }
         ]
      });
      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      await router.PutAsync(BlobKey.Parse("a.txt"), Encoding.UTF8.GetBytes("alpha"), new BlobPutOptions { ContentType = "text/plain" }, "public");
      await router.PutAsync(BlobKey.Parse("b.txt"), Encoding.UTF8.GetBytes("beta"), new BlobPutOptions { ContentType = "text/plain" }, "public");
      await router.PutAsync(BlobKey.Parse("top.txt"), Encoding.UTF8.GetBytes("classified"), new BlobPutOptions { ContentType = "text/plain" }, "secret");

      using var client = app.GetTestClient();
      using var adminSigner = new AwsSigV4Signer("admin-key", "admin-secret", "us-east-1");
      using var roSigner = new AwsSigV4Signer("ro-public", "ro-secret", "us-east-1");
      using var rwSigner = new AwsSigV4Signer("rw-public", "rw-secret", "us-east-1");

      var roBuckets = await SendSignedAsync(client, roSigner, clock.GetUtcNow(), HttpMethod.Get, "http://localhost/s3");
      await Assert.That(roBuckets.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var roBucketsXml = await roBuckets.Content.ReadAsStringAsync();
      await Assert.That(roBucketsXml).Contains("<Name>public</Name>");
      await Assert.That(roBucketsXml).DoesNotContain("<Name>secret</Name>");

      var roReadPublic = await SendSignedAsync(client, roSigner, clock.GetUtcNow(), HttpMethod.Get, "http://localhost/s3/public/a.txt");
      await Assert.That(roReadPublic.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var roReadSecret = await SendSignedAsync(client, roSigner, clock.GetUtcNow(), HttpMethod.Get, "http://localhost/s3/secret/top.txt");
      await Assert.That(roReadSecret.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var roWritePublic = await SendSignedAsync(client, roSigner, clock.GetUtcNow(), HttpMethod.Put, "http://localhost/s3/public/blocked.txt", Encoding.UTF8.GetBytes("x"), "text/plain");
      await Assert.That(roWritePublic.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var roDeletePublic = await SendSignedAsync(client, roSigner, clock.GetUtcNow(), HttpMethod.Delete, "http://localhost/s3/public/a.txt");
      await Assert.That(roDeletePublic.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var crossBucketExfil = await SendSignedAsync(
         client,
         rwSigner,
         clock.GetUtcNow(),
         HttpMethod.Put,
         "http://localhost/s3/public/exfil.txt",
         extraHeaders: new Dictionary<string, string> { ["x-amz-copy-source"] = "/secret/top.txt" });

      await Assert.That(crossBucketExfil.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var payload = Encoding.UTF8.GetBytes("md5-checked-payload");
      var badMd5Res = await SendSignedAsync(
         client,
         adminSigner,
         clock.GetUtcNow(),
         HttpMethod.Put,
         "http://localhost/s3/public/md5.txt",
         payload,
         "text/plain",
         new Dictionary<string, string> { ["Content-MD5"] = Convert.ToBase64String(new byte[16]) });

      await Assert.That(badMd5Res.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
      await Assert.That(await badMd5Res.Content.ReadAsStringAsync()).Contains("BadDigest");

#pragma warning disable CA5351
      var goodMd5 = Convert.ToBase64String(MD5.HashData(payload));
#pragma warning restore CA5351
      var goodMd5Res = await SendSignedAsync(
         client,
         adminSigner,
         clock.GetUtcNow(),
         HttpMethod.Put,
         "http://localhost/s3/public/md5.txt",
         payload,
         "text/plain",
         new Dictionary<string, string> { ["Content-MD5"] = goodMd5 });

      await Assert.That(goodMd5Res.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var badCopyEscape = await SendSignedAsync(
         client,
         adminSigner,
         clock.GetUtcNow(),
         HttpMethod.Put,
         "http://localhost/s3/public/bad-copy.txt",
         extraHeaders: new Dictionary<string, string> { ["x-amz-copy-source"] = "/public/%ZZ" });

      await Assert.That(badCopyEscape.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      var replaceCopy = await SendSignedAsync(
         client,
         adminSigner,
         clock.GetUtcNow(),
         HttpMethod.Put,
         "http://localhost/s3/public/replaced.txt",
         contentType: "text/plain",
         extraHeaders: new Dictionary<string, string>
         {
            ["x-amz-copy-source"] = "/public/a.txt",
            ["x-amz-metadata-directive"] = "REPLACE",
            ["x-amz-meta-owner"] = "s3-replace-test"
         });

      await Assert.That(replaceCopy.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var replacedHead = await SendSignedAsync(client, adminSigner, clock.GetUtcNow(), HttpMethod.Head, "http://localhost/s3/public/replaced.txt");
      await Assert.That(replacedHead.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(replacedHead.Headers.GetValues("x-amz-meta-owner").Single()).IsEqualTo("s3-replace-test");

      var startAfterRes = await SendSignedAsync(client, adminSigner, clock.GetUtcNow(), HttpMethod.Get, "http://localhost/s3/public?list-type=2&start-after=a.txt");
      await Assert.That(startAfterRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var listXml = await startAfterRes.Content.ReadAsStringAsync();
      await Assert.That(listXml).DoesNotContain("<Key>a.txt</Key>");
      await Assert.That(listXml).Contains("<Key>b.txt</Key>");

      var s3Ims = await SendSignedAsync(
         client,
         adminSigner,
         clock.GetUtcNow(),
         HttpMethod.Get,
         "http://localhost/s3/public/a.txt",
         extraHeaders: new Dictionary<string, string> { ["If-Modified-Since"] = clock.GetUtcNow().UtcDateTime.ToString("R", CultureInfo.InvariantCulture) });

      await Assert.That(s3Ims.StatusCode).IsEqualTo(HttpStatusCode.NotModified);
   }

   [Test]
   public async Task StorageHealthEndpointAndMaintenanceSweeperWorkAcrossStores()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-maint-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var builder = WebApplication.CreateBuilder();
         builder.WebHost.UseTestServer();
         builder.Services.AddBeskarStorage(s => s
            .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "mem", TimeProvider = clock }, isDefault: true)
            .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = Path.Combine(tempDir, "disk"), TimeProvider = clock })
            .AddSqliteStore(new SqliteBlobStoreOptions { Name = "sqlite", ConnectionString = $"Data Source={Path.Combine(tempDir, "blobs.db")}", TimeProvider = clock })
            .AddMaintenanceSweeper(new StorageMaintenanceOptions { TimeProvider = clock }));

         await using var app = builder.Build();
         app.MapBeskarStorageHealth("/health/storage");
         await app.StartAsync();

         var router = app.Services.GetRequiredService<IBlobStoreRouter>();
         var expOpts = new BlobPutOptions
         {
            ContentType = "text/plain",
            ExpiresAtUtc = clock.GetUtcNow().AddMinutes(5)
         };

         await router.PutAsync(BlobKey.Parse("e/1.txt"), Encoding.UTF8.GetBytes("m"), expOpts, "mem");
         await router.PutAsync(BlobKey.Parse("e/2.txt"), Encoding.UTF8.GetBytes("d"), expOpts, "disk");
         await router.PutAsync(BlobKey.Parse("e/3.txt"), Encoding.UTF8.GetBytes("s"), expOpts, "sqlite");

         clock.Advance(TimeSpan.FromMinutes(10));

         var sweeper = app.Services.GetRequiredService<StorageMaintenanceHostedService>();
         var removed = await sweeper.RunSweepOnceAsync();
         await Assert.That(removed).IsEqualTo(3);

         using var client = app.GetTestClient();
         var healthRes = await client.GetAsync("/health/storage");
         await Assert.That(healthRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
         using var healthDoc = JsonDocument.Parse(await healthRes.Content.ReadAsStringAsync());
         await Assert.That(healthDoc.RootElement.GetProperty("status").GetString()).IsEqualTo("healthy");
         await Assert.That(healthDoc.RootElement.GetProperty("stores").GetProperty("sqlite").GetProperty("healthy").GetBoolean()).IsTrue();

         var degradedBuilder = WebApplication.CreateBuilder();
         degradedBuilder.WebHost.UseTestServer();
         degradedBuilder.Services.AddBeskarStorage(s => s
            .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "ok" }, isDefault: true)
            .AddStore(_ => new UnhealthyTestBlobStore("down")));

         await using var degradedApp = degradedBuilder.Build();
         degradedApp.MapBeskarStorageHealth("/health/storage");
         await degradedApp.StartAsync();

         using var degradedClient = degradedApp.GetTestClient();
         var degradedRes = await degradedClient.GetAsync("/health/storage");
         await Assert.That(degradedRes.StatusCode).IsEqualTo(HttpStatusCode.ServiceUnavailable);
         using var degradedDoc = JsonDocument.Parse(await degradedRes.Content.ReadAsStringAsync());
         await Assert.That(degradedDoc.RootElement.GetProperty("status").GetString()).IsEqualTo("degraded");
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
   public async Task StaticAssetEndpointHonorsIfModifiedSince()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true)
         .ConfigureStaticAssets(new StaticAssetOptions
         {
            TimeProvider = clock,
            Sources =
            [
               StaticAssetSource.FromMemory(
                  new Dictionary<string, byte[]>(StringComparer.Ordinal)
                  {
                     ["app.css"] = Encoding.UTF8.GetBytes("body{color:#fff;}")
                  },
                  "/assets")
            ]
         }));

      await using var app = builder.Build();
      app.MapBeskarStaticAssets("/assets");
      await app.StartAsync();

      using var client = app.GetTestClient();
      var req = new HttpRequestMessage(HttpMethod.Get, "/assets/app.css");
      req.Headers.IfModifiedSince = clock.GetUtcNow();
      var res = await client.SendAsync(req);
      await Assert.That(res.StatusCode).IsEqualTo(HttpStatusCode.NotModified);
   }

   private static async Task<HttpResponseMessage> PutTextAsync(HttpClient client, string url, string body)
   {
      using var req = new HttpRequestMessage(HttpMethod.Put, url)
      {
         Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body))
      };
      req.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      var res = await client.SendAsync(req);
      await Assert.That(res.StatusCode).IsEqualTo(HttpStatusCode.Created);
      return res;
   }

   private static async Task<HttpResponseMessage> SendSignedAsync(
      HttpClient client,
      AwsSigV4Signer signer,
      DateTimeOffset utcNow,
      HttpMethod method,
      string url,
      byte[]? body = null,
      string? contentType = null,
      IReadOnlyDictionary<string, string>? extraHeaders = null)
   {
      using var req = new HttpRequestMessage(method, url);

      if (body is not null)
      {
         req.Content = new ByteArrayContent(body);

         if (!string.IsNullOrEmpty(contentType))
         {
            req.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
         }
      }
      else if (!string.IsNullOrEmpty(contentType))
      {
         req.Content = new ByteArrayContent([]);
         req.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
      }

      if (extraHeaders is not null)
      {
         foreach (var pair in extraHeaders)
         {
            if (string.Equals(pair.Key, "Content-MD5", StringComparison.OrdinalIgnoreCase) && req.Content is not null)
            {
               req.Content.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
            }
            else
            {
               req.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
            }
         }
      }

      var sha = body is null ? AwsSigV4Signer.EmptyPayloadSha256Hex : AwsSigV4Signer.ComputePayloadSha256Hex(body);
      signer.SignRequest(req, utcNow, sha);
      return await client.SendAsync(req);
   }
}
