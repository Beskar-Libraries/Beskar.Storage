using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Assets;
using Beskar.Storage.Hosting;
using Beskar.Storage.Routing;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;

namespace Beskar.Storage.Tests;

public sealed class StorageHttpDispatcherTests
{
   [Test]
   public async Task DispatcherHandlesCrudRangesConditionalsAssetsPresignHealthAndFallthroughWithoutAspNetCore()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));
      using var presignKey = new PresignKeyMaterial("p1", RandomNumberGenerator.GetBytes(32));
      using var signer = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://custom.local/files/api/storage/signed"),
         ActiveKeyId = "p1",
         Keys = [presignKey],
         TimeProvider = clock
      });

      var storeA = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "alpha", PresignSigner = signer, TimeProvider = clock });
      var storeB = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "beta", PresignSigner = signer, TimeProvider = clock });
      var router = new BlobStoreRouter([storeA, storeB], new BlobStoreRouterOptions { DefaultStoreName = "alpha", TimeProvider = clock });

      using var assets = new StaticAssetRegistry(new StaticAssetOptions
      {
         TimeProvider = clock,
         Sources =
         [
            StaticAssetSource.FromMemory(
               new Dictionary<string, byte[]>
               {
                  ["site.js"] = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("console.log('beskar');\n", 25)))
               },
               "/assets")
         ]
      });

      var dispatcher = new StorageHttpDispatcher(
         router,
         new StorageHostOptions
         {
            BasePath = "/files",
            ApiKey = "secret-token",
            RequireAuthForWrites = true
         },
         staticAssets: assets,
         presignSigner: signer);

      var unmatched = await dispatcher.TryHandleAsync(new StorageHttpRequest { Method = "GET", Path = "/host-custom/ping" });
      await Assert.That(unmatched).IsNull();

      await using (var unauthPut = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "PUT",
         Path = "/files/api/storage/blobs/alpha/docs/hello.txt",
         ContentType = "text/plain",
         Body = new MemoryStream(Encoding.UTF8.GetBytes("hello"))
      }), "unauthPut"))
      {
         await Assert.That(unauthPut.StatusCode).IsEqualTo(403);
      }

      string etag;

      await using (var putResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "PUT",
         Path = "/files/api/storage/blobs/alpha/docs/hello.txt",
         ContentType = "text/plain",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Authorization"] = "Bearer secret-token" },
         Body = new MemoryStream(Encoding.UTF8.GetBytes("0123456789ABCDEF"))
      }), "putResp"))
      {
         await Assert.That(putResp.StatusCode).IsEqualTo(201);
         etag = putResp.Headers["ETag"];
      }

      await using (var rangeResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/files/api/storage/blobs/alpha/docs/hello.txt",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Range"] = "bytes=-6" }
      }), "rangeResp"))
      {
         await Assert.That(rangeResp.StatusCode).IsEqualTo(206);
         await Assert.That(rangeResp.Headers["Content-Range"]).IsEqualTo("bytes 10-15/16");
         var body = Encoding.UTF8.GetString(await rangeResp.ReadBodyAsBytesAsync());
         await Assert.That(body).IsEqualTo("ABCDEF");
      }

      await using (var weakIfMatch = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "HEAD",
         Path = "/files/api/storage/blobs/alpha/docs/hello.txt",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["If-Match"] = $"W/{etag}" }
      }), "weakIfMatch"))
      {
         await Assert.That(weakIfMatch.StatusCode).IsEqualTo(412);
      }

      await using (var imsResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/files/api/storage/blobs/alpha/docs/hello.txt",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["If-Modified-Since"] = clock.GetUtcNow().UtcDateTime.ToString("R", CultureInfo.InvariantCulture)
         }
      }), "imsResp"))
      {
         await Assert.That(imsResp.StatusCode).IsEqualTo(304);
      }

      const string transferJson = "{\"sourceStore\":\"alpha\",\"sourceKey\":\"docs/hello.txt\",\"destinationStore\":\"beta\",\"destinationKey\":\"copied/hello.txt\"}";

      await using (var transferResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "POST",
         Path = "/files/api/storage/transfer",
         ContentType = "application/json",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "secret-token" },
         Body = new MemoryStream(Encoding.UTF8.GetBytes(transferJson))
      }), "transferResp"))
      {
         await Assert.That(transferResp.StatusCode).IsEqualTo(200);
      }

      const string presignJson = "{\"store\":\"beta\",\"key\":\"copied/hello.txt\",\"method\":\"GET\",\"expiresSeconds\":300}";
      string signedUrl;

      await using (var presignResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "POST",
         Path = "/files/api/storage/presign",
         ContentType = "application/json",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "secret-token" },
         Body = new MemoryStream(Encoding.UTF8.GetBytes(presignJson))
      }), "presignResp"))
      {
         await Assert.That(presignResp.StatusCode).IsEqualTo(200);
         using var doc = JsonDocument.Parse(await presignResp.ReadBodyAsBytesAsync());
         signedUrl = ResultAssert.RequireNotNull(doc.RootElement.GetProperty("url").GetString(), "signedUrl");
      }

      var signedUri = new Uri(signedUrl);

      await using (var signedExec = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = signedUri.AbsolutePath,
         Query = StorageHttpRequest.ParseQueryString(signedUri.Query)
      }), "signedExec"))
      {
         await Assert.That(signedExec.StatusCode).IsEqualTo(200);
         await Assert.That(Encoding.UTF8.GetString(await signedExec.ReadBodyAsBytesAsync())).IsEqualTo("0123456789ABCDEF");
      }

      await using (var assetResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/files/assets/site.js",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Accept-Encoding"] = "zstd, br" }
      }), "assetResp"))
      {
         await Assert.That(assetResp.StatusCode).IsEqualTo(200);
         await Assert.That(assetResp.Headers["Content-Encoding"]).IsEqualTo("zstd");
      }

      await using (var prefixDel = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "DELETE",
         Path = "/files/api/storage/prefix/alpha",
         Query = new Dictionary<string, string>(StringComparer.Ordinal) { ["prefix"] = "docs/" },
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "secret-token" }
      }), "prefixDel"))
      {
         await Assert.That(prefixDel.StatusCode).IsEqualTo(200);
         using var doc = JsonDocument.Parse(await prefixDel.ReadBodyAsBytesAsync());
         await Assert.That(doc.RootElement.GetProperty("deletedCount").GetInt32()).IsEqualTo(1);
      }

      await using (var healthResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/files/health/storage"
      }), "healthResp"))
      {
         await Assert.That(healthResp.StatusCode).IsEqualTo(200);
         using var doc = JsonDocument.Parse(await healthResp.ReadBodyAsBytesAsync());
         await Assert.That(doc.RootElement.GetProperty("status").GetString()).IsEqualTo("healthy");
      }
   }

   [Test]
   public async Task DispatcherFailsClosedWhenWriteAuthEnabledWithoutApiKeyOrCallback()
   {
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "mem" });
      var dispatcher = new StorageHttpDispatcher(router, new StorageHostOptions { RequireAuthForWrites = true });

      await using var resp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "PUT",
         Path = "/api/storage/blobs/mem/a.txt",
         ContentType = "text/plain",
         Body = new MemoryStream(Encoding.UTF8.GetBytes("blocked"))
      }), "resp");

      await Assert.That(resp.StatusCode).IsEqualTo(403);
   }
}
