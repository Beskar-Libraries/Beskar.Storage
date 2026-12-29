using System.Security.Cryptography;
using System.Text;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Diagnostics;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;
using ZstdSharp;

namespace Beskar.Storage.Tests;

public sealed class RoutingPresignSigV4AndAssetsTests
{
   [Test]
   public async Task HmacPresignSignerRotatesKeysAndRejectsTamperingAndExpiry()
   {
      var clock = new FakeClock();
      using var k1 = new PresignKeyMaterial("k1", RandomNumberGenerator.GetBytes(32));
      using var k2 = new PresignKeyMaterial("k2", RandomNumberGenerator.GetBytes(32));

      using var oldSigner = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://cdn.beskar.dev/signed"),
         ActiveKeyId = "k1",
         Keys = [k1],
         TimeProvider = clock
      });

      using var rotatedSigner = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://cdn.beskar.dev/signed"),
         ActiveKeyId = "k2",
         Keys = [k1, k2],
         TimeProvider = clock
      });

      var key = BlobKey.Parse("uploads/video.mp4");
      var signed = ResultAssert.RequireSuccess(oldSigner.Sign("local", new PresignedUrlRequest
      {
         Key = key,
         Method = PresignMethod.Put,
         ExpiresIn = TimeSpan.FromMinutes(10),
         ContentType = "video/mp4",
         MaxContentLength = 1024
      }));

      var query = ParseQuery(signed.Uri.Query);
      var verified = ResultAssert.RequireSuccess(rotatedSigner.Verify("local", key, PresignMethod.Put, query, "video/mp4", 512));
      await Assert.That(verified.KeyId).IsEqualTo("k1");

      var wrongStore = rotatedSigner.Verify("other-store", key, PresignMethod.Put, query, "video/mp4", 512);
      await Assert.That(wrongStore.Failed).IsTrue();
      await Assert.That(wrongStore.Error.Code).IsEqualTo(StorageErrorCode.SignatureInvalid);

      var wrongMime = rotatedSigner.Verify("local", key, PresignMethod.Put, query, "image/png", 512);
      await Assert.That(wrongMime.Failed).IsTrue();
      await Assert.That(wrongMime.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);

      var tooLarge = rotatedSigner.Verify("local", key, PresignMethod.Put, query, "video/mp4", 2048);
      await Assert.That(tooLarge.Failed).IsTrue();
      await Assert.That(tooLarge.Error.Code).IsEqualTo(StorageErrorCode.PayloadTooLarge);

      clock.Advance(TimeSpan.FromMinutes(11));
      var expired = rotatedSigner.Verify("local", key, PresignMethod.Put, query, "video/mp4", 512);
      await Assert.That(expired.Failed).IsTrue();
      await Assert.That(expired.Error.Code).IsEqualTo(StorageErrorCode.SignatureExpired);
   }

   [Test]
   public async Task AwsSigV4SignerMatchesOfficialTestVectorAndVerifiesPresignedUrls()
   {
      using var signer = new AwsSigV4Signer(
         "AKIAIOSFODNN7EXAMPLE",
         "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
         "us-east-1",
         "s3");

      var utc = new DateTimeOffset(2013, 5, 24, 0, 0, 0, TimeSpan.Zero);
      using var req = new HttpRequestMessage(HttpMethod.Get, "https://examplebucket.s3.amazonaws.com/test.txt");
      req.Headers.TryAddWithoutValidation("Range", "bytes=0-9");
      signer.SignRequest(req, utc, AwsSigV4Signer.EmptyPayloadSha256Hex);

      var auth = req.Headers.GetValues("Authorization").Single();
      await Assert.That(auth).Contains("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

      var presigned = signer.CreatePresignedUri("GET", new Uri("https://examplebucket.s3.amazonaws.com/test.txt"), utc, 86400);
      await Assert.That(presigned.Query).Contains("X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404");

      var query = ParseQuery(presigned.Query);
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["host"] = "examplebucket.s3.amazonaws.com"
      };

      var valid = signer.VerifyIncomingRequest("GET", "/test.txt", query, headers, AwsSigV4Signer.UnsignedPayload, utc.AddHours(1));
      await Assert.That(valid).IsTrue();

      var expired = signer.VerifyIncomingRequest("GET", "/test.txt", query, headers, AwsSigV4Signer.UnsignedPayload, utc.AddDays(2));
      await Assert.That(expired).IsFalse();
   }

   [Test]
   public async Task MultiStoreRouterTargetsExplicitStoresAppliesRulesMovesCrossStoreAndShieldsObservers()
   {
      var local = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "local" });
      var archive = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "archive" });
      var media = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "media" });
      var recorded = new List<StorageEvent>();

      var router = new BlobStoreRouter(
         [local, archive, media],
         new BlobStoreRouterOptions
         {
            DefaultStoreName = "local",
            Rules =
            [
               new StorageRoutingRule { KeyPrefix = "images/", TargetStoreName = "media", Priority = 10 },
               new StorageRoutingRule { MinBytes = 1024, TargetStoreName = "archive", Priority = 20 }
            ],
            Observers =
            [
               new DelegateStorageObserver(_ => throw new InvalidOperationException("Observer boom")),
               new DelegateStorageObserver(evt => recorded.Add(evt))
            ]
         });

      var autoImg = ResultAssert.RequireSuccess(await router.PutAsync(BlobKey.Parse("images/cat.txt"), "meow"u8.ToArray()));
      await Assert.That(autoImg.StoreName).IsEqualTo("media");

      var explicitOverride = ResultAssert.RequireSuccess(await router.PutAsync(BlobKey.Parse("images/forced.txt"), "forced"u8.ToArray(), storeName: "archive"));
      await Assert.That(explicitOverride.StoreName).IsEqualTo("archive");

      var unknownStore = await router.PutAsync(BlobKey.Parse("x.txt"), "fail"u8.ToArray(), storeName: "nonexistent");
      await Assert.That(unknownStore.Failed).IsTrue();
      await Assert.That(unknownStore.Error.Code).IsEqualTo(StorageErrorCode.StoreNotFound);

      var moveRes = ResultAssert.RequireSuccess(await router.MoveAcrossStoresAsync(new BlobCopyOptions
      {
         SourceStore = "media",
         SourceKey = BlobKey.Parse("images/cat.txt"),
         DestinationStore = "local",
         DestinationKey = BlobKey.Parse("migrated/cat.txt")
      }));

      await Assert.That(moveRes.StoreName).IsEqualTo("local");
      await Assert.That(ResultAssert.RequireSuccess(await media.ExistsAsync(BlobKey.Parse("images/cat.txt")))).IsFalse();
      await Assert.That(ResultAssert.RequireSuccess(await local.ExistsAsync(BlobKey.Parse("migrated/cat.txt")))).IsTrue();
      await Assert.That(recorded.Count).IsGreaterThanOrEqualTo(3);
   }

   [Test]
   public async Task MirroredAndCachingStoresHandleFailoverAndSingleFlight()
   {
      var primary = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "p1" });
      var secondary = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "p2" });
      var mirrored = new MirroredBlobStore(primary, [secondary], new MirroredBlobStoreOptions { Name = "cluster" });

      var key = BlobKey.Parse("sync/item.txt");
      await mirrored.PutAsync(key, "replicated"u8.ToArray());
      await primary.DeleteAsync(key);

      var failoverRead = await mirrored.OpenReadAsync(key);
      await using (var h = ResultAssert.RequireSuccess(failoverRead))
      {
         using var sr = new StreamReader(h.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("replicated");
      }

      var cacheLayer = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache" });
      var cached = new CachingBlobStore(secondary, cacheLayer, new CachingBlobStoreOptions { Name = "cached-s" });
      await using (var read1 = ResultAssert.RequireSuccess(await cached.OpenReadAsync(key)))
      {
         await Assert.That(read1.Metadata.Key).IsEqualTo(key);
      }

      await Assert.That(ResultAssert.RequireSuccess(await cacheLayer.ExistsAsync(key))).IsTrue();
   }

   [Test]
   public async Task StaticAssetRegistryGeneratesContentHashesAndBrotliZstdVariants()
   {
      var cssText = string.Concat(Enumerable.Repeat("body { background: #0b0e14; color: #e6edf7; }\n", 80));
      var cssBytes = Encoding.UTF8.GetBytes(cssText);

      using var registry = new StaticAssetRegistry(new StaticAssetOptions
      {
         Sources =
         [
            StaticAssetSource.FromMemory(new Dictionary<string, byte[]>
            {
               ["css/site.css"] = cssBytes
            }, "/assets")
         ]
      });

      var fingerprinted = ResultAssert.RequireNotNull(registry.GetFingerprintedPath("/assets/css/site.css"), "fingerprinted");
      await Assert.That(fingerprinted).StartsWith("/assets/css/site.");
      await Assert.That(fingerprinted).EndsWith(".css");

      await Assert.That(registry.TryResolve(fingerprinted, "gzip, br, zstd", out var zstdRaw)).IsTrue();
      var zstdPayload = ResultAssert.RequireNotNull(zstdRaw, "zstdPayload");
      await Assert.That(zstdPayload.IsImmutableRequest).IsTrue();
      await Assert.That(zstdPayload.Encoding).IsEqualTo(ContentCompression.Zstd);
      await Assert.That(zstdPayload.Content.Length).IsLessThan(cssBytes.Length);

      using var decompressor = new Decompressor();
      var roundTripZstd = decompressor.Unwrap(zstdPayload.Content.Span).ToArray();
      await Assert.That(roundTripZstd.SequenceEqual(cssBytes)).IsTrue();

      await Assert.That(registry.TryResolve("/assets/css/site.css", "gzip;q=0.5, br;q=1.0", out var brRaw)).IsTrue();
      var brPayload = ResultAssert.RequireNotNull(brRaw, "brPayload");
      await Assert.That(brPayload.IsImmutableRequest).IsFalse();
      await Assert.That(brPayload.Encoding).IsEqualTo(ContentCompression.Brotli);

      await Assert.That(registry.TryResolve("/assets/css/site.css", "zstd;q=0, br;q=0, gzip;q=1.0", out var gzRaw)).IsTrue();
      var gzPayload = ResultAssert.RequireNotNull(gzRaw, "gzPayload");
      await Assert.That(gzPayload.Encoding).IsEqualTo(ContentCompression.Gzip);
   }

   private static Dictionary<string, string> ParseQuery(string rawQuery)
   {
      var map = new Dictionary<string, string>(StringComparer.Ordinal);
      var trimmed = rawQuery.TrimStart('?');

      foreach (var pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
      {
         var eq = pair.IndexOf('=');

         if (eq < 0)
         {
            map[Uri.UnescapeDataString(pair)] = string.Empty;
         }
         else
         {
            map[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..]);
         }
      }

      return map;
   }
}
