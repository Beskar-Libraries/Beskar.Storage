using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Diagnostics;
using Beskar.Storage.Routing;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;

namespace Beskar.Storage.Tests;

public sealed class EnterpriseSecurityAndRfc9110Tests
{
   [Test]
   public async Task BlobKeyRejectsUnicodeBidiOverrideCharacters()
   {
      string[] spoofingKeys =
      [
         "uploads/invoice\u202Egpj.exe",
         "docs/report\u2066hidden.txt",
         "media/file\u2069name.png",
         "files/rtl\u200Fname.pdf",
         "files/alm\u061Cname.txt"
      ];

      for (var i = 0; i < spoofingKeys.Length; i++)
      {
         var res = BlobKey.TryCreate(spoofingKeys[i]);
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(StorageErrorCode.InvalidKey);
      }

      var valid = BlobKey.TryCreate("uploads/café-report-2026.pdf");
      await Assert.That(valid.HasValue).IsTrue();
   }

   [Test]
   public async Task ETagComparisonEnforcesRfc9110StrongVsWeakRules()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var memStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem", TimeProvider = clock });
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-etag-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         using var diskStore = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
         {
            Name = "disk",
            RootDirectory = tempDir,
            TimeProvider = clock
         });

         IBlobStore[] stores = [memStore, diskStore];
         var key = BlobKey.Parse("docs/rfc9110.txt");
         var bytes = Encoding.UTF8.GetBytes("strong vs weak etag payload");

         for (var i = 0; i < stores.Length; i++)
         {
            var store = stores[i];
            var put = ResultAssert.RequireSuccess(await store.PutAsync(key, bytes, new BlobPutOptions { ContentType = "text/plain" }));

            var strongTag = put.ETag;
            var weakTag = $"W/{strongTag}";

            await Assert.That(StorageHeaderSanitizer.ETagMatches(weakTag, strongTag, strongComparison: false)).IsTrue();
            await Assert.That(StorageHeaderSanitizer.ETagMatches(weakTag, strongTag, strongComparison: true)).IsFalse();
            await Assert.That(StorageHeaderSanitizer.ETagMatches(strongTag, strongTag, strongComparison: true)).IsTrue();

            var weakIfMatchRead = await store.OpenReadAsync(key, new BlobReadOptions { IfMatchETag = weakTag });
            await Assert.That(weakIfMatchRead.Failed).IsTrue();
            await Assert.That(weakIfMatchRead.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

            var weakIfNoneMatchRead = await store.OpenReadAsync(key, new BlobReadOptions { IfNoneMatchETag = weakTag });
            await using (var notMod = ResultAssert.RequireSuccess(weakIfNoneMatchRead))
            {
               await Assert.That(notMod.NotModified).IsTrue();
            }

            var weakIfMatchPut = await store.PutAsync(key, bytes, new BlobPutOptions
            {
               ContentType = "text/plain",
               WriteMode = BlobWriteMode.IfMatch,
               IfMatchETag = weakTag
            });

            await Assert.That(weakIfMatchPut.Failed).IsTrue();
            await Assert.That(weakIfMatchPut.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

            var weakIfMatchDel = await store.DeleteAsync(key, ifMatchETag: weakTag);
            await Assert.That(weakIfMatchDel.Failed).IsTrue();
            await Assert.That(weakIfMatchDel.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);
         }
      }
      finally
      {
         if (Directory.Exists(tempDir))
         {
            Directory.Delete(tempDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task ConditionalDateHeadersEnforceIfModifiedSinceAndIfUnmodifiedSince()
   {
      var t0 = new DateTimeOffset(2026, 6, 1, 12, 0, 10, 450, TimeSpan.Zero);
      var clock = new FakeClock(t0);
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem", TimeProvider = clock });
      var key = BlobKey.Parse("docs/dated.txt");
      var put = ResultAssert.RequireSuccess(await store.PutAsync(key, Encoding.UTF8.GetBytes("dated-content"), new BlobPutOptions { ContentType = "text/plain" }));

      var sameSecond = new DateTimeOffset(2026, 6, 1, 12, 0, 10, TimeSpan.Zero);
      await using (var imsEqual = ResultAssert.RequireSuccess(await store.OpenReadAsync(key, new BlobReadOptions { IfModifiedSince = sameSecond })))
      {
         await Assert.That(imsEqual.NotModified).IsTrue();
      }

      await using (var imsOlder = ResultAssert.RequireSuccess(await store.OpenReadAsync(key, new BlobReadOptions { IfModifiedSince = sameSecond.AddSeconds(-1) })))
      {
         await Assert.That(imsOlder.NotModified).IsFalse();
      }

      var iusOlder = await store.OpenReadAsync(key, new BlobReadOptions { IfUnmodifiedSince = sameSecond.AddSeconds(-1) });
      await Assert.That(iusOlder.Failed).IsTrue();
      await Assert.That(iusOlder.Error.Code).IsEqualTo(StorageErrorCode.PreconditionFailed);

      await using (var iusSupersededByIfMatch = ResultAssert.RequireSuccess(await store.OpenReadAsync(key, new BlobReadOptions
      {
         IfMatchETag = put.ETag,
         IfUnmodifiedSince = sameSecond.AddSeconds(-5)
      })))
      {
         await Assert.That(iusSupersededByIfMatch.NotModified).IsFalse();
      }

      await using (var imsSupersededByIfNoneMatch = ResultAssert.RequireSuccess(await store.OpenReadAsync(key, new BlobReadOptions
      {
         IfNoneMatchETag = "\"non-matching-etag\"",
         IfModifiedSince = sameSecond.AddSeconds(5)
      })))
      {
         await Assert.That(imsSupersededByIfNoneMatch.NotModified).IsFalse();
      }
   }

   [Test]
   public async Task StaticAssetRegistrySkipsDotFilesAndExternalDirectoryJunctionsByDefault()
   {
      var baseDir = Path.Combine(Path.GetTempPath(), $"beskar-assets-sec-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      var webRoot = Path.Combine(baseDir, "wwwroot");
      var outsideDir = Path.Combine(baseDir, "outside-secret");
      var gitDir = Path.Combine(webRoot, ".git");
      Directory.CreateDirectory(webRoot);
      Directory.CreateDirectory(outsideDir);
      Directory.CreateDirectory(gitDir);

      try
      {
         await File.WriteAllTextAsync(Path.Combine(webRoot, "app.js"), "console.log('ok');");
         await File.WriteAllTextAsync(Path.Combine(webRoot, ".env"), "SECRET=leaked");
         await File.WriteAllTextAsync(Path.Combine(gitDir, "config"), "[core]");
         await File.WriteAllTextAsync(Path.Combine(outsideDir, "passwd.txt"), "root:x:0:0");

         var junctionPath = Path.Combine(webRoot, "escape-dir");
         var linkCreated = TryCreateDirectoryLink(junctionPath, outsideDir);

         using var defaultRegistry = new StaticAssetRegistry(new StaticAssetOptions
         {
            Sources = [StaticAssetSource.FromDirectory(webRoot, "/assets")]
         });

         await Assert.That(defaultRegistry.TryResolve("/assets/app.js", "br", out _)).IsTrue();
         await Assert.That(defaultRegistry.TryResolve("/assets/.env", "br", out _)).IsFalse();
         await Assert.That(defaultRegistry.TryResolve("/assets/.git/config", "br", out _)).IsFalse();

         if (linkCreated)
         {
            await Assert.That(defaultRegistry.TryResolve("/assets/escape-dir/passwd.txt", "br", out _)).IsFalse();
         }

         using var dotIncludedRegistry = new StaticAssetRegistry(new StaticAssetOptions
         {
            IncludeDotFiles = true,
            Sources = [StaticAssetSource.FromDirectory(webRoot, "/assets")]
         });

         await Assert.That(dotIncludedRegistry.TryResolve("/assets/.env", "br", out _)).IsTrue();
      }
      finally
      {
         if (Directory.Exists(baseDir))
         {
            var junctionPath = Path.Combine(webRoot, "escape-dir");

            if (Directory.Exists(junctionPath))
            {
               Directory.Delete(junctionPath, recursive: false);
            }

            Directory.Delete(baseDir, recursive: true);
         }
      }
   }

   [Test]
   public async Task ResponsiveImageSetRenderPictureHtmlEscapesMaliciousAttributes()
   {
      var set = new ResponsiveImageSet(
         OriginalUrl: "/media/local/hero.png",
         FallbackSrc: "/media/local/hero.png?w=800&fmt=jpeg",
         IntrinsicWidth: 1600,
         IntrinsicHeight: 900,
         SizesAttribute: "(max-width: 800px) 100vw, 800px",
         SrcSetByMimeType: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["image/avif"] = "/media/local/hero.png?w=400&fmt=avif 400w, /media/local/hero.png?w=800&fmt=avif 800w",
            ["image/webp"] = "/media/local/hero.png?w=400&fmt=webp 400w, /media/local/hero.png?w=800&fmt=webp 800w"
         },
         Variants: []);

      var html = set.RenderPictureHtml("\" onerror=\"alert(1)\" <script>", "hero\" onclick=\"evil()");

      await Assert.That(html).Contains("<picture>");
      await Assert.That(html).Contains("type=\"image/avif\"");
      await Assert.That(html).Contains("type=\"image/webp\"");
      await Assert.That(html).Contains("loading=\"lazy\"");
      await Assert.That(html).Contains("decoding=\"async\"");
      await Assert.That(html).Contains("width=\"1600\"");
      await Assert.That(html).Contains("height=\"900\"");
      await Assert.That(html).DoesNotContain("<script>");
      await Assert.That(html).DoesNotContain("\" onerror=\"");
      await Assert.That(html).DoesNotContain("\" onclick=\"");
      await Assert.That(html).Contains("&quot;");
      await Assert.That(html).Contains("&lt;script&gt;");
   }

   [Test]
   public async Task BlobStoreRouterEmitsOpenTelemetryActivitySpans()
   {
      var captured = new ConcurrentBag<Activity>();
      using var listener = new ActivityListener
      {
         ShouldListenTo = source => string.Equals(source.Name, StorageMetrics.ActivitySourceName, StringComparison.Ordinal),
         Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
         ActivityStopped = activity =>
         {
            if (string.Equals(activity.GetTagItem("storage.store") as string, "otel", StringComparison.Ordinal))
            {
               captured.Add(activity);
            }
         }
      };

      ActivitySource.AddActivityListener(listener);

      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "otel" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "otel" });
      var key = BlobKey.Parse("traces/sample.txt");

      var put = await router.PutAsync(key, Encoding.UTF8.GetBytes("otel-body"), new BlobPutOptions { ContentType = "text/plain" });
      await Assert.That(put.HasValue).IsTrue();

      await using (var read = ResultAssert.RequireSuccess(await router.OpenReadAsync(key)))
      {
         await Assert.That(read.Metadata.Key).IsEqualTo(key);
      }

      var missing = await router.OpenReadAsync(BlobKey.Parse("traces/missing.txt"));
      await Assert.That(missing.Failed).IsTrue();

      var del = await router.DeleteAsync(key);
      await Assert.That(del.HasValue).IsTrue();

      await Assert.That(captured.Count).IsGreaterThanOrEqualTo(4);
      await Assert.That(captured.Any(a => a.OperationName == "storage.put" && a.Status == ActivityStatusCode.Ok)).IsTrue();
      await Assert.That(captured.Any(a => a.OperationName == "storage.get" && a.Status == ActivityStatusCode.Ok)).IsTrue();
      await Assert.That(captured.Any(a => a.OperationName == "storage.get" && a.Status == ActivityStatusCode.Error)).IsTrue();
      await Assert.That(captured.Any(a => a.OperationName == "storage.delete" && a.Status == ActivityStatusCode.Ok)).IsTrue();
   }

   [Test]
   public async Task CachingStoreForwardsSweepExpiredToCacheAndOrigin()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var origin = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "origin", TimeProvider = clock });
      var cache = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache", TimeProvider = clock });
      using var cachedStore = new CachingBlobStore(origin, cache, new CachingBlobStoreOptions
      {
         Name = "cached",
         CacheTtl = TimeSpan.FromMinutes(1),
         TimeProvider = clock
      });

      var key = BlobKey.Parse("temp/ephemeral.txt");
      var put = await cachedStore.PutAsync(key, Encoding.UTF8.GetBytes("short-lived"), new BlobPutOptions
      {
         ContentType = "text/plain",
         ExpiresAtUtc = clock.GetUtcNow().AddMinutes(1)
      });

      await Assert.That(put.HasValue).IsTrue();

      await using (var read = ResultAssert.RequireSuccess(await cachedStore.OpenReadAsync(key)))
      {
         await Assert.That(read.Metadata.Key).IsEqualTo(key);
      }

      clock.Advance(TimeSpan.FromMinutes(2));

      ISweepableBlobStore sweepable = cachedStore;
      var removed = await sweepable.SweepExpiredAsync();
      await Assert.That(removed).IsGreaterThanOrEqualTo(2);
      await Assert.That(ResultAssert.RequireSuccess(await origin.ExistsAsync(key))).IsFalse();
      await Assert.That(ResultAssert.RequireSuccess(await cache.ExistsAsync(key))).IsFalse();
   }

   private static bool TryCreateDirectoryLink(string linkPath, string targetPath)
   {
      try
      {
         Directory.CreateSymbolicLink(linkPath, targetPath);
         return true;
      }
      catch
      {
      }

      if (OperatingSystem.IsWindows())
      {
         try
         {
            using var proc = Process.Start(new ProcessStartInfo
            {
               FileName = "cmd.exe",
               Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
               CreateNoWindow = true,
               UseShellExecute = false
            });

            proc?.WaitForExit(5000);
            return proc is not null && proc.ExitCode == 0 && Directory.Exists(linkPath);
         }
         catch
         {
         }
      }

      return false;
   }
}
