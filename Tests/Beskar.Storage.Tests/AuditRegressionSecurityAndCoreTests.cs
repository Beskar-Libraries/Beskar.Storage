using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Hosting;
using Beskar.Storage.Media;
using Beskar.Storage.Mime;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Tests;

public sealed class AuditRegressionSecurityAndCoreTests
{
   [Test]
   public async Task BlobKeyRejectsSpacedWindowsDeviceNamesUnpairedSurrogatesAndEmptyCombineChild()
   {
      string[] badKeys =
      [
         "uploads/CON .txt",
         "uploads/NUL .png",
         "uploads/COM1 .dat",
         "uploads/CONIN$.txt",
         "uploads/CONOUT$.txt",
         "uploads/COM\u00B9.txt",
         "uploads/LPT\u00B2.txt",
         "uploads/bad\uD800surrogate.txt",
         "uploads/bad\uDC00surrogate.txt"
      ];

      for (var i = 0; i < badKeys.Length; i++)
      {
         var res = BlobKey.TryCreate(badKeys[i]);
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(StorageErrorCode.InvalidKey);
      }

      var emptyChild = BlobKey.Combine("avatars", "");
      await Assert.That(emptyChild.Failed).IsTrue();

      var slashChild = BlobKey.Combine("avatars", "///");
      await Assert.That(slashChild.Failed).IsTrue();

      var defaultChild = BlobKey.Combine("avatars", default(BlobKey));
      await Assert.That(defaultChild.Failed).IsTrue();
   }

   [Test]
   public async Task HeaderSanitizerRejectsControlAndNonAsciiAndEnforcesStrictMultipartETags()
   {
      await Assert.That(StorageHeaderSanitizer.IsSafeOptionalHeaderValue("inline\x01bad")).IsFalse();
      await Assert.That(StorageHeaderSanitizer.IsSafeOptionalHeaderValue("inline\x7Fbad")).IsFalse();
      await Assert.That(StorageHeaderSanitizer.IsSafeOptionalHeaderValue("inline; filename=café.txt")).IsFalse();
      await Assert.That(StorageHeaderSanitizer.IsSafeOptionalHeaderValue("inline; filename=\"report.txt\"")).IsTrue();

      await Assert.That(StorageHeaderSanitizer.ETagMatches("\"a,b\", \"c\"", "\"a,b\"", strongComparison: true)).IsTrue();
      await Assert.That(StorageHeaderSanitizer.ETagMatches("\"a,b\"", "\"a\"", strongComparison: true)).IsFalse();

      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-mp-etag-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         var mem = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem" });
         using var disk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempDir });
         IMultipartBlobStore[] stores = [mem, disk];

         foreach (var store in stores)
         {
            var key = BlobKey.Parse("mp/file.txt");
            var init = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(key));
            using var partStream = new MemoryStream("part-data"u8.ToArray());
            var uploaded = ResultAssert.RequireSuccess(await store.UploadPartAsync(init.UploadId, key, 1, partStream));
            await Assert.That(uploaded.ETag).IsNotEmpty();

            var wildcardComplete = await store.CompleteMultipartUploadAsync(
               init.UploadId,
               key,
               [new MultipartPartInfo(1, "*", 9)]);

            await Assert.That(wildcardComplete.Failed).IsTrue();
            await Assert.That(wildcardComplete.Error.Code).IsEqualTo(StorageErrorCode.ChecksumMismatch);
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
   public async Task LocalDiskAbortMultipartRejectsMismatchedKeyAndStoresRejectControlCharContentType()
   {
      var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-abort-{Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)}");
      Directory.CreateDirectory(tempDir);

      try
      {
         using var disk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempDir });
         var mem = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem" });

         var keyA = BlobKey.Parse("uploads/a.txt");
         var keyB = BlobKey.Parse("uploads/b.txt");
         var init = ResultAssert.RequireSuccess(await disk.InitiateMultipartUploadAsync(keyA));
         using var part = new MemoryStream("hello"u8.ToArray());
         var partRes = ResultAssert.RequireSuccess(await disk.UploadPartAsync(init.UploadId, keyA, 1, part));

         var wrongAbort = await disk.AbortMultipartUploadAsync(init.UploadId, keyB);
         await Assert.That(wrongAbort.Failed).IsTrue();

         var completeAfterWrongAbort = await disk.CompleteMultipartUploadAsync(init.UploadId, keyA, [partRes]);
         await Assert.That(completeAfterWrongAbort.IsSuccess).IsTrue();

         IBlobStore[] stores = [mem, disk];

         foreach (var store in stores)
         {
            var crlfCt = await store.PutAsync(
               BlobKey.Parse("sec/crlf.txt"),
               "hello"u8.ToArray(),
               new BlobPutOptions
               {
                  ContentType = "text/plain\r\nSet-Cookie: pwn=1",
                  VerifyMagicBytes = false
               });

            await Assert.That(crlfCt.Failed).IsTrue();
            await Assert.That(crlfCt.Error.Code).IsEqualTo(StorageErrorCode.InvalidArgument);

            var zeroMax = await store.PutAsync(
               BlobKey.Parse("sec/zero.txt"),
               "hello"u8.ToArray(),
               new BlobPutOptions { MaxBytes = 0 });

            await Assert.That(zeroMax.Failed).IsTrue();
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
   public async Task MimeInspectorBlocksActiveXmlSvgBypassesCrlfAndAppliesCharsetStrippedPolicy()
   {
      var inspector = new MagicMimeInspector();

      string[] dangerousPayloads =
      [
         "<!DOCTYPE svg><svg><script>alert(1)</script></svg>",
         "<?xml-stylesheet type=\"text/xsl\" href=\"evil.xsl\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
         "<svg xmlns:s=\"http://www.w3.org/2000/svg\"><s:script>alert(1)</s:script></svg>",
         "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:h=\"http://www.w3.org/1999/xhtml\"><h:script>alert(1)</h:script></svg>",
         "<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"&#106;avascript:alert(1)\">x</a></svg>",
         new string(' ', 4100) + "<script>alert(1)</script>",
         "<svg xmlns=\"http://www.w3.org/2000/svg\"><!--" + new string('a', 4200) + "--><script>alert(1)</script></svg>"
      ];

      for (var i = 0; i < dangerousPayloads.Length; i++)
      {
         var payloadBytes = Encoding.UTF8.GetBytes(dangerousPayloads[i]);
         var headerSlice = payloadBytes.Length > MagicMimeInspector.RecommendedHeaderBytes
            ? payloadBytes[..MagicMimeInspector.RecommendedHeaderBytes]
            : payloadBytes;
         var res = inspector.Verify(headerSlice, BlobKey.Parse($"svg/bypass-{i}.svg"), "image/svg+xml");
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);
      }

      var utf16Svg = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("<svg onload=\"alert(1)\"></svg>")).ToArray();
      var utf16Res = inspector.Verify(utf16Svg, BlobKey.Parse("svg/utf16.svg"), "image/svg+xml");
      await Assert.That(utf16Res.Failed).IsTrue();
      await Assert.That(utf16Res.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var mathml = inspector.Verify("<math xmlns=\"http://www.w3.org/1998/Math/MathML\"><mi>x</mi></math>"u8, BlobKey.Parse("doc/eq.mml"), "application/mathml+xml");
      await Assert.That(mathml.Failed).IsTrue();

      var crlfDeclared = inspector.Verify("hello"u8, BlobKey.Parse("doc/a.txt"), "text/plain\r\nX-Evil: 1");
      await Assert.That(crlfDeclared.Failed).IsTrue();

      var denyJsInspector = new MagicMimeInspector(new MimePolicy
      {
         DeniedMimeTypes = ["text/javascript"]
      });

      var deniedJs = denyJsInspector.Verify("console.log(1);"u8, BlobKey.Parse("app.js"), null);
      await Assert.That(deniedJs.Failed).IsTrue();
      await Assert.That(deniedJs.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var allowTextInspector = new MagicMimeInspector(new MimePolicy
      {
         AllowedMimeTypes = ["text/plain"]
      });

      var allowedTxt = allowTextInspector.Verify("hello plain text"u8, BlobKey.Parse("notes.txt"), null);
      await Assert.That(allowedTxt.IsSuccess).IsTrue();
   }

   [Test]
   public async Task ImageProberHandlesLosslessWebPAndRejectsDecoyAvifIspeBox()
   {
      var vp8l = new byte[25];
      "RIFF"u8.CopyTo(vp8l);
      "WEBP"u8.CopyTo(vp8l.AsSpan(8));
      "VP8L"u8.CopyTo(vp8l.AsSpan(12));
      vp8l[20] = 0x2F;
      uint bits = 99u | (49u << 14) | (1u << 28);
      BinaryPrimitives.WriteUInt32LittleEndian(vp8l.AsSpan(21), bits);

      var webpRes = ResultAssert.RequireSuccess(ImageHeaderProber.Probe(vp8l));
      await Assert.That(webpRes.Width).IsEqualTo(100);
      await Assert.That(webpRes.Height).IsEqualTo(50);
      await Assert.That(webpRes.HasAlpha).IsTrue();

      var decoyAvif = BuildAvifWithDecoyFreeBoxIspe(decoyW: 1, decoyH: 1, realW: 20000, realH: 20000);
      var avifRes = ResultAssert.RequireSuccess(ImageHeaderProber.Probe(decoyAvif));
      await Assert.That(avifRes.Width).IsEqualTo(20000);
      await Assert.That(avifRes.Height).IsEqualTo(20000);
   }

   [Test]
   public async Task MediaPipelineFailsClosedOnProbeFailureOverflowNaNAndMissingSigningKey()
   {
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "media" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "media" });
      var key = BlobKey.Parse("img/pic.png");
      byte[] minimalPng =
      [
         0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
         0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
         0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x20,
         0x08, 0x06, 0x00, 0x00, 0x00
      ];
      await store.PutAsync(key, minimalPng, new BlobPutOptions { ContentType = "image/png" });

      var failingProber = new FailingProbeImageProcessor();
      using var failProbePipeline = new ResponsiveMediaPipeline(
         router,
         failingProber,
         new MediaPipelineOptions
         {
            RequireSignatureForAdHocTransforms = false
         });

      var bombAttempt = await failProbePipeline.GetOrCreateAsync("media", key, new ImageTransformSpec { Width = 32 });
      await Assert.That(bombAttempt.Failed).IsTrue();
      await Assert.That(failingProber.TransformCallCount).IsEqualTo(0);

      using var defaultPipeline = new ResponsiveMediaPipeline(
         router,
         new StubImageProcessor(),
         new MediaPipelineOptions
         {
            RequireSignatureForAdHocTransforms = true,
            TransformSigningKey = null
         });

      var noKeyAdHoc = defaultPipeline.VerifyTransformSignature("media", key, new ImageTransformSpec { Width = 200 }, null, null, null);
      await Assert.That(noKeyAdHoc.Failed).IsTrue();
      await Assert.That(noKeyAdHoc.Error.Code).IsEqualTo(StorageErrorCode.Unauthorized);

      using var allowWidthPipeline = new ResponsiveMediaPipeline(
         router,
         new StubImageProcessor(),
         new MediaPipelineOptions
         {
            RequireSignatureForAdHocTransforms = false,
            AllowedAdHocWidths = new HashSet<int> { 320, 640 }
         });

      var heightOnlyBypass = allowWidthPipeline.VerifyTransformSignature("media", key, new ImageTransformSpec { Height = 2000 }, null, null, null);
      await Assert.That(heightOnlyBypass.Failed).IsTrue();

      var overflowSpec = new ImageTransformSpec { Width = 1_073_741_824, Dpr = 2 };
      var overflowRes = await allowWidthPipeline.GetOrCreateAsync("media", key, overflowSpec);
      await Assert.That(overflowRes.Failed).IsTrue();

      var nanFocalRes = await allowWidthPipeline.GetOrCreateAsync("media", key, new ImageTransformSpec { Width = 320, FocalX = double.NaN });
      await Assert.That(nanFocalRes.Failed).IsTrue();

      using var signingKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));
      using var signedPipeline = new ResponsiveMediaPipeline(
         router,
         new StubImageProcessor(),
         new MediaPipelineOptions
         {
            TransformSigningKey = signingKey,
            RequireSignatureForAdHocTransforms = true
         });

      var presetSpec = signedPipeline.Presets["avatar-sm"].Transform;
      var strippedSigWithExp = signedPipeline.VerifyTransformSignature("media", key, presetSpec, "avatar-sm", signature: null, expiresUnixMs: 1);
      await Assert.That(strippedSigWithExp.Failed).IsTrue();

      var tamperedFormat = presetSpec with { Format = ImageOutputFormat.Avif };
      var formatBypass = signedPipeline.VerifyTransformSignature("media", key, tamperedFormat, "avatar-sm", null, null);
      await Assert.That(formatBypass.Failed).IsTrue();
   }

   [Test]
   public async Task RouterProtectsSelfMoveWithEmptyDefaultStoreAndDisposesOwnedStoresOnServiceProviderDispose()
   {
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "default" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "default" });
      var key = BlobKey.Parse("docs/precious.txt");
      await store.PutAsync(key, "do-not-lose-me"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" });

      var moveRes = await router.MoveAcrossStoresAsync(new BlobCopyOptions
      {
         SourceStore = "",
         SourceKey = key,
         DestinationStore = "default",
         DestinationKey = key,
         Overwrite = true
      });

      await Assert.That(moveRes.IsSuccess).IsTrue();
      await Assert.That(ResultAssert.RequireSuccess(await store.ExistsAsync(key))).IsTrue();

      TrackingDisposableBlobStore? ownedStore = null;
      var externalStore = new TrackingDisposableBlobStore("external");

      var services = new ServiceCollection();
      services.AddBeskarStorage(b =>
      {
         b.AddStore(_ =>
         {
            ownedStore = new TrackingDisposableBlobStore("owned");
            return ownedStore;
         }, isDefault: true);
         b.AddStore(externalStore);
      });

      using (var sp = services.BuildServiceProvider())
      {
         _ = sp.GetRequiredService<IBlobStoreRouter>();
      }

      var resolvedOwned = ResultAssert.RequireNotNull(ownedStore, "ownedStore");
      await Assert.That(resolvedOwned.Disposed).IsTrue();
      await Assert.That(externalStore.Disposed).IsFalse();
      externalStore.Dispose();
   }

   [Test]
   public async Task CachingBlobStorePreservesOriginMetadataAndS3MapsClientTimeoutToTimeoutError()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 6, 1, 10, 0, 0, TimeSpan.Zero));
      var origin = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "origin", TimeProvider = clock });
      var cache = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache", TimeProvider = clock });
      using var cached = new CachingBlobStore(origin, cache, new CachingBlobStoreOptions
      {
         Name = "edge",
         CacheTtl = TimeSpan.FromMinutes(10),
         TimeProvider = clock
      });

      var key = BlobKey.Parse("data/item.txt");
      var put = ResultAssert.RequireSuccess(await origin.PutAsync(key, "hello-cache"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));

      clock.Advance(TimeSpan.FromMinutes(2));

      await using (var firstRead = ResultAssert.RequireSuccess(await cached.OpenReadAsync(key)))
      {
         await Assert.That(firstRead.Metadata.LastModifiedUtc).IsEqualTo(put.LastModifiedUtc);
      }

      await using (var secondRead = ResultAssert.RequireSuccess(await cached.OpenReadAsync(key)))
      {
         await Assert.That(secondRead.Metadata.LastModifiedUtc).IsEqualTo(put.LastModifiedUtc);
         await Assert.That(secondRead.Metadata.ETag).IsEqualTo(put.ETag);
      }

      using var httpClient = new HttpClient(new TimeoutHttpMessageHandler());
      using var s3 = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3-timeout",
         Endpoint = new Uri("https://s3.invalid"),
         Bucket = "bucket",
         AccessKeyId = "ak",
         SecretAccessKey = "sk",
         HttpClient = httpClient
      });

      var s3Read = await s3.OpenReadAsync(BlobKey.Parse("a.txt"));
      await Assert.That(s3Read.Failed).IsTrue();
      await Assert.That(s3Read.Error.Code).IsEqualTo(StorageErrorCode.Timeout);
   }

   [Test]
   public async Task DispatcherBlocksWhitespaceDeniedStoreMediaSetSigningOracleMalformedJsonAndHeadErrorBody()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));
      using var mediaKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));
      var pubStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "public", TimeProvider = clock });
      var privStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "private", TimeProvider = clock });
      var router = new BlobStoreRouter([pubStore, privStore], new BlobStoreRouterOptions { DefaultStoreName = "public", TimeProvider = clock });

      byte[] png =
      [
         0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
         0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
         0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
         0x08, 0x06, 0x00, 0x00, 0x00
      ];
      await pubStore.PutAsync(BlobKey.Parse("img/a.png"), png, new BlobPutOptions { ContentType = "image/png" });
      await privStore.PutAsync(BlobKey.Parse("img/secret.png"), png, new BlobPutOptions { ContentType = "image/png" });

      using var pipeline = new ResponsiveMediaPipeline(
         router,
         new StubImageProcessor(),
         new MediaPipelineOptions
         {
            TransformSigningKey = mediaKey,
            RequireSignatureForAdHocTransforms = true
         });

      var dispatcher = new StorageHttpDispatcher(
         router,
         new StorageHostOptions
         {
            ApiKey = "secret-key",
            RequireAuthForWrites = true,
            MediaDeniedStores = new HashSet<string>(StringComparer.Ordinal) { "private" }
         },
         mediaPipeline: pipeline);

      await using (var wsDenied = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/media/%20private/img/secret.png",
         Query = new Dictionary<string, string>(StringComparer.Ordinal) { ["preset"] = "avatar-sm" }
      }), "wsDenied"))
      {
         await Assert.That(wsDenied.StatusCode).IsEqualTo(400).Or.IsEqualTo(403);
      }

      await using (var unauthOracle = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/media-set/public/img/a.png",
         Query = new Dictionary<string, string>(StringComparer.Ordinal) { ["preset"] = "blog-content" }
      }), "unauthOracle"))
      {
         await Assert.That(unauthOracle.StatusCode).IsEqualTo(403);
      }

      await using (var wrongJsonType = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "POST",
         Path = "/api/storage/transfer",
         ContentType = "application/json",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "secret-key" },
         Body = new MemoryStream("""{"sourceStore":123,"sourceKey":"a.txt","destinationStore":"public","destinationKey":"b.txt"}"""u8.ToArray())
      }), "wrongJsonType"))
      {
         await Assert.That(wrongJsonType.StatusCode).IsEqualTo(400);
      }

      await using (var headMissing = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "HEAD",
         Path = "/api/storage/blobs/public/does-not-exist.txt"
      }), "headMissing"))
      {
         await Assert.That(headMissing.StatusCode).IsEqualTo(404);
         var headBytes = await headMissing.ReadBodyAsBytesAsync();
         await Assert.That(headBytes.Length).IsEqualTo(0);
      }

      await using (var clientDisableVerify = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "PUT",
         Path = "/api/storage/blobs/public/xss.png",
         ContentType = "image/png",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["X-Api-Key"] = "secret-key",
            ["X-Beskar-Verify-Mime"] = "false"
         },
         Body = new MemoryStream("<!DOCTYPE html><script>alert(1)</script>"u8.ToArray())
      }), "clientDisableVerify"))
      {
         await Assert.That(clientDisableVerify.StatusCode).IsEqualTo(415);
      }
   }

   [Test]
   public async Task HmacPresignSignerValidatesBaseUriEnumValuesAndRejectsPlusSignExpiry()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));
      using var key = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));

      await Assert.That(() => new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://example.com/signed?existing=1"),
         ActiveKeyId = "v1",
         Keys = [key],
         TimeProvider = clock
      })).Throws<ArgumentException>();

      using var signer = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://example.com/signed"),
         ActiveKeyId = "v1",
         Keys = [key],
         TimeProvider = clock
      });

      var badMethod = signer.Sign("mem", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("a.txt"),
         Method = (PresignMethod)99
      });

      await Assert.That(badMethod.Failed).IsTrue();

      var signed = ResultAssert.RequireSuccess(signer.Sign("mem", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("a.txt"),
         Method = PresignMethod.Get,
         ExpiresIn = TimeSpan.FromMinutes(5)
      }));

      var query = StorageHttpRequest.ParseQueryString(signed.Uri.Query);
      var tamperedQuery = new Dictionary<string, string>(query, StringComparer.Ordinal)
      {
         ["exp"] = "+" + query["exp"]
      };

      var verifyPlus = signer.Verify("mem", BlobKey.Parse("a.txt"), PresignMethod.Get, tamperedQuery);
      await Assert.That(verifyPlus.Failed).IsTrue();
   }

   [Test]
   public async Task StaticAssetRegistryHandlesMultiParamAcceptEncodingBoundsAndUniqueVariantETags()
   {
      var chosen = AcceptEncodingNegotiator.Negotiate("br;level=5;q=0.9, gzip;q=0.5", hasZstd: false, hasBrotli: true, hasGzip: true);
      await Assert.That(chosen).IsEqualTo(ContentCompression.Brotli);

      using var registry = new StaticAssetRegistry(new StaticAssetOptions
      {
         MaxCachedAssetBytes = 512,
         Sources =
         [
            StaticAssetSource.FromMemory(
               new Dictionary<string, byte[]>(StringComparer.Ordinal)
               {
                  ["too-large.txt"] = new byte[1024],
                  ["small.js"] = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("var x = 1234567890;\n", 20)))
               },
               "/assets")
         ]
      });

      await Assert.That(registry.TryResolve("/assets/too-large.txt", "gzip", out _)).IsFalse();

      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "mem" });
      var dispatcher = new StorageHttpDispatcher(router, new StorageHostOptions(), staticAssets: registry);

      await using var identityResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/assets/small.js",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Accept-Encoding"] = "identity" }
      }), "identityResp");

      await using var gzipResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/assets/small.js",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Accept-Encoding"] = "gzip" }
      }), "gzipResp");

      await Assert.That(gzipResp.Headers["ETag"]).IsNotEqualTo(identityResp.Headers["ETag"]);
   }

   private static byte[] BuildAvifWithDecoyFreeBoxIspe(int decoyW, int decoyH, int realW, int realH)
   {
      static byte[] Box(string fourCc, byte[] payload)
      {
         var buf = new byte[8 + payload.Length];
         BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)buf.Length);
         Encoding.ASCII.GetBytes(fourCc, buf.AsSpan(4, 4));
         payload.CopyTo(buf, 8);
         return buf;
      }

      static byte[] FullBox(string fourCc, byte[] payload)
      {
         var fullPayload = new byte[4 + payload.Length];
         payload.CopyTo(fullPayload, 4);
         return Box(fourCc, fullPayload);
      }

      static byte[] Ispe(int w, int h)
      {
         var body = new byte[8];
         BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(0, 4), (uint)w);
         BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4, 4), (uint)h);
         return FullBox("ispe", body);
      }

      var ftypPayload = "avif\0\0\0\0avifmif1"u8.ToArray();
      var ftyp = Box("ftyp", ftypPayload);
      var decoyFree = Box("free", Ispe(decoyW, decoyH));
      var ipco = Box("ipco", Ispe(realW, realH));
      var iprp = Box("iprp", ipco);
      var meta = FullBox("meta", iprp);

      var result = new byte[ftyp.Length + decoyFree.Length + meta.Length];
      ftyp.CopyTo(result, 0);
      decoyFree.CopyTo(result, ftyp.Length);
      meta.CopyTo(result, ftyp.Length + decoyFree.Length);
      return result;
   }
}
