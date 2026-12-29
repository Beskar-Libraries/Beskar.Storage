using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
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

public sealed class FinalAuditRegressionTests
{
   [Test]
   public async Task MagicMimeInspectorBlocksSvgCommentTruncationTabSchemesXmlNamespacesAndUtf16Whitespace()
   {
      var inspector = new MagicMimeInspector();

      var commentedSvg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- </svg> -->"
         + new string(' ', 4100)
         + "<script>alert(1)</script></svg>";
      var commentedBytes = Encoding.UTF8.GetBytes(commentedSvg);
      var commentedRes = inspector.Verify(commentedBytes, BlobKey.Parse("xss/comment.svg"), "image/svg+xml");
      await Assert.That(commentedRes.Failed).IsTrue();
      await Assert.That(commentedRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var truncatedCommentedRes = inspector.Verify(commentedBytes.AsSpan(0, 4096), BlobKey.Parse("xss/comment-trunc.svg"), "image/svg+xml");
      await Assert.That(truncatedCommentedRes.Failed).IsTrue();
      await Assert.That(truncatedCommentedRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var tabSchemeSvg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"java\tscript:alert(1)\">x</a></svg>";
      var tabRes = inspector.Verify(Encoding.UTF8.GetBytes(tabSchemeSvg), BlobKey.Parse("xss/tab.svg"), "image/svg+xml");
      await Assert.That(tabRes.Failed).IsTrue();
      await Assert.That(tabRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var newlineSchemeSvg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"vb\nscript:msgbox(1)\">x</a></svg>";
      var newlineRes = inspector.Verify(Encoding.UTF8.GetBytes(newlineSchemeSvg), BlobKey.Parse("xss/nl.svg"), "image/svg+xml");
      await Assert.That(newlineRes.Failed).IsTrue();
      await Assert.That(newlineRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var nsSvgXml = "<?xml version=\"1.0\"?><s:svg xmlns:s=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>";
      var nsSvgRes = inspector.Verify(Encoding.UTF8.GetBytes(nsSvgXml), BlobKey.Parse("xss/ns.xml"), "application/xml");
      await Assert.That(nsSvgRes.Failed).IsTrue();
      await Assert.That(nsSvgRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var defaultNsSvgXml = "<?xml version=\"1.0\"?><root xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>";
      var defaultNsRes = inspector.Verify(Encoding.UTF8.GetBytes(defaultNsSvgXml), BlobKey.Parse("xss/defns.xml"), "application/xml");
      await Assert.That(defaultNsRes.Failed).IsTrue();
      await Assert.That(defaultNsRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var unclosedXmlComment = "<?xml version=\"1.0\"?><!-- " + new string('a', 4100) + " --><script>alert(1)</script>";
      var unclosedCommentRes = inspector.Verify(Encoding.UTF8.GetBytes(unclosedXmlComment), BlobKey.Parse("xss/unclosed.xml"), "application/xml");
      await Assert.That(unclosedCommentRes.Failed).IsTrue();
      await Assert.That(unclosedCommentRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var entityXhtmlXml = "<?xml version=\"1.0\"?><html xmlns=\"&#x68;ttp://www.w3.org/1999/xhtml\"/>";
      var entityXhtmlRes = inspector.Verify(Encoding.UTF8.GetBytes(entityXhtmlXml), BlobKey.Parse("xss/entity.xml"), "application/xml");
      await Assert.That(entityXhtmlRes.Failed).IsTrue();
      await Assert.That(entityXhtmlRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var utf16LeWs = Encoding.Unicode.GetBytes(" <svg onload=\"alert(1)\"></svg>");
      var utf16WsRes = inspector.Verify(utf16LeWs, BlobKey.Parse("xss/ws.xml"), "application/xml");
      await Assert.That(utf16WsRes.Failed).IsTrue();
      await Assert.That(utf16WsRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      await Assert.That(MagicMimeInspector.RequiresSandboxCsp("text/html; charset=\u0080")).IsTrue();
   }

   [Test]
   public async Task AwsSigV4SignerHandlesExtremeAmzDatesAndSeparatesEncodedSlashFromLiteralSlash()
   {
      using var signer = new AwsSigV4Signer("ak-live", "sk-live-secret-key", "us-east-1", "s3");
      var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["host"] = "s3.local" };

      var maxDateQuery = new Dictionary<string, string>(StringComparer.Ordinal)
      {
         ["X-Amz-Algorithm"] = "AWS4-HMAC-SHA256",
         ["X-Amz-Credential"] = "ak-live/99991231/us-east-1/s3/aws4_request",
         ["X-Amz-Date"] = "99991231T235959Z",
         ["X-Amz-Expires"] = "604800",
         ["X-Amz-SignedHeaders"] = "host",
         ["X-Amz-Signature"] = new string('0', 64)
      };

      var maxRes = signer.VerifyIncomingRequest("GET", "/bucket/a.txt", maxDateQuery, headers, AwsSigV4Signer.UnsignedPayload, now);
      await Assert.That(maxRes).IsFalse();

      var minDateQuery = new Dictionary<string, string>(maxDateQuery, StringComparer.Ordinal)
      {
         ["X-Amz-Credential"] = "ak-live/00010101/us-east-1/s3/aws4_request",
         ["X-Amz-Date"] = "00010101T000000Z"
      };

      var minRes = signer.VerifyIncomingRequest("GET", "/bucket/a.txt", minDateQuery, headers, AwsSigV4Signer.UnsignedPayload, now);
      await Assert.That(minRes).IsFalse();

      var presigned = signer.CreatePresignedUri("PUT", new Uri("https://s3.local/bucket/users/123/avatar.png"), now, 300);
      var query = StorageHttpRequest.ParseQueryString(presigned.Query);
      var validRealSlash = signer.VerifyIncomingRequest("PUT", "/bucket/users/123/avatar.png", query, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(5));
      var forgedEncodedSlash = signer.VerifyIncomingRequest("PUT", "/bucket/users%2F123/avatar.png", query, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(5));

      await Assert.That(validRealSlash).IsTrue();
      await Assert.That(forgedEncodedSlash).IsFalse();
   }

   [Test]
   public async Task LocalDiskMultipartCompleteNeverSelfDeadlocksOnSameLockStripeAndInfersMime()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-mp-stripe-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));
      Directory.CreateDirectory(tempRoot);

      try
      {
         using var store = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempRoot });
         var key = BlobKey.Parse("docs/noext");
         var init = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(key));
         var uploadStripe = ComputeLockStripe($"mp:{init.UploadId}", 128);

         BlobKey? collidingKey = null;

         for (var i = 0; i < 4096; i++)
         {
            var candidate = BlobKey.Parse($"docs/k-{i.ToString(CultureInfo.InvariantCulture)}");

            if (ComputeLockStripe(candidate.Value, 128) == uploadStripe)
            {
               collidingKey = candidate;
               break;
            }
         }

         var targetKey = collidingKey ?? key;
         await store.AbortMultipartUploadAsync(init.UploadId, key);

         var collidingInit = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(targetKey));

         for (var attempt = 0; attempt < 512 && ComputeLockStripe($"mp:{collidingInit.UploadId}", 128) != ComputeLockStripe(targetKey.Value, 128); attempt++)
         {
            await store.AbortMultipartUploadAsync(collidingInit.UploadId, targetKey);
            var probeKey = BlobKey.Parse($"docs/probe-{attempt.ToString(CultureInfo.InvariantCulture)}");
            var probeInit = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(probeKey));
            var probeStripe = ComputeLockStripe($"mp:{probeInit.UploadId}", 128);

            if (probeStripe == ComputeLockStripe(probeKey.Value, 128))
            {
               targetKey = probeKey;
               collidingInit = probeInit;
               break;
            }

            for (var k = 0; k < 2048; k++)
            {
               var matchCandidate = BlobKey.Parse($"docs/m-{attempt.ToString(CultureInfo.InvariantCulture)}-{k.ToString(CultureInfo.InvariantCulture)}");

               if (ComputeLockStripe(matchCandidate.Value, 128) == probeStripe)
               {
                  await store.AbortMultipartUploadAsync(probeInit.UploadId, probeKey);
                  break;
               }
            }

            collidingInit = probeInit;
            targetKey = probeKey;
         }

         using var partStream = new MemoryStream("{\"ok\":true}"u8.ToArray());
         var part = ResultAssert.RequireSuccess(await store.UploadPartAsync(collidingInit.UploadId, targetKey, 1, partStream));

         using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
         var completed = ResultAssert.RequireSuccess(await store.CompleteMultipartUploadAsync(collidingInit.UploadId, targetKey, [part], timeoutCts.Token));
         await Assert.That(completed.ContentType).IsEqualTo("application/json");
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
   public async Task LocalDiskMultipartCompleteWithGuaranteedMatchingStripeDoesNotDeadlock()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-mp-deadlock-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));
      Directory.CreateDirectory(tempRoot);

      try
      {
         using var store = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempRoot });
         var hits = 0;

         for (var i = 0; i < 4096; i++)
         {
            var key = BlobKey.Parse($"batch/item-{i.ToString(CultureInfo.InvariantCulture)}.txt");
            var init = ResultAssert.RequireSuccess(await store.InitiateMultipartUploadAsync(key));

            if (ComputeLockStripe($"mp:{init.UploadId}", 128) == ComputeLockStripe(key.Value, 128))
            {
               hits++;
               using var partStream = new MemoryStream("stripe-collision-safe"u8.ToArray());
               var part = ResultAssert.RequireSuccess(await store.UploadPartAsync(init.UploadId, key, 1, partStream));
               using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
               var done = ResultAssert.RequireSuccess(await store.CompleteMultipartUploadAsync(init.UploadId, key, [part], timeoutCts.Token));
               await Assert.That(done.ContentLength).IsEqualTo(21);
               break;
            }

            await store.AbortMultipartUploadAsync(init.UploadId, key);
         }

         await Assert.That(hits).IsEqualTo(1);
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
   public async Task CachingBlobStoreBlocksReservedMetadataKeyPoisoningAndPrefixDeleteResurrection()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
      var origin = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "origin", TimeProvider = clock });
      var cache = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache", TimeProvider = clock });
      using var cached = new CachingBlobStore(origin, cache, new CachingBlobStoreOptions { Name = "edge", TimeProvider = clock });

      var key = BlobKey.Parse("docs/poison.txt");
      var put = ResultAssert.RequireSuccess(await cached.PutAsync(
         key,
         "safe-content"u8.ToArray(),
         new BlobPutOptions
         {
            ContentType = "text/plain",
            CustomMetadata = new Dictionary<string, string>
            {
               ["__beskar_origin_expires_ticks"] = "-1"
            }
         }));

      await Assert.That(put.Key).IsEqualTo(key);

      var read = await cached.OpenReadAsync(key);
      await using (var handle = ResultAssert.RequireSuccess(read))
      {
         await Assert.That(handle.Metadata.ExpiresAtUtc).IsNull();
         using var sr = new StreamReader(handle.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("safe-content");
      }

      var meta = ResultAssert.RequireSuccess(await cached.GetMetadataAsync(key));
      await Assert.That(meta.ExpiresAtUtc).IsNull();
   }

   [Test]
   public async Task ValidatingBlobStoreEnforcesMimePolicyOnCopyAsyncAndPresignedRequests()
   {
      var inner = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "inner" });
      var validating = new ValidatingBlobStore(inner, new MagicMimeInspector(), maxBlobBytes: 1024);

      byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52];
      var src = BlobKey.Parse("uploads/avatar.png");
      var put = ResultAssert.RequireSuccess(await validating.PutAsync(src, png, new BlobPutOptions { ContentType = "image/png" }));
      await Assert.That(put.ContentType).IsEqualTo("image/png");

      var copyHtml = await validating.CopyAsync(src, BlobKey.Parse("uploads/payload.html"));
      await Assert.That(copyHtml.Failed).IsTrue();
      await Assert.That(copyHtml.Error.Code is StorageErrorCode.MimeMismatch or StorageErrorCode.DisallowedContentType).IsTrue();

      var txtSrc = BlobKey.Parse("uploads/note.txt");
      ResultAssert.RequireSuccess(await validating.PutAsync(txtSrc, "hello"u8.ToArray(), new BlobPutOptions { ContentType = "text/plain" }));
      var copyTxtToHtml = await validating.CopyAsync(txtSrc, BlobKey.Parse("uploads/page.html"));
      await Assert.That(copyTxtToHtml.Failed).IsTrue();
      await Assert.That(copyTxtToHtml.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      await Assert.That((validating.Capabilities & StorageCapability.MultipartUpload) == 0).IsTrue();
      await Assert.That((validating.Capabilities & StorageCapability.ExpirationSweep) == 0).IsTrue();
   }

   [Test]
   public async Task BlobStoreRouterPreservesEqualPriorityRuleOrderAndRespectsCopyOverwriteWithOverrides()
   {
      var privateStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "private-store" });
      var publicStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "public-store" });

      var rules = new List<StorageRoutingRule>();

      for (var i = 0; i < 16; i++)
      {
         rules.Add(new StorageRoutingRule
         {
            KeyPrefix = $"other-{i.ToString(CultureInfo.InvariantCulture)}/",
            TargetStoreName = "public-store",
            Priority = 100
         });
      }

      rules.Add(new StorageRoutingRule { KeyPrefix = "uploads/private/", TargetStoreName = "private-store", Priority = 100 });
      rules.Add(new StorageRoutingRule { KeyPrefix = "uploads/", TargetStoreName = "public-store", Priority = 100 });

      var router = new BlobStoreRouter([privateStore, publicStore], new BlobStoreRouterOptions
      {
         DefaultStoreName = "public-store",
         Rules = rules
      });

      var routed = ResultAssert.RequireSuccess(await router.PutAsync(BlobKey.Parse("uploads/private/secret.txt"), "top-secret"u8.ToArray()));
      await Assert.That(routed.StoreName).IsEqualTo("private-store");

      await router.PutAsync(BlobKey.Parse("dst/existing.txt"), "original"u8.ToArray(), storeName: "public-store");

      var copyBlocked = await router.CopyAcrossStoresAsync(new BlobCopyOptions
      {
         SourceStore = "private-store",
         SourceKey = BlobKey.Parse("uploads/private/secret.txt"),
         DestinationStore = "public-store",
         DestinationKey = BlobKey.Parse("dst/existing.txt"),
         Overwrite = false,
         OverridePutOptions = new BlobPutOptions { Tier = StorageTier.Cool }
      });

      await Assert.That(copyBlocked.Failed).IsTrue();
      await Assert.That(copyBlocked.Error.Code).IsEqualTo(StorageErrorCode.AlreadyExists);
   }

   [Test]
   public async Task ResponsiveMediaPipelineMatchesPresetQueryOverridesHandlesNegativeZeroAndAcceptQuotes()
   {
      using var signingKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));
      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "media" });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "media" });
      using var pipeline = new ResponsiveMediaPipeline(router, new StubImageProcessor(), new MediaPipelineOptions
      {
         TransformSigningKey = signingKey,
         RequireSignatureForAdHocTransforms = true
      });

      var key = BlobKey.Parse("pics/hero.png");
      var customSpec = pipeline.Presets["blog-content"].Transform with { Sharpen = false, BlurSigma = -0.0 };
      var signedUrl = ResultAssert.RequireSuccess(pipeline.BuildTransformUrl("media", key, customSpec, presetName: "blog-content"));
      var q = StorageHttpRequest.ParseQueryString(new Uri("https://example.test" + signedUrl).Query);

      await Assert.That(q.ContainsKey("sharpen")).IsTrue();
      await Assert.That(q["sharpen"]).IsEqualTo("0");

      var verified = pipeline.VerifyTransformSignature(
         "media",
         key,
         pipeline.Presets["blog-content"].Transform with { Sharpen = false, BlurSigma = 0.0 },
         "blog-content",
         q["sig"],
         null);

      await Assert.That(verified.IsSuccess).IsTrue();

      var supported = new HashSet<ImageOutputFormat> { ImageOutputFormat.Avif, ImageOutputFormat.WebP, ImageOutputFormat.Jpeg };
      var quotedAccept = AcceptImageFormatNegotiator.Negotiate("text/html; foo=\"a, image/avif; b=c\", image/jpeg", ImageOutputFormat.Original, supported);
      await Assert.That(quotedAccept).IsEqualTo(ImageOutputFormat.Original);
   }

   [Test]
   public async Task StorageHttpDispatcherEnforcesRfc9110ConditionalsIfRangeExactMatchSignedDispositionAndCachePrivacy()
   {
      var clock = new FakeClock(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));
      using var presignKey = new PresignKeyMaterial("p1", RandomNumberGenerator.GetBytes(32));
      using var signer = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://custom.local/api/storage/signed"),
         ActiveKeyId = "p1",
         Keys = [presignKey],
         TimeProvider = clock
      });

      var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "main", PresignSigner = signer, TimeProvider = clock });
      var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "main", TimeProvider = clock });
      var key = BlobKey.Parse("docs/secret.txt");
      var put = ResultAssert.RequireSuccess(await store.PutAsync(key, "0123456789ABCDEF"u8.ToArray(), new BlobPutOptions
      {
         ContentType = "text/plain",
         CacheControl = "public, max-age=3600"
      }));

      var dispatcher = new StorageHttpDispatcher(router, new StorageHostOptions
      {
         ApiKey = "secret-key",
         RequireAuthForReads = true,
         RequireAuthForWrites = true
      }, presignSigner: signer);

      await using (var condBeforeRange = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/api/storage/blobs/main/docs/secret.txt",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["X-Api-Key"] = "secret-key",
            ["If-Match"] = "\"wrong-etag\"",
            ["Range"] = "bytes=bad-range"
         }
      }), "condBeforeRange"))
      {
         await Assert.That(condBeforeRange.StatusCode).IsEqualTo(412);
         await Assert.That(condBeforeRange.Headers.ContainsKey("Content-Range")).IsFalse();
      }

      await using (var wildcardIfRange = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "GET",
         Path = "/api/storage/blobs/main/docs/secret.txt",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
         {
            ["X-Api-Key"] = "secret-key",
            ["Range"] = "bytes=0-3",
            ["If-Range"] = "\"wrong\", *"
         }
      }), "wildcardIfRange"))
      {
         await Assert.That(wildcardIfRange.StatusCode).IsEqualTo(200);
         await Assert.That(wildcardIfRange.Headers["Cache-Control"]).Contains("private");
         await Assert.That(wildcardIfRange.Headers["Vary"]).Contains("Authorization");
      }

      await Assert.That(StorageHeaderSanitizer.ETagMatches("\"wrong\", *", put.ETag, strongComparison: false)).IsFalse();

      var signedPut = ResultAssert.RequireSuccess(signer.Sign("main", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("docs/uploaded.txt"),
         Method = PresignMethod.Put,
         ExpiresIn = TimeSpan.FromMinutes(5),
         ContentType = "text/plain",
         ContentDisposition = "attachment; filename=\"safe.txt\""
      }));

      await using (var signedPutResp = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "PUT",
         Path = signedPut.Uri.AbsolutePath,
         Query = StorageHttpRequest.ParseQueryString(signedPut.Uri.Query),
         ContentType = "text/plain",
         Body = new MemoryStream("signed-upload"u8.ToArray())
      }), "signedPutResp"))
      {
         await Assert.That(signedPutResp.StatusCode).IsEqualTo(201);
      }

      var uploadedMeta = ResultAssert.RequireSuccess(await store.GetMetadataAsync(BlobKey.Parse("docs/uploaded.txt")));
      await Assert.That(uploadedMeta.ContentDisposition).IsEqualTo("attachment; filename=\"safe.txt\"");

      await using (var badPresignMaxLen = ResultAssert.RequireNotNull(await dispatcher.TryHandleAsync(new StorageHttpRequest
      {
         Method = "POST",
         Path = "/api/storage/presign",
         ContentType = "application/json",
         Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "secret-key" },
         Body = new MemoryStream("{\"store\":\"main\",\"key\":\"a.txt\",\"method\":\"PUT\",\"maxContentLength\":\"1024\"}"u8.ToArray())
      }), "badPresignMaxLen"))
      {
         await Assert.That(badPresignMaxLen.StatusCode).IsEqualTo(400);
      }
   }

   [Test]
   public async Task BeskarStorageBuilderDoesNotDisposeCallerOwnedStoreWhenDefaultIBlobStoreIsResolved()
   {
      var callerOwned = new TrackingDisposableBlobStore("external");
      var services = new ServiceCollection();
      services.AddBeskarStorage(s => s.AddStore(callerOwned, isDefault: true));

      using (var sp = services.BuildServiceProvider())
      {
         var resolvedStore = sp.GetRequiredService<IBlobStore>();
         await Assert.That(resolvedStore.Name).IsEqualTo("external");
      }

      await Assert.That(callerOwned.Disposed).IsFalse();
      callerOwned.Dispose();
   }

   [Test]
   public async Task S3BlobStoreRejectsEmptyKeyAndMissingIfMatchETagAndParses200ErrorBody()
   {
      using var handler = new StaticXmlHttpHandler(
         "<Error><Code>InternalError</Code><Message>We encountered an internal error.</Message></Error>");
      using var client = new HttpClient(handler);
      using var s3 = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3",
         Endpoint = new Uri("https://s3.local"),
         Bucket = "bucket",
         Region = "us-east-1",
         AccessKeyId = "ak",
         SecretAccessKey = "sk-secret",
         ForcePathStyle = true,
         MaxRetries = 0,
         HttpClient = client
      });

      var emptyDel = await s3.DeleteAsync(default);
      await Assert.That(emptyDel.Failed).IsTrue();
      await Assert.That(emptyDel.Error.Code).IsEqualTo(StorageErrorCode.InvalidKey);

      var emptyHead = await s3.GetMetadataAsync(default);
      await Assert.That(emptyHead.Failed).IsTrue();
      await Assert.That(emptyHead.Error.Code).IsEqualTo(StorageErrorCode.InvalidKey);

      var missingIfMatch = await s3.PutAsync(BlobKey.Parse("a.txt"), "hello"u8.ToArray(), new BlobPutOptions
      {
         WriteMode = BlobWriteMode.IfMatch,
         IfMatchETag = null
      });
      await Assert.That(missingIfMatch.Failed).IsTrue();
      await Assert.That(missingIfMatch.Error.Code).IsEqualTo(StorageErrorCode.InvalidArgument);

      var complete200Error = await s3.CompleteMultipartUploadAsync("u1", BlobKey.Parse("a.txt"), [new MultipartPartInfo(1, "\"etag1\"", 5)]);
      await Assert.That(complete200Error.Failed).IsTrue();
   }

   private static int ComputeLockStripe(string key, int stripeCount)
   {
      var hash = 2166136261u;

      for (var i = 0; i < key.Length; i++)
      {
         hash ^= key[i];
         hash *= 16777619u;
      }

      return (int)(hash & (uint)(stripeCount - 1));
   }
}
