using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.Mime;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Beskar.Storage.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Tests;

public sealed class DeepSecurityAndRfcHardeningTests
{
   [Test]
   public async Task MimeSnifferBlocksTextAndEmptySpoofingOfBinaryFormats()
   {
      var inspector = new MagicMimeInspector();

      var fakePngFromText = inspector.Verify("hello not a png"u8, BlobKey.Parse("avatar.png"), "image/png");
      await Assert.That(fakePngFromText.Failed).IsTrue();
      await Assert.That(fakePngFromText.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);

      var emptyPng = inspector.Verify([], BlobKey.Parse("empty.png"), "image/png");
      await Assert.That(emptyPng.Failed).IsTrue();
      await Assert.That(emptyPng.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);

      var declaredPdfWithText = inspector.Verify("plain text body"u8, BlobKey.Parse("doc.bin"), "application/pdf");
      await Assert.That(declaredPdfWithText.Failed).IsTrue();
      await Assert.That(declaredPdfWithText.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);

      var emptyTxt = inspector.Verify([], BlobKey.Parse("empty.txt"), "text/plain");
      await Assert.That(emptyTxt.IsSuccess).IsTrue();
   }

   [Test]
   public async Task MimeSnifferAvoidsFalsePositivesOnUtf16LeBomBmTextAndMzText()
   {
      var inspector = new MagicMimeInspector();

      byte[] utf16LeHello = [0xFF, 0xFE, 0x48, 0x00, 0x69, 0x00];
      var utf16Detected = inspector.Inspect(utf16LeHello, "notes.bin");
      await Assert.That(utf16Detected.MimeType).IsNotEqualTo("audio/mpeg");

      byte[] validMp3 = [0xFF, 0xFB, 0x90, 0x00, 0x00, 0x00];
      var mp3Detected = inspector.Inspect(validMp3, "track.mp3");
      await Assert.That(mp3Detected.MimeType).IsEqualTo("audio/mpeg");
      await Assert.That(mp3Detected.IsVerifiedByMagicBytes).IsTrue();

      var bmText = ResultAssert.RequireSuccess(inspector.Verify("BM25 ranking algorithm notes"u8, BlobKey.Parse("notes/bm25.txt"), "text/plain"));
      await Assert.That(bmText.MimeType).StartsWith("text/plain");

      var mzText = ResultAssert.RequireSuccess(inspector.Verify("MZ-100 quarterly telemetry report"u8, BlobKey.Parse("reports/mz.txt"), "text/plain"));
      await Assert.That(mzText.MimeType).StartsWith("text/plain");

      byte[] realPeStub = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
      var peVerify = inspector.Verify(realPeStub, BlobKey.Parse("payload.bin"), null);
      await Assert.That(peVerify.Failed).IsTrue();
      await Assert.That(peVerify.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);
   }

   [Test]
   public async Task MimeSnifferBlocksAdvancedSvgXssAndCommentSmuggledHtml()
   {
      var inspector = new MagicMimeInspector();

      string[] payloads =
      [
         "<svg onload = \"alert(1)\"></svg>",
         "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect onclick=\"alert(1)\" width=\"10\" height=\"10\"/></svg>",
         "<svg><animate onbegin=\"alert(1)\"/></svg>",
         "<svg><use href=\"https://evil.test/x.svg#a\"/></svg>",
         "<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>",
         "<svg><a href=\"vbscript:msgbox(1)\">x</a></svg>",
         "<svg><a href=\"data:text/html,<script>alert(1)</script>\">x</a></svg>"
      ];

      for (var i = 0; i < payloads.Length; i++)
      {
         var res = inspector.Verify(Encoding.UTF8.GetBytes(payloads[i]), BlobKey.Parse($"xss/{i}.svg"), "image/svg+xml");
         await Assert.That(res.Failed).IsTrue();
         await Assert.That(res.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);
      }

      var smuggledHtml = inspector.Verify("<!-- benign comment --><script>alert(1)</script>"u8, BlobKey.Parse("note.txt"), "text/plain");
      await Assert.That(smuggledHtml.Failed).IsTrue();
      await Assert.That(smuggledHtml.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var cleanSvg = ResultAssert.RequireSuccess(inspector.Verify(
         "<svg version=\"1.1\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"><polygon points=\"0,0 10,0 5,10\"/></svg>"u8,
         BlobKey.Parse("icons/triangle.svg"),
         "image/svg+xml"));

      await Assert.That(cleanSvg.MimeType).IsEqualTo("image/svg+xml");
   }

   [Test]
   public async Task SigV4EnforcesMandatoryHeadersSessionTokensAndPreservesQueryParams()
   {
      var now = new DateTimeOffset(2026, 12, 23, 15, 0, 0, TimeSpan.Zero);
      using var signer = new AwsSigV4Signer("ak-live", "sk-secret-key", "eu-central-1", "s3", sessionToken: "tok-xyz");

      await Assert.That(() => signer.CreatePresignedUri("GET", new Uri("https://s3.local/b/k"), now, 0)).Throws<ArgumentOutOfRangeException>();
      await Assert.That(() => signer.CreatePresignedUri("GET", new Uri("https://s3.local/b/k"), now, 604801)).Throws<ArgumentOutOfRangeException>();

      var presigned = signer.CreatePresignedUri("GET", new Uri("https://s3.local/b/k?versionId=v42"), now, 300);
      await Assert.That(presigned.Query).Contains("versionId=v42");
      await Assert.That(presigned.Query).Contains("X-Amz-Security-Token=tok-xyz");

      var queryMap = ParseQuery(presigned.Query);
      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["host"] = "s3.local" };
      await Assert.That(signer.VerifyIncomingRequest("GET", "/b/k", queryMap, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(10))).IsTrue();

      var missingToken = new Dictionary<string, string>(queryMap, StringComparer.Ordinal);
      missingToken.Remove("X-Amz-Security-Token");
      await Assert.That(signer.VerifyIncomingRequest("GET", "/b/k", missingToken, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(10))).IsFalse();

      var dupSignedHeaders = new Dictionary<string, string>(queryMap, StringComparer.Ordinal)
      {
         ["X-Amz-SignedHeaders"] = "host;host"
      };
      await Assert.That(signer.VerifyIncomingRequest("GET", "/b/k", dupSignedHeaders, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(10))).IsFalse();

      var noHostSigned = new Dictionary<string, string>(queryMap, StringComparer.Ordinal)
      {
         ["X-Amz-SignedHeaders"] = "x-custom"
      };
      headers["x-custom"] = "1";
      await Assert.That(signer.VerifyIncomingRequest("GET", "/b/k", noHostSigned, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(10))).IsFalse();

      await Assert.That(signer.VerifyIncomingRequest("GET", "/b/%ZZinvalid", queryMap, headers, AwsSigV4Signer.UnsignedPayload, now.AddSeconds(10))).IsFalse();
   }

   [Test]
   public async Task HmacPresignRejectsNonPositiveMaxLengthAndClonesKeysAcrossProviders()
   {
      var clock = new FakeClock();
      using var rootKey = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));
      using var mediaKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));

      var services = new ServiceCollection();
      services.AddBeskarStorage(s =>
      {
         s.WithHmacPresign(new HmacPresignOptions
         {
            BaseUri = new Uri("https://cdn.example.com/api/storage/signed"),
            ActiveKeyId = "v1",
            Keys = [rootKey],
            TimeProvider = clock
         })
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "main", TimeProvider = clock }, isDefault: true)
         .ConfigureMediaPipeline(new MediaPipelineOptions
         {
            DerivativeCacheStoreName = "main",
            TransformSigningKey = mediaKey,
            TimeProvider = clock
         });
      });

      var sp1 = services.BuildServiceProvider();
      var sp2 = services.BuildServiceProvider();

      var signer1 = sp1.GetRequiredService<IBlobPresignSigner>();
      var invalidZero = signer1.Sign("main", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("a.txt"),
         Method = PresignMethod.Put,
         MaxContentLength = 0
      });

      await Assert.That(invalidZero.Failed).IsTrue();
      await Assert.That(invalidZero.Error.Code).IsEqualTo(StorageErrorCode.InvalidArgument);

      var invalidNeg = signer1.Sign("main", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("a.txt"),
         Method = PresignMethod.Put,
         MaxContentLength = -10
      });

      await Assert.That(invalidNeg.Failed).IsTrue();

      sp1.Dispose();

      var signer2 = sp2.GetRequiredService<IBlobPresignSigner>();
      var signed2 = signer2.Sign("main", new PresignedUrlRequest
      {
         Key = BlobKey.Parse("alive.txt"),
         Method = PresignMethod.Get,
         ExpiresIn = TimeSpan.FromMinutes(5)
      });

      await Assert.That(signed2.IsSuccess).IsTrue();

      var media2 = sp2.GetRequiredService<IMediaPipeline>();
      var url2 = ResultAssert.RequireSuccess(media2.BuildTransformUrl("main", BlobKey.Parse("img.png"), new ImageTransformSpec { Width = 320 }));
      await Assert.That(url2).Contains("sig=");

      sp2.Dispose();
   }

   [Test]
   public async Task SuffixByteRangesAndAcceptImageQualityNegotiationFollowRfc9110()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-suffix-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));

      try
      {
         using var disk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempRoot });
         var mem = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "mem" });
         var payload = "0123456789ABCDEF"u8.ToArray();
         var key = BlobKey.Parse("data/sample.txt");

         IBlobStore[] stores = [disk, mem];

         foreach (var store in stores)
         {
            await store.PutAsync(key, payload);

            var tail = await store.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 6 });

            await using (var h = ResultAssert.RequireSuccess(tail))
            {
               await Assert.That(h.IsPartialContent).IsTrue();
               await Assert.That(h.RangeStart).IsEqualTo(10);
               await Assert.That(h.RangeEnd).IsEqualTo(15);
               await Assert.That(h.Length).IsEqualTo(6);
               using var sr = new StreamReader(h.Content, Encoding.UTF8);
               await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("ABCDEF");
            }

            var oversizedSuffix = await store.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 999 });

            await using (var h = ResultAssert.RequireSuccess(oversizedSuffix))
            {
               await Assert.That(h.RangeStart).IsEqualTo(0);
               await Assert.That(h.RangeEnd).IsEqualTo(15);
               using var sr = new StreamReader(h.Content, Encoding.UTF8);
               await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("0123456789ABCDEF");
            }

            var zeroSuffix = await store.OpenReadAsync(key, new BlobReadOptions { SuffixLength = 0 });
            await Assert.That(zeroSuffix.Failed).IsTrue();
            await Assert.That(zeroSuffix.Error.Code).IsEqualTo(StorageErrorCode.InvalidRange);
         }

         var supported = new HashSet<ImageOutputFormat> { ImageOutputFormat.Avif, ImageOutputFormat.WebP, ImageOutputFormat.Jpeg };
         await Assert.That(AcceptImageFormatNegotiator.Negotiate("image/avif;q=0.000, image/webp;q=0.8", ImageOutputFormat.Original, supported))
            .IsEqualTo(ImageOutputFormat.WebP);
         await Assert.That(AcceptImageFormatNegotiator.Negotiate("image/avif;q=0.2, image/webp;q=0.9", ImageOutputFormat.Original, supported))
            .IsEqualTo(ImageOutputFormat.WebP);
         await Assert.That(AcceptImageFormatNegotiator.Negotiate("image/avif;q=0.000, image/webp;q=0.0", ImageOutputFormat.Original, supported))
            .IsEqualTo(ImageOutputFormat.Original);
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
   public async Task CachingBlobStoreFallsBackCleanlyWhenCacheQuotaExceededAndNormalizesStoreName()
   {
      var origin = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "origin" });
      var tinyCache = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "tiny", MaxTotalBytes = 10, MaxBlobBytes = 10 });
      using var cached = new CachingBlobStore(origin, tinyCache, new CachingBlobStoreOptions
      {
         Name = "edge",
         MaxCacheableBlobBytes = 1024
      });

      var key = BlobKey.Parse("docs/article.txt");
      var content = "This payload exceeds the 10-byte cache quota but still reads cleanly."u8.ToArray();
      await origin.PutAsync(key, content);

      var readRes = await cached.OpenReadAsync(key);
      await using var handle = ResultAssert.RequireSuccess(readRes);
      await Assert.That(handle.Metadata.StoreName).IsEqualTo("edge");
      using var sr = new StreamReader(handle.Content, Encoding.UTF8);
      await Assert.That(await sr.ReadToEndAsync()).IsEqualTo(Encoding.UTF8.GetString(content));
   }

   [Test]
   public async Task LocalDiskStoreHandlesCorruptMetadataOverflowSafely()
   {
      var tempRoot = Path.Combine(Path.GetTempPath(), "beskar-corrupt-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture));

      try
      {
         using var disk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions { Name = "disk", RootDirectory = tempRoot });
         var key = BlobKey.Parse("good/file.txt");
         await disk.PutAsync(key, "ok"u8.ToArray());

         var corruptDir = Path.Combine(tempRoot, "objects", "ff", "ee");
         Directory.CreateDirectory(corruptDir);
         byte[] overflowMeta = [0x42, 0x53, 0x4D, 0x31, 0x01, 0x7F, 0xFF, 0xFF, 0xFF, 0x00, 0x00];
         await File.WriteAllBytesAsync(Path.Combine(corruptDir, "corrupt.meta"), overflowMeta);

         var list = ResultAssert.RequireSuccess(await disk.ListAsync());
         await Assert.That(list.Items.Count).IsEqualTo(1);
         await Assert.That(list.Items[0].Key).IsEqualTo(key);
      }
      finally
      {
         if (Directory.Exists(tempRoot))
         {
            Directory.Delete(tempRoot, recursive: true);
         }
      }
   }

   private static Dictionary<string, string> ParseQuery(string query)
   {
      var dict = new Dictionary<string, string>(StringComparer.Ordinal);
      var trimmed = query.TrimStart('?');

      foreach (var pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
      {
         var eq = pair.IndexOf('=');

         if (eq < 0)
         {
            dict[Uri.UnescapeDataString(pair)] = string.Empty;
         }
         else
         {
            dict[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..]);
         }
      }

      return dict;
   }
}
