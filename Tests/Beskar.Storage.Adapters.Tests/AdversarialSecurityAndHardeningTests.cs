using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;

namespace Beskar.Storage.Adapters.Tests;

public sealed class AdversarialSecurityAndHardeningTests
{
   [Test]
   public async Task MediaPipelineBlocksPresetOverrideBypassUnknownPresetAndCoalescesConcurrentTransforms()
   {
      var png = TestPngFactory.CreateMinimalPng(400, 300);
      var mediaStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "media" });
      var cacheStore = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "cache" });
      var router = new BlobStoreRouter([mediaStore, cacheStore], new BlobStoreRouterOptions { DefaultStoreName = "media" });
      var countingProcessor = new CountingImageProcessor(new DeterministicTestImageProcessor());
      using var signingKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));

      using var pipeline = new ResponsiveMediaPipeline(
         router,
         countingProcessor,
         new MediaPipelineOptions
         {
            DerivativeCacheStoreName = "cache",
            TransformSigningKey = signingKey,
            RequireSignatureForAdHocTransforms = true
         });

      var key = BlobKey.Parse("photos/lake.png");
      await router.PutAsync(key, png, storeName: "media");

      var exactPreset = pipeline.Presets["avatar-sm"].Transform;
      var allowPreset = pipeline.VerifyTransformSignature("media", key, exactPreset, "avatar-sm", null, null);
      await Assert.That(allowPreset.IsSuccess).IsTrue();

      var tamperedPresetOverride = exactPreset with { Width = 3000, Height = 3000 };
      var blockedOverride = pipeline.VerifyTransformSignature("media", key, tamperedPresetOverride, "avatar-sm", null, null);
      await Assert.That(blockedOverride.Failed).IsTrue();
      await Assert.That(blockedOverride.Error.Code).IsEqualTo(StorageErrorCode.SignatureInvalid);

      var unknownPreset = pipeline.VerifyTransformSignature("media", key, exactPreset, "does-not-exist", null, null);
      await Assert.That(unknownPreset.Failed).IsTrue();
      await Assert.That(unknownPreset.Error.Code).IsEqualTo(StorageErrorCode.NotFound);

      var tasks = Enumerable.Range(0, 12)
         .Select(_ => pipeline.GetOrCreatePresetAsync("media", key, "avatar-sm", "image/webp").AsTask())
         .ToArray();

      var results = await Task.WhenAll(tasks);

      foreach (var r in results)
      {
         var output = AdapterResultAssert.RequireSuccess(r);
         await Assert.That(output.Width).IsEqualTo(64);
      }

      await Assert.That(countingProcessor.TransformCallCount).IsEqualTo(1);
   }

   [Test]
   public async Task S3GatewayHandlesUnicodeSpecialKeysPresignedPutBodyLimitsAndRestMultipart()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s =>
      {
         s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "bucket" }, isDefault: true);
      });

      await using var app = builder.Build();
      app.MapBeskarStorageApi(new StorageApiOptions { RequireAuthForWrites = false });
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = "ak",
         SecretAccessKey = "sk-super-secret",
         Region = "eu-central-1",
         MaxRequestBodyBytes = 1024
      });

      await app.StartAsync();
      using var client = app.GetTestClient();

      using var s3Store = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3-remote",
         Endpoint = new Uri("http://localhost/s3"),
         Bucket = "bucket",
         Region = "eu-central-1",
         AccessKeyId = "ak",
         SecretAccessKey = "sk-super-secret",
         ForcePathStyle = true,
         HttpClient = client
      });

      var trickyKey = BlobKey.Parse("café/report (2026) 100%20final.txt");
      var putRes = await s3Store.PutAsync(trickyKey, "unicode-and-percent-safe"u8.ToArray());
      await Assert.That(putRes.IsSuccess).IsTrue();

      await using (var h = AdapterResultAssert.RequireSuccess(await s3Store.OpenReadAsync(trickyKey)))
      {
         using var sr = new StreamReader(h.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("unicode-and-percent-safe");
      }

      var presignPutKey = BlobKey.Parse("uploads/presigned-s3.txt");
      var presignedPut = AdapterResultAssert.RequireSuccess(await s3Store.CreatePresignedUrlAsync(new PresignedUrlRequest
      {
         Key = presignPutKey,
         Method = PresignMethod.Put,
         ExpiresIn = TimeSpan.FromMinutes(5),
         ContentType = "text/plain"
      }));

      using var putHttpReq = new HttpRequestMessage(HttpMethod.Put, presignedPut.Uri.PathAndQuery)
      {
         Content = new ByteArrayContent("uploaded-via-s3-presign"u8.ToArray())
      };
      putHttpReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      var putHttpResp = await client.SendAsync(putHttpReq);
      await Assert.That(putHttpResp.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var oversizedRes = await s3Store.PutAsync(BlobKey.Parse("too/big.txt"), new byte[2048]);
      await Assert.That(oversizedRes.Failed).IsTrue();
      await Assert.That(oversizedRes.Error.Code).IsEqualTo(StorageErrorCode.PayloadTooLarge);

      var initMp = await client.PostAsync("/api/storage/multipart/bucket/init/rest-mp/doc.txt", new ByteArrayContent([]));
      await Assert.That(initMp.StatusCode).IsEqualTo(HttpStatusCode.Created);
      using var initDoc = JsonDocument.Parse(await initMp.Content.ReadAsStringAsync());
      var uploadId = AdapterResultAssert.RequireNotNull(initDoc.RootElement.GetProperty("uploadId").GetString(), "uploadId");

      var part1Resp = await client.PutAsync($"/api/storage/multipart/bucket/{uploadId}/parts/1/rest-mp/doc.txt", new ByteArrayContent("Hello "u8.ToArray()));
      var part2Resp = await client.PutAsync($"/api/storage/multipart/bucket/{uploadId}/parts/2/rest-mp/doc.txt", new ByteArrayContent("Multipart REST!"u8.ToArray()));
      await Assert.That(part1Resp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(part2Resp.StatusCode).IsEqualTo(HttpStatusCode.OK);

      using var part1Doc = JsonDocument.Parse(await part1Resp.Content.ReadAsStringAsync());
      using var part2Doc = JsonDocument.Parse(await part2Resp.Content.ReadAsStringAsync());
      var etag1 = AdapterResultAssert.RequireNotNull(part1Doc.RootElement.GetProperty("etag").GetString(), "etag1");
      var etag2 = AdapterResultAssert.RequireNotNull(part2Doc.RootElement.GetProperty("etag").GetString(), "etag2");

      var completeBody = JsonSerializer.Serialize(new
      {
         parts = new[]
         {
            new { partNumber = 1, etag = etag1 },
            new { partNumber = 2, etag = etag2 }
         }
      });

      var completeResp = await client.PostAsync(
         $"/api/storage/multipart/bucket/{uploadId}/complete/rest-mp/doc.txt",
         new StringContent(completeBody, Encoding.UTF8, "application/json"));

      await Assert.That(completeResp.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var fetchedRestMp = await client.GetAsync("/api/storage/blobs/bucket/rest-mp/doc.txt");
      await Assert.That(fetchedRestMp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(await fetchedRestMp.Content.ReadAsStringAsync()).IsEqualTo("Hello Multipart REST!");
   }
}
