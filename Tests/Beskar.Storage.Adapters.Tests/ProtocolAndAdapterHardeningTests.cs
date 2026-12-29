using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.S3;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;

namespace Beskar.Storage.Adapters.Tests;

public sealed class ProtocolAndAdapterHardeningTests
{
   [Test]
   public async Task S3GatewayDefendsAgainstBucketEnumerationXmlInjectionHeaderInjectionAndBadPost()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s =>
      {
         s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "primary" }, isDefault: true);
      });

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = "ak-test",
         SecretAccessKey = "sk-test-secret",
         Region = "us-east-1"
      });

      await app.StartAsync();
      using var client = app.GetTestClient();

      var unauthMissingBucket = await client.GetAsync("/s3/does-not-exist");
      await Assert.That(unauthMissingBucket.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var unauthMissingObject = await client.GetAsync("/s3/does-not-exist/secret.txt");
      await Assert.That(unauthMissingObject.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var signer = new AwsSigV4Signer("ak-test", "sk-test-secret", "us-east-1");
      var now = DateTimeOffset.UtcNow;

      var badBucketPost = new HttpRequestMessage(HttpMethod.Post, "http://localhost/s3/primary")
      {
         Content = new ByteArrayContent([])
      };
      signer.SignRequest(badBucketPost, now, AwsSigV4Signer.EmptyPayloadSha256Hex);
      var badBucketPostResp = await client.SendAsync(badBucketPost);
      await Assert.That(badBucketPostResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      var badObjectPost = new HttpRequestMessage(HttpMethod.Post, "http://localhost/s3/primary/a.txt")
      {
         Content = new ByteArrayContent([])
      };
      signer.SignRequest(badObjectPost, now, AwsSigV4Signer.EmptyPayloadSha256Hex);
      var badObjectPostResp = await client.SendAsync(badObjectPost);
      await Assert.That(badObjectPostResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      var badXmlBody = "<Delete><broken"u8.ToArray();
      var malformedDelete = new HttpRequestMessage(HttpMethod.Post, "http://localhost/s3/primary?delete=")
      {
         Content = new ByteArrayContent(badXmlBody)
      };
      signer.SignRequest(malformedDelete, now, AwsSigV4Signer.ComputePayloadSha256Hex(badXmlBody));
      var malformedDeleteResp = await client.SendAsync(malformedDelete);
      await Assert.That(malformedDeleteResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      using var s3 = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "s3-gw",
         Endpoint = new Uri("http://localhost/s3"),
         Bucket = "primary",
         Region = "us-east-1",
         AccessKeyId = "ak-test",
         SecretAccessKey = "sk-test-secret",
         ForcePathStyle = true,
         HttpClient = client
      });

      var ampKey = BlobKey.Parse("docs/R&D's-plan.txt");
      var putRes = await s3.PutAsync(ampKey, "0123456789ABCDEF"u8.ToArray());
      await Assert.That(putRes.IsSuccess).IsTrue();

      var initMp = AdapterResultAssert.RequireSuccess(await s3.InitiateMultipartUploadAsync(ampKey));

      using var p1Stream = new MemoryStream("part-one-body"u8.ToArray());
      var p1 = AdapterResultAssert.RequireSuccess(await s3.UploadPartAsync(initMp.UploadId, ampKey, 1, p1Stream));

      var compMp = await s3.CompleteMultipartUploadAsync(initMp.UploadId, ampKey, [p1]);
      await Assert.That(compMp.IsSuccess).IsTrue();

      var copyRes = await s3.CopyAsync(ampKey, BlobKey.Parse("docs/R&D's-copy.txt"));
      await Assert.That(copyRes.IsSuccess).IsTrue();

      await using (var h = AdapterResultAssert.RequireSuccess(await s3.OpenReadAsync(ampKey, new BlobReadOptions { SuffixLength = 4 })))
      {
         await Assert.That(h.IsPartialContent).IsTrue();
         using var sr = new StreamReader(h.Content, Encoding.UTF8);
         await Assert.That(await sr.ReadToEndAsync()).IsEqualTo("body");
      }

      var badRangeReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/primary/docs/R%26D%27s-plan.txt");
      badRangeReq.Headers.TryAddWithoutValidation("Range", "bytes=9999-");
      signer.SignRequest(badRangeReq, now, AwsSigV4Signer.EmptyPayloadSha256Hex);
      var badRangeResp = await client.SendAsync(badRangeReq);
      await Assert.That(badRangeResp.StatusCode).IsEqualTo(HttpStatusCode.RequestedRangeNotSatisfiable);
      await Assert.That(badRangeResp.Content.Headers.ContentRange?.ToString()).IsEqualTo("bytes */13");

      var crlfDispReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/primary/docs/R%26D%27s-plan.txt?response-content-disposition=inline%0D%0AX-Injected%3A1");
      signer.SignRequest(crlfDispReq, now, AwsSigV4Signer.EmptyPayloadSha256Hex);
      var crlfDispResp = await client.SendAsync(crlfDispReq);
      await Assert.That(crlfDispResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
   }

   [Test]
   public async Task RestApiAndMediaEnforceAuthCspSandboxSuffixRangeBadJsonAndHeadResponses()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s =>
      {
         s.UseImageProcessor<DeterministicTestImageProcessor>()
            .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "main" }, isDefault: true);
      });

      await using var app = builder.Build();
      app.MapBeskarStorageApi(new StorageApiOptions
      {
         RoutePrefix = "/api/storage",
         ApiKey = "enterprise-api-secret-key",
         RequireAuthForReads = true,
         RequireAuthForWrites = true
      });
      app.MapBeskarMedia("/media");

      await app.StartAsync();
      using var client = app.GetTestClient();

      await Assert.That((await client.GetAsync("/api/storage/assets")).StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
      await Assert.That((await client.GetAsync("/api/storage/presets")).StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var wrongLenReq = new HttpRequestMessage(HttpMethod.Get, "/api/storage/presets");
      wrongLenReq.Headers.Add("X-Api-Key", "short");
      await Assert.That((await client.SendAsync(wrongLenReq)).StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var authedPresets = new HttpRequestMessage(HttpMethod.Get, "/api/storage/presets");
      authedPresets.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      await Assert.That((await client.SendAsync(authedPresets)).StatusCode).IsEqualTo(HttpStatusCode.OK);

      using var badJsonTransfer = new HttpRequestMessage(HttpMethod.Post, "/api/storage/transfer")
      {
         Content = new StringContent("{not valid json", Encoding.UTF8, "application/json")
      };
      badJsonTransfer.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      await Assert.That((await client.SendAsync(badJsonTransfer)).StatusCode).IsEqualTo(HttpStatusCode.BadRequest);

      using var putXml = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/main/config/app.xml")
      {
         Content = new StringContent("<?xml version=\"1.0\"?><root>0123456789</root>", Encoding.UTF8, "application/xml")
      };
      putXml.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      await Assert.That((await client.SendAsync(putXml)).StatusCode).IsEqualTo(HttpStatusCode.Created);

      using var getXml = new HttpRequestMessage(HttpMethod.Get, "/api/storage/blobs/main/config/app.xml");
      getXml.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      getXml.Headers.TryAddWithoutValidation("Range", "bytes=-7");
      var xmlResp = await client.SendAsync(getXml);
      await Assert.That(xmlResp.StatusCode).IsEqualTo(HttpStatusCode.PartialContent);
      await Assert.That(xmlResp.Headers.TryGetValues("Content-Security-Policy", out var cspVals)).IsTrue();
      await Assert.That(string.Join(",", cspVals ?? [])).Contains("sandbox");
      await Assert.That(await xmlResp.Content.ReadAsStringAsync()).IsEqualTo("</root>");

      using var badRangeXml = new HttpRequestMessage(HttpMethod.Get, "/api/storage/blobs/main/config/app.xml");
      badRangeXml.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      badRangeXml.Headers.TryAddWithoutValidation("Range", "bytes=9999-");
      var badRangeResp = await client.SendAsync(badRangeXml);
      await Assert.That(badRangeResp.StatusCode).IsEqualTo(HttpStatusCode.RequestedRangeNotSatisfiable);
      await Assert.That(badRangeResp.Content.Headers.ContentRange?.ToString()).StartsWith("bytes */");

      var png = TestPngFactory.CreateMinimalPng(120, 80);
      using var putPng = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/main/pics/logo.png")
      {
         Content = new ByteArrayContent(png)
      };
      putPng.Content.Headers.ContentType = new MediaTypeHeaderValue("image/png");
      putPng.Headers.Add("X-Api-Key", "enterprise-api-secret-key");
      await Assert.That((await client.SendAsync(putPng)).StatusCode).IsEqualTo(HttpStatusCode.Created);

      using var headMedia = new HttpRequestMessage(HttpMethod.Head, "/media/main/pics/logo.png?preset=avatar-sm");
      var headMediaResp = await client.SendAsync(headMedia);
      await Assert.That(headMediaResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That((await headMediaResp.Content.ReadAsByteArrayAsync()).Length).IsEqualTo(0);
   }
}
