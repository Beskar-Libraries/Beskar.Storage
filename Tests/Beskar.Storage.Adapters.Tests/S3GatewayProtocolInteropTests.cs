using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.S3;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Adapters.Tests;

public sealed class S3GatewayProtocolInteropTests
{
   private const string AccessKey = "aws-interop-ak";
   private const string SecretKey = "aws-interop-sk-secret";

   [Test]
   public async Task S3GatewaySupportsAwsCliStreamingTrailerUploadsUnsignedGetDeleteAndUrlEncodingList()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = AccessKey,
         SecretAccessKey = SecretKey,
         Region = "us-east-1",
         TimeProvider = clock
      });

      await app.StartAsync();
      using var client = app.GetTestClient();
      using var signer = new AwsSigV4Signer(AccessKey, SecretKey, "us-east-1", "s3");

      var plainBytes = "Hello from real AWS CLI v2 streaming upload!"u8.ToArray();
      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderCrc64Nvme, plainBytes, out var expectedCrc64)).IsTrue();

      var wire = new MemoryStream();
      var hexLen = plainBytes.Length.ToString("x", CultureInfo.InvariantCulture);
      wire.Write(Encoding.ASCII.GetBytes($"{hexLen}\r\n"));
      wire.Write(plainBytes);
      wire.Write(Encoding.ASCII.GetBytes($"\r\n0\r\nx-amz-checksum-crc64nvme:{expectedCrc64}\r\n\r\n"));

      using var putReq = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/local/cli/with%20spaces%20%26%20plus.txt")
      {
         Content = new ByteArrayContent(wire.ToArray())
      };
      putReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      putReq.Content.Headers.TryAddWithoutValidation("Content-Encoding", "aws-chunked");
      putReq.Headers.TryAddWithoutValidation("x-amz-decoded-content-length", plainBytes.Length.ToString(CultureInfo.InvariantCulture));
      putReq.Headers.TryAddWithoutValidation("x-amz-trailer", S3ChecksumHelper.HeaderCrc64Nvme);
      signer.SignRequest(putReq, clock.GetUtcNow(), AwsSigV4Signer.StreamingUnsignedPayloadTrailer);

      using var putResp = await client.SendAsync(putReq);
      await Assert.That(putResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(putResp.Headers.TryGetValues(S3ChecksumHelper.HeaderCrc64Nvme, out var echoedVals)).IsTrue();
      await Assert.That(echoedVals?.FirstOrDefault()).IsEqualTo(expectedCrc64);

      using var getReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/local/cli/with%20spaces%20%26%20plus.txt");
      signer.SignRequest(getReq, clock.GetUtcNow(), AwsSigV4Signer.UnsignedPayload);

      using var getResp = await client.SendAsync(getReq);
      await Assert.That(getResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(await getResp.Content.ReadAsStringAsync()).IsEqualTo("Hello from real AWS CLI v2 streaming upload!");

      using var listReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/local?list-type=2&encoding-type=url&prefix=cli%2F");
      signer.SignRequest(listReq, clock.GetUtcNow(), AwsSigV4Signer.UnsignedPayload);

      using var listResp = await client.SendAsync(listReq);
      await Assert.That(listResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var listXml = await listResp.Content.ReadAsStringAsync();
      await Assert.That(listXml).Contains("<EncodingType>url</EncodingType>");
      await Assert.That(listXml).Contains("<Key>cli/with%20spaces%20%26%20plus.txt</Key>");

      var delBody = Encoding.UTF8.GetBytes("<Delete><Object><Key>cli/with spaces &amp; plus.txt</Key></Object></Delete>");
      using var batchDelReq = new HttpRequestMessage(HttpMethod.Post, "http://localhost/s3/local?delete=")
      {
         Content = new ByteArrayContent(delBody)
      };
      batchDelReq.Content.Headers.ContentType = new MediaTypeHeaderValue("application/xml");
      signer.SignRequest(batchDelReq, clock.GetUtcNow(), AwsSigV4Signer.UnsignedPayload);

      using var batchDelResp = await client.SendAsync(batchDelReq);
      await Assert.That(batchDelResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var delXml = await batchDelResp.Content.ReadAsStringAsync();
      await Assert.That(delXml).Contains("<Deleted><Key>cli/with spaces &amp; plus.txt</Key></Deleted>");

      using var getMissingReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/local/cli/with%20spaces%20%26%20plus.txt");
      signer.SignRequest(getMissingReq, clock.GetUtcNow(), AwsSigV4Signer.UnsignedPayload);
      using var getMissingResp = await client.SendAsync(getMissingReq);
      await Assert.That(getMissingResp.StatusCode).IsEqualTo(HttpStatusCode.NotFound);
   }

   [Test]
   public async Task S3GatewayRejectsForgedPayloadHashOnBodylessGetAndTamperedStreamingChecksum()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = AccessKey,
         SecretAccessKey = SecretKey,
         Region = "us-east-1",
         TimeProvider = clock
      });

      await app.StartAsync();
      using var client = app.GetTestClient();
      using var signer = new AwsSigV4Signer(AccessKey, SecretKey, "us-east-1", "s3");

      using var badGetReq = new HttpRequestMessage(HttpMethod.Get, "http://localhost/s3/local/any.txt");
      signer.SignRequest(badGetReq, clock.GetUtcNow(), new string('f', 64));

      using var badGetResp = await client.SendAsync(badGetReq);
      await Assert.That(badGetResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
      await Assert.That(await badGetResp.Content.ReadAsStringAsync()).Contains("XAmzContentSHA256Mismatch");

      var badWire = Encoding.ASCII.GetBytes("5\r\nhello\r\n0\r\nx-amz-checksum-crc64nvme:AAAAAAAAAAA=\r\n\r\n");
      using var badPutReq = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/local/tampered.txt")
      {
         Content = new ByteArrayContent(badWire)
      };
      badPutReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      badPutReq.Content.Headers.TryAddWithoutValidation("Content-Encoding", "aws-chunked");
      badPutReq.Headers.TryAddWithoutValidation("x-amz-decoded-content-length", "5");
      badPutReq.Headers.TryAddWithoutValidation("x-amz-trailer", S3ChecksumHelper.HeaderCrc64Nvme);
      signer.SignRequest(badPutReq, clock.GetUtcNow(), AwsSigV4Signer.StreamingUnsignedPayloadTrailer);

      using var badPutResp = await client.SendAsync(badPutReq);
      await Assert.That(badPutResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
      await Assert.That(await badPutResp.Content.ReadAsStringAsync()).Contains("BadDigest");
   }

   [Test]
   public async Task S3GatewaySupportsSignedChunkedUploadAndPreservesSecondaryContentEncoding()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "local" }, isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = AccessKey,
         SecretAccessKey = SecretKey,
         Region = "us-east-1",
         TimeProvider = clock
      });

      await app.StartAsync();
      using var client = app.GetTestClient();
      using var signer = new AwsSigV4Signer(AccessKey, SecretKey, "us-east-1", "s3");

      var payload = "signed-chunk-payload"u8.ToArray();
      using var req = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/local/signed/file.txt")
      {
         Content = new ByteArrayContent([])
      };
      req.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      req.Content.Headers.TryAddWithoutValidation("Content-Encoding", "aws-chunked, gzip");
      req.Headers.TryAddWithoutValidation("x-amz-decoded-content-length", payload.Length.ToString(CultureInfo.InvariantCulture));
      signer.SignRequest(req, clock.GetUtcNow(), AwsSigV4Signer.StreamingSignedPayload);

      var authHeader = req.Headers.GetValues("Authorization").Single();
      var seedSig = authHeader[(authHeader.IndexOf("Signature=", StringComparison.Ordinal) + "Signature=".Length)..];
      var amzDate = req.Headers.GetValues("x-amz-date").Single();
      var dateStamp = amzDate[..8];

      var sig1 = signer.ComputeChunkSignature(amzDate, dateStamp, seedSig, payload);
      var sigEnd = signer.ComputeChunkSignature(amzDate, dateStamp, sig1, []);

      var wire = new MemoryStream();
      wire.Write(Encoding.ASCII.GetBytes($"{payload.Length.ToString("x", CultureInfo.InvariantCulture)};chunk-signature={sig1}\r\n"));
      wire.Write(payload);
      wire.Write(Encoding.ASCII.GetBytes($"\r\n0;chunk-signature={sigEnd}\r\n\r\n"));

      req.Content = new ByteArrayContent(wire.ToArray());
      req.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      req.Content.Headers.TryAddWithoutValidation("Content-Encoding", "aws-chunked, gzip");

      using var resp = await client.SendAsync(req);
      await Assert.That(resp.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var meta = AdapterResultAssert.RequireSuccess(await router.GetMetadataAsync(BlobKey.Parse("signed/file.txt"), "local"));
      await Assert.That(meta.ContentEncoding).IsEqualTo(ContentCompression.Gzip);
      await Assert.That(meta.ContentLength).IsEqualTo(payload.Length);
   }
}
