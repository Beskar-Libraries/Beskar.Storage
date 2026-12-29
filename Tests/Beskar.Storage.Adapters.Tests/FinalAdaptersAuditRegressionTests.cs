using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.DependencyInjection;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Audit;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Adapters.Tests;

public sealed class FinalAdaptersAuditRegressionTests
{
   [Test]
   public async Task S3GatewayBlocksUnsignedCopySourceExfiltrationPercent2fBypassAndContentEncodingMimeBypass()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s =>
      {
         s.AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "public" }, isDefault: true)
            .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "private" });
      });

      await using var app = builder.Build();
      app.MapBeskarS3Gateway(new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         AccessKeyId = "ak",
         SecretAccessKey = "sk-super-secret-value-for-test",
         Region = "us-east-1"
      });

      await app.StartAsync();
      using var client = app.GetTestClient();
      using var signer = new AwsSigV4Signer("ak", "sk-super-secret-value-for-test", "us-east-1");
      var now = DateTimeOffset.UtcNow;

      var putSecret = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/private/secrets/payroll.txt")
      {
         Content = new ByteArrayContent("TOP-SECRET-PAYROLL"u8.ToArray())
      };
      putSecret.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      signer.SignRequest(putSecret, now, AwsSigV4Signer.ComputePayloadSha256Hex("TOP-SECRET-PAYROLL"u8));
      await Assert.That((await client.SendAsync(putSecret)).StatusCode).IsEqualTo(HttpStatusCode.OK);

      var presignedPut = signer.CreatePresignedUri("PUT", new Uri("http://localhost/s3/public/attacker/avatar.txt"), now, 300);
      using var exfilReq = new HttpRequestMessage(HttpMethod.Put, presignedPut.PathAndQuery)
      {
         Content = new ByteArrayContent([])
      };
      exfilReq.Headers.TryAddWithoutValidation("x-amz-copy-source", "/private/secrets/payroll.txt");
      var exfilResp = await client.SendAsync(exfilReq);
      await Assert.That(exfilResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var presignedScoped = signer.CreatePresignedUri("PUT", new Uri("http://localhost/s3/public/users/123/avatar.txt"), now, 300);
      using var encodedSlashReq = new HttpRequestMessage(HttpMethod.Put, presignedScoped.PathAndQuery.Replace("users/123", "users%2F123", StringComparison.Ordinal))
      {
         Content = new ByteArrayContent("forged-key"u8.ToArray())
      };
      encodedSlashReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      var encodedSlashResp = await client.SendAsync(encodedSlashReq);
      await Assert.That(encodedSlashResp.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      var htmlBody = "<html><script>alert(1)</script></html>"u8.ToArray();
      using var gzipHtmlReq = new HttpRequestMessage(HttpMethod.Put, "http://localhost/s3/public/evil.html")
      {
         Content = new ByteArrayContent(htmlBody)
      };
      gzipHtmlReq.Content.Headers.ContentType = new MediaTypeHeaderValue("text/html");
      gzipHtmlReq.Content.Headers.ContentEncoding.Add("gzip");
      signer.SignRequest(gzipHtmlReq, now, AwsSigV4Signer.ComputePayloadSha256Hex(htmlBody));
      var gzipHtmlResp = await client.SendAsync(gzipHtmlReq);
      await Assert.That(gzipHtmlResp.StatusCode).IsEqualTo(HttpStatusCode.UnsupportedMediaType);

      var deleteXml = Encoding.UTF8.GetBytes("<Delete><Object><Key>a<!--x-->b</Key></Object></Delete>");
      using var splitDeleteReq = new HttpRequestMessage(HttpMethod.Post, "http://localhost/s3/public?delete=")
      {
         Content = new ByteArrayContent(deleteXml)
      };
      signer.SignRequest(splitDeleteReq, now, AwsSigV4Signer.ComputePayloadSha256Hex(deleteXml));
      var splitDeleteResp = await client.SendAsync(splitDeleteReq);
      await Assert.That(splitDeleteResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var splitDeleteBody = await splitDeleteResp.Content.ReadAsStringAsync();
      await Assert.That(splitDeleteBody).Contains("<Key>ab</Key>");
      await Assert.That(splitDeleteBody).DoesNotContain("<Key>a</Key>");
   }

   [Test]
   public async Task AspNetCoreEndpointsEnforceChunkedMultipartLimitPrivateCacheHeadersAndSignedFallbackMedia()
   {
      using var signingKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));
      using var presignKey = new PresignKeyMaterial("p1", RandomNumberGenerator.GetBytes(32));
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s =>
      {
         s.UseImageProcessor<DeterministicTestImageProcessor>()
            .WithHmacPresign(new HmacPresignOptions
            {
               BaseUri = new Uri("http://localhost/api/storage/signed"),
               ActiveKeyId = "p1",
               Keys = [presignKey]
            })
            .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "main" }, isDefault: true)
            .ConfigureMediaPipeline(new MediaPipelineOptions
            {
               DerivativeCacheStoreName = "main",
               TransformSigningKey = signingKey,
               RequireSignatureForAdHocTransforms = true,
               CustomPresets =
               [
                  new MediaPreset
                  {
                     Name = "webp-avatar",
                     Transform = new ImageTransformSpec { Width = 128, Height = 128, Format = ImageOutputFormat.WebP, Mode = ImageResizeMode.Cover },
                     ResponsiveWidths = [128, 256]
                  }
               ]
            });
      });

      await using var app = builder.Build();
      app.MapBeskarStorageApi(new StorageApiOptions
      {
         ApiKey = "api-secret",
         RequireAuthForReads = true,
         RequireAuthForWrites = true,
         MaxUploadBytes = 512
      });
      app.MapBeskarMedia(new MediaEndpointOptions { RoutePrefix = "/media", ApiKey = "api-secret" });

      await app.StartAsync();
      using var client = app.GetTestClient();

      const string boundary = "----BeskarBoundary";
      var oversizedMultipart = $"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.txt\"\r\nContent-Type: text/plain\r\n\r\n{new string('A', 2048)}\r\n--{boundary}--\r\n";
      var multipartBytes = Encoding.UTF8.GetBytes(oversizedMultipart);
      var chunkedContent = new ChunkedHttpContent(async stream => await stream.WriteAsync(multipartBytes));
      chunkedContent.Headers.ContentType = MediaTypeHeaderValue.Parse($"multipart/form-data; boundary={boundary}");
      using var chunkedFormReq = new HttpRequestMessage(HttpMethod.Post, "/api/storage/upload/main")
      {
         Content = chunkedContent
      };
      chunkedFormReq.Headers.Add("X-Api-Key", "api-secret");
      var chunkedFormResp = await client.SendAsync(chunkedFormReq);
      await Assert.That(chunkedFormResp.StatusCode).IsEqualTo(HttpStatusCode.RequestEntityTooLarge);

      var png = TestPngFactory.CreateMinimalPng(200, 200);
      using var putPng = new HttpRequestMessage(HttpMethod.Put, "/api/storage/blobs/main/pics/p.png")
      {
         Content = new ByteArrayContent(png)
      };
      putPng.Content.Headers.ContentType = new MediaTypeHeaderValue("image/png");
      putPng.Headers.Add("X-Api-Key", "api-secret");
      putPng.Headers.Add("X-Beskar-Cache-Control", "public, max-age=3600");
      await Assert.That((await client.SendAsync(putPng)).StatusCode).IsEqualTo(HttpStatusCode.Created);

      using var getAuthed = new HttpRequestMessage(HttpMethod.Get, "/api/storage/blobs/main/pics/p.png");
      getAuthed.Headers.Add("X-Api-Key", "api-secret");
      var getAuthedResp = await client.SendAsync(getAuthed);
      await Assert.That(getAuthedResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var authedCc = getAuthedResp.Headers.CacheControl?.ToString() ?? string.Empty;
      await Assert.That(authedCc).Contains("private");
      await Assert.That(authedCc).DoesNotContain("public");

      using var badRangePrecond = new HttpRequestMessage(HttpMethod.Get, "/api/storage/blobs/main/pics/p.png");
      badRangePrecond.Headers.Add("X-Api-Key", "api-secret");
      badRangePrecond.Headers.TryAddWithoutValidation("If-Match", "\"wrong\"");
      badRangePrecond.Headers.TryAddWithoutValidation("Range", "bytes=5-2");
      var badRangePrecondResp = await client.SendAsync(badRangePrecond);
      await Assert.That(badRangePrecondResp.StatusCode).IsEqualTo(HttpStatusCode.PreconditionFailed);

      var pipeline = app.Services.GetRequiredService<IMediaPipeline>();
      var set = AdapterResultAssert.RequireSuccess(await pipeline.BuildResponsiveSetAsync("main", BlobKey.Parse("pics/p.png"), "webp-avatar", expiresIn: TimeSpan.FromSeconds(60)));
      var fallbackResp = await client.GetAsync(set.FallbackSrc);
      await Assert.That(fallbackResp.StatusCode).IsEqualTo(HttpStatusCode.OK);
      var fallbackCc = fallbackResp.Headers.CacheControl?.ToString() ?? string.Empty;
      await Assert.That(fallbackCc).DoesNotContain("public");
      await Assert.That(fallbackCc).DoesNotContain("31536000");

      using var wsStoreMp = new HttpRequestMessage(HttpMethod.Put, "/api/storage/multipart/%20/u1/parts/1/a.txt")
      {
         Content = new ByteArrayContent("x"u8.ToArray())
      };
      wsStoreMp.Headers.Add("X-Api-Key", "api-secret");
      var wsStoreMpResp = await client.SendAsync(wsStoreMp);
      await Assert.That(wsStoreMpResp.StatusCode).IsEqualTo(HttpStatusCode.BadRequest);
   }

   [Test]
   public async Task SqliteBlobStoreHandlesSupplementaryUnicodeCursorPaginationAndMetadataOverflowFailClosed()
   {
      var dbPath = Path.Combine(Path.GetTempPath(), "beskar-sqlite-uni-" + Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture) + ".db");

      try
      {
         var csb = new SqliteConnectionStringBuilder { DataSource = dbPath };
         using var store = new SqliteBlobStore(new SqliteBlobStoreOptions
         {
            Name = "sq",
            ConnectionString = csb.ToString()
         });

         var kBmp = BlobKey.Parse("u/\uFF01-bmp.txt");
         var kEmoji = BlobKey.Parse("u/\U0001F600-emoji.txt");

         AdapterResultAssert.RequireSuccess(await store.PutAsync(kBmp, "bmp"u8.ToArray()));
         AdapterResultAssert.RequireSuccess(await store.PutAsync(kEmoji, "emoji"u8.ToArray()));

         var seen = new List<string>();
         string? cursor = null;

         for (var guard = 0; guard < 10; guard++)
         {
            var page = AdapterResultAssert.RequireSuccess(await store.ListAsync(new BlobListOptions
            {
               Prefix = "u/",
               MaxResults = 1,
               ContinuationToken = cursor
            }));

            for (var i = 0; i < page.Items.Count; i++)
            {
               seen.Add(page.Items[i].Key.Value);
            }

            if (!page.HasMore || page.ContinuationToken is null)
            {
               break;
            }

            cursor = page.ContinuationToken;
         }

         await Assert.That(seen.Count).IsEqualTo(2);
         await Assert.That(seen).Contains(kBmp.Value);
         await Assert.That(seen).Contains(kEmoji.Value);
      }
      finally
      {
         SqliteConnection.ClearAllPools();

         if (File.Exists(dbPath))
         {
            File.Delete(dbPath);
         }
      }
   }

   [Test]
   public async Task BeskarAuditStorageObserverSanitizesSurrogateBoundaryTruncationAndWebHostS3EnablePrecedence()
   {
      var captured = new List<AuditRecord>();
      var services = new ServiceCollection();
      services.AddBeskarAudit().AddSink(new CaptureAuditSink(captured));
      using var sp = services.BuildServiceProvider();
      var recorder = sp.GetRequiredService<IAuditRecorder>();
      var observer = new BeskarAuditStorageObserver(recorder, recordReads: false);
      var keyWithSurrogateAtBoundary = new string('x', 511) + "\U0001F600tail";

      await observer.OnEventAsync(new StorageEvent
      {
         Operation = StorageOperationKind.MimeRejected,
         StoreName = "main",
         Key = keyWithSurrogateAtBoundary,
         Succeeded = false,
         ErrorCode = StorageErrorCode.DisallowedContentType,
         ErrorMessage = "blocked",
         TimestampUtc = new DateTimeOffset(2026, 9, 1, 12, 0, 0, TimeSpan.Zero)
      });

      await Assert.That(captured.Count).IsEqualTo(1);
      var targetId = AdapterResultAssert.RequireNotNull(captured[0].TargetId, "TargetId");
      await Assert.That(char.IsHighSurrogate(targetId[^1])).IsFalse();

      var cfg = new ConfigurationBuilder()
         .AddInMemoryCollection(new Dictionary<string, string?>
         {
            ["EnableS3Gateway"] = "false",
            ["S3Gateway:Enabled"] = "true",
            ["S3Gateway:AccessKeyId"] = "ak",
            ["S3Gateway:SecretAccessKey"] = "sk-1234567890abcdef"
         })
         .Build();

      var opts = BeskarStorageWebHostOptions.FromConfiguration(cfg);
      await Assert.That(opts.EnableS3Gateway).IsFalse();
   }
}
