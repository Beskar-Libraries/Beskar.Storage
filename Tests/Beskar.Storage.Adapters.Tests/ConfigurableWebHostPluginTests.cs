using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Beskar.Storage.Adapters.Tests.Support;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.S3;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Adapters.Tests;

public sealed class ConfigurableWebHostPluginTests
{
   [Test]
   public async Task MapBeskarStorageBindsFromConfigurationWithBasePathConventionsDeniedStoresAndScopedS3()
   {
      var clock = new AdapterFakeClock(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));

      var config = new ConfigurationBuilder()
         .AddInMemoryCollection(new Dictionary<string, string?>
         {
            ["StorageHost:BasePath"] = "/storage",
            ["StorageHost:EnableApi"] = "true",
            ["StorageHost:EnableMedia"] = "true",
            ["StorageHost:EnableStaticAssets"] = "true",
            ["StorageHost:EnableHealth"] = "true",
            ["StorageHost:EnableS3Gateway"] = "true",
            ["StorageHost:ApiKey"] = "cfg-api-secret",
            ["StorageHost:Media:DeniedStores:0"] = "blocked",
            ["StorageHost:S3Gateway:RoutePrefix"] = "/s3",
            ["StorageHost:S3Gateway:Region"] = "eu-central-1",
            ["StorageHost:S3Gateway:Credentials:0:AccessKeyId"] = "cfg-ro",
            ["StorageHost:S3Gateway:Credentials:0:SecretAccessKey"] = "cfg-ro-secret",
            ["StorageHost:S3Gateway:Credentials:0:ReadOnly"] = "true",
            ["StorageHost:S3Gateway:Credentials:0:AllowedBuckets:0"] = "public"
         })
         .Build();

      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .UseImageProcessor<DeterministicTestImageProcessor>()
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "public", TimeProvider = clock }, isDefault: true)
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "blocked", TimeProvider = clock })
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "private", TimeProvider = clock })
         .AddStaticAssets(StaticAssetSource.FromMemory(
            new Dictionary<string, byte[]>
            {
               ["brand.css"] = Encoding.UTF8.GetBytes("body{font-family:sans-serif;}")
            },
            "/assets"))
         .ConfigureMediaPipeline(new MediaPipelineOptions
         {
            MediaRoutePrefix = "/storage/media",
            RequireSignatureForAdHocTransforms = false
         }));

      await using var app = builder.Build();

      app.MapGet("/host/own", () => Results.Text("host-ok"));

      app.MapBeskarStorage(config.GetSection("StorageHost"), host =>
      {
         var boundS3 = AdapterResultAssert.RequireNotNull(host.S3Gateway, "S3Gateway");
         host.S3Gateway = new S3GatewayOptions
         {
            RoutePrefix = boundS3.RoutePrefix,
            Region = boundS3.Region,
            Credentials = boundS3.Credentials,
            TimeProvider = clock
         };
         host.ConfigureHealthEndpoints = group => group.AddEndpointFilter(async (ctx, next) =>
         {
            ctx.HttpContext.Response.Headers["X-Custom-Convention"] = "applied";
            return await next(ctx);
         });
      });

      await app.StartAsync();

      var router = app.Services.GetRequiredService<IBlobStoreRouter>();
      var pngBytes = TestPngFactory.CreateMinimalPng(80, 60);
      await router.PutAsync(BlobKey.Parse("img/logo.png"), pngBytes, new BlobPutOptions { ContentType = "image/png" }, "public");
      await router.PutAsync(BlobKey.Parse("img/blocked.png"), pngBytes, new BlobPutOptions { ContentType = "image/png" }, "blocked");
      await router.PutAsync(BlobKey.Parse("img/secret.png"), pngBytes, new BlobPutOptions { ContentType = "image/png" }, "private");

      using var client = app.GetTestClient();

      var hostOwn = await client.GetStringAsync("/host/own");
      await Assert.That(hostOwn).IsEqualTo("host-ok");

      var healthRes = await client.GetAsync("/storage/health/storage");
      await Assert.That(healthRes.StatusCode).IsEqualTo(HttpStatusCode.OK);
      await Assert.That(healthRes.Headers.GetValues("X-Custom-Convention").Single()).IsEqualTo("applied");

      var assetRes = await client.GetAsync("/storage/assets/brand.css");
      await Assert.That(assetRes.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var noStudio = await client.GetAsync("/storage/studio");
      await Assert.That(noStudio.StatusCode).IsEqualTo(HttpStatusCode.NotFound);

      var publicMedia = await client.GetAsync("/storage/media/public/img/logo.png?w=40");
      await Assert.That(publicMedia.StatusCode).IsEqualTo(HttpStatusCode.OK);

      var deniedMedia = await client.GetAsync("/storage/media/blocked/img/blocked.png?w=40");
      await Assert.That(deniedMedia.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var putNoAuth = new HttpRequestMessage(HttpMethod.Put, "/storage/api/storage/blobs/public/unauth.txt")
      {
         Content = new ByteArrayContent(Encoding.UTF8.GetBytes("nope"))
      };
      putNoAuth.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      await Assert.That((await client.SendAsync(putNoAuth)).StatusCode).IsEqualTo(HttpStatusCode.Forbidden);

      using var putAuthed = new HttpRequestMessage(HttpMethod.Put, "/storage/api/storage/blobs/public/authed.txt")
      {
         Content = new ByteArrayContent(Encoding.UTF8.GetBytes("yes"))
      };
      putAuthed.Headers.Add("X-Api-Key", "cfg-api-secret");
      putAuthed.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
      await Assert.That((await client.SendAsync(putAuthed)).StatusCode).IsEqualTo(HttpStatusCode.Created);

      using var s3Signer = new AwsSigV4Signer("cfg-ro", "cfg-ro-secret", "eu-central-1");
      using var s3Get = new HttpRequestMessage(HttpMethod.Get, "http://localhost/storage/s3/public/authed.txt");
      s3Signer.SignRequest(s3Get, clock.GetUtcNow());
      var s3GetRes = await client.SendAsync(s3Get);
      await Assert.That(s3GetRes.StatusCode).IsEqualTo(HttpStatusCode.OK);

      using var s3Blocked = new HttpRequestMessage(HttpMethod.Get, "http://localhost/storage/s3/private/img/secret.png");
      s3Signer.SignRequest(s3Blocked, clock.GetUtcNow());
      var s3BlockedRes = await client.SendAsync(s3Blocked);
      await Assert.That(s3BlockedRes.StatusCode).IsEqualTo(HttpStatusCode.Forbidden);
   }

   [Test]
   public async Task MapBeskarStorageDefaultOneLinerWorksOutOfTheBox()
   {
      var builder = WebApplication.CreateBuilder();
      builder.WebHost.UseTestServer();
      builder.Services.AddBeskarStorage(s => s
         .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "default" }, isDefault: true));

      await using var app = builder.Build();
      app.MapBeskarStorage();
      await app.StartAsync();

      using var client = app.GetTestClient();
      var health = await client.GetAsync("/health/storage");
      await Assert.That(health.StatusCode).IsEqualTo(HttpStatusCode.OK);
      using var doc = JsonDocument.Parse(await health.Content.ReadAsStringAsync());
      await Assert.That(doc.RootElement.GetProperty("status").GetString()).IsEqualTo("healthy");

      var noStudioRoute = await client.GetAsync("/studio");
      await Assert.That(noStudioRoute.StatusCode).IsEqualTo(HttpStatusCode.NotFound);
   }
}
