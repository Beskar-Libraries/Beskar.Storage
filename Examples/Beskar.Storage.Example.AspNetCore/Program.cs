using System.Buffers.Binary;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.S3;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

Console.WriteLine("=== Beskar.Storage ASP.NET Core Plugin & Custom Website Streaming Example ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-storage-ex-aspnet-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

try
{
   var builder = WebApplication.CreateBuilder();
   builder.Logging.ClearProviders();
   builder.WebHost.UseUrls("http://127.0.0.1:0");

   builder.Services.AddBeskarStorage(storage => storage
      .AddLocalDiskStore(new LocalDiskBlobStoreOptions { Name = "local", RootDirectory = Path.Combine(tempDir, "local") }, isDefault: true)
      .AddSqliteStore(new SqliteBlobStoreOptions { Name = "db", ConnectionString = $"Data Source={Path.Combine(tempDir, "blobs.db")}" })
      .AddInMemoryStore(new InMemoryBlobStoreOptions { Name = "cache" })
      .AddStaticAssets(StaticAssetSource.FromMemory(
         new Dictionary<string, byte[]>
         {
            ["theme.css"] = Encoding.UTF8.GetBytes("body{margin:0;background:#111;color:#eee;}")
         },
         "/assets"))
      .AddMaintenanceSweeper()
      .ConfigureMediaPipeline(new MediaPipelineOptions
      {
         MediaRoutePrefix = "/storage/media",
         DerivativeCacheStoreName = "cache",
         RequireSignatureForAdHocTransforms = false
      }));

   await using var app = builder.Build();

   app.MapGet("/api/host-status", () => Results.Text("Existing host application endpoint is untouched."));

   // Custom website engine route using the 1-liner Minimal API IResult helper (full Range/ETag/304/HEAD support)
   app.MapMethods("/files/{*key}", ["GET", "HEAD"], (string key) =>
   {
      var keyResult = BlobKey.TryCreate(key);
      return keyResult.Failed
         ? Results.BadRequest(keyResult.Error.Message)
         : BeskarStorageResults.Blob(keyResult.Success, storeName: "local", contentDisposition: "inline");
   });

   // Custom website engine route doing its own authorization before streaming straight out via HttpContext.StreamBlobAsync
   app.MapMethods("/downloads/{*key}", ["GET", "HEAD"], async (HttpContext ctx, string key) =>
   {
      if (!ctx.Request.Headers.TryGetValue("X-App-User", out var user) || string.IsNullOrWhiteSpace(user))
      {
         ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
         return;
      }

      var keyResult = BlobKey.TryCreate(key);

      if (keyResult.Failed)
      {
         ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
         return;
      }

      await ctx.StreamBlobAsync(keyResult.Success, storeName: "local", contentDisposition: "attachment", ct: ctx.RequestAborted);
   });

   app.MapBeskarStorage(host =>
   {
      host.BasePath = "/storage";
      host.EnableS3Gateway = true;
      host.Api = new StorageApiOptions
      {
         ApiKey = "demo-api-key",
         RequireAuthForWrites = true
      };
      host.S3Gateway = new S3GatewayOptions
      {
         RoutePrefix = "/s3",
         Region = "us-east-1",
         Credentials =
         [
            new S3GatewayCredential
            {
               AccessKeyId = "reader-local",
               SecretAccessKey = "reader-secret-key",
               AllowedBuckets = new HashSet<string>(StringComparer.Ordinal) { "local" },
               ReadOnly = true
            }
         ]
      };
   });

   await app.StartAsync();

   var server = app.Services.GetRequiredService<IServer>();
   var addressesFeature = server.Features.Get<IServerAddressesFeature>()
      ?? throw new InvalidOperationException("Kestrel server addresses feature was not available.");
   var baseAddress = addressesFeature.Addresses.First();
   using var http = new HttpClient { BaseAddress = new Uri(baseAddress) };

   Console.WriteLine($"Mounted on Kestrel at {baseAddress} with BasePath='/storage'");
   Console.WriteLine($"1) Host's own route       : {await http.GetStringAsync("/api/host-status")}");

   var healthJson = await http.GetStringAsync("/storage/health/storage");
   using var healthDoc = JsonDocument.Parse(healthJson);
   Console.WriteLine($"2) Storage Health         : status={healthDoc.RootElement.GetProperty("status").GetString()}");

   var pngBytes = CreateMinimalPngHeader(320, 200);
   string uploadedEtag;

   using (var putReq = new HttpRequestMessage(HttpMethod.Put, "/storage/api/storage/blobs/local/banners/hero.png"))
   {
      putReq.Headers.Add("X-Api-Key", "demo-api-key");
      putReq.Content = new ByteArrayContent(pngBytes);
      putReq.Content.Headers.ContentType = new MediaTypeHeaderValue("image/png");
      var putRes = await http.SendAsync(putReq);
      uploadedEtag = putRes.Headers.ETag?.Tag ?? string.Empty;
      Console.WriteLine($"3) REST Upload            : HTTP {(int)putRes.StatusCode} (ETag={uploadedEtag})");
   }

   using (var rangeReq = new HttpRequestMessage(HttpMethod.Get, "/files/banners/hero.png"))
   {
      rangeReq.Headers.Range = new RangeHeaderValue(0, 15);
      var rangeRes = await http.SendAsync(rangeReq);
      var slice = await rangeRes.Content.ReadAsByteArrayAsync();
      Console.WriteLine($"4) Website 1-Liner Range  : HTTP {(int)rangeRes.StatusCode}, Content-Range={rangeRes.Content.Headers.ContentRange}, Bytes={slice.Length.ToString(CultureInfo.InvariantCulture)}");
   }

   using (var authDlReq = new HttpRequestMessage(HttpMethod.Get, "/downloads/banners/hero.png"))
   {
      authDlReq.Headers.Add("X-App-User", "alice");
      authDlReq.Headers.TryAddWithoutValidation("If-None-Match", uploadedEtag);
      var authDlRes = await http.SendAsync(authDlReq);
      Console.WriteLine($"5) Custom Auth 304 Check  : HTTP {(int)authDlRes.StatusCode} (ETag match skipped body)");
   }

   var setJson = await http.GetStringAsync("/storage/media-set/local/banners/hero.png?preset=blog-content&alt=Hero");
   using var setDoc = JsonDocument.Parse(setJson);
   Console.WriteLine($"6) Responsive <picture>   : {setDoc.RootElement.GetProperty("pictureHtml").GetString()}");

   using var s3Signer = new AwsSigV4Signer("reader-local", "reader-secret-key", "us-east-1");
   using var s3Req = new HttpRequestMessage(HttpMethod.Get, new Uri($"{baseAddress}/storage/s3/local/banners/hero.png"));
   s3Signer.SignRequest(s3Req, DateTimeOffset.UtcNow);
   var s3Res = await http.SendAsync(s3Req);
   Console.WriteLine($"7) Scoped S3 SigV4 Read   : HTTP {(int)s3Res.StatusCode} ({s3Res.Content.Headers.ContentLength?.ToString(CultureInfo.InvariantCulture)} B)");

   var assetRes = await http.GetAsync("/storage/assets/theme.css");
   Console.WriteLine($"8) Immutable Static Asset : HTTP {(int)assetRes.StatusCode}, ETag={assetRes.Headers.ETag}");

   await app.StopAsync();
}
finally
{
   SqliteConnection.ClearAllPools();

   if (Directory.Exists(tempDir))
   {
      Directory.Delete(tempDir, recursive: true);
   }
}

static byte[] CreateMinimalPngHeader(int width, int height)
{
   var png = new byte[45];
   ReadOnlySpan<byte> sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
   sig.CopyTo(png);
   BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(8, 4), 13);
   png[12] = (byte)'I';
   png[13] = (byte)'H';
   png[14] = (byte)'D';
   png[15] = (byte)'R';
   BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(16, 4), width);
   BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(20, 4), height);
   png[24] = 8;
   png[25] = 6;
   png[37] = (byte)'I';
   png[38] = (byte)'E';
   png[39] = (byte)'N';
   png[40] = (byte)'D';
   return png;
}
