using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using Beskar.Storage.Assets;
using Beskar.Storage.Hosting;
using Beskar.Storage.Routing;
using Beskar.Storage.Stores;

Console.WriteLine("=== Beskar.Storage Custom Host Example (Zero ASP.NET Core Dependency) ===");
Console.WriteLine();

var store = new InMemoryBlobStore(new InMemoryBlobStoreOptions { Name = "memory" });
var router = new BlobStoreRouter([store], new BlobStoreRouterOptions { DefaultStoreName = "memory" });

using var assets = new StaticAssetRegistry(new StaticAssetOptions
{
   Sources =
   [
      StaticAssetSource.FromMemory(
         new Dictionary<string, byte[]>
         {
            ["bundle.js"] = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("export const ok = true;\n", 30)))
         },
         "/assets")
   ]
});

var dispatcher = new StorageHttpDispatcher(
   router,
   new StorageHostOptions
   {
      BasePath = "/files",
      ApiKey = "custom-host-secret",
      RequireAuthForWrites = true
   },
   staticAssets: assets);

Console.WriteLine("1) Direct In-Process Unknown Transport / Serverless Invocation (No Sockets)");
var putResp = await dispatcher.TryHandleAsync(new StorageHttpRequest
{
   Method = "PUT",
   Path = "/files/api/storage/blobs/memory/notes/welcome.txt",
   ContentType = "text/plain",
   Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["X-Api-Key"] = "custom-host-secret" },
   Body = new MemoryStream(Encoding.UTF8.GetBytes("Hello from a custom unknown transport!"))
});

if (putResp is not null)
{
   await using (putResp)
   {
      Console.WriteLine($"   In-process PUT  : HTTP {putResp.StatusCode.ToString(CultureInfo.InvariantCulture)}, ETag={putResp.Headers["ETag"]}");
   }
}

var fallthrough = await dispatcher.TryHandleAsync(new StorageHttpRequest { Method = "GET", Path = "/my-custom-route" });
Console.WriteLine($"   Unmatched route : {(fallthrough is null ? "null (host handles its own route)" : "unexpected")}");

Console.WriteLine();
Console.WriteLine("2) Live System.Net.HttpListener Host (No ASP.NET Core, No Kestrel)");
var port = GetFreeLoopbackPort();
var prefix = $"http://127.0.0.1:{port.ToString(CultureInfo.InvariantCulture)}/";

using var listener = new HttpListener();
listener.Prefixes.Add(prefix);
listener.Start();

using var cts = new CancellationTokenSource();
var serverTask = Task.Run(async () =>
{
   while (!cts.Token.IsCancellationRequested)
   {
      HttpListenerContext ctx;

      try
      {
         ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
      }
      catch (OperationCanceledException)
      {
         break;
      }
      catch (HttpListenerException)
      {
         break;
      }

      var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

      foreach (var key in ctx.Request.Headers.AllKeys)
      {
         if (key is not null)
         {
            headers[key] = ctx.Request.Headers[key] ?? string.Empty;
         }
      }

      var storageReq = new StorageHttpRequest
      {
         Method = ctx.Request.HttpMethod,
         Path = ctx.Request.Url?.AbsolutePath ?? "/",
         Query = StorageHttpRequest.ParseQueryString(ctx.Request.Url?.Query),
         Headers = headers,
         Body = ctx.Request.InputStream,
         ContentType = ctx.Request.ContentType,
         ContentLength = ctx.Request.ContentLength64 >= 0 ? ctx.Request.ContentLength64 : null
      };

      var storageResp = await dispatcher.TryHandleAsync(storageReq, cts.Token);

      if (storageResp is null)
      {
         var customBody = Encoding.UTF8.GetBytes("Served by custom HttpListener fallback route.");
         ctx.Response.StatusCode = 200;
         ctx.Response.ContentType = "text/plain; charset=utf-8";
         ctx.Response.ContentLength64 = customBody.Length;
         await ctx.Response.OutputStream.WriteAsync(customBody, cts.Token);
         ctx.Response.Close();
         continue;
      }

      await using (storageResp)
      {
         ctx.Response.StatusCode = storageResp.StatusCode;

         if (!string.IsNullOrEmpty(storageResp.ContentType))
         {
            ctx.Response.ContentType = storageResp.ContentType;
         }

         if (storageResp.ContentLength is not null)
         {
            ctx.Response.ContentLength64 = storageResp.ContentLength.Value;
         }

         foreach (var pair in storageResp.Headers)
         {
            ctx.Response.Headers[pair.Key] = pair.Value;
         }

         await storageResp.WriteBodyToAsync(ctx.Response.OutputStream, cts.Token);
         ctx.Response.Close();
      }
   }
});

try
{
   using var http = new HttpClient { BaseAddress = new Uri(prefix) };

   using var rangeReq = new HttpRequestMessage(HttpMethod.Get, "/files/api/storage/blobs/memory/notes/welcome.txt");
   rangeReq.Headers.Range = new RangeHeaderValue(null, 10);
   var rangeRes = await http.SendAsync(rangeReq);
   Console.WriteLine($"   HttpListener Range GET : HTTP {(int)rangeRes.StatusCode} -> '{await rangeRes.Content.ReadAsStringAsync()}'");

   using var assetReq = new HttpRequestMessage(HttpMethod.Get, "/files/assets/bundle.js");
   assetReq.Headers.TryAddWithoutValidation("Accept-Encoding", "zstd, br, gzip");
   var assetRes = await http.SendAsync(assetReq);
   Console.WriteLine($"   HttpListener Zstd Asset: HTTP {(int)assetRes.StatusCode}, Content-Encoding={string.Join(',', assetRes.Content.Headers.ContentEncoding)}");

   var healthText = await http.GetStringAsync("/files/health/storage");
   Console.WriteLine($"   HttpListener Health    : {healthText}");

   var fallbackText = await http.GetStringAsync("/custom/app");
   Console.WriteLine($"   HttpListener Fallback  : {fallbackText}");
}
finally
{
   await cts.CancelAsync();
   listener.Stop();
   await serverTask;
}

static int GetFreeLoopbackPort()
{
   using var tcp = new TcpListener(IPAddress.Loopback, 0);
   tcp.Start();
   return ((IPEndPoint)tcp.LocalEndpoint).Port;
}
