using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Beskar.Memory.Results;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Example.Core;
using Beskar.Storage.Routing;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;

Console.WriteLine("=== Beskar.Storage Core Example (Multi-Store, MIME Security, Presign & Assets) ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-storage-ex-core-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

try
{
   using var presignKey = new PresignKeyMaterial("v1", RandomNumberGenerator.GetBytes(32));
   using var signer = new HmacPresignSigner(new HmacPresignOptions
   {
      BaseUri = new Uri("https://files.example.com/api/storage/signed"),
      ActiveKeyId = "v1",
      Keys = [presignKey]
   });

   using var localDisk = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
   {
      Name = "local",
      RootDirectory = Path.Combine(tempDir, "local"),
      PresignSigner = signer
   });

   var hotCache = new InMemoryBlobStore(new InMemoryBlobStoreOptions
   {
      Name = "hot-cache",
      MaxTotalBytes = 16 * 1024 * 1024,
      PresignSigner = signer
   });

   var router = new BlobStoreRouter(
      [localDisk, hotCache],
      new BlobStoreRouterOptions
      {
         DefaultStoreName = "local",
         Rules =
         [
            new StorageRoutingRule { KeyPrefix = "reports/", TargetStoreName = "hot-cache", Priority = 10 }
         ]
      });

   Console.WriteLine("1) Multi-Store Routing (Generated Catalog + Rule Routing + Cross-Store Copy)");
   var reportMeta = RequireSuccess(await AppStorageCatalog.Reports.PutAsync(
      router,
      "q4-summary.txt",
      Encoding.UTF8.GetBytes("Quarterly Revenue Report - Q4 2026"),
      "text/plain"));

   Console.WriteLine($"   Stored '{reportMeta.Key}' -> store '{reportMeta.StoreName}' (ETag={reportMeta.ETag})");

   var reportHead = RequireSuccess(await AppStorageCatalog.Reports.GetMetadataAsync(router, "q4-summary.txt"));
   Console.WriteLine($"   Metadata HEAD '{reportHead.Key}': {reportHead.ContentLength.ToString(CultureInfo.InvariantCulture)} B, {reportHead.ContentType}");

   var archiveKey = BlobKey.Parse("archive/q4-summary.txt", CultureInfo.InvariantCulture);
   var copiedMeta = RequireSuccess(await router.CopyAcrossStoresAsync(new BlobCopyOptions
   {
      SourceStore = "hot-cache",
      SourceKey = reportMeta.Key,
      DestinationStore = "local",
      DestinationKey = archiveKey
   }));
   Console.WriteLine($"   Copied across stores -> '{copiedMeta.StoreName}:{copiedMeta.Key}' ({copiedMeta.ContentLength.ToString(CultureInfo.InvariantCulture)} B)");

   Console.WriteLine();
   Console.WriteLine("2) Magic-Byte MIME Verification (Blocks Spoofed Extensions)");
   var fakePngBytes = Encoding.UTF8.GetBytes("<script>alert('xss')</script>");
   var rejected = await AppStorageCatalog.Avatars.PutAsync(router, "spoofed.png", fakePngBytes, "image/png");
   Console.WriteLine($"   Spoofed PNG rejected: Failed={rejected.Failed}, Code={rejected.Error.Code}, Msg={rejected.Error.Message}");

   Console.WriteLine();
   Console.WriteLine("3) RFC 9110 Suffix Byte Range & Strong vs Weak ETag");
   await using (var handle = RequireSuccess(await AppStorageCatalog.Reports.OpenReadAsync(router, "q4-summary.txt", new BlobReadOptions { SuffixLength = 7 })))
   {
      using var reader = new StreamReader(handle.Content, Encoding.UTF8);
      Console.WriteLine($"   Suffix range (bytes=-7): '{await reader.ReadToEndAsync()}' (slice={handle.Length.ToString(CultureInfo.InvariantCulture)} B)");
   }

   var weakIfMatch = await router.OpenReadAsync(reportMeta.Key, new BlobReadOptions { IfMatchETag = $"W/{reportMeta.ETag}" }, "hot-cache");
   Console.WriteLine($"   Weak ETag in If-Match rejected: Code={weakIfMatch.Error.Code}");

   Console.WriteLine();
   Console.WriteLine("4) Self-Hosted Constant-Time HMAC Presigned URL");
   var signed = RequireSuccess(await router.CreatePresignedUrlAsync(new PresignedUrlRequest
   {
      StoreName = "local",
      Key = archiveKey,
      Method = PresignMethod.Get,
      ExpiresIn = TimeSpan.FromMinutes(10)
   }));
   Console.WriteLine($"   Signed URL: {signed.Uri}");

   Console.WriteLine();
   Console.WriteLine("5) Pre-Compressed Immutable Static Assets (Zstd / Brotli / Gzip)");
   var cssBytes = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("body { background: #0b0e14; color: #e6edf7; }\n", 20)));
   using var assets = new StaticAssetRegistry(new StaticAssetOptions
   {
      Sources =
      [
         StaticAssetSource.FromMemory(new Dictionary<string, byte[]> { ["site.css"] = cssBytes }, "/assets")
      ]
   });

   var fingerprinted = assets.GetFingerprintedPath("/assets/site.css") ?? "/assets/site.css";

   if (!assets.TryResolve(fingerprinted, "gzip, br, zstd", out var payload))
   {
      throw new InvalidOperationException($"Failed to resolve static asset '{fingerprinted}'.");
   }

   Console.WriteLine($"   Fingerprinted URL : {fingerprinted}");
   Console.WriteLine($"   Negotiated payload: {payload.Encoding} ({payload.Content.Length.ToString(CultureInfo.InvariantCulture)} B vs {cssBytes.Length.ToString(CultureInfo.InvariantCulture)} B raw, immutable={payload.IsImmutableRequest})");
   Console.WriteLine($"   Generated Presets : {AppStorageCatalog.Presets.Avatar.Name} (sharpen={AppStorageCatalog.Presets.Avatar.Transform.Sharpen}), {AppStorageCatalog.Presets.Lqip.Name} (blur={AppStorageCatalog.Presets.Lqip.Transform.BlurSigma.ToString(CultureInfo.InvariantCulture)})");
}
finally
{
   if (Directory.Exists(tempDir))
   {
      Directory.Delete(tempDir, recursive: true);
   }
}

static T RequireSuccess<T>(Result<T, StorageError> result)
{
   if (result.Failed)
   {
      throw new InvalidOperationException($"Storage operation failed ({result.Error.Code}): {result.Error.Message}");
   }

   return result.Success;
}
