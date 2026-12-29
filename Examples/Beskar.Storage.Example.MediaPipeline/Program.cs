using System.Globalization;
using System.Security.Cryptography;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Example.MediaPipeline;
using Beskar.Storage.Media;
using Beskar.Storage.Routing;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;

Console.WriteLine("=== Beskar.Storage Responsive Media Pipeline Example (Pluggable IImageProcessor) ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-storage-ex-media-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

try
{
   using var origin = new LocalDiskBlobStore(new LocalDiskBlobStoreOptions
   {
      Name = "media",
      RootDirectory = Path.Combine(tempDir, "media")
   });

   var derivativeCache = new InMemoryBlobStore(new InMemoryBlobStoreOptions
   {
      Name = "derivatives",
      MaxTotalBytes = 32 * 1024 * 1024
   });

   var router = new BlobStoreRouter([origin, derivativeCache], new BlobStoreRouterOptions { DefaultStoreName = "media" });
   var processor = new DemoCustomImageProcessor();
   using var transformKey = new PresignKeyMaterial("m1", RandomNumberGenerator.GetBytes(32));

   using var pipeline = new ResponsiveMediaPipeline(
      router,
      processor,
      new MediaPipelineOptions
      {
         MediaRoutePrefix = "/media",
         DerivativeCacheStoreName = "derivatives",
         RequireSignatureForAdHocTransforms = true,
         TransformSigningKey = transformKey
      });

   var sourcePng = DemoCustomImageProcessor.CreateMinimalPng(1200, 800);
   var heroKey = BlobKey.Parse("posts/2026/cover.png", CultureInfo.InvariantCulture);
   RequireSuccess(await router.PutAsync(heroKey, sourcePng, new BlobPutOptions { ContentType = "image/png" }, "media"));
   Console.WriteLine($"1) Stored source PNG  : {sourcePng.Length.ToString(CultureInfo.InvariantCulture)} B (1200x800)");

   var resizeSpec = new ImageTransformSpec { Width = 320, Mode = ImageResizeMode.ScaleDown, Quality = 80 };
   var first = RequireSuccess(await pipeline.GetOrCreateAsync("media", heroKey, resizeSpec));
   var second = RequireSuccess(await pipeline.GetOrCreateAsync("media", heroKey, resizeSpec));
   Console.WriteLine($"2) Cached Derivative  : {first.Width.ToString(CultureInfo.InvariantCulture)}x{first.Height.ToString(CultureInfo.InvariantCulture)} ({first.ContentType}), ETagMatch={first.ETag == second.ETag}, ProcessorInvocations={processor.TransformCount.ToString(CultureInfo.InvariantCulture)}");

   var coverSpec = new ImageTransformSpec { Width = 160, Height = 160, Mode = ImageResizeMode.Cover, FocalX = 0.25, FocalY = 0.5, Sharpen = true };
   var cover = RequireSuccess(await pipeline.GetOrCreateAsync("media", heroKey, coverSpec));
   Console.WriteLine($"3) Focal Cover Crop   : {cover.Width.ToString(CultureInfo.InvariantCulture)}x{cover.Height.ToString(CultureInfo.InvariantCulture)}, ProcessorInvocations={processor.TransformCount.ToString(CultureInfo.InvariantCulture)}");

   var signedUrl = RequireSuccess(pipeline.BuildTransformUrl("media", heroKey, resizeSpec, presetName: null, expiresIn: TimeSpan.FromHours(1)));
   Console.WriteLine($"4) Signed URL         : {signedUrl}");

   var tamperedCheck = pipeline.VerifyTransformSignature("media", heroKey, resizeSpec with { Width = 9999 }, presetName: null, signature: "invalid", expiresUnixMs: null);
   Console.WriteLine($"5) Tampered URL Check : Rejected={tamperedCheck.Failed} ({tamperedCheck.Error.Code})");

   var responsiveSet = RequireSuccess(await pipeline.BuildResponsiveSetAsync("media", heroKey, "blog-content"));
   Console.WriteLine("6) Ready-to-paste <picture> HTML:");
   Console.WriteLine(responsiveSet.RenderPictureHtml("Blog Hero Cover", cssClass: "hero-img"));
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
      throw new InvalidOperationException($"Media pipeline failed ({result.Error.Code}): {result.Error.Message}");
   }

   return result.Success;
}
