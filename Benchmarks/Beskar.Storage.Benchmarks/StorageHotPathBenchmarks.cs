using System.Globalization;
using System.Text;
using BenchmarkDotNet.Attributes;
using Beskar.Memory.Results;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;

namespace Beskar.Storage.Benchmarks;

[MemoryDiagnoser]
public class StorageHotPathBenchmarks
{
   private readonly AwsSigV4Signer _sigV4;
   private readonly HmacPresignSigner _hmacSigner;
   private readonly MagicMimeInspector _mime;
   private readonly InMemoryBlobStore _memoryStore;
   private readonly StaticAssetRegistry _staticAssets;

   private readonly byte[] _pngHeader;
   private readonly byte[] _payload4K;
   private readonly byte[] _drainBuffer;
   private readonly BlobKey _sampleKey;
   private readonly string _fingerprintedCssPath;
   private readonly Uri _s3TargetUri;
   private readonly DateTimeOffset _fixedUtc;
   private readonly Dictionary<string, string> _signedS3Headers;
   private readonly Dictionary<string, string> _emptyQuery;
   private readonly Dictionary<string, string> _hmacPresignQuery;
   private readonly PresignedUrlRequest _hmacRequest;

   public StorageHotPathBenchmarks()
   {
      _sigV4 = new AwsSigV4Signer("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "s3");
      _hmacSigner = new HmacPresignSigner(new HmacPresignOptions
      {
         BaseUri = new Uri("https://media.beskar.dev/api/storage/signed"),
         ActiveKeyId = "k1",
         Keys = [new PresignKeyMaterial("k1", new byte[32])]
      });
      _mime = new MagicMimeInspector();
      _memoryStore = new InMemoryBlobStore();

      _pngHeader =
      [
         0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
         0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
         0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00,
         0x08, 0x06, 0x00, 0x00, 0x00
      ];

      _payload4K = new byte[4096];
      _pngHeader.CopyTo(_payload4K, 0);
      _drainBuffer = new byte[4096];
      _sampleKey = BlobKey.Parse("blogs/2026/hero.png", CultureInfo.InvariantCulture);
      _s3TargetUri = new Uri("https://s3.us-east-1.amazonaws.com/my-bucket/blogs/2026/hero.png");
      _fixedUtc = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
      _emptyQuery = new Dictionary<string, string>(StringComparer.Ordinal);

      var cssBytes = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("body { background: #0b0e14; color: #e6edf7; }\n", 20)));
      _staticAssets = new StaticAssetRegistry(new StaticAssetOptions
      {
         Sources =
         [
            StaticAssetSource.FromMemory(new Dictionary<string, byte[]>(StringComparer.Ordinal) { ["app.css"] = cssBytes }, "/assets")
         ]
      });
      _fingerprintedCssPath = _staticAssets.GetFingerprintedPath("/assets/app.css") ?? "/assets/app.css";

      using var req = new HttpRequestMessage(HttpMethod.Get, _s3TargetUri);
      _sigV4.SignRequest(req, _fixedUtc);
      _signedS3Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
      {
         ["host"] = req.Headers.Host ?? _s3TargetUri.Host,
         ["x-amz-date"] = req.Headers.GetValues("x-amz-date").First(),
         ["x-amz-content-sha256"] = req.Headers.GetValues("x-amz-content-sha256").First(),
         ["authorization"] = req.Headers.GetValues("Authorization").First()
      };

      _hmacRequest = new PresignedUrlRequest
      {
         Key = _sampleKey,
         Method = PresignMethod.Get,
         ExpiresIn = TimeSpan.FromMinutes(15)
      };

      var signedHmacRes = _hmacSigner.Sign("local", _hmacRequest);

      if (signedHmacRes.Failed)
      {
         throw new InvalidOperationException(signedHmacRes.Error.Message);
      }

      _hmacPresignQuery = new Dictionary<string, string>(StringComparer.Ordinal);
      var rawQuery = signedHmacRes.Success.Uri.Query.TrimStart('?');

      foreach (var pair in rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
      {
         var eq = pair.IndexOf('=');

         if (eq > 0)
         {
            _hmacPresignQuery[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..]);
         }
      }
   }

   [GlobalSetup]
   public async Task SetupAsync()
   {
      var seed = await _memoryStore.PutAsync(_sampleKey, _payload4K, new BlobPutOptions { ContentType = "image/png" }).ConfigureAwait(false);

      if (seed.Failed)
      {
         throw new InvalidOperationException(seed.Error.Message);
      }
   }

   [GlobalCleanup]
   public void Cleanup()
   {
      _sigV4.Dispose();
      _hmacSigner.Dispose();
      _staticAssets.Dispose();
   }

   [Benchmark]
   public bool BlobKeyValidate()
      => BlobKey.TryParse("tenants/acme/media/2026/hero-banner.webp", CultureInfo.InvariantCulture, out _);

   [Benchmark]
   public Uri SigV4PresignUrl()
      => _sigV4.CreatePresignedUri("GET", _s3TargetUri, _fixedUtc, 900);

   [Benchmark]
   public string SigV4SignHttpRequest()
   {
      using var req = new HttpRequestMessage(HttpMethod.Get, _s3TargetUri);
      _sigV4.SignRequest(req, _fixedUtc);
      return req.Headers.GetValues("Authorization").First();
   }

   [Benchmark]
   public bool SigV4VerifyRequest()
      => _sigV4.VerifyIncomingRequest(
         "GET",
         "/my-bucket/blogs/2026/hero.png",
         _emptyQuery,
         _signedS3Headers,
         AwsSigV4Signer.EmptyPayloadSha256Hex,
         _fixedUtc,
         TimeSpan.FromMinutes(15));

   [Benchmark]
   public uint S3ChecksumCrc32C4K()
      => S3ChecksumHelper.ComputeCrc32C(_payload4K);

   [Benchmark]
   public MimeDetectionResult MagicByteInspectPng()
      => _mime.Inspect(_pngHeader, "hero.png");

   [Benchmark]
   public Result<ImageProbeResult, StorageError> HeaderProbePng()
      => ImageHeaderProber.Probe(_pngHeader);

   [Benchmark]
   public ContentCompression AcceptEncodingNegotiate()
      => AcceptEncodingNegotiator.Negotiate("gzip;q=0.8, br;q=0.9, zstd;q=1.0", true, true, true);

   [Benchmark]
   public int StaticAssetResolveZstd()
      => _staticAssets.TryResolve(_fingerprintedCssPath, "gzip, br, zstd", out var payload)
         ? payload.Content.Length
         : 0;

   [Benchmark]
   public Result<PresignedUrlResult, StorageError> HmacPresignGenerate()
      => _hmacSigner.Sign("local", _hmacRequest);

   [Benchmark]
   public bool HmacPresignVerify()
      => _hmacSigner.Verify("local", _sampleKey, PresignMethod.Get, _hmacPresignQuery).HasValue;

   [Benchmark]
   public ValueTask<Result<BlobMetadata, StorageError>> MemoryStorePut4K()
      => _memoryStore.PutAsync(_sampleKey, _payload4K);

   [Benchmark]
   public async ValueTask<int> MemoryStoreOpenRead4K()
   {
      var res = await _memoryStore.OpenReadAsync(_sampleKey).ConfigureAwait(false);

      if (res.Failed)
      {
         return 0;
      }

      await using var handle = res.Success;
      return await handle.Content.ReadAsync(_drainBuffer).ConfigureAwait(false);
   }
}
