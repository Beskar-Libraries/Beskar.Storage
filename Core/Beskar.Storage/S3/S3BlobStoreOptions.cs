using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.S3;

/// <summary>
/// Configuration options for <see cref="S3BlobStore"/> supporting AWS S3, Cloudflare R2, MinIO,
/// Backblaze B2, DigitalOcean Spaces, Hetzner, SeaweedFS, and any S3-compatible object store.
/// </summary>
public sealed class S3BlobStoreOptions
{
   /// <summary>Gets or sets the registered backing store name.</summary>
   public string Name { get; init; } = "s3";

   /// <summary>Gets or sets the S3-compatible endpoint URI (for example <c>https://s3.eu-central-1.amazonaws.com</c> or <c>http://localhost:9000</c>).</summary>
   public required Uri Endpoint { get; init; }

   /// <summary>Gets or sets the target bucket name.</summary>
   public required string Bucket { get; init; }

   /// <summary>Gets or sets the SigV4 signing region (for example <c>us-east-1</c>, <c>eu-central-1</c>, or <c>auto</c> for R2).</summary>
   public string Region { get; init; } = "us-east-1";

   /// <summary>Gets or sets the SigV4 service name (defaults to <c>s3</c>).</summary>
   public string ServiceName { get; init; } = "s3";

   /// <summary>Gets or sets the access key ID.</summary>
   public required string AccessKeyId { get; init; }

   /// <summary>Gets or sets the secret access key.</summary>
   public required string SecretAccessKey { get; init; }

   /// <summary>Gets or sets an optional temporary STS session token.</summary>
   public string? SessionToken { get; init; }

   /// <summary>Gets or sets an optional key prefix isolating this store inside a shared bucket.</summary>
   public string? KeyPrefix { get; init; }

   /// <summary>Gets or sets a value indicating whether path-style URLs (<c>/bucket/key</c>) are used instead of virtual-hosted style.</summary>
   public bool ForcePathStyle { get; init; } = true;

   /// <summary>Gets or sets the size threshold in bytes above which streaming uploads automatically use S3 multipart upload.</summary>
   public long MultipartThresholdBytes { get; init; } = 16L * 1024 * 1024;

   /// <summary>Gets or sets the part size in bytes for automatic multipart uploads (minimum 5 MiB for standard S3).</summary>
   public int MultipartPartSizeBytes { get; init; } = 8 * 1024 * 1024;

   /// <summary>Gets or sets the default maximum allowed upload size in bytes.</summary>
   public long MaxBlobBytes { get; init; } = 5L * 1024 * 1024 * 1024;

   /// <summary>Gets or sets the maximum number of retries on transient 429/5xx transport errors.</summary>
   public int MaxRetries { get; init; } = 3;

   /// <summary>Gets or sets the base delay used for exponential backoff retries.</summary>
   public TimeSpan RetryBaseDelay { get; init; } = TimeSpan.FromMilliseconds(150);

   /// <summary>Gets or sets the maximum presigned URL lifetime (S3 SigV4 caps at 7 days).</summary>
   public TimeSpan MaxPresignLifetime { get; init; } = TimeSpan.FromDays(7);

   /// <summary>Gets or sets an optional externally managed <see cref="HttpClient"/>.</summary>
   public HttpClient? HttpClient { get; init; }

   /// <summary>Gets or sets an optional magic-byte MIME inspector.</summary>
   public IMimeInspector? MimeInspector { get; init; }

   /// <summary>Gets or sets the clock used for SigV4 timestamps.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

   /// <summary>Creates preconfigured options targeting Cloudflare R2.</summary>
   public static S3BlobStoreOptions ForCloudflareR2(
      string name,
      string accountId,
      string bucket,
      string accessKeyId,
      string secretAccessKey)
      => new()
      {
         Name = name,
         Endpoint = new Uri($"https://{accountId}.r2.cloudflarestorage.com"),
         Bucket = bucket,
         Region = "auto",
         AccessKeyId = accessKeyId,
         SecretAccessKey = secretAccessKey,
         ForcePathStyle = true
      };

   /// <summary>Creates preconfigured options targeting a MinIO or local S3-compatible gateway.</summary>
   public static S3BlobStoreOptions ForMinio(
      string name,
      Uri endpoint,
      string bucket,
      string accessKeyId,
      string secretAccessKey,
      string region = "us-east-1")
      => new()
      {
         Name = name,
         Endpoint = endpoint,
         Bucket = bucket,
         Region = region,
         AccessKeyId = accessKeyId,
         SecretAccessKey = secretAccessKey,
         ForcePathStyle = true
      };

   /// <summary>Creates preconfigured options targeting AWS S3.</summary>
   public static S3BlobStoreOptions ForAwsS3(
      string name,
      string region,
      string bucket,
      string accessKeyId,
      string secretAccessKey,
      string? sessionToken = null)
      => new()
      {
         Name = name,
         Endpoint = new Uri($"https://s3.{region}.amazonaws.com"),
         Bucket = bucket,
         Region = region,
         AccessKeyId = accessKeyId,
         SecretAccessKey = secretAccessKey,
         SessionToken = sessionToken,
         ForcePathStyle = false
      };
}
