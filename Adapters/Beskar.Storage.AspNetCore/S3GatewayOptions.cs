namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Configuration options for the self-hosted S3-compatible SigV4 HTTP gateway (<c>MapBeskarS3Gateway</c>).
/// Supports either a single root credential or multiple rotated / bucket-scoped <see cref="Credentials"/>.
/// </summary>
public sealed class S3GatewayOptions
{
   /// <summary>Gets or sets the route prefix for the S3-compatible bucket gateway (defaults to <c>/s3</c>).</summary>
   public string RoutePrefix { get; init; } = "/s3";

   /// <summary>Gets or sets the primary accepted SigV4 access key ID (optional when <see cref="Credentials"/> is supplied).</summary>
   public string? AccessKeyId { get; init; }

   /// <summary>Gets or sets the primary accepted SigV4 secret access key (optional when <see cref="Credentials"/> is supplied).</summary>
   public string? SecretAccessKey { get; init; }

   /// <summary>Gets or sets optional additional or rotated SigV4 credentials with per-bucket and read-only scopes.</summary>
   public IReadOnlyList<S3GatewayCredential> Credentials { get; init; } = [];

   /// <summary>Gets or sets the SigV4 signing region (defaults to <c>us-east-1</c>).</summary>
   public string Region { get; init; } = "us-east-1";

   /// <summary>Gets or sets the allowed clock skew for SigV4 timestamps (defaults to 15 minutes).</summary>
   public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets the maximum request body bytes buffered by the S3 gateway (defaults to 256 MiB).</summary>
   public long MaxRequestBodyBytes { get; init; } = 256L * 1024 * 1024;

   /// <summary>Gets or sets the clock used for SigV4 timestamp validation.</summary>
   public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
