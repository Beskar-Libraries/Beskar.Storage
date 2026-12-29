namespace Beskar.Storage.Hosting;

/// <summary>
/// Framework-agnostic configuration for hosting <c>Beskar.Storage</c> endpoints inside any HTTP server,
/// custom transport, reverse proxy, or serverless runtime via <see cref="StorageHttpDispatcher"/>.
/// </summary>
public sealed class StorageHostOptions
{
   /// <summary>Gets or sets an optional base URL path prefix prepended to all enabled storage routes (for example <c>/storage</c>).</summary>
   public string BasePath { get; init; } = string.Empty;

   /// <summary>Gets or sets a value indicating whether the multi-store REST API and presigned execution endpoints are enabled (defaults to <see langword="true"/>).</summary>
   public bool EnableApi { get; init; } = true;

   /// <summary>Gets or sets the route prefix for the multi-store REST API (defaults to <c>/api/storage</c>).</summary>
   public string ApiPrefix { get; init; } = "/api/storage";

   /// <summary>Gets or sets a value indicating whether responsive WebP/AVIF media endpoints are enabled when an <c>IMediaPipeline</c> is provided (defaults to <see langword="true"/>).</summary>
   public bool EnableMedia { get; init; } = true;

   /// <summary>Gets or sets the route prefix for responsive media endpoints (defaults to <c>/media</c>).</summary>
   public string MediaPrefix { get; init; } = "/media";

   /// <summary>Gets or sets a value indicating whether immutable pre-compressed static asset endpoints are enabled when an <c>IStaticAssetRegistry</c> is provided (defaults to <see langword="true"/>).</summary>
   public bool EnableStaticAssets { get; init; } = true;

   /// <summary>Gets or sets the route prefix for immutable pre-compressed static assets (defaults to <c>/assets</c>).</summary>
   public string StaticAssetsPrefix { get; init; } = "/assets";

   /// <summary>Gets or sets a value indicating whether the per-store health readiness endpoint is enabled (defaults to <see langword="true"/>).</summary>
   public bool EnableHealth { get; init; } = true;

   /// <summary>Gets or sets the route path for the storage health readiness endpoint (defaults to <c>/health/storage</c>).</summary>
   public string HealthPath { get; init; } = "/health/storage";

   /// <summary>Gets or sets an optional API key accepted via <c>X-Api-Key</c> or <c>Authorization: Bearer</c> (verified in constant time).</summary>
   public string? ApiKey { get; init; }

   /// <summary>Gets or sets an optional framework-agnostic asynchronous authorization callback invoked when authentication is required.</summary>
   public Func<StorageHttpRequest, bool, ValueTask<bool>>? AuthorizeAsync { get; init; }

   /// <summary>Gets or sets a value indicating whether mutating API operations require authentication (defaults to <see langword="true"/>; fails closed when unconfigured).</summary>
   public bool RequireAuthForWrites { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether read API operations require authentication (defaults to <see langword="false"/>).</summary>
   public bool RequireAuthForReads { get; init; }

   /// <summary>Gets or sets a value indicating whether media transform endpoints require authentication (defaults to <see langword="false"/>).</summary>
   public bool RequireAuthForMedia { get; init; }

   /// <summary>
   /// Gets or sets whether the responsive media-set metadata endpoint (<c>-set</c>) requires authentication.
   /// When <see langword="null"/> (default), authentication is enforced whenever <see cref="RequireAuthForMedia"/> is <see langword="true"/>
   /// or when the configured <c>IMediaPipeline</c> has URL signing enabled.
   /// </summary>
   public bool? RequireAuthForMediaSet { get; init; }

   /// <summary>Gets or sets a value indicating whether clients may send <c>X-Beskar-Verify-Mime: false</c> to skip server-side MIME verification (defaults to <see langword="false"/>).</summary>
   public bool AllowClientMimeVerificationBypass { get; init; }

   /// <summary>Gets or sets an optional allowlist of store names permitted on media endpoints.</summary>
   public IReadOnlySet<string>? MediaAllowedStores { get; init; }

   /// <summary>Gets or sets an optional denylist of store names blocked on media endpoints.</summary>
   public IReadOnlySet<string>? MediaDeniedStores { get; init; }

   /// <summary>Gets or sets the maximum single upload body size in bytes accepted by the HTTP dispatcher (defaults to 512 MiB).</summary>
   public long MaxUploadBytes { get; init; } = 512L * 1024 * 1024;

   /// <summary>Combines <see cref="BasePath"/> with a relative route prefix into a normalized leading-slash path without trailing slash.</summary>
   public string ResolveRoute(string routePrefix)
   {
      var baseNorm = NormalizePrefix(BasePath);
      var relNorm = NormalizePrefix(routePrefix);

      if (string.IsNullOrEmpty(baseNorm))
      {
         return relNorm;
      }

      if (string.IsNullOrEmpty(relNorm))
      {
         return baseNorm;
      }

      return baseNorm + relNorm;
   }

   internal static string NormalizePrefix(string? value)
   {
      if (string.IsNullOrWhiteSpace(value))
      {
         return string.Empty;
      }

      var trimmed = value.Trim().Trim('/');
      return trimmed.Length == 0 ? string.Empty : "/" + trimmed;
   }
}
