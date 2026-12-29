using Microsoft.AspNetCore.Http;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Configuration options for <c>MapBeskarMedia</c> enforcing store access boundaries
/// and optional API key or custom authentication for responsive image transformation endpoints.
/// </summary>
public sealed class MediaEndpointOptions
{
   /// <summary>Gets or sets the base route prefix for media transform endpoints (defaults to <c>/media</c>).</summary>
   public string RoutePrefix { get; init; } = "/media";

   /// <summary>Gets or sets an optional allowlist of store names permitted to be served via media endpoints.</summary>
   public IReadOnlySet<string>? AllowedStores { get; init; }

   /// <summary>Gets or sets an optional denylist of store names blocked from media endpoints.</summary>
   public IReadOnlySet<string>? DeniedStores { get; init; }

   /// <summary>Gets or sets an optional API key required when <see cref="RequireAuth"/> is enabled.</summary>
   public string? ApiKey { get; init; }

   /// <summary>Gets or sets an optional asynchronous authorization hook for media endpoints.</summary>
   public Func<HttpContext, ValueTask<bool>>? AuthorizeAsync { get; init; }

   /// <summary>Gets or sets a value indicating whether requests to media endpoints must be authenticated.</summary>
   public bool RequireAuth { get; init; }

   /// <summary>Gets or sets whether <c>-set</c> responsive srcset endpoints require authentication (defaults to enforcing authentication whenever <see cref="RequireAuth"/> or transform signing is enabled).</summary>
   public bool? RequireAuthForMediaSet { get; init; }
}
