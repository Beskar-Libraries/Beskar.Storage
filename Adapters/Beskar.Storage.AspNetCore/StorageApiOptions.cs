using Microsoft.AspNetCore.Http;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Configuration options for <c>MapBeskarStorageApi</c> controlling routes, API key protection, and transfer limits.
/// </summary>
public sealed class StorageApiOptions
{
   /// <summary>Gets or sets the base route prefix for the storage REST API (defaults to <c>/api/storage</c>).</summary>
   public string RoutePrefix { get; init; } = "/api/storage";

   /// <summary>Gets or sets an optional bearer/header API key required for management endpoints (verified in constant time).</summary>
   public string? ApiKey { get; init; }

   /// <summary>Gets or sets an optional custom asynchronous authorization hook for management endpoints.</summary>
   public Func<HttpContext, ValueTask<bool>>? AuthorizeAsync { get; init; }

   /// <summary>Gets or sets a value indicating whether read operations (<c>GET</c>/<c>HEAD</c> blobs) require authentication.</summary>
   public bool RequireAuthForReads { get; init; }

   /// <summary>Gets or sets a value indicating whether mutating operations (<c>PUT</c>/<c>POST</c>/<c>DELETE</c>) require authentication (defaults to <see langword="true"/>; fails closed if neither <see cref="ApiKey"/> nor <see cref="AuthorizeAsync"/> is configured).</summary>
   public bool RequireAuthForWrites { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether clients may request bypassing magic-byte MIME verification via <c>X-Beskar-Verify-Mime: false</c> or form fields (defaults to <see langword="false"/>).</summary>
   public bool AllowClientMimeVerificationBypass { get; init; }

   /// <summary>Gets or sets the maximum permitted single upload size accepted by the HTTP API (defaults to 512 MiB).</summary>
   public long MaxUploadBytes { get; init; } = 512L * 1024 * 1024;
}
