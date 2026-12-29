using System.Globalization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Unified configuration for plugging <c>Beskar.Storage</c> into any ASP.NET Core web host via
/// <c>app.MapBeskarStorage(...)</c>. Supports subpath mounting (<see cref="BasePath"/>), granular surface toggles,
/// per-surface <see cref="RouteGroupBuilder"/> convention hooks (for ASP.NET Core authorization, CORS, and rate limiting),
/// and reflection-free NativeAOT-safe binding from <see cref="IConfiguration"/>.
/// </summary>
public sealed class BeskarStorageWebHostOptions
{
   /// <summary>Gets or sets an optional base URL path prefix applied to all enabled storage endpoints (for example <c>/storage</c>).</summary>
   public string BasePath { get; set; } = string.Empty;

   /// <summary>Gets or sets a value indicating whether the multi-store REST API is mapped (defaults to <see langword="true"/>).</summary>
   public bool EnableApi { get; set; } = true;

   /// <summary>Gets or sets options for the multi-store REST API and self-hosted presigned endpoints.</summary>
   public StorageApiOptions Api { get; set; } = new();

   /// <summary>Gets or sets a value indicating whether responsive media endpoints are mapped (defaults to <see langword="true"/>).</summary>
   public bool EnableMedia { get; set; } = true;

   /// <summary>Gets or sets options for the responsive media endpoints.</summary>
   public MediaEndpointOptions Media { get; set; } = new();

   /// <summary>Gets or sets a value indicating whether immutable pre-compressed static asset endpoints are mapped (defaults to <see langword="true"/>).</summary>
   public bool EnableStaticAssets { get; set; } = true;

   /// <summary>Gets or sets the route prefix for immutable pre-compressed static assets (defaults to <c>/assets</c>).</summary>
   public string StaticAssetsPrefix { get; set; } = "/assets";

   /// <summary>Gets or sets a value indicating whether the per-store health readiness endpoint is mapped (defaults to <see langword="true"/>).</summary>
   public bool EnableHealth { get; set; } = true;

   /// <summary>Gets or sets the route path for the storage health readiness endpoint (defaults to <c>/health/storage</c>).</summary>
   public string HealthPath { get; set; } = "/health/storage";

   /// <summary>Gets or sets a value indicating whether the self-hosted S3-compatible SigV4 gateway is mapped (defaults to <see langword="false"/>).</summary>
   public bool EnableS3Gateway { get; set; }

   /// <summary>Gets or sets options for the S3-compatible SigV4 gateway when <see cref="EnableS3Gateway"/> is <see langword="true"/>.</summary>
   public S3GatewayOptions? S3Gateway { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the root <see cref="RouteGroupBuilder"/> to attach host-wide ASP.NET Core conventions (CORS, auth, tags, filters).</summary>
   public Action<RouteGroupBuilder>? ConfigureEndpoints { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the REST API <see cref="RouteGroupBuilder"/>.</summary>
   public Action<RouteGroupBuilder>? ConfigureApiEndpoints { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the responsive media <see cref="RouteGroupBuilder"/>.</summary>
   public Action<RouteGroupBuilder>? ConfigureMediaEndpoints { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the static assets <see cref="RouteGroupBuilder"/>.</summary>
   public Action<RouteGroupBuilder>? ConfigureStaticAssetEndpoints { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the health readiness <see cref="RouteGroupBuilder"/>.</summary>
   public Action<RouteGroupBuilder>? ConfigureHealthEndpoints { get; set; }

   /// <summary>Gets or sets an optional hook invoked on the S3 SigV4 gateway <see cref="RouteGroupBuilder"/>.</summary>
   public Action<RouteGroupBuilder>? ConfigureS3GatewayEndpoints { get; set; }

   /// <summary>
   /// Binds a <see cref="BeskarStorageWebHostOptions"/> instance from an <see cref="IConfiguration"/> section
   /// without reflection so it remains 100% NativeAOT and full-trim safe.
   /// </summary>
   public static BeskarStorageWebHostOptions FromConfiguration(IConfiguration section)
   {
      ArgumentNullException.ThrowIfNull(section);

      var apiKey = NonEmpty(section["ApiKey"]);
      var apiSection = section.GetSection("Api");
      var effectiveApiKey = NonEmpty(apiSection["ApiKey"]) ?? apiKey;
      var requireWrites = ParseBool(apiSection["RequireAuthForWrites"] ?? section["RequireAuthForWrites"], true);
      var requireReads = ParseBool(apiSection["RequireAuthForReads"] ?? section["RequireAuthForReads"], false);
      var allowMimeBypass = ParseBool(apiSection["AllowClientMimeVerificationBypass"] ?? section["AllowClientMimeVerificationBypass"], false);
      var maxUploadBytes = ParseLong(apiSection["MaxUploadBytes"] ?? section["MaxUploadBytes"], 512L * 1024 * 1024);

      var mediaSection = section.GetSection("Media");
      var mediaAllowed = ReadStringSet(mediaSection.GetSection("AllowedStores"));
      var mediaDenied = ReadStringSet(mediaSection.GetSection("DeniedStores"));
      var mediaApiKey = NonEmpty(mediaSection["ApiKey"]) ?? effectiveApiKey;
      var requireMediaSetAuth = ParseNullableBool(mediaSection["RequireAuthForMediaSet"]);

      var s3Section = section.GetSection("S3Gateway");
      var s3Enabled = ParseBool(s3Section["Enabled"] ?? section["EnableS3Gateway"], false);
      S3GatewayOptions? s3Options = null;

      if (s3Enabled)
      {
         var creds = new List<S3GatewayCredential>();

         foreach (var child in s3Section.GetSection("Credentials").GetChildren())
         {
            var ak = NonEmpty(child["AccessKeyId"]);
            var sk = NonEmpty(child["SecretAccessKey"]);

            if (ak is not null && sk is not null)
            {
               creds.Add(new S3GatewayCredential
               {
                  AccessKeyId = ak,
                  SecretAccessKey = sk,
                  SessionToken = NonEmpty(child["SessionToken"]),
                  AllowedBuckets = ReadStringSet(child.GetSection("AllowedBuckets")),
                  ReadOnly = ParseBool(child["ReadOnly"], false)
               });
            }
         }

         s3Options = new S3GatewayOptions
         {
            RoutePrefix = NonEmpty(s3Section["RoutePrefix"]) ?? "/s3",
            AccessKeyId = NonEmpty(s3Section["AccessKeyId"]),
            SecretAccessKey = NonEmpty(s3Section["SecretAccessKey"]),
            Credentials = creds,
            Region = NonEmpty(s3Section["Region"]) ?? "us-east-1",
            MaxRequestBodyBytes = ParseLong(s3Section["MaxRequestBodyBytes"], 256L * 1024 * 1024)
         };
      }

      return new BeskarStorageWebHostOptions
      {
         BasePath = section["BasePath"]?.Trim() ?? string.Empty,
         EnableApi = ParseBool(section["EnableApi"] ?? apiSection["Enabled"], true),
         Api = new StorageApiOptions
         {
            RoutePrefix = NonEmpty(apiSection["RoutePrefix"] ?? section["ApiPrefix"]) ?? "/api/storage",
            ApiKey = effectiveApiKey,
            RequireAuthForWrites = requireWrites,
            RequireAuthForReads = requireReads,
            AllowClientMimeVerificationBypass = allowMimeBypass,
            MaxUploadBytes = maxUploadBytes
         },
         EnableMedia = ParseBool(section["EnableMedia"] ?? mediaSection["Enabled"], true),
         Media = new MediaEndpointOptions
         {
            RoutePrefix = NonEmpty(mediaSection["RoutePrefix"] ?? section["MediaPrefix"]) ?? "/media",
            AllowedStores = mediaAllowed,
            DeniedStores = mediaDenied,
            ApiKey = mediaApiKey,
            RequireAuth = ParseBool(mediaSection["RequireAuth"], false),
            RequireAuthForMediaSet = requireMediaSetAuth
         },
         EnableStaticAssets = ParseBool(section["EnableStaticAssets"], true),
         StaticAssetsPrefix = NonEmpty(section["StaticAssetsPrefix"]) ?? "/assets",
         EnableHealth = ParseBool(section["EnableHealth"], true),
         HealthPath = NonEmpty(section["HealthPath"]) ?? "/health/storage",
         EnableS3Gateway = s3Enabled,
         S3Gateway = s3Options
      };
   }

   /// <summary>Normalizes a URL route prefix to either empty string or a leading-slash path without trailing slash.</summary>
   public static string NormalizePrefix(string? value)
   {
      if (string.IsNullOrWhiteSpace(value))
      {
         return string.Empty;
      }

      var trimmed = value.Trim().Trim('/');
      return trimmed.Length == 0 ? string.Empty : "/" + trimmed;
   }

   private static string? NonEmpty(string? value)
      => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

   private static bool ParseBool(string? value, bool fallback)
      => bool.TryParse(value, out var parsed) ? parsed : fallback;

   private static bool? ParseNullableBool(string? value)
      => bool.TryParse(value, out var parsed) ? parsed : null;

   private static long ParseLong(string? value, long fallback)
      => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed > 0
         ? parsed
         : fallback;

   private static HashSet<string>? ReadStringSet(IConfigurationSection section)
   {
      HashSet<string>? set = null;

      foreach (var child in section.GetChildren())
      {
         var v = NonEmpty(child.Value);

         if (v is not null)
         {
            set ??= new HashSet<string>(StringComparer.Ordinal);
            set.Add(v);
         }
      }

      return set;
   }
}
