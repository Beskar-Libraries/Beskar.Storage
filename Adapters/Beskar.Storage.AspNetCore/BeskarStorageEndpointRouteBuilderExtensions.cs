using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// C# 14 endpoint routing extensions for plugging <c>Beskar.Storage</c> into any ASP.NET Core web host
/// with one-line <c>MapBeskarStorage(...)</c> composition or granular per-surface mapping.
/// </summary>
public static class BeskarStorageEndpointRouteBuilderExtensions
{
   extension(IEndpointRouteBuilder endpoints)
   {
      /// <summary>
      /// Maps a configurable bundle of <c>Beskar.Storage</c> endpoints (REST API, responsive media, immutable static assets,
      /// health readiness, and optional S3 SigV4 gateway) under a single <see cref="RouteGroupBuilder"/>.
      /// </summary>
      public RouteGroupBuilder MapBeskarStorage(Action<BeskarStorageWebHostOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         var options = new BeskarStorageWebHostOptions();
         configure?.Invoke(options);
         return endpoints.MapBeskarStorage(options);
      }

      /// <summary>
      /// Maps <c>Beskar.Storage</c> endpoints bound cleanly from an <see cref="IConfiguration"/> section (reflection-free, NativeAOT-safe),
      /// with an optional code override callback for hooks such as <c>ConfigureApiEndpoints</c>.
      /// </summary>
      public RouteGroupBuilder MapBeskarStorage(IConfiguration configurationSection, Action<BeskarStorageWebHostOptions>? configure = null)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         ArgumentNullException.ThrowIfNull(configurationSection);

         var options = BeskarStorageWebHostOptions.FromConfiguration(configurationSection);
         configure?.Invoke(options);
         return endpoints.MapBeskarStorage(options);
      }

      /// <summary>
      /// Maps a configurable bundle of <c>Beskar.Storage</c> endpoints using explicit <see cref="BeskarStorageWebHostOptions"/>
      /// and returns the root <see cref="RouteGroupBuilder"/> for chaining ASP.NET Core conventions.
      /// </summary>
      public RouteGroupBuilder MapBeskarStorage(BeskarStorageWebHostOptions options)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         ArgumentNullException.ThrowIfNull(options);

         var normBase = BeskarStorageWebHostOptions.NormalizePrefix(options.BasePath);
         var rootGroup = endpoints.MapGroup(normBase);
         options.ConfigureEndpoints?.Invoke(rootGroup);

         if (options.EnableApi)
         {
            var apiGroup = rootGroup.MapGroup(string.Empty);
            options.ConfigureApiEndpoints?.Invoke(apiGroup);
            StorageApiEndpoints.Map(apiGroup, options.Api);
         }

         if (options.EnableMedia)
         {
            var mediaGroup = rootGroup.MapGroup(string.Empty);
            options.ConfigureMediaEndpoints?.Invoke(mediaGroup);
            StaticAndMediaEndpoints.MapMedia(mediaGroup, options.Media);
         }

         if (options.EnableStaticAssets)
         {
            var assetsGroup = rootGroup.MapGroup(string.Empty);
            options.ConfigureStaticAssetEndpoints?.Invoke(assetsGroup);
            StaticAndMediaEndpoints.MapStaticAssets(assetsGroup, options.StaticAssetsPrefix);
         }

         if (options.EnableHealth)
         {
            var healthGroup = rootGroup.MapGroup(string.Empty);
            options.ConfigureHealthEndpoints?.Invoke(healthGroup);
            StorageHealthEndpoints.Map(healthGroup, options.HealthPath);
         }

         if (options.EnableS3Gateway)
         {
            if (options.S3Gateway is null)
            {
               throw new InvalidOperationException("BeskarStorageWebHostOptions.S3Gateway must be configured when EnableS3Gateway is true.");
            }

            var s3Group = rootGroup.MapGroup(string.Empty);
            options.ConfigureS3GatewayEndpoints?.Invoke(s3Group);
            S3GatewayEndpoints.Map(s3Group, options.S3Gateway);
         }

         return rootGroup;
      }

      /// <summary>Maps pre-compressed (Zstd/Brotli/Gzip) content-hashed immutable static assets.</summary>
      public IEndpointRouteBuilder MapBeskarStaticAssets(string routePrefix = "/assets")
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         StaticAndMediaEndpoints.MapStaticAssets(endpoints, routePrefix);
         return endpoints;
      }

      /// <summary>Maps cached responsive media transformation and <c>srcset</c> endpoints.</summary>
      public IEndpointRouteBuilder MapBeskarMedia(string routePrefix = "/media")
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         StaticAndMediaEndpoints.MapMedia(endpoints, new MediaEndpointOptions { RoutePrefix = routePrefix });
         return endpoints;
      }

      /// <summary>Maps cached responsive media transformation and <c>srcset</c> endpoints with explicit store and authentication policies.</summary>
      public IEndpointRouteBuilder MapBeskarMedia(MediaEndpointOptions options)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         ArgumentNullException.ThrowIfNull(options);
         StaticAndMediaEndpoints.MapMedia(endpoints, options);
         return endpoints;
      }

      /// <summary>Maps the multi-store REST API and self-hosted HMAC presigned URL execution endpoints.</summary>
      public IEndpointRouteBuilder MapBeskarStorageApi(StorageApiOptions? options = null)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         StorageApiEndpoints.Map(endpoints, options ?? new StorageApiOptions());
         return endpoints;
      }

      /// <summary>Maps an S3-compatible SigV4 bucket gateway exposing every registered backing store as an S3 bucket.</summary>
      public IEndpointRouteBuilder MapBeskarS3Gateway(S3GatewayOptions options)
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         ArgumentNullException.ThrowIfNull(options);
         S3GatewayEndpoints.Map(endpoints, options);
         return endpoints;
      }

      /// <summary>Maps a NativeAOT-safe per-store health readiness endpoint returning HTTP <c>200</c> or <c>503</c>.</summary>
      public IEndpointRouteBuilder MapBeskarStorageHealth(string pattern = "/health/storage")
      {
         ArgumentNullException.ThrowIfNull(endpoints);
         StorageHealthEndpoints.Map(endpoints, pattern);
         return endpoints;
      }
   }
}
