using System.Globalization;
using System.Security.Cryptography;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Assets;
using Beskar.Storage.Audit;
using Beskar.Storage.Extensions;
using Beskar.Storage.Media;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Sqlite;
using Beskar.Storage.Stores;

namespace Beskar.Storage.Server;

/// <summary>
/// Reflection-free configuration loader wiring backing stores, routing rules, static assets, media pipeline,
/// presign keys, maintenance sweeping, and ASP.NET Core web host options from <see cref="IConfiguration"/>.
/// </summary>
internal static partial class StorageServerConfigurator
{
   public const string DevPresignSecretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
   public const string DevS3Secret = "beskar-secret-key-change-in-production";

   public static BeskarStorageWebHostOptions BuildWebHostOptions(IConfiguration storageConfig)
   {
      var webHostSection = storageConfig.GetSection("WebHost");
      var options = BeskarStorageWebHostOptions.FromConfiguration(webHostSection);

      var rootApiKey = storageConfig["ApiKey"];

      if (string.IsNullOrEmpty(options.Api.ApiKey) && !string.IsNullOrWhiteSpace(rootApiKey))
      {
         options.Api = new StorageApiOptions
         {
            RoutePrefix = options.Api.RoutePrefix,
            ApiKey = rootApiKey.Trim(),
            RequireAuthForWrites = true,
            RequireAuthForReads = options.Api.RequireAuthForReads,
            MaxUploadBytes = options.Api.MaxUploadBytes
         };
      }

      return options;
   }

   public static void ConfigureStorage(
      BeskarStorageBuilder storage,
      IConfiguration storageConfig,
      BeskarStorageWebHostOptions webHostOptions,
      string dataDir)
   {
      var publicBaseUrl = (storageConfig["PublicBaseUrl"] ?? "http://localhost:5180").TrimEnd('/');
      var presignSecretHex = storageConfig["PresignSecretHex"] ?? DevPresignSecretHex;
      var presignKeyBytes = Convert.FromHexString(presignSecretHex);
      PresignKeyMaterial presignKey;

      try
      {
         presignKey = new PresignKeyMaterial("v1", presignKeyBytes);
      }
      finally
      {
         CryptographicOperations.ZeroMemory(presignKeyBytes);
      }

      var signedBasePath = CombinePrefix(webHostOptions.BasePath, webHostOptions.Api.RoutePrefix);

      storage
         .WithHmacPresign(new HmacPresignOptions
         {
            BaseUri = new Uri($"{publicBaseUrl}{signedBasePath}/signed"),
            ActiveKeyId = "v1",
            Keys = [presignKey]
         })
         .UseBeskarAudit();

      var defaultStore = NonEmpty(storageConfig["DefaultStore"]);
      var registeredStores = new HashSet<string>(StringComparer.Ordinal);
      var storesSection = storageConfig.GetSection("Stores");

      var localSection = storesSection.GetSection("LocalDisk");

      if (ParseBool(localSection["Enabled"], true))
      {
         var name = NonEmpty(localSection["Name"]) ?? "local";
         var dir = ResolveSubPath(dataDir, NonEmpty(localSection["Directory"]) ?? name);
         storage.AddLocalDiskStore(new LocalDiskBlobStoreOptions
         {
            Name = name,
            RootDirectory = dir
         }, isDefault: string.Equals(name, defaultStore, StringComparison.Ordinal));
         registeredStores.Add(name);
      }

      var sqliteSection = storesSection.GetSection("Sqlite");

      if (ParseBool(sqliteSection["Enabled"], true))
      {
         var name = NonEmpty(sqliteSection["Name"]) ?? "sqlite";
         var dbFile = ResolveSubPath(dataDir, NonEmpty(sqliteSection["DatabaseFile"]) ?? "blobs.db");
         storage.AddSqliteStore(new SqliteBlobStoreOptions
         {
            Name = name,
            ConnectionString = $"Data Source={dbFile}"
         }, isDefault: string.Equals(name, defaultStore, StringComparison.Ordinal));
         registeredStores.Add(name);
      }

      var cacheSection = storesSection.GetSection("Cache");

      if (ParseBool(cacheSection["Enabled"], true))
      {
         var name = NonEmpty(cacheSection["Name"]) ?? "cache";
         var maxBytes = ParseLong(cacheSection["MaxTotalBytes"], 128L * 1024 * 1024);

         storage.AddInMemoryStore(new InMemoryBlobStoreOptions
         {
            Name = name,
            MaxTotalBytes = maxBytes
         }, isDefault: string.Equals(name, defaultStore, StringComparison.Ordinal));
         registeredStores.Add(name);
      }

      foreach (var s3Child in storesSection.GetSection("S3").GetChildren())
      {
         if (!ParseBool(s3Child["Enabled"], true))
         {
            continue;
         }

         var endpoint = NonEmpty(s3Child["Endpoint"]);
         var bucket = NonEmpty(s3Child["Bucket"]);
         var accessKey = NonEmpty(s3Child["AccessKeyId"]);
         var secretKey = NonEmpty(s3Child["SecretAccessKey"]);

         if (endpoint is null || bucket is null || accessKey is null || secretKey is null)
         {
            continue;
         }

         var name = NonEmpty(s3Child["Name"]) ?? "s3";
         storage.AddS3Store(new S3BlobStoreOptions
         {
            Name = name,
            Endpoint = new Uri(endpoint),
            Bucket = bucket,
            Region = NonEmpty(s3Child["Region"]) ?? "us-east-1",
            AccessKeyId = accessKey,
            SecretAccessKey = secretKey,
            ForcePathStyle = ParseBool(s3Child["ForcePathStyle"], true)
         }, isDefault: string.Equals(name, defaultStore, StringComparison.Ordinal));
         registeredStores.Add(name);
      }

      if (defaultStore is not null && registeredStores.Contains(defaultStore))
      {
         storage.WithDefaultStore(defaultStore);
      }

      foreach (var ruleSection in storageConfig.GetSection("RoutingRules").GetChildren())
      {
         var target = NonEmpty(ruleSection["TargetStoreName"]);

         if (target is null || !registeredStores.Contains(target))
         {
            continue;
         }

         storage.AddRoutingRule(new StorageRoutingRule
         {
            KeyPrefix = NonEmpty(ruleSection["KeyPrefix"]),
            MimePattern = NonEmpty(ruleSection["MimePattern"]),
            MinBytes = ParseNullableLong(ruleSection["MinBytes"]),
            MaxBytes = ParseNullableLong(ruleSection["MaxBytes"]),
            TargetStoreName = target,
            Priority = ParseInt(ruleSection["Priority"], 100)
         });
      }

      var sweepMinutes = ParseInt(storageConfig["MaintenanceSweepMinutes"], 15);

      if (sweepMinutes > 0)
      {
         storage.AddMaintenanceSweeper(new StorageMaintenanceOptions
         {
            SweepInterval = TimeSpan.FromMinutes(sweepMinutes)
         });
      }

      var staticDir = NonEmpty(storageConfig["StaticAssetsDirectory"]);

      if (staticDir is not null)
      {
         var fullStaticDir = Path.GetFullPath(staticDir);

         if (Directory.Exists(fullStaticDir))
         {
            storage.AddStaticAssets(StaticAssetSource.FromDirectory(fullStaticDir, webHostOptions.StaticAssetsPrefix));
         }
      }

      var mediaSection = storageConfig.GetSection("WebHost:Media");
      var cacheStore = NonEmpty(mediaSection["DerivativeCacheStoreName"]);

      if (cacheStore is not null && !registeredStores.Contains(cacheStore))
      {
         cacheStore = null;
      }

      var mediaRoutePrefix = CombinePrefix(webHostOptions.BasePath, webHostOptions.Media.RoutePrefix);

      storage.ConfigureMediaPipeline(new MediaPipelineOptions
      {
         MediaRoutePrefix = string.IsNullOrEmpty(mediaRoutePrefix) ? "/media" : mediaRoutePrefix,
         DerivativeCacheStoreName = cacheStore,
         RequireSignatureForAdHocTransforms = ParseBool(mediaSection["RequireSignatureForAdHocTransforms"], false)
      });
   }

   public static bool UsesDefaultDevSecrets(IConfiguration storageConfig, BeskarStorageWebHostOptions webHostOptions)
   {
      var presignHex = storageConfig["PresignSecretHex"] ?? DevPresignSecretHex;

      if (string.Equals(presignHex, DevPresignSecretHex, StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      return webHostOptions.EnableS3Gateway
         && string.Equals(webHostOptions.S3Gateway?.SecretAccessKey, DevS3Secret, StringComparison.Ordinal);
   }

   public static string[] GetCorsAllowedOrigins(IConfiguration storageConfig)
   {
      var cors = storageConfig.GetSection("Cors");

      if (!ParseBool(cors["Enabled"], false))
      {
         return [];
      }

      var origins = new List<string>();

      foreach (var child in cors.GetSection("AllowedOrigins").GetChildren())
      {
         var val = NonEmpty(child.Value);

         if (val is not null)
         {
            origins.Add(val);
         }
      }

      return [.. origins];
   }

   private static string CombinePrefix(string basePrefix, string childPrefix)
   {
      var b = BeskarStorageWebHostOptions.NormalizePrefix(basePrefix);
      var c = BeskarStorageWebHostOptions.NormalizePrefix(childPrefix);

      if (string.IsNullOrEmpty(b))
      {
         return c;
      }

      return string.IsNullOrEmpty(c) ? b : b + c;
   }

   private static string ResolveSubPath(string baseDir, string path)
      => Path.IsPathRooted(path) ? path : Path.Combine(baseDir, path);

   private static string? NonEmpty(string? value)
      => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

   private static bool ParseBool(string? value, bool fallback)
      => bool.TryParse(value, out var parsed) ? parsed : fallback;

   private static int ParseInt(string? value, int fallback)
      => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : fallback;

   private static long ParseLong(string? value, long fallback)
      => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed > 0 ? parsed : fallback;

   private static long? ParseNullableLong(string? value)
      => long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed >= 0 ? parsed : null;
}
