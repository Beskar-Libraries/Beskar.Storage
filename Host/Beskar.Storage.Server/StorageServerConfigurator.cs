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
using Microsoft.Data.Sqlite;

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

      var rootApiKey = NonEmpty(storageConfig["ApiKey"]);

      if (string.IsNullOrEmpty(options.Api.ApiKey) && rootApiKey is not null)
      {
         options.Api = new StorageApiOptions
         {
            RoutePrefix = options.Api.RoutePrefix,
            ApiKey = rootApiKey,
            RequireAuthForWrites = options.Api.RequireAuthForWrites,
            RequireAuthForReads = options.Api.RequireAuthForReads,
            AllowClientMimeVerificationBypass = options.Api.AllowClientMimeVerificationBypass,
            MaxUploadBytes = options.Api.MaxUploadBytes
         };
      }

      if (string.IsNullOrEmpty(options.Media.ApiKey) && rootApiKey is not null)
      {
         options.Media = new MediaEndpointOptions
         {
            RoutePrefix = options.Media.RoutePrefix,
            AllowedStores = options.Media.AllowedStores,
            DeniedStores = options.Media.DeniedStores,
            ApiKey = rootApiKey,
            AuthorizeAsync = options.Media.AuthorizeAsync,
            RequireAuth = options.Media.RequireAuth,
            RequireAuthForMediaSet = options.Media.RequireAuthForMediaSet
         };
      }

      return options;
   }

   public static void ConfigureStorage(
      BeskarStorageBuilder storage,
      IConfiguration storageConfig,
      BeskarStorageWebHostOptions webHostOptions,
      string dataDir,
      bool isDevelopment,
      ICollection<IDisposable> shutdownDisposables)
   {
      var publicBaseUrl = (NonEmpty(storageConfig["PublicBaseUrl"]) ?? "http://localhost:5180").TrimEnd('/');

      if (!Uri.TryCreate(publicBaseUrl, UriKind.Absolute, out var publicUri)
         || (publicUri.Scheme != Uri.UriSchemeHttp && publicUri.Scheme != Uri.UriSchemeHttps)
         || !string.IsNullOrEmpty(publicUri.Query)
         || !string.IsNullOrEmpty(publicUri.Fragment))
      {
         throw new InvalidOperationException($"Storage:PublicBaseUrl '{publicBaseUrl}' must be an absolute HTTP/HTTPS URI without query or fragment.");
      }

      var configuredPresignHex = NonEmpty(storageConfig["PresignSecretHex"]);
      var presignSecretHex = configuredPresignHex ?? (isDevelopment ? DevPresignSecretHex : null);

      if (presignSecretHex is null)
      {
         throw new InvalidOperationException("Storage:PresignSecretHex must be configured with at least 64 hex characters (256 bits) outside Development.");
      }

      var presignKeyBytes = ParseSecretHex(presignSecretHex, "Storage:PresignSecretHex");
      byte[]? mediaKeyBytes = null;
      PresignKeyMaterial? presignKey = null;
      PresignKeyMaterial? mediaSigningKey = null;

      try
      {
         presignKey = new PresignKeyMaterial("v1", presignKeyBytes);

         var explicitMediaSecretHex = NonEmpty(storageConfig["MediaTransformSecretHex"]);
         var mediaSection = storageConfig.GetSection("WebHost:Media");
         var requireMediaSignatures = ParseBool(mediaSection["RequireSignatureForAdHocTransforms"], false);

         if (explicitMediaSecretHex is not null)
         {
            mediaKeyBytes = ParseSecretHex(explicitMediaSecretHex, "Storage:MediaTransformSecretHex");
            mediaSigningKey = new PresignKeyMaterial("m1", mediaKeyBytes);
         }
         else if (requireMediaSignatures)
         {
            mediaKeyBytes = HMACSHA256.HashData(presignKeyBytes, "beskar-storage-media-transform-v1"u8);
            mediaSigningKey = new PresignKeyMaterial("m1", mediaKeyBytes);
         }
      }
      catch
      {
         presignKey?.Dispose();
         mediaSigningKey?.Dispose();
         throw;
      }
      finally
      {
         CryptographicOperations.ZeroMemory(presignKeyBytes);

         if (mediaKeyBytes is not null)
         {
            CryptographicOperations.ZeroMemory(mediaKeyBytes);
         }
      }

      shutdownDisposables.Add(presignKey);

      if (mediaSigningKey is not null)
      {
         shutdownDisposables.Add(mediaSigningKey);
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
         var dbDir = Path.GetDirectoryName(dbFile);

         if (!string.IsNullOrEmpty(dbDir))
         {
            Directory.CreateDirectory(dbDir);
         }

         var csb = new SqliteConnectionStringBuilder { DataSource = dbFile };
         storage.AddSqliteStore(new SqliteBlobStoreOptions
         {
            Name = name,
            ConnectionString = csb.ToString()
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

      if (defaultStore is not null)
      {
         if (!registeredStores.Contains(defaultStore))
         {
            throw new InvalidOperationException($"Configured Storage:DefaultStore '{defaultStore}' does not match any enabled store.");
         }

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

      var mediaCfgSection = storageConfig.GetSection("WebHost:Media");
      var cacheStore = NonEmpty(mediaCfgSection["DerivativeCacheStoreName"]);

      if (cacheStore is not null && !registeredStores.Contains(cacheStore))
      {
         cacheStore = null;
      }

      var mediaRoutePrefix = CombinePrefix(webHostOptions.BasePath, webHostOptions.Media.RoutePrefix);

      storage.ConfigureMediaPipeline(new MediaPipelineOptions
      {
         MediaRoutePrefix = string.IsNullOrEmpty(mediaRoutePrefix) ? "/media" : mediaRoutePrefix,
         DerivativeCacheStoreName = cacheStore,
         TransformSigningKey = mediaSigningKey,
         RequireSignatureForAdHocTransforms = ParseBool(mediaCfgSection["RequireSignatureForAdHocTransforms"], false)
      });
   }

   public static bool UsesDefaultDevSecrets(IConfiguration storageConfig, BeskarStorageWebHostOptions webHostOptions)
   {
      var presignHex = NonEmpty(storageConfig["PresignSecretHex"]);

      if (presignHex is null
         || presignHex.Length < 64
         || string.Equals(presignHex, DevPresignSecretHex, StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      var mediaSecretHex = NonEmpty(storageConfig["MediaTransformSecretHex"]);

      if (mediaSecretHex is not null
         && (mediaSecretHex.Length < 64
            || string.Equals(mediaSecretHex, DevPresignSecretHex, StringComparison.OrdinalIgnoreCase)))
      {
         return true;
      }

      if (webHostOptions.EnableS3Gateway)
      {
         if (webHostOptions.S3Gateway is null)
         {
            return true;
         }

         var hasAnyCredential = false;

         if (!string.IsNullOrWhiteSpace(webHostOptions.S3Gateway.AccessKeyId)
            || !string.IsNullOrWhiteSpace(webHostOptions.S3Gateway.SecretAccessKey))
         {
            hasAnyCredential = true;

            if (string.IsNullOrWhiteSpace(webHostOptions.S3Gateway.AccessKeyId)
               || string.IsNullOrWhiteSpace(webHostOptions.S3Gateway.SecretAccessKey)
               || webHostOptions.S3Gateway.SecretAccessKey.Length < 16
               || string.Equals(webHostOptions.S3Gateway.SecretAccessKey, DevS3Secret, StringComparison.OrdinalIgnoreCase))
            {
               return true;
            }
         }

         for (var i = 0; i < webHostOptions.S3Gateway.Credentials.Count; i++)
         {
            hasAnyCredential = true;
            var cred = webHostOptions.S3Gateway.Credentials[i];

            if (string.IsNullOrWhiteSpace(cred.AccessKeyId)
               || string.IsNullOrWhiteSpace(cred.SecretAccessKey)
               || cred.SecretAccessKey.Length < 16
               || string.Equals(cred.SecretAccessKey, DevS3Secret, StringComparison.OrdinalIgnoreCase))
            {
               return true;
            }
         }

         if (!hasAnyCredential)
         {
            return true;
         }
      }

      return false;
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

   private static byte[] ParseSecretHex(string hex, string configKey)
   {
      byte[] bytes;

      try
      {
         bytes = Convert.FromHexString(hex);
      }
      catch (FormatException ex)
      {
         throw new InvalidOperationException($"{configKey} must be valid hexadecimal bytes.", ex);
      }

      if (bytes.Length < 32)
      {
         CryptographicOperations.ZeroMemory(bytes);
         throw new InvalidOperationException($"{configKey} must decode to at least 32 bytes (64 hex characters).");
      }

      return bytes;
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
