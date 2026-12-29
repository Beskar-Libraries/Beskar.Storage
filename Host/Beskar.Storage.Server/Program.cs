using Beskar.Audit.DependencyInjection;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Beskar.Storage.Server;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateBuilder(args);

var storageConfig = builder.Configuration.GetSection("Storage");
var dataDir = Path.GetFullPath(storageConfig["DataDirectory"] ?? "storage-data");
Directory.CreateDirectory(dataDir);

var webHostOptions = StorageServerConfigurator.BuildWebHostOptions(storageConfig);
var isDevelopment = builder.Environment.IsDevelopment();

if (!isDevelopment && StorageServerConfigurator.UsesDefaultDevSecrets(storageConfig, webHostOptions))
{
   throw new InvalidOperationException(
      "Refusing to start Beskar.Storage.Server outside Development with missing or default development secrets. Configure Storage:PresignSecretHex and any enabled S3Gateway credentials before running in production.");
}

var maxBodyBytes = Math.Max(
   webHostOptions.Api.MaxUploadBytes,
   webHostOptions.S3Gateway?.MaxRequestBodyBytes ?? 0);

builder.WebHost.ConfigureKestrel(kestrel =>
{
   kestrel.AddServerHeader = false;
   kestrel.Limits.MaxRequestBodySize = maxBodyBytes;
});

builder.Services.Configure<FormOptions>(form =>
{
   form.MultipartBodyLengthLimit = webHostOptions.Api.MaxUploadBytes;
});

var shutdownDisposables = new List<IDisposable>();
var disposablesReleased = 0;

void ReleaseShutdownDisposables()
{
   if (Interlocked.Exchange(ref disposablesReleased, 1) != 0)
   {
      return;
   }

   for (var i = shutdownDisposables.Count - 1; i >= 0; i--)
   {
      try
      {
         shutdownDisposables[i].Dispose();
      }
      catch
      {
         // ignored
      }
   }
}

try
{
   builder.Services.AddBeskarAudit().AddLiveStream();
   builder.Services.AddBeskarStorage(storage => StorageServerConfigurator.ConfigureStorage(
      storage,
      storageConfig,
      webHostOptions,
      dataDir,
      isDevelopment,
      shutdownDisposables));

   var corsOrigins = StorageServerConfigurator.GetCorsAllowedOrigins(storageConfig);

   if (corsOrigins.Length > 0)
   {
      builder.Services.AddCors(cors => cors.AddPolicy("BeskarStorageCors", policy =>
         policy
            .WithOrigins(corsOrigins)
            .AllowAnyMethod()
            .AllowAnyHeader()
            .WithExposedHeaders("ETag", "Content-Range", "Accept-Ranges", "X-Beskar-Sha256", "X-Beskar-Dimensions")));
      webHostOptions.ConfigureEndpoints = group => group.RequireCors("BeskarStorageCors");
   }

   var app = builder.Build();
   app.Lifetime.ApplicationStopped.Register(ReleaseShutdownDisposables);

   if (corsOrigins.Length > 0)
   {
      app.UseCors();
   }

   app.MapBeskarStorage(webHostOptions);

   var router = app.Services.GetRequiredService<IBlobStoreRouter>();
   var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Beskar.Storage.Server");

   if (isDevelopment && StorageServerConfigurator.UsesDefaultDevSecrets(storageConfig, webHostOptions))
   {
      StorageServerConfigurator.LogDefaultDevSecretsWarning(logger);
   }

   StorageServerConfigurator.LogServerStarted(
      logger,
      string.IsNullOrEmpty(webHostOptions.BasePath) ? "/" : webHostOptions.BasePath,
      router.Stores.Count,
      webHostOptions.EnableApi,
      webHostOptions.EnableMedia,
      webHostOptions.EnableStaticAssets,
      webHostOptions.EnableS3Gateway);

   app.Run();
}
finally
{
   ReleaseShutdownDisposables();
}
