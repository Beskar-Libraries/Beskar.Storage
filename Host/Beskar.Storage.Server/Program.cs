using Beskar.Audit.DependencyInjection;
using Beskar.Storage.AspNetCore;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Extensions;
using Beskar.Storage.Server;

var builder = WebApplication.CreateBuilder(args);

var storageConfig = builder.Configuration.GetSection("Storage");
var dataDir = Path.GetFullPath(storageConfig["DataDirectory"] ?? "storage-data");
Directory.CreateDirectory(dataDir);

var webHostOptions = StorageServerConfigurator.BuildWebHostOptions(storageConfig);

builder.Services.AddBeskarAudit().AddLiveStream();
builder.Services.AddBeskarStorage(storage => StorageServerConfigurator.ConfigureStorage(storage, storageConfig, webHostOptions, dataDir));

var corsOrigins = StorageServerConfigurator.GetCorsAllowedOrigins(storageConfig);

if (corsOrigins.Length > 0)
{
   builder.Services.AddCors(cors => cors.AddPolicy("BeskarStorageCors", policy =>
      policy.WithOrigins(corsOrigins).AllowAnyMethod().AllowAnyHeader()));
   webHostOptions.ConfigureEndpoints = group => group.RequireCors("BeskarStorageCors");
}

var app = builder.Build();

if (corsOrigins.Length > 0)
{
   app.UseCors();
}

app.MapBeskarStorage(webHostOptions);

var router = app.Services.GetRequiredService<IBlobStoreRouter>();
var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Beskar.Storage.Server");

if (StorageServerConfigurator.UsesDefaultDevSecrets(storageConfig, webHostOptions))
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
