using System.Diagnostics.CodeAnalysis;
using Beskar.Storage.Assets;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Hosting;
using Beskar.Storage.Media;
using Beskar.Storage.Mime;
using Beskar.Storage.Routing;
using Beskar.Storage.S3;
using Beskar.Storage.Security;
using Beskar.Storage.Stores;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.Extensions;

/// <summary>
/// Fluent builder for configuring multi-store routing, local disk, S3/R2/MinIO,
/// MIME validation, HMAC presigned URLs, static web assets, and responsive media pipelines.
/// </summary>
public sealed class BeskarStorageBuilder
{
   private readonly List<(Func<IServiceProvider, IBlobStore> Factory, bool Owned)> _storeFactories = [];
   private readonly List<StorageRoutingRule> _routingRules = [];
   private readonly List<StaticAssetSource> _staticAssetSources = [];
   private readonly List<Func<IServiceProvider, IStorageObserver>> _observerFactories = [];

   private string? _defaultStoreName;
   private int? _defaultStoreIndex;
   private MimePolicy _mimePolicy = MimePolicy.Default;
   private HmacPresignOptions? _presignOptions;
   private StaticAssetOptions? _staticAssetOptions;
   private MediaPipelineOptions? _mediaOptions;
   private StorageHostOptions? _hostOptions;

   /// <summary>Initializes a new <see cref="BeskarStorageBuilder"/> bound to <paramref name="services"/>.</summary>
   public BeskarStorageBuilder(IServiceCollection services)
   {
      ArgumentNullException.ThrowIfNull(services);
      Services = services;
   }

   /// <summary>Gets the underlying <see cref="IServiceCollection"/> for adapter registrations.</summary>
   public IServiceCollection Services { get; }

   /// <summary>Sets the default backing store name when multiple stores are registered.</summary>
   public BeskarStorageBuilder WithDefaultStore(string storeName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
      _defaultStoreName = storeName;
      _defaultStoreIndex = null;
      return this;
   }

   /// <summary>Configures the default magic-byte MIME validation policy.</summary>
   public BeskarStorageBuilder WithMimePolicy(MimePolicy policy)
   {
      ArgumentNullException.ThrowIfNull(policy);
      _mimePolicy = policy;
      return this;
   }

   /// <summary>Configures self-hosted HMAC-SHA256 presigned URL signing for local disk and DB stores.</summary>
   public BeskarStorageBuilder WithHmacPresign(HmacPresignOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      _presignOptions = options;
      return this;
   }

   /// <summary>Adds a custom <see cref="IBlobStore"/> factory to the multi-store router.</summary>
   public BeskarStorageBuilder AddStore(Func<IServiceProvider, IBlobStore> factory, bool isDefault = false, string? defaultNameHint = null)
   {
      ArgumentNullException.ThrowIfNull(factory);
      var index = _storeFactories.Count;
      _storeFactories.Add((factory, Owned: true));

      if (isDefault || (_defaultStoreName is null && _defaultStoreIndex is null))
      {
         if (!string.IsNullOrWhiteSpace(defaultNameHint))
         {
            _defaultStoreName = defaultNameHint;
            _defaultStoreIndex = null;
         }
         else
         {
            _defaultStoreName = null;
            _defaultStoreIndex = index;
         }
      }

      return this;
   }

   /// <summary>Adds a pre-constructed <see cref="IBlobStore"/> instance to the router.</summary>
   public BeskarStorageBuilder AddStore(IBlobStore store, bool isDefault = false)
   {
      ArgumentNullException.ThrowIfNull(store);
      _storeFactories.Add((_ => store, Owned: false));

      if (isDefault || (_defaultStoreName is null && _defaultStoreIndex is null))
      {
         _defaultStoreName = store.Name;
         _defaultStoreIndex = null;
      }

      return this;
   }

   /// <summary>Registers a 1-binary <see cref="LocalDiskBlobStore"/>.</summary>
   public BeskarStorageBuilder AddLocalDiskStore(LocalDiskBlobStoreOptions options, bool isDefault = false)
   {
      ArgumentNullException.ThrowIfNull(options);

      if (isDefault || (_defaultStoreName is null && _defaultStoreIndex is null))
      {
         _defaultStoreName = options.Name;
         _defaultStoreIndex = null;
      }

      _storeFactories.Add((sp =>
      {
         var effective = new LocalDiskBlobStoreOptions
         {
            Name = options.Name,
            RootDirectory = options.RootDirectory,
            MaxBlobBytes = options.MaxBlobBytes,
            FlushToDisk = options.FlushToDisk,
            CleanupOrphansOnStartup = options.CleanupOrphansOnStartup,
            MimeInspector = options.MimeInspector ?? sp.GetRequiredService<IMimeInspector>(),
            PresignSigner = options.PresignSigner ?? sp.GetService<IBlobPresignSigner>(),
            TimeProvider = options.TimeProvider
         };

         return new LocalDiskBlobStore(effective);
      }, Owned: true));

      return this;
   }

   /// <summary>Registers a bounded <see cref="InMemoryBlobStore"/>.</summary>
   public BeskarStorageBuilder AddInMemoryStore(InMemoryBlobStoreOptions? options = null, bool isDefault = false)
   {
      var opts = options ?? new InMemoryBlobStoreOptions();

      if (isDefault || (_defaultStoreName is null && _defaultStoreIndex is null))
      {
         _defaultStoreName = opts.Name;
         _defaultStoreIndex = null;
      }

      _storeFactories.Add((sp =>
      {
         var effective = new InMemoryBlobStoreOptions
         {
            Name = opts.Name,
            MaxTotalBytes = opts.MaxTotalBytes,
            MaxBlobCount = opts.MaxBlobCount,
            MaxBlobBytes = opts.MaxBlobBytes,
            MimeInspector = opts.MimeInspector ?? sp.GetRequiredService<IMimeInspector>(),
            PresignSigner = opts.PresignSigner ?? sp.GetService<IBlobPresignSigner>(),
            TimeProvider = opts.TimeProvider
         };

         return new InMemoryBlobStore(effective);
      }, Owned: true));

      return this;
   }

   /// <summary>Registers a zero-SDK S3 / R2 / MinIO / B2 SigV4 <see cref="S3BlobStore"/>.</summary>
   public BeskarStorageBuilder AddS3Store(S3BlobStoreOptions options, bool isDefault = false)
   {
      ArgumentNullException.ThrowIfNull(options);

      if (isDefault || (_defaultStoreName is null && _defaultStoreIndex is null))
      {
         _defaultStoreName = options.Name;
         _defaultStoreIndex = null;
      }

      _storeFactories.Add((sp =>
      {
         var effective = new S3BlobStoreOptions
         {
            Name = options.Name,
            Endpoint = options.Endpoint,
            Bucket = options.Bucket,
            Region = options.Region,
            ServiceName = options.ServiceName,
            AccessKeyId = options.AccessKeyId,
            SecretAccessKey = options.SecretAccessKey,
            SessionToken = options.SessionToken,
            KeyPrefix = options.KeyPrefix,
            ForcePathStyle = options.ForcePathStyle,
            MultipartThresholdBytes = options.MultipartThresholdBytes,
            MultipartPartSizeBytes = options.MultipartPartSizeBytes,
            MaxBlobBytes = options.MaxBlobBytes,
            MaxRetries = options.MaxRetries,
            RetryBaseDelay = options.RetryBaseDelay,
            MaxPresignLifetime = options.MaxPresignLifetime,
            HttpClient = options.HttpClient,
            MimeInspector = options.MimeInspector ?? sp.GetRequiredService<IMimeInspector>(),
            TimeProvider = options.TimeProvider
         };

         return new S3BlobStore(effective);
      }, Owned: true));

      return this;
   }

   /// <summary>Adds a declarative routing rule directing matching uploads or reads to a target store.</summary>
   public BeskarStorageBuilder AddRoutingRule(StorageRoutingRule rule)
   {
      ArgumentNullException.ThrowIfNull(rule);
      _routingRules.Add(rule);
      return this;
   }

   /// <summary>Adds a static web asset source (physical directory, embedded resources, blob store, or memory).</summary>
   public BeskarStorageBuilder AddStaticAssets(StaticAssetSource source)
   {
      ArgumentNullException.ThrowIfNull(source);
      _staticAssetSources.Add(source);
      return this;
   }

   /// <summary>Configures static web asset registry options.</summary>
   public BeskarStorageBuilder ConfigureStaticAssets(StaticAssetOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      _staticAssetOptions = options;
      return this;
   }

   /// <summary>Configures responsive media pipeline options.</summary>
   public BeskarStorageBuilder ConfigureMediaPipeline(MediaPipelineOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      _mediaOptions = options;
      return this;
   }

   /// <summary>Registers a custom <see cref="IImageProcessor"/> implementation (for example an external WebP/AVIF transcoder or custom codec).</summary>
   public BeskarStorageBuilder UseImageProcessor(IImageProcessor processor)
   {
      ArgumentNullException.ThrowIfNull(processor);
      Services.AddSingleton(processor);
      return this;
   }

   /// <summary>Registers a custom <see cref="IImageProcessor"/> implementation type resolved through dependency injection.</summary>
   public BeskarStorageBuilder UseImageProcessor<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TProcessor>()
      where TProcessor : class, IImageProcessor
   {
      Services.AddSingleton<IImageProcessor, TProcessor>();
      return this;
   }

   /// <summary>Registers a custom <see cref="IImageProcessor"/> factory.</summary>
   public BeskarStorageBuilder UseImageProcessor(Func<IServiceProvider, IImageProcessor> factory)
   {
      ArgumentNullException.ThrowIfNull(factory);
      Services.AddSingleton(factory);
      return this;
   }

   /// <summary>Registers a storage lifecycle observer.</summary>
   public BeskarStorageBuilder AddObserver(Func<IServiceProvider, IStorageObserver> factory)
   {
      ArgumentNullException.ThrowIfNull(factory);
      _observerFactories.Add(factory);
      return this;
   }

   /// <summary>Configures options for the framework-agnostic <see cref="StorageHttpDispatcher"/>.</summary>
   public BeskarStorageBuilder ConfigureHttpDispatcher(StorageHostOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);
      _hostOptions = options;
      return this;
   }

   /// <summary>Builds and registers all configured services into <see cref="Services"/>.</summary>
   internal void Apply()
   {
      Services.AddSingleton<IMimeInspector>(_ => new MagicMimeInspector(_mimePolicy));

      if (_presignOptions is not null)
      {
         var captured = _presignOptions;
         Services.AddSingleton<IBlobPresignSigner>(_ => new HmacPresignSigner(captured));
      }

      var storeFactories = _storeFactories.ToArray();
      var routingRules = _routingRules.ToArray();
      var observerFactories = _observerFactories.ToArray();
      var defaultStoreName = _defaultStoreName;
      var defaultStoreIndex = _defaultStoreIndex;

      Services.AddSingleton<IBlobStoreRouter>(sp =>
      {
         var stores = new List<IBlobStore>(storeFactories.Length);
         var ownedStores = new List<IBlobStore>(storeFactories.Length);

         try
         {
            for (var i = 0; i < storeFactories.Length; i++)
            {
               var created = storeFactories[i].Factory(sp);
               stores.Add(created);

               if (storeFactories[i].Owned)
               {
                  ownedStores.Add(created);
               }
            }

            if (stores.Count == 0)
            {
               var fallback = new InMemoryBlobStore(new InMemoryBlobStoreOptions
               {
                  Name = "default",
                  MimeInspector = sp.GetRequiredService<IMimeInspector>(),
                  PresignSigner = sp.GetService<IBlobPresignSigner>()
               });
               stores.Add(fallback);
               ownedStores.Add(fallback);
            }

            var observers = new List<IStorageObserver>(observerFactories.Length);

            for (var i = 0; i < observerFactories.Length; i++)
            {
               observers.Add(observerFactories[i](sp));
            }

            foreach (var diObserver in sp.GetServices<IStorageObserver>())
            {
               observers.Add(diObserver);
            }

            var resolvedDefault = !string.IsNullOrWhiteSpace(defaultStoreName)
               ? defaultStoreName
               : defaultStoreIndex is >= 0 && defaultStoreIndex.Value < stores.Count
                  ? stores[defaultStoreIndex.Value].Name
                  : stores[0].Name;
            return new BlobStoreRouter(
               stores,
               new BlobStoreRouterOptions
               {
                  DefaultStoreName = resolvedDefault,
                  Rules = routingRules,
                  Observers = observers
               },
               ownedStores);
         }
         catch
         {
            for (var i = ownedStores.Count - 1; i >= 0; i--)
            {
               try
               {
                  if (ownedStores[i] is IDisposable d)
                  {
                     d.Dispose();
                  }
                  else if (ownedStores[i] is IAsyncDisposable ad)
                  {
                     ad.DisposeAsync().AsTask().GetAwaiter().GetResult();
                  }
               }
               catch
               {
                  // ignored
               }
            }

            throw;
         }
      });

      Services.AddSingleton<IBlobStore>(sp =>
      {
         var router = sp.GetRequiredService<IBlobStoreRouter>();
         var storeResult = router.GetStore();

         if (storeResult.Failed)
         {
            throw new InvalidOperationException($"Default storage store '{router.DefaultStoreName}' could not be resolved: {storeResult.Error.Message}");
         }

         return NonOwningBlobStoreProxy.Wrap(storeResult.Success);
      });

      var extraSources = _staticAssetSources.ToArray();
      var staticOpts = _staticAssetOptions;

      Services.AddSingleton<IStaticAssetRegistry>(_ =>
      {
         var combinedSources = new List<StaticAssetSource>();

         if (staticOpts is not null)
         {
            combinedSources.AddRange(staticOpts.Sources);
         }

         combinedSources.AddRange(extraSources);

         var finalOpts = staticOpts is null
            ? new StaticAssetOptions { Sources = combinedSources }
            : new StaticAssetOptions
            {
               Sources = combinedSources,
               EnableBrotli = staticOpts.EnableBrotli,
               EnableZstd = staticOpts.EnableZstd,
               EnableGzip = staticOpts.EnableGzip,
               BrotliQuality = staticOpts.BrotliQuality,
               ZstdLevel = staticOpts.ZstdLevel,
               MinimumCompressionBytes = staticOpts.MinimumCompressionBytes,
               MaxCachedAssetBytes = staticOpts.MaxCachedAssetBytes,
               FingerprintHexLength = staticOpts.FingerprintHexLength,
               WatchPhysicalDirectories = staticOpts.WatchPhysicalDirectories,
               FollowExternalSymlinks = staticOpts.FollowExternalSymlinks,
               IncludeDotFiles = staticOpts.IncludeDotFiles,
               TimeProvider = staticOpts.TimeProvider
            };

         return new StaticAssetRegistry(finalOpts);
      });

      if (!Services.Any(static d => d.ServiceType == typeof(IImageProcessor)))
      {
         Services.AddSingleton<IImageProcessor, PassthroughImageProcessor>();
      }

      var mediaOpts = _mediaOptions;

      Services.AddSingleton<IMediaPipeline>(sp => new ResponsiveMediaPipeline(
         sp.GetRequiredService<IBlobStoreRouter>(),
         sp.GetRequiredService<IImageProcessor>(),
         mediaOpts,
         sp.GetService<IStorageDistributedCoordinator>()));

      var hostOpts = _hostOptions ?? new StorageHostOptions();

      Services.AddSingleton(hostOpts);
      Services.AddSingleton<StorageHttpDispatcher>(sp => new StorageHttpDispatcher(
         sp.GetRequiredService<IBlobStoreRouter>(),
         hostOpts,
         sp.GetService<IMediaPipeline>(),
         sp.GetService<IStaticAssetRegistry>(),
         sp.GetService<IBlobPresignSigner>()));
   }
}
