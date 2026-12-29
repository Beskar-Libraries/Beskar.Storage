using System.Reflection;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;

namespace Beskar.Storage.Assets;

/// <summary>
/// Declarative source definition for loading static web assets from disk, embedded resources, a blob store, or memory.
/// </summary>
public sealed class StaticAssetSource
{
   /// <summary>Gets the backing source kind.</summary>
   public required AssetSourceKind Kind { get; init; }

   /// <summary>Gets the URL route prefix prepended to logical asset paths (for example <c>/assets</c>).</summary>
   public string UrlPrefix { get; init; } = "/assets";

   /// <summary>Gets the physical filesystem root directory when <see cref="Kind"/> is <see cref="AssetSourceKind.PhysicalDisk"/>.</summary>
   public string? PhysicalDirectory { get; init; }

   /// <summary>Gets the target assembly when <see cref="Kind"/> is <see cref="AssetSourceKind.EmbeddedResource"/>.</summary>
   public Assembly? EmbeddedAssembly { get; init; }

   /// <summary>Gets the embedded resource name prefix stripped when deriving logical paths.</summary>
   public string? EmbeddedResourcePrefix { get; init; }

   /// <summary>Gets the backing <see cref="IBlobStore"/> when <see cref="Kind"/> is <see cref="AssetSourceKind.BlobStore"/>.</summary>
   public IBlobStore? BlobStore { get; init; }

   /// <summary>Gets an optional key prefix when loading from <see cref="BlobStore"/>.</summary>
   public string? BlobPrefix { get; init; }

   /// <summary>Gets explicit in-memory asset entries keyed by relative path when <see cref="Kind"/> is <see cref="AssetSourceKind.InMemory"/>.</summary>
   public IReadOnlyDictionary<string, byte[]>? InMemoryFiles { get; init; }

   /// <summary>Creates a physical directory static asset source.</summary>
   public static StaticAssetSource FromDirectory(string directoryPath, string urlPrefix = "/assets")
      => new()
      {
         Kind = AssetSourceKind.PhysicalDisk,
         PhysicalDirectory = directoryPath,
         UrlPrefix = urlPrefix
      };

   /// <summary>Creates an embedded assembly resource static asset source (ideal for 1-binary deployments).</summary>
   public static StaticAssetSource FromEmbeddedResources(Assembly assembly, string resourcePrefix, string urlPrefix = "/assets")
      => new()
      {
         Kind = AssetSourceKind.EmbeddedResource,
         EmbeddedAssembly = assembly,
         EmbeddedResourcePrefix = resourcePrefix,
         UrlPrefix = urlPrefix
      };

   /// <summary>Creates a blob-store-backed static asset source.</summary>
   public static StaticAssetSource FromBlobStore(IBlobStore store, string? blobPrefix = null, string urlPrefix = "/assets")
      => new()
      {
         Kind = AssetSourceKind.BlobStore,
         BlobStore = store,
         BlobPrefix = blobPrefix,
         UrlPrefix = urlPrefix
      };

   /// <summary>Creates an in-memory static asset source.</summary>
   public static StaticAssetSource FromMemory(IReadOnlyDictionary<string, byte[]> files, string urlPrefix = "/assets")
      => new()
      {
         Kind = AssetSourceKind.InMemory,
         InMemoryFiles = files,
         UrlPrefix = urlPrefix
      };
}
