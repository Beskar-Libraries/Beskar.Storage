using System.Diagnostics.CodeAnalysis;
using Beskar.Storage.Contracts.Models;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Registry of fingerprinted web static assets with pre-compressed Brotli, Zstandard, and Gzip variants.
/// </summary>
public interface IStaticAssetRegistry
{
   /// <summary>Gets all currently indexed static asset descriptors.</summary>
   public IReadOnlyCollection<StaticAssetDescriptor> GetAll();

   /// <summary>Resolves the content-hashed immutable URL path for a logical asset path (or returns null if unknown).</summary>
   public string? GetFingerprintedPath(string logicalPath);

   /// <summary>Resolves metadata for either a logical path or a content-hashed fingerprinted path.</summary>
   public bool TryGetDescriptor(
      string requestPath,
      [NotNullWhen(true)] out StaticAssetDescriptor? descriptor,
      out bool isImmutableRequest);

   /// <summary>Negotiates the best pre-compressed payload representation for <paramref name="requestPath"/> and <paramref name="acceptEncoding"/>.</summary>
   public bool TryResolve(
      string requestPath,
      ReadOnlySpan<char> acceptEncoding,
      [NotNullWhen(true)] out StaticAssetPayload? payload);

   /// <summary>Re-scans backing sources and refreshes fingerprints and pre-compressed variants.</summary>
   public ValueTask RefreshAsync(CancellationToken ct = default);
}
