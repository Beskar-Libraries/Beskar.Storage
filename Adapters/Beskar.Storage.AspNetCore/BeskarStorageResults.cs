using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Primitives;
using Microsoft.AspNetCore.Http;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Minimal API <see cref="IResult"/> factory helpers for streaming blobs directly from custom ASP.NET Core routes
/// with full RFC 9110 <c>Range</c>/<c>206</c>/<c>304</c>/<c>412</c>/<c>416</c>, <c>HEAD</c>, and security headers.
/// </summary>
public static class BeskarStorageResults
{
   /// <summary>Creates an <see cref="IResult"/> that streams <paramref name="key"/> from the DI-registered <see cref="IBlobStoreRouter"/>.</summary>
   public static IResult Blob(BlobKey key, string? storeName = null, string? contentDisposition = null)
      => new BlobStreamResult(router: null, store: null, key, storeName, contentDisposition);

   /// <summary>Creates an <see cref="IResult"/> that streams <paramref name="key"/> through <paramref name="router"/>.</summary>
   public static IResult Blob(IBlobStoreRouter router, BlobKey key, string? storeName = null, string? contentDisposition = null)
   {
      ArgumentNullException.ThrowIfNull(router);
      return new BlobStreamResult(router, store: null, key, storeName, contentDisposition);
   }

   /// <summary>Creates an <see cref="IResult"/> that streams <paramref name="key"/> directly from <paramref name="store"/>.</summary>
   public static IResult Blob(IBlobStore store, BlobKey key, string? contentDisposition = null)
   {
      ArgumentNullException.ThrowIfNull(store);
      return new BlobStreamResult(router: null, store, key, storeName: null, contentDisposition);
   }
}
