using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// C# 14 <see cref="HttpContext"/> extensions for streaming blobs directly out of custom ASP.NET Core endpoints
/// with full RFC 9110 <c>Range</c>/<c>206</c>/<c>304</c>/<c>412</c>/<c>416</c>, <c>HEAD</c>, <c>ETag</c>,
/// <c>Last-Modified</c>, <c>Content-Encoding</c>, and security-header support.
/// </summary>
public static class BeskarStorageHttpContextExtensions
{
   extension(HttpContext context)
   {
      /// <summary>Streams a blob resolved from the DI-registered <see cref="IBlobStoreRouter"/> directly to the HTTP response.</summary>
      public Task StreamBlobAsync(
         BlobKey key,
         string? storeName = null,
         string? contentDisposition = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(context);
         var router = context.RequestServices.GetRequiredService<IBlobStoreRouter>();
         return StorageHttpHelpers.StreamBlobFromRouterAsync(
            context,
            router,
            key,
            storeName,
            HttpMethods.IsHead(context.Request.Method),
            contentDisposition,
            ct == default ? context.RequestAborted : ct);
      }

      /// <summary>Streams a blob resolved through <paramref name="router"/> directly to the HTTP response.</summary>
      public Task StreamBlobAsync(
         IBlobStoreRouter router,
         BlobKey key,
         string? storeName = null,
         string? contentDisposition = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(context);
         ArgumentNullException.ThrowIfNull(router);
         return StorageHttpHelpers.StreamBlobFromRouterAsync(
            context,
            router,
            key,
            storeName,
            HttpMethods.IsHead(context.Request.Method),
            contentDisposition,
            ct == default ? context.RequestAborted : ct);
      }

      /// <summary>Streams a blob directly from <paramref name="store"/> to the HTTP response.</summary>
      public Task StreamBlobAsync(
         IBlobStore store,
         BlobKey key,
         string? contentDisposition = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(context);
         ArgumentNullException.ThrowIfNull(store);
         return StorageHttpHelpers.StreamBlobFromStoreAsync(
            context,
            store,
            key,
            HttpMethods.IsHead(context.Request.Method),
            contentDisposition,
            ct == default ? context.RequestAborted : ct);
      }

      /// <summary>Writes an already-opened <see cref="BlobReadResult"/> handle directly to the HTTP response and disposes it.</summary>
      public Task StreamBlobResultAsync(
         BlobReadResult readResult,
         string? contentDisposition = null,
         CancellationToken ct = default)
      {
         ArgumentNullException.ThrowIfNull(context);
         ArgumentNullException.ThrowIfNull(readResult);
         return StorageHttpHelpers.WriteBlobReadResultAsync(
            context,
            readResult,
            HttpMethods.IsHead(context.Request.Method),
            contentDisposition,
            ct == default ? context.RequestAborted : ct);
      }
   }
}
