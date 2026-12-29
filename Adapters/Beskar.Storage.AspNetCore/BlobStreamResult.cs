using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Primitives;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Minimal API <see cref="IResult"/> streaming a blob from <see cref="IBlobStoreRouter"/> or <see cref="IBlobStore"/>.
/// </summary>
internal sealed class BlobStreamResult(
   IBlobStoreRouter? router,
   IBlobStore? store,
   BlobKey key,
   string? storeName,
   string? contentDisposition) : IResult
{
   public Task ExecuteAsync(HttpContext httpContext)
   {
      ArgumentNullException.ThrowIfNull(httpContext);
      var isHead = HttpMethods.IsHead(httpContext.Request.Method);

      if (store is not null)
      {
         return StorageHttpHelpers.StreamBlobFromStoreAsync(
            httpContext,
            store,
            key,
            isHead,
            contentDisposition,
            httpContext.RequestAborted);
      }

      var resolvedRouter = router ?? httpContext.RequestServices.GetRequiredService<IBlobStoreRouter>();

      return StorageHttpHelpers.StreamBlobFromRouterAsync(
         httpContext,
         resolvedRouter,
         key,
         storeName,
         isHead,
         contentDisposition,
         httpContext.RequestAborted);
   }
}
