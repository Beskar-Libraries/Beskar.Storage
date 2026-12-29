using System.Buffers;
using System.Text.Json;
using Beskar.Storage.Contracts.Interfaces;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Maps NativeAOT-safe storage health readiness endpoints returning structured per-store diagnostics
/// with HTTP <c>200 OK</c> when all backing stores are healthy and <c>503 Service Unavailable</c> otherwise.
/// </summary>
internal static class StorageHealthEndpoints
{
   public static void Map(IEndpointRouteBuilder endpoints, string pattern)
   {
      endpoints.MapMethods(pattern, ["GET", "HEAD"], async ctx =>
      {
         var router = ctx.RequestServices.GetRequiredService<IBlobStoreRouter>();
         var healthMap = await router.CheckAllHealthAsync(ctx.RequestAborted).ConfigureAwait(false);
         var allHealthy = true;

         foreach (var entry in healthMap.Values)
         {
            if (!entry.IsHealthy)
            {
               allHealthy = false;
               break;
            }
         }

         ctx.Response.StatusCode = allHealthy ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable;
         ctx.Response.ContentType = "application/json; charset=utf-8";
         ctx.Response.Headers.CacheControl = "no-store";

         if (HttpMethods.IsHead(ctx.Request.Method))
         {
            return;
         }

         var buffer = new ArrayBufferWriter<byte>(512);

         using (var writer = new Utf8JsonWriter(buffer))
         {
            writer.WriteStartObject();
            writer.WriteString("status", allHealthy ? "healthy" : "degraded");
            writer.WriteStartObject("stores");

            foreach (var pair in healthMap)
            {
               var h = pair.Value;
               writer.WriteStartObject(pair.Key);
               writer.WriteBoolean("healthy", h.IsHealthy);
               writer.WriteString("providerKind", h.ProviderKind);
               writer.WriteNumber("latencyMs", h.Latency.TotalMilliseconds);

               if (h.BlobCountEstimate is not null)
               {
                  writer.WriteNumber("blobCount", h.BlobCountEstimate.Value);
               }

               if (h.UsedBytesEstimate is not null)
               {
                  writer.WriteNumber("usedBytes", h.UsedBytesEstimate.Value);
               }

               if (h.Message is not null)
               {
                  writer.WriteString("message", h.Message);
               }

               writer.WriteEndObject();
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
         }

         await ctx.Response.Body.WriteAsync(buffer.WrittenMemory, ctx.RequestAborted).ConfigureAwait(false);
      });
   }
}
