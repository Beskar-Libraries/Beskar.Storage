using Beskar.Storage.Generator.Helpers.Diagnostics;
using Beskar.Storage.Generator.Models;
using Beskar.Storage.Generator.Rendering;
using Microsoft.CodeAnalysis;

namespace Beskar.Storage.Generator;

public sealed partial class StorageGenerator
{
   private static void RenderCatalog(SourceProductionContext context, MaybeSpec<StorageCatalogSpec> maybeSpec)
   {
      context.DispatchDiagnostics(DiagnosticsMap, maybeSpec);

      if (!maybeSpec.HasValue)
      {
         return;
      }

      var spec = maybeSpec.Value;
      var renderer = new StorageCatalogRenderer(context, spec);
      renderer.Render(spec.HintName);
   }
}
