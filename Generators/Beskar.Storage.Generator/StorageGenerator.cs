using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Storage.Generator;

/// <summary>
/// Roslyn incremental source generator for strongly-typed <c>[StorageBucket]</c> and <c>[MediaPreset]</c>
/// catalog types with compile-time diagnostics and zero-reflection NativeAOT-safe code emission.
/// </summary>
[Generator(LanguageNames.CSharp)]
public sealed partial class StorageGenerator : IIncrementalGenerator
{
   internal const string GeneratorName = "Beskar.Storage.Generator";
   internal const string GeneratorVersion = "11.0.0";

   /// <summary>Registers incremental pipelines for storage bucket and media preset catalogs.</summary>
   public void Initialize(IncrementalGeneratorInitializationContext context)
   {
      var bucketCatalogs = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            StorageBucketAttributeMetadataName,
            static (node, _) => node is ClassDeclarationSyntax or RecordDeclarationSyntax,
            TransformCatalogFromBucketAttribute)
         .Where(static x => x.HasValue || x.Diagnostics.Length > 0)
         .WithTrackingName("StorageBucketCatalogs");

      var presetOnlyCatalogs = context.SyntaxProvider
         .ForAttributeWithMetadataName(
            MediaPresetAttributeMetadataName,
            static (node, _) => node is ClassDeclarationSyntax or RecordDeclarationSyntax,
            TransformCatalogFromPresetOnlyAttribute)
         .Where(static x => x.HasValue || x.Diagnostics.Length > 0)
         .WithTrackingName("MediaPresetOnlyCatalogs");

      context.RegisterSourceOutput(bucketCatalogs, RenderCatalog);
      context.RegisterSourceOutput(presetOnlyCatalogs, RenderCatalog);
   }
}
