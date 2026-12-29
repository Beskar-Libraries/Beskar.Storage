using System.Collections.Immutable;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Generator;
using Beskar.Storage.Stores;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Storage.Generator.Tests;

public sealed class GeneratorAuditRegressionTests
{
   [Test]
   public async Task KeywordNamespaceCaseInsensitiveCollisionPartialRecordAndConflictingVarCompileCleanly()
   {
      const string source = """
         using Beskar.Storage.Contracts.Attributes;

         namespace MyApp.@internal.Storage
         {
            internal sealed class var;

            [StorageBucket("avatars", StoreName = "local", KeyPrefix = "avatars", AllowedMimeTypes = ["image/png"])]
            [StorageBucket("file", KeyPrefix = "files")]
            [StorageBucket("record", KeyPrefix = "records")]
            internal partial record AppStorage;

            [StorageBucket("docs", KeyPrefix = "docs")]
            [StorageBucket("equals", KeyPrefix = "eq")]
            internal static partial class appstorage;
         }
         """;

      var (driver, outputCompilation, diagnostics) = RunGenerator(source);

      await Assert.That(diagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      var compileErrors = outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList();
      await Assert.That(compileErrors).IsEmpty();

      var runResult = driver.GetRunResult();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(2);

      var recordGenerated = runResult.GeneratedTrees
         .Select(static t => t.GetText().ToString())
         .First(static s => s.Contains("partial record AppStorage", StringComparison.Ordinal));
      var classGenerated = runResult.GeneratedTrees
         .Select(static t => t.GetText().ToString())
         .First(static s => s.Contains("partial class appstorage", StringComparison.Ordinal));

      await Assert.That(recordGenerated).Contains("AllowedMimeTypes");
      await Assert.That(classGenerated).Contains("new public static class Equals");
   }

   [Test]
   public async Task ReportsDiagnosticsForSelfAndMemberCollisionsWhitespaceNamesOversizedPrefixAndUnsafeCacheControl()
   {
      const string selfCollision = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars")]
         public static partial class Avatars;
         """;

      var (_, _, dSelf) = RunGenerator(selfCollision);
      await Assert.That(dSelf.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsTrue();

      const string presetsNameCollision = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("hero", Width = 800)]
         public static partial class Presets;
         """;

      var (_, _, dPresetsName) = RunGenerator(presetsNameCollision);
      await Assert.That(dPresetsName.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsTrue();

      const string presetAllCollision = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("all", Width = 800)]
         public static partial class CatalogWithAllPreset;
         """;

      var (_, _, dAll) = RunGenerator(presetAllCollision);
      await Assert.That(dAll.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsTrue();

      const string whitespacePrefix = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", KeyPrefix = "   ")]
         public static partial class WsPrefixCatalog;
         """;

      var (_, _, dWsPrefix) = RunGenerator(whitespacePrefix);
      await Assert.That(dWsPrefix.Any(static d => d.Id == "BSST009")).IsTrue();

      const string whitespaceStore = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", StoreName = "   ")]
         public static partial class WsStoreCatalog;
         """;

      var (_, _, dWsStore) = RunGenerator(whitespaceStore);
      await Assert.That(dWsStore.Any(static d => d.Id == "BSST010")).IsTrue();

      const string spacedReservedPrefix = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", KeyPrefix = "uploads/CON .txt")]
         public static partial class SpacedReservedCatalog;
         """;

      var (_, _, dSpaced) = RunGenerator(spacedReservedPrefix);
      await Assert.That(dSpaced.Any(static d => d.Id == "BSST009")).IsTrue();

      var sixtyFourSegments = string.Join('/', Enumerable.Repeat("a", 64));
      var maxDepthPrefix = $$"""
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", KeyPrefix = "{{sixtyFourSegments}}")]
         public static partial class MaxDepthCatalog;
         """;

      var (_, _, dDepth) = RunGenerator(maxDepthPrefix);
      await Assert.That(dDepth.Any(static d => d.Id == "BSST009")).IsTrue();

      const string crlfCacheControl = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", DefaultCacheControl = "public\r\nX-Injected: 1")]
         public static partial class UnsafeHeaderCatalog;
         """;

      var (_, _, dHeader) = RunGenerator(crlfCacheControl);
      await Assert.That(dHeader.Any(static d => d.Id == "BSST011")).IsTrue();

      const string recordEqualsCollision = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("equals")]
         public partial record RecordEqualsCatalog;
         """;

      var (_, _, dRecordEquals) = RunGenerator(recordEqualsCollision);
      await Assert.That(dRecordEquals.Any(static d => d.Id == "BSST012")).IsTrue();
   }

   [Test]
   public async Task GeneratedPutAsyncHonorsStoreOverrideAndAllowedMimeTypes()
   {
      const string source = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;

         [StorageBucket("avatars", StoreName = "primary", KeyPrefix = "avatars", AllowedMimeTypes = ["image/png"])]
         internal static partial class OverrideCatalog;
         """;

      var (driver, outputCompilation, diagnostics) = RunGenerator(source);

      await Assert.That(diagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      await Assert.That(outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList()).IsEmpty();

      var generated = driver.GetRunResult().GeneratedTrees[0].GetText().ToString();
      await Assert.That(generated).Contains("putOptions.StoreName");
      await Assert.That(generated).Contains("AllowedMimeTypes =");
   }

   [Test]
   public async Task IncrementalPipelineCachesSourceOutputsForPresetOnlyAndUnrelatedEdits()
   {
      const string catalogSource = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;

         [MediaPreset("hero", Width = 1200)]
         public static partial class PresetOnlyCatalog;
         """;

      const string helperV1 = "namespace Demo; public sealed class Helper { public int V => 1; }";
      const string helperV2 = "namespace Demo; public sealed class Helper { public int V => 2; }";

      var tree1 = CSharpSyntaxTree.ParseText(catalogSource, path: "PresetOnlyCatalog.cs");
      var tree2V1 = CSharpSyntaxTree.ParseText(helperV1, path: "Helper.cs");
      var comp1 = CreateCompilation([tree1, tree2V1]);

      var generator = new StorageGenerator().AsSourceGenerator();
      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         driverOptions: new GeneratorDriverOptions(IncrementalGeneratorOutputKind.None, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGenerators(comp1);

      var tree2V2 = CSharpSyntaxTree.ParseText(helperV2, path: "Helper.cs");
      var comp2 = comp1.ReplaceSyntaxTree(tree2V1, tree2V2);
      driver = driver.RunGenerators(comp2);

      var secondRun = driver.GetRunResult().Results[0];
      var presetSteps = secondRun.TrackedSteps["MediaPresetOnlyCatalogs"];
      var stepReasons = presetSteps.SelectMany(static s => s.Outputs).Select(static o => o.Reason).ToList();
      await Assert.That(stepReasons.Count).IsGreaterThan(0);
      await Assert.That(stepReasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();

      var sourceOutputReasons = secondRun.TrackedOutputSteps
         .SelectMany(static kv => kv.Value)
         .SelectMany(static s => s.Outputs)
         .Select(static o => o.Reason)
         .ToList();

      await Assert.That(sourceOutputReasons.Count).IsGreaterThan(0);
      await Assert.That(sourceOutputReasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   private static (GeneratorDriver Driver, Compilation OutputCompilation, ImmutableArray<Diagnostic> Diagnostics) RunGenerator(string source)
   {
      var tree = CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(documentationMode: DocumentationMode.Diagnose));
      var compilation = CreateCompilation([tree]);
      var generator = new StorageGenerator().AsSourceGenerator();
      GeneratorDriver driver = CSharpGeneratorDriver.Create(generator);
      driver = driver.RunGeneratorsAndUpdateCompilation(compilation, out var outputCompilation, out var diagnostics);
      return (driver, outputCompilation, diagnostics);
   }

   private static CSharpCompilation CreateCompilation(SyntaxTree[] trees)
   {
      var refs = new List<MetadataReference>();

      foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())
      {
         if (!asm.IsDynamic && !string.IsNullOrEmpty(asm.Location))
         {
            refs.Add(MetadataReference.CreateFromFile(asm.Location));
         }
      }

      refs.Add(MetadataReference.CreateFromFile(typeof(StorageBucketAttribute).Assembly.Location));
      refs.Add(MetadataReference.CreateFromFile(typeof(Result<,>).Assembly.Location));
      refs.Add(MetadataReference.CreateFromFile(typeof(InMemoryBlobStore).Assembly.Location));

      return CSharpCompilation.Create(
         "GeneratorAuditTestAssembly",
         trees,
         refs.DistinctBy(static r => r.Display),
         new CSharpCompilationOptions(
            OutputKind.DynamicallyLinkedLibrary,
            nullableContextOptions: NullableContextOptions.Enable,
            generalDiagnosticOption: ReportDiagnostic.Error));
   }
}
