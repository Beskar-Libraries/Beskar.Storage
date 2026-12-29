using System.Collections.Immutable;
using System.Reflection;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Generator;
using Beskar.Storage.Stores;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Storage.Generator.Tests;

public sealed class StorageGeneratorTests
{
   [Test]
   public async Task GeneratesCompilableTypedBucketsAndMediaPresetsDeterministically()
   {
      const string source = """
         using Beskar.Storage.Contracts.Attributes;
         using Beskar.Storage.Contracts.Enums;

         namespace Demo.App;

         [StorageBucket("avatars", StoreName = "local", KeyPrefix = "avatars", MaxBytes = 5_242_880, AllowedMimeTypes = ["image/png", "image/webp"], DefaultCacheControl = "public, max-age=86400")]
         [StorageBucket("tax-docs", StoreName = "archive", KeyPrefix = "tax")]
         [MediaPreset("blog-hero", Width = 1600, Height = 900, Mode = ImageResizeMode.Cover, Quality = 84, Format = ImageOutputFormat.Avif, ResponsiveWidths = [640, 1280, 1600], DefaultSizes = "100vw", Sharpen = true, BlurSigma = 1.5)]
         [MediaPreset("lqip", Width = 32, Mode = ImageResizeMode.ScaleDown, Quality = 60, BlurSigma = 2.5)]
         public static partial class AppStorage;
         """;

      var (driver, outputCompilation, diagnostics) = RunGenerator(source);

      await Assert.That(diagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      await Assert.That(outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList()).IsEmpty();

      var runResult = driver.GetRunResult();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);

      var generatedText = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(generatedText).Contains("#nullable enable");
      await Assert.That(generatedText).Contains("#pragma warning disable CS1591, CS0618, CS0612");
      await Assert.That(generatedText).Contains("public static class Avatars");
      await Assert.That(generatedText).Contains("public static class TaxDocs");
      await Assert.That(generatedText).Contains("GetMetadataAsync(");
      await Assert.That(generatedText).Contains("public static class Presets");
      await Assert.That(generatedText).Contains("BlogHero");
      await Assert.That(generatedText).Contains("Sharpen = true");
      await Assert.That(generatedText).Contains("BlurSigma = 1.5d");
      await Assert.That(generatedText).Contains("BlurSigma = 2.5d");

      var (_, secondCompilation, _) = RunGenerator(source);
      var secondText = secondCompilation.SyntaxTrees.Last().GetText().ToString();
      await Assert.That(secondText).IsEqualTo(generatedText);
   }

   [Test]
   public async Task ReportsAllCompileTimeDiagnosticsForInvalidCatalogDeclarations()
   {
      const string nonPartial = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars")]
         public static class NotPartial;
         """;

      var (_, _, d1) = RunGenerator(nonPartial);
      await Assert.That(d1.Any(static d => d.Id == "BSST001")).IsTrue();

      const string invalidBucketName = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("---")]
         public static partial class BadBucketName;
         """;

      var (_, _, d2) = RunGenerator(invalidBucketName);
      await Assert.That(d2.Any(static d => d.Id == "BSST002")).IsTrue();

      const string duplicateBucket = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars")]
         [StorageBucket("Avatars")]
         public static partial class DupBuckets;
         """;

      var (_, _, d3) = RunGenerator(duplicateBucket);
      await Assert.That(d3.Any(static d => d.Id == "BSST003")).IsTrue();

      const string negativeMaxBytes = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", MaxBytes = -1)]
         public static partial class NegMaxBytes;
         """;

      var (_, _, d4) = RunGenerator(negativeMaxBytes);
      await Assert.That(d4.Any(static d => d.Id == "BSST004")).IsTrue();

      const string duplicatePreset = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("hero", Width = 800)]
         [MediaPreset("Hero", Width = 600)]
         public static partial class DupPresets;
         """;

      var (_, _, d5) = RunGenerator(duplicatePreset);
      await Assert.That(d5.Any(static d => d.Id == "BSST005")).IsTrue();

      const string badPreset = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("broken", Width = 0, Height = 0, Quality = 150)]
         public static partial class BadPreset;
         """;

      var (_, _, d6) = RunGenerator(badPreset);
      await Assert.That(d6.Any(static d => d.Id == "BSST006")).IsTrue();

      const string badBlurPreset = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("bad-blur", Width = 200, BlurSigma = 75.0)]
         public static partial class BadBlurPreset;
         """;

      var (_, _, d6Blur) = RunGenerator(badBlurPreset);
      await Assert.That(d6Blur.Any(static d => d.Id == "BSST006")).IsTrue();

      const string badResponsiveWidthPreset = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [MediaPreset("bad-rw", Width = 200, ResponsiveWidths = [320, -100])]
         public static partial class BadRwPreset;
         """;

      var (_, _, d6Rw) = RunGenerator(badResponsiveWidthPreset);
      await Assert.That(d6Rw.Any(static d => d.Id == "BSST006")).IsTrue();

      const string genericCatalog = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars")]
         public partial class GenericCatalog<T>;
         """;

      var (_, _, d7) = RunGenerator(genericCatalog);
      await Assert.That(d7.Any(static d => d.Id == "BSST007")).IsTrue();

      const string fileLocalCatalog = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars")]
         file partial class FileLocalCatalog;
         """;

      var (_, _, d8) = RunGenerator(fileLocalCatalog);
      await Assert.That(d8.Any(static d => d.Id == "BSST008")).IsTrue();

      const string badPrefixCatalog = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", KeyPrefix = "../escape")]
         public static partial class BadPrefixCatalog;
         """;

      var (_, _, d9) = RunGenerator(badPrefixCatalog);
      await Assert.That(d9.Any(static d => d.Id == "BSST009")).IsTrue();

      const string reservedPrefixCatalog = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", KeyPrefix = "uploads/CON/files")]
         public static partial class ReservedPrefixCatalog;
         """;

      var (_, _, d9Reserved) = RunGenerator(reservedPrefixCatalog);
      await Assert.That(d9Reserved.Any(static d => d.Id == "BSST009")).IsTrue();

      const string badStoreNameCatalog = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("avatars", StoreName = "Invalid Store!")]
         public static partial class BadStoreCatalog;
         """;

      var (_, _, d10) = RunGenerator(badStoreNameCatalog);
      await Assert.That(d10.Any(static d => d.Id == "BSST010")).IsTrue();
   }

   [Test]
   public async Task SplitPartialCatalogAcrossTwoFilesEmitsOnceWithoutCollision()
   {
      const string part1 = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;

         [StorageBucket("avatars", StoreName = "local", KeyPrefix = "avatars")]
         public static partial class SplitCatalog;
         """;

      const string part2 = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;

         [StorageBucket("invoices", StoreName = "archive", KeyPrefix = "invoices")]
         [MediaPreset("thumb", Width = 200)]
         public static partial class SplitCatalog;
         """;

      var tree1 = CSharpSyntaxTree.ParseText(part1, path: "SplitCatalog.Avatars.cs");
      var tree2 = CSharpSyntaxTree.ParseText(part2, path: "SplitCatalog.Invoices.cs");
      var compilation = CreateCompilation([tree1, tree2]);
      var generator = new StorageGenerator().AsSourceGenerator();
      GeneratorDriver driver = CSharpGeneratorDriver.Create(generator);
      driver = driver.RunGeneratorsAndUpdateCompilation(compilation, out var outputCompilation, out var diagnostics);

      await Assert.That(diagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      await Assert.That(outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList()).IsEmpty();

      var runResult = driver.GetRunResult();
      await Assert.That(runResult.GeneratedTrees.Length).IsEqualTo(1);

      var text = runResult.GeneratedTrees[0].GetText().ToString();
      await Assert.That(text).Contains("public static class Avatars");
      await Assert.That(text).Contains("public static class Invoices");
      await Assert.That(text).Contains("public static class Presets");
   }

   [Test]
   public async Task IncrementalPipelineCachesUnaffectedOutputsAndContainsNoForbiddenTypes()
   {
      const string catalogSource = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("media", StoreName = "local", KeyPrefix = "media")]
         public static partial class MediaCatalog;
         """;

      const string unrelatedV1 = """
         namespace Demo;
         public sealed class Helper { public int Value => 1; }
         """;

      const string unrelatedV2 = """
         namespace Demo;
         public sealed class Helper { public int Value => 2; }
         public struct NonMatchingStruct { public int X; }
         public sealed class PlainClass { public string Name => "plain"; }
         """;

      var tree1 = CSharpSyntaxTree.ParseText(catalogSource, path: "Catalog.cs");
      var tree2V1 = CSharpSyntaxTree.ParseText(unrelatedV1, path: "Helper.cs");
      var comp1 = CreateCompilation([tree1, tree2V1]);

      var generator = new StorageGenerator().AsSourceGenerator();
      GeneratorDriver driver = CSharpGeneratorDriver.Create(
         generators: [generator],
         driverOptions: new GeneratorDriverOptions(IncrementalGeneratorOutputKind.None, trackIncrementalGeneratorSteps: true));

      driver = driver.RunGenerators(comp1);
      var firstRun = driver.GetRunResult().Results[0];

      foreach (var stepName in new[] { "StorageBucketCatalogs", "MediaPresetOnlyCatalogs" })
      {
         if (!firstRun.TrackedSteps.TryGetValue(stepName, out var stepEntries))
         {
            continue;
         }

         foreach (var entry in stepEntries)
         {
            foreach (var output in entry.Outputs)
            {
               AssertNoForbiddenPipelineTypes(output.Value);
            }
         }
      }

      var tree2V2 = CSharpSyntaxTree.ParseText(unrelatedV2, path: "Helper.cs");
      var comp2 = comp1.ReplaceSyntaxTree(tree2V1, tree2V2);
      driver = driver.RunGenerators(comp2);
      var secondRun = driver.GetRunResult().Results[0];

      var bucketSteps = secondRun.TrackedSteps["StorageBucketCatalogs"];
      var reasons = bucketSteps.SelectMany(static s => s.Outputs).Select(static o => o.Reason).ToList();

      await Assert.That(reasons.Count).IsGreaterThan(0);
      await Assert.That(reasons.All(static r => r is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged)).IsTrue();
   }

   [Test]
   public async Task CompilesUnderStrictConsumerModesAndDiagnosesPresetCollisions()
   {
      const string strictSource = """
         namespace StrictDemo;

         public readonly partial struct OuterContainer
         {
            [global::System.Obsolete("Legacy catalog")]
            [global::Beskar.Storage.Contracts.Attributes.StorageBucket("default", KeyPrefix = "def")]
            [global::Beskar.Storage.Contracts.Attributes.StorageBucket("2026-invoices", MaxBytes = 1024)]
            [global::Beskar.Storage.Contracts.Attributes.MediaPreset("card-sm", Width = 320, Mode = global::Beskar.Storage.Contracts.Enums.ImageResizeMode.Cover, Sharpen = true)]
            public abstract partial class NestedCatalog
            {
            }
         }
         """;

      var tree = CSharpSyntaxTree.ParseText(strictSource);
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

      var strictCompilation = CSharpCompilation.Create(
         "StrictConsumerAssembly",
         [tree],
         refs.DistinctBy(static r => r.Display),
         new CSharpCompilationOptions(
            OutputKind.DynamicallyLinkedLibrary,
            nullableContextOptions: NullableContextOptions.Disable,
            generalDiagnosticOption: ReportDiagnostic.Error));

      var generator = new StorageGenerator().AsSourceGenerator();
      GeneratorDriver driver = CSharpGeneratorDriver.Create(generator);
      driver = driver.RunGeneratorsAndUpdateCompilation(strictCompilation, out var outputCompilation, out var genDiagnostics);

      await Assert.That(genDiagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      await Assert.That(outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList()).IsEmpty();

      var generatedCode = driver.GetRunResult().GeneratedTrees[0].GetText().ToString();
      await Assert.That(generatedCode).Contains("public readonly partial struct OuterContainer");
      await Assert.That(generatedCode).Contains("public abstract partial class NestedCatalog");
      await Assert.That(generatedCode).Contains("public static class _2026Invoices");
      await Assert.That(generatedCode).Contains("global::System.IO.Stream content");

      const string presetsCollision = """
         using Beskar.Storage.Contracts.Attributes;
         namespace Demo;
         [StorageBucket("presets")]
         [MediaPreset("hero", Width = 800)]
         public static partial class CollidingCatalog;
         """;

      var (_, _, dCollision) = RunGenerator(presetsCollision);
      await Assert.That(dCollision.Any(static d => d.Id == "BSST003")).IsTrue();

      const string invalidMode = """
         using Beskar.Storage.Contracts.Attributes;
         using Beskar.Storage.Contracts.Enums;
         namespace Demo;
         [MediaPreset("bad", Width = 200, Mode = (ImageResizeMode)99)]
         public static partial class BadModeCatalog;
         """;

      var (_, _, dMode) = RunGenerator(invalidMode);
      await Assert.That(dMode.Any(static d => d.Id == "BSST006")).IsTrue();
   }

   private static (GeneratorDriver Driver, Compilation OutputCompilation, ImmutableArray<Diagnostic> Diagnostics) RunGenerator(string source)
   {
      var tree = CSharpSyntaxTree.ParseText(source);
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
         "GeneratorTestAssembly",
         trees,
         refs.DistinctBy(static r => r.Display),
         new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable));
   }

   private static void AssertNoForbiddenPipelineTypes(object? value, int depth = 0)
   {
      if (value is null || depth > 8)
      {
         return;
      }

      var type = value.GetType();

      if (typeof(ISymbol).IsAssignableFrom(type)
         || typeof(SyntaxNode).IsAssignableFrom(type)
         || typeof(SemanticModel).IsAssignableFrom(type)
         || typeof(Location).IsAssignableFrom(type)
         || typeof(Compilation).IsAssignableFrom(type))
      {
         throw new InvalidOperationException($"Forbidden Roslyn type '{type.FullName}' found in incremental generator pipeline model.");
      }

      if (type.IsPrimitive || type == typeof(string) || type.IsEnum)
      {
         return;
      }

      foreach (var field in type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
      {
         var fieldVal = field.GetValue(value);

         if (fieldVal is null)
         {
            continue;
         }

         var fType = fieldVal.GetType();

         if (!string.Equals(type.Name, "SequenceArray`1", StringComparison.Ordinal)
            && (fType.IsArray
               || (fType.IsGenericType
                  && (fType.GetGenericTypeDefinition() == typeof(List<>)
                     || fType.GetGenericTypeDefinition() == typeof(Dictionary<,>)
                     || fType.GetGenericTypeDefinition() == typeof(HashSet<>)))))
         {
            throw new InvalidOperationException($"Reference-compared collection '{fType.FullName}' found on '{type.FullName}.{field.Name}'.");
         }

         if (fType.IsGenericType && fType.GetGenericTypeDefinition() == typeof(ImmutableArray<>))
         {
            var isDefaultProp = fType.GetProperty("IsDefault");

            if (isDefaultProp?.GetValue(fieldVal) is true)
            {
               continue;
            }
         }

         if (fieldVal is System.Collections.IEnumerable enumerable and not string)
         {
            foreach (var item in enumerable)
            {
               AssertNoForbiddenPipelineTypes(item, depth + 1);
            }
         }
         else
         {
            AssertNoForbiddenPipelineTypes(fieldVal, depth + 1);
         }
      }
   }
}
