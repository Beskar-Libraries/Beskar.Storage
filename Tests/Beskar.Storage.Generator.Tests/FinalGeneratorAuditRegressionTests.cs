using System.Collections.Immutable;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Attributes;
using Beskar.Storage.Generator;
using Beskar.Storage.Stores;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Storage.Generator.Tests;

public sealed class FinalGeneratorAuditRegressionTests
{
   [Test]
   public async Task UnicodeHintNamesNestedNamespaceHintNamesRefStructContainerAndDigitBucketsCompileCleanly()
   {
      const string source = """
         #pragma warning disable CS1591
         using Beskar.Storage.Contracts.Attributes;

         namespace Demo.Foo.Bar
         {
            [StorageBucket("avatars")]
            public static partial class Baz;
         }

         namespace Demo.Foo_Bar
         {
            [StorageBucket("docs")]
            public static partial class Baz;
         }

         namespace Demo.Unicode
         {
            [StorageBucket("a")]
            public static partial class Café;

            [StorageBucket("b")]
            public static partial class Cafè;

            [StorageBucket("2x")]
            [StorageBucket("3d")]
            [StorageBucket("finalize")]
            [StorageBucket("memberwise-clone")]
            [MediaPreset("memberwise-clone", Width = 100)]
            public static partial class MediaCatalog;

            public readonly ref partial struct RefContainer
            {
               [StorageBucket("items")]
               public static partial class NestedCatalog;
            }
         }
         """;

      var (driver, outputCompilation, diagnostics) = RunGenerator(source);

      await Assert.That(diagnostics.Any(static d => d.Severity == DiagnosticSeverity.Error)).IsFalse();
      var compileErrors = outputCompilation.GetDiagnostics().Where(static d => d.Severity == DiagnosticSeverity.Error).ToList();
      await Assert.That(compileErrors).IsEmpty();
      await Assert.That(driver.GetRunResult().GeneratedTrees.Length).IsEqualTo(6);
   }

   [Test]
   public async Task PositionalPartialRecordReportsBsst012OnDeconstructBucketCollision()
   {
      const string source = """
         using Beskar.Storage.Contracts.Attributes;

         namespace Demo;

         [StorageBucket("deconstruct")]
         public partial record TenantStorage(string TenantId);
         """;

      var (_, _, diagnostics) = RunGenerator(source);

      await Assert.That(diagnostics.Any(static d => d.Id == "BSST012")).IsTrue();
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
         "FinalGeneratorAuditTestAssembly",
         trees,
         refs.DistinctBy(static r => r.Display),
         new CSharpCompilationOptions(
            OutputKind.DynamicallyLinkedLibrary,
            nullableContextOptions: NullableContextOptions.Enable,
            generalDiagnosticOption: ReportDiagnostic.Error));
   }
}
