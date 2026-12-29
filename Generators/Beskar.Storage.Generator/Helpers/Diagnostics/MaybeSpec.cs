using Beskar.Storage.Generator.Helpers.Memory;

namespace Beskar.Storage.Generator.Helpers.Diagnostics;

internal readonly record struct MaybeSpec<T>(
   bool HasValue,
   T Value,
   SequenceArray<DiagnosticSpec> Diagnostics);
