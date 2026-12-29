using Beskar.Storage.Generator.Helpers.Memory;

namespace Beskar.Storage.Generator.Helpers.Diagnostics;

internal readonly record struct DiagnosticSpec(
   string DiagnosticId,
   SequenceArray<string> Arguments,
   LocationSpec? Location = null);
