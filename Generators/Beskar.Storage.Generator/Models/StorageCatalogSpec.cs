using Beskar.Storage.Generator.Helpers.Memory;

namespace Beskar.Storage.Generator.Models;

internal readonly record struct StorageCatalogSpec(
   string? Namespace,
   string Accessibility,
   string Modifiers,
   string TypeKeyword,
   string TypeName,
   string HintName,
   SequenceArray<ContainingTypeSpec> ContainingTypes,
   SequenceArray<StorageBucketSpec> Buckets,
   SequenceArray<MediaPresetSpec> Presets);
