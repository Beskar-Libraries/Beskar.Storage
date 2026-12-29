using Beskar.Storage.Generator.Helpers.Memory;

namespace Beskar.Storage.Generator.Models;

internal readonly record struct StorageBucketSpec(
   string Name,
   string PascalName,
   string? StoreName,
   string? KeyPrefix,
   long MaxBytes,
   SequenceArray<string> AllowedMimeTypes,
   string? DefaultCacheControl);
