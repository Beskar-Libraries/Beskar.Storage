using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// Storage temperature tier hint for lifecycle and backend routing policies.
/// </summary>
[FastEnum]
public enum StorageTier : byte
{
   /// <summary>Frequently accessed hot storage.</summary>
   Hot = 0,

   /// <summary>Moderately accessed warm storage.</summary>
   Warm = 1,

   /// <summary>Infrequently accessed cool storage.</summary>
   Cool = 2,

   /// <summary>Long-term archival storage.</summary>
   Archive = 3
}
