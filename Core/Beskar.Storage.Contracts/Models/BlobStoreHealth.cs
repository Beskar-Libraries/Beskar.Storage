using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Health and capability snapshot reported by a backing store.
/// </summary>
public sealed record BlobStoreHealth(
   string StoreName,
   string ProviderKind,
   bool IsHealthy,
   StorageCapability Capabilities,
   TimeSpan Latency,
   string? Message = null,
   long? BlobCountEstimate = null,
   long? UsedBytesEstimate = null);
