using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Structured telemetry and audit event emitted after a storage operation completes.
/// </summary>
public sealed record StorageEvent
{
   /// <summary>Gets the UTC timestamp when the operation finished.</summary>
   public required DateTimeOffset TimestampUtc { get; init; }

   /// <summary>Gets the storage operation kind.</summary>
   public required StorageOperationKind Operation { get; init; }

   /// <summary>Gets the target backing store name.</summary>
   public required string StoreName { get; init; }

   /// <summary>Gets the target blob key or asset path.</summary>
   public required string Key { get; init; }

   /// <summary>Gets the optional secondary destination store for copy or move operations.</summary>
   public string? DestinationStoreName { get; init; }

   /// <summary>Gets the optional secondary destination key for copy or move operations.</summary>
   public string? DestinationKey { get; init; }

   /// <summary>Gets the payload byte count transferred or processed.</summary>
   public long Bytes { get; init; }

   /// <summary>Gets the optional MIME content type.</summary>
   public string? ContentType { get; init; }

   /// <summary>Gets the observed execution duration.</summary>
   public TimeSpan Duration { get; init; }

   /// <summary>Gets a value indicating whether the operation succeeded.</summary>
   public bool Succeeded { get; init; }

   /// <summary>Gets the structured error code when <see cref="Succeeded"/> is <see langword="false"/>.</summary>
   public StorageErrorCode ErrorCode { get; init; }

   /// <summary>Gets the optional diagnostic failure message.</summary>
   public string? ErrorMessage { get; init; }

   /// <summary>Gets the optional actor identifier.</summary>
   public string? ActorId { get; init; }
}
