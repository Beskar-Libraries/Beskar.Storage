using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Mime;

namespace Beskar.Storage.Routing;

/// <summary>
/// Declarative routing rule mapping matching keys, MIME types, or payload sizes to a specific backing store.
/// </summary>
public sealed record StorageRoutingRule
{
   /// <summary>Gets the target backing store name when this rule matches.</summary>
   public required string TargetStoreName { get; init; }

   /// <summary>Gets the evaluation priority (lower values are evaluated first).</summary>
   public int Priority { get; init; } = 100;

   /// <summary>Gets an optional key prefix filter (for example <c>"avatars/"</c> or <c>"videos/"</c>).</summary>
   public string? KeyPrefix { get; init; }

   /// <summary>Gets an optional MIME type or wildcard pattern (for example <c>"image/*"</c> or <c>"video/*"</c>).</summary>
   public string? MimePattern { get; init; }

   /// <summary>Gets an optional minimum payload size in bytes (inclusive).</summary>
   public long? MinBytes { get; init; }

   /// <summary>Gets an optional maximum payload size in bytes (inclusive).</summary>
   public long? MaxBytes { get; init; }

   /// <summary>Evaluates whether this rule matches the provided routing inputs.</summary>
   public bool Matches(BlobKey key, string? contentType, long? contentLength)
   {
      if (!string.IsNullOrEmpty(KeyPrefix) && !key.Value.StartsWith(KeyPrefix, StringComparison.Ordinal))
      {
         return false;
      }

      if (!string.IsNullOrEmpty(MimePattern))
      {
         var normalized = MagicMimeInspector.NormalizeMimeType(contentType);

         if (normalized is null || !MimePolicy.MatchesPattern(normalized, MimePattern))
         {
            return false;
         }
      }

      if (MinBytes is not null && (contentLength is null || contentLength.Value < MinBytes.Value))
      {
         return false;
      }

      if (MaxBytes is not null && (contentLength is null || contentLength.Value > MaxBytes.Value))
      {
         return false;
      }

      return true;
   }
}
