using System.Diagnostics;
using System.Diagnostics.Metrics;
using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Diagnostics;

/// <summary>
/// OpenTelemetry-compatible <see cref="Meter"/> and <see cref="ActivitySource"/> instrumentation for Beskar.Storage.
/// </summary>
public static class StorageMetrics
{
   /// <summary>The OpenTelemetry <see cref="ActivitySource"/> and <see cref="Meter"/> instrumentation name.</summary>
   public const string ActivitySourceName = "Beskar.Storage";

   /// <summary>The OpenTelemetry <see cref="Meter"/> name.</summary>
   public const string MeterName = "Beskar.Storage";

   /// <summary>Gets the shared activity source for distributed tracing.</summary>
   public static ActivitySource ActivitySource { get; } = new(ActivitySourceName, "11.0.0");

   private static readonly Meter StorageMeter = new(MeterName, "11.0.0");

   private static readonly Counter<long> OperationsCounter = StorageMeter.CreateCounter<long>(
      "beskar.storage.operations",
      unit: "{operation}",
      description: "Total storage operations executed.");

   private static readonly Counter<long> BytesTransferredCounter = StorageMeter.CreateCounter<long>(
      "beskar.storage.bytes",
      unit: "By",
      description: "Total bytes read, written, or transformed.");

   private static readonly Histogram<double> OperationDurationMs = StorageMeter.CreateHistogram<double>(
      "beskar.storage.duration",
      unit: "ms",
      description: "Observed duration of storage operations in milliseconds.");

   private static readonly Counter<long> CacheCounter = StorageMeter.CreateCounter<long>(
      "beskar.storage.cache",
      unit: "{lookup}",
      description: "Cache hit and miss counts for media derivatives and caching stores.");

   /// <summary>Records a completed storage operation metric sample.</summary>
   public static void RecordOperation(
      StorageOperationKind operation,
      string storeName,
      bool succeeded,
      long bytes,
      TimeSpan duration,
      StorageErrorCode errorCode = StorageErrorCode.None)
   {
      var tags = new TagList
      {
         { "operation", operation.ToFastString() },
         { "store", storeName },
         { "succeeded", succeeded }
      };

      if (!succeeded && errorCode != StorageErrorCode.None)
      {
         tags.Add("error_code", errorCode.ToFastString());
      }

      OperationsCounter.Add(1, tags);
      OperationDurationMs.Record(duration.TotalMilliseconds, tags);

      if (bytes > 0)
      {
         BytesTransferredCounter.Add(bytes, tags);
      }
   }

   /// <summary>Records a cache lookup hit or miss.</summary>
   public static void RecordCacheLookup(string layer, bool hit)
   {
      var tags = new TagList
      {
         { "layer", layer },
         { "outcome", hit ? "hit" : "miss" }
      };

      CacheCounter.Add(1, tags);
   }
}
