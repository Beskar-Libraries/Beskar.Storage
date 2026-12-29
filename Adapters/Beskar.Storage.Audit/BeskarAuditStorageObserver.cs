using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;

namespace Beskar.Storage.Audit;

/// <summary>
/// Storage observer forwarding blob mutations, presign grants, cross-store moves, maintenance sweeps,
/// and security rejections into the tamper-evident <c>Beskar.Audit</c> SHA-256 hash-chained log.
/// </summary>
public sealed class BeskarAuditStorageObserver : IStorageObserver
{
   private readonly IAuditRecorder _recorder;
   private readonly bool _recordReads;

   /// <summary>Initializes a new <see cref="BeskarAuditStorageObserver"/>.</summary>
   public BeskarAuditStorageObserver(IAuditRecorder recorder, bool recordReads = false)
   {
      ArgumentNullException.ThrowIfNull(recorder);
      _recorder = recorder;
      _recordReads = recordReads;
   }

   /// <inheritdoc />
   public async ValueTask OnEventAsync(StorageEvent storageEvent, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(storageEvent);

      if (!_recordReads
         && storageEvent.Operation is StorageOperationKind.Get or StorageOperationKind.Head or StorageOperationKind.StaticAssetServed)
      {
         return;
      }

      var severity = ClassifySeverity(storageEvent);
      var eventCode = GetEventCode(storageEvent.Operation);

      await _recorder.RecordRawAsync(
         eventCode: eventCode,
         scopeType: "storage_store",
         scopeId: storageEvent.StoreName,
         actorId: storageEvent.ActorId,
         targetId: $"{storageEvent.StoreName}:{storageEvent.Key}",
         fields: (ref fields) =>
         {
            fields.Add("store", storageEvent.StoreName);
            fields.Add("key", storageEvent.Key);
            fields.Add("bytes", storageEvent.Bytes);
            fields.Add("duration_ms", (long)storageEvent.Duration.TotalMilliseconds);
            fields.Add("succeeded", storageEvent.Succeeded);

            if (!string.IsNullOrEmpty(storageEvent.ContentType))
            {
               fields.Add("content_type", storageEvent.ContentType);
            }

            if (!string.IsNullOrEmpty(storageEvent.DestinationStoreName))
            {
               fields.Add("destination_store", storageEvent.DestinationStoreName);
            }

            if (!string.IsNullOrEmpty(storageEvent.DestinationKey))
            {
               fields.Add("destination_key", storageEvent.DestinationKey);
            }

            if (!storageEvent.Succeeded)
            {
               fields.Add("error_code", storageEvent.ErrorCode.ToFastString());

               if (!string.IsNullOrEmpty(storageEvent.ErrorMessage))
               {
                  fields.Add("error_message", storageEvent.ErrorMessage);
               }
            }
         },
         message: storageEvent.Succeeded
            ? $"Storage {storageEvent.Operation.ToFastString()} succeeded for {storageEvent.StoreName}:{storageEvent.Key}."
            : $"Storage {storageEvent.Operation.ToFastString()} failed ({storageEvent.ErrorCode.ToFastString()}) for {storageEvent.StoreName}:{storageEvent.Key}.",
         severity: severity,
         category: "storage",
         ct: ct).ConfigureAwait(false);
   }

   private static AuditSeverity ClassifySeverity(StorageEvent storageEvent)
   {
      if (storageEvent.Operation == StorageOperationKind.MimeRejected
         || storageEvent.ErrorCode is StorageErrorCode.MimeMismatch
            or StorageErrorCode.DisallowedContentType
            or StorageErrorCode.Unauthorized
            or StorageErrorCode.SignatureInvalid
            or StorageErrorCode.SignatureExpired
            or StorageErrorCode.DecompressionBomb)
      {
         return AuditSeverity.Security;
      }

      return storageEvent.Succeeded ? AuditSeverity.Info : AuditSeverity.Warning;
   }

   private static string GetEventCode(StorageOperationKind operation)
      => operation switch
      {
         StorageOperationKind.Put => "storage.put",
         StorageOperationKind.Get => "storage.get",
         StorageOperationKind.Head => "storage.head",
         StorageOperationKind.Delete => "storage.delete",
         StorageOperationKind.Copy => "storage.copy",
         StorageOperationKind.Move => "storage.move",
         StorageOperationKind.Presign => "storage.presign",
         StorageOperationKind.MimeRejected => "storage.mime_rejected",
         StorageOperationKind.MediaTransform => "storage.media_transform",
         StorageOperationKind.StaticAssetServed => "storage.static_asset_served",
         StorageOperationKind.DeleteByPrefix => "storage.delete_by_prefix",
         StorageOperationKind.Sweep => "storage.sweep",
         _ => "storage.unknown"
      };
}
