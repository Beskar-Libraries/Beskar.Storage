using System.Globalization;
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
   private const int MaxSanitizedFieldLength = 512;
   private static readonly TimeSpan AuditGraceTimeout = TimeSpan.FromSeconds(5);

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

      var severity = ClassifySeverity(storageEvent);

      if (!_recordReads
         && severity != AuditSeverity.Security
         && storageEvent.Operation is StorageOperationKind.Get or StorageOperationKind.Head or StorageOperationKind.StaticAssetServed)
      {
         return;
      }

      var eventCode = GetEventCode(storageEvent.Operation);
      var storeName = SanitizeField(storageEvent.StoreName, 128);
      var key = SanitizeField(storageEvent.Key, MaxSanitizedFieldLength);
      var actorId = string.IsNullOrEmpty(storageEvent.ActorId) ? null : SanitizeField(storageEvent.ActorId, 256);

      try
      {
         using var auditCts = new CancellationTokenSource(AuditGraceTimeout);

         await _recorder.RecordRawAsync(
            eventCode: eventCode,
            scopeType: "storage_store",
            scopeId: storeName,
            actorId: actorId,
            targetId: $"{storeName}:{key}",
            fields: (ref fields) =>
            {
               fields.Add("store", storeName);
               fields.Add("key", key);
               fields.Add("bytes", storageEvent.Bytes);
               fields.Add("duration_ms", (long)storageEvent.Duration.TotalMilliseconds);
               fields.Add("succeeded", storageEvent.Succeeded);
               fields.Add("event_timestamp_utc", storageEvent.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));

               if (!string.IsNullOrEmpty(storageEvent.ContentType))
               {
                  fields.Add("content_type", SanitizeField(storageEvent.ContentType, 256));
               }

               if (!string.IsNullOrEmpty(storageEvent.DestinationStoreName))
               {
                  fields.Add("destination_store", SanitizeField(storageEvent.DestinationStoreName, 128));
               }

               if (!string.IsNullOrEmpty(storageEvent.DestinationKey))
               {
                  fields.Add("destination_key", SanitizeField(storageEvent.DestinationKey, MaxSanitizedFieldLength));
               }

               if (!storageEvent.Succeeded)
               {
                  fields.Add("error_code", storageEvent.ErrorCode.ToFastString());

                  if (!string.IsNullOrEmpty(storageEvent.ErrorMessage))
                  {
                     fields.Add("error_message", SanitizeField(storageEvent.ErrorMessage, MaxSanitizedFieldLength));
                  }
               }
            },
            message: storageEvent.Succeeded
               ? $"Storage {storageEvent.Operation.ToFastString()} succeeded for {storeName}:{key}."
               : $"Storage {storageEvent.Operation.ToFastString()} failed ({storageEvent.ErrorCode.ToFastString()}) for {storeName}:{key}.",
            severity: severity,
            category: "storage",
            ct: auditCts.Token).ConfigureAwait(false);
      }
      catch
      {
         // ignored
      }
   }

   private static string SanitizeField(string? value, int maxLength)
   {
      if (string.IsNullOrEmpty(value))
      {
         return string.Empty;
      }

      var len = Math.Min(value.Length, maxLength);

      if (len < value.Length && len > 0 && char.IsHighSurrogate(value[len - 1]))
      {
         len--;
      }

      if (len == 0)
      {
         return string.Empty;
      }

      var needsClean = len < value.Length;

      if (!needsClean)
      {
         for (var i = 0; i < len; i++)
         {
            var ch = value[i];

            if (IsUnsafeAuditChar(ch) || IsUnpairedSurrogate(value, i, len))
            {
               needsClean = true;
               break;
            }
         }
      }

      if (!needsClean)
      {
         return value;
      }

      return string.Create(len, value, static (span, src) =>
      {
         for (var i = 0; i < span.Length; i++)
         {
            var ch = src[i];
            span[i] = IsUnsafeAuditChar(ch) || IsUnpairedSurrogate(src, i, span.Length) ? ' ' : ch;
         }
      });
   }

   private static bool IsUnsafeAuditChar(char ch)
      => ch < 0x20
         || (ch >= 0x7F && ch <= 0x9F)
         || ch is '\u2028' or '\u2029' or '\u200E' or '\u200F' or '\u061C'
         || (ch >= '\u202A' && ch <= '\u202E')
         || (ch >= '\u2066' && ch <= '\u2069');

   private static bool IsUnpairedSurrogate(string source, int index, int length)
   {
      var ch = source[index];

      if (char.IsHighSurrogate(ch))
      {
         return index + 1 >= length || !char.IsLowSurrogate(source[index + 1]);
      }

      if (char.IsLowSurrogate(ch))
      {
         return index == 0 || !char.IsHighSurrogate(source[index - 1]);
      }

      return false;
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
