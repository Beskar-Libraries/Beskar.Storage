using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class CaptureAuditSink(List<AuditRecord> target) : IAuditSink
{
   public ValueTask WriteAsync(AuditRecord record, CancellationToken ct = default)
   {
      target.Add(record);
      return ValueTask.CompletedTask;
   }
}
