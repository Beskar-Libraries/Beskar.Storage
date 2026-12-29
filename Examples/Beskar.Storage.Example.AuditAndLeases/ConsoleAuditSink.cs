using System.Globalization;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.Contracts.Models;

namespace Beskar.Storage.Example.AuditAndLeases;

/// <summary>
/// Minimal <see cref="IAuditSink"/> printing hash-chained storage audit events to the console.
/// </summary>
internal sealed class ConsoleAuditSink : IAuditSink
{
   public List<AuditRecord> Records { get; } = [];

   public string Name => "console";

   public ValueTask WriteAsync(AuditRecord record, CancellationToken cancellationToken = default)
   {
      Records.Add(record);
      Console.WriteLine($"   [AUDIT #{Records.Count.ToString(CultureInfo.InvariantCulture)}] code={record.EventCode} severity={record.Severity} actor={record.ActorId ?? "-"}");
      return ValueTask.CompletedTask;
   }
}
