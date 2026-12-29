using System.Globalization;
using System.Text;
using Beskar.Audit.Contracts.Interfaces;
using Beskar.Audit.DependencyInjection;
using Beskar.Leases.Execution;
using Beskar.Leases.Storage;
using Beskar.Memory.Results;
using Beskar.Storage.Audit;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Example.AuditAndLeases;
using Beskar.Storage.Leases;
using Beskar.Storage.Routing;
using Beskar.Storage.Sqlite;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;

Console.WriteLine("=== Beskar.Storage SQLite, Tamper-Evident Audit & Leases Example ===");
Console.WriteLine();

var tempDir = Path.Combine(Path.GetTempPath(), $"beskar-storage-ex-audit-{Guid.NewGuid():N}");
Directory.CreateDirectory(tempDir);

try
{
   var auditSink = new ConsoleAuditSink();
   var services = new ServiceCollection();
   services.AddBeskarAudit().AddSink(auditSink);
   using var sp = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
   var auditRecorder = sp.GetRequiredService<IAuditRecorder>();

   using var sqliteStore = new SqliteBlobStore(new SqliteBlobStoreOptions
   {
      Name = "sqlite",
      ConnectionString = $"Data Source={Path.Combine(tempDir, "storage.db")}",
      ChunkSizeBytes = 16 * 1024
   });

   var router = new BlobStoreRouter(
      [sqliteStore],
      new BlobStoreRouterOptions
      {
         DefaultStoreName = "sqlite",
         Observers = [new BeskarAuditStorageObserver(auditRecorder)]
      });

   Console.WriteLine("1) Chunked SQLite Upload + Tamper-Evident Audit Trail");
   var docKey = BlobKey.Parse("finance/2026/ledger.txt", CultureInfo.InvariantCulture);
   var docMeta = RequireSuccess(await router.PutAsync(
      docKey,
      Encoding.UTF8.GetBytes("Audited quarterly financial ledger stored in chunked SQLite."),
      new BlobPutOptions
      {
         ContentType = "text/plain",
         ActorId = "cfo-user",
         CustomMetadata = new Dictionary<string, string>(StringComparer.Ordinal) { ["department"] = "finance" }
      },
      "sqlite"));

   Console.WriteLine($"   Stored blob: {docMeta.StoreName}:{docMeta.Key} ({docMeta.ContentLength.ToString(CultureInfo.InvariantCulture)} B, ETag={docMeta.ETag})");

   Console.WriteLine();
   Console.WriteLine("2) Security Audit Event on Spoofed MIME Rejection");
   var spoofKey = BlobKey.Parse("uploads/malicious.png", CultureInfo.InvariantCulture);
   var rejected = await router.PutAsync(
      spoofKey,
      Encoding.UTF8.GetBytes("<html><body>not a png</body></html>"),
      new BlobPutOptions { ContentType = "image/png", ActorId = "untrusted-client" },
      "sqlite");

   Console.WriteLine($"   Spoofed upload blocked: Failed={rejected.Failed}, Code={rejected.Error.Code}");

   Console.WriteLine();
   Console.WriteLine("3) SQLite Multipart Upload Under Beskar.Leases Exclusive Coordination");
   await using var leaseManager = new LeaseManager(new InMemoryLeaseStore());
   var coordinator = new BeskarLeasesStorageCoordinator(leaseManager);

   var completedMeta = await coordinator.ExecuteExclusiveAsync(
      "upload:archives/split-upload.txt",
      TimeSpan.FromSeconds(10),
      async ct =>
      {
         var mpKey = BlobKey.Parse("archives/split-upload.txt", CultureInfo.InvariantCulture);
         var session = RequireSuccess(await sqliteStore.InitiateMultipartUploadAsync(mpKey, new BlobPutOptions { ContentType = "text/plain" }, ct));
         var p1 = RequireSuccess(await sqliteStore.UploadPartAsync(session.UploadId, mpKey, 1, new MemoryStream(Encoding.UTF8.GetBytes("Part-One-")), ct));
         var p2 = RequireSuccess(await sqliteStore.UploadPartAsync(session.UploadId, mpKey, 2, new MemoryStream(Encoding.UTF8.GetBytes("Part-Two")), ct));
         return RequireSuccess(await sqliteStore.CompleteMultipartUploadAsync(session.UploadId, mpKey, [p1, p2], ct));
      });

   await using (var readHandle = RequireSuccess(await sqliteStore.OpenReadAsync(completedMeta.Key)))
   {
      using var sr = new StreamReader(readHandle.Content, Encoding.UTF8);
      Console.WriteLine($"   Multipart assembled under lease: '{await sr.ReadToEndAsync()}' ({completedMeta.ContentLength.ToString(CultureInfo.InvariantCulture)} B)");
   }

   Console.WriteLine($"   Total hash-chained audit records emitted: {auditSink.Records.Count.ToString(CultureInfo.InvariantCulture)}");
}
finally
{
   SqliteConnection.ClearAllPools();

   if (Directory.Exists(tempDir))
   {
      Directory.Delete(tempDir, recursive: true);
   }
}

static T RequireSuccess<T>(Result<T, StorageError> result)
{
   if (result.Failed)
   {
      throw new InvalidOperationException($"Storage operation failed ({result.Error.Code}): {result.Error.Message}");
   }

   return result.Success;
}
