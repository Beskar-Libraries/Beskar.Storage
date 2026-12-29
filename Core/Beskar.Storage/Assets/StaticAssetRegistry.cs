using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Beskar.Memory.Owners;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Mime;
using Beskar.Storage.Security;

namespace Beskar.Storage.Assets;

/// <summary>
/// Thread-safe static web asset registry producing SHA-256 content-hashed immutable URLs, strong ETags,
/// and pre-compressed Brotli, Zstandard, and Gzip payloads from physical disk, embedded resources, or blob stores.
/// </summary>
public sealed class StaticAssetRegistry : IStaticAssetRegistry, IDisposable
{
   private readonly StaticAssetOptions _options;
   private readonly TimeProvider _timeProvider;
   private readonly List<FileSystemWatcher> _watchers = [];
   private readonly SemaphoreSlim _refreshLock = new(1, 1);
   private readonly CancellationTokenSource _disposeCts = new();
   private int _watcherRefreshScheduled;
   private int _watcherRefreshDirty;
   private volatile Snapshot _snapshot = Snapshot.Empty;
   private int _disposed;

   /// <summary>Initializes a new <see cref="StaticAssetRegistry"/> and performs an initial synchronous index of local/embedded/memory sources.</summary>
   public StaticAssetRegistry(StaticAssetOptions options)
   {
      ArgumentNullException.ThrowIfNull(options);

      _options = options;
      _timeProvider = options.TimeProvider ?? TimeProvider.System;

      RefreshAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

      if (options.WatchPhysicalDirectories)
      {
         StartWatchers();
      }
   }

   /// <inheritdoc />
   public IReadOnlyCollection<StaticAssetDescriptor> GetAll() => _snapshot.Descriptors;

   /// <inheritdoc />
   public string? GetFingerprintedPath(string logicalPath)
   {
      var normalized = NormalizeUrlPath(logicalPath);
      return _snapshot.ByLogicalPath.TryGetValue(normalized, out var entry)
         ? entry.Descriptor.FingerprintedPath
         : null;
   }

   /// <inheritdoc />
   public bool TryGetDescriptor(
      string requestPath,
      [NotNullWhen(true)] out StaticAssetDescriptor? descriptor,
      out bool isImmutableRequest)
   {
      var normalized = NormalizeUrlPath(requestPath);
      var snap = _snapshot;

      if (snap.ByFingerprintedPath.TryGetValue(normalized, out var entry))
      {
         descriptor = entry.Descriptor;
         isImmutableRequest = true;
         return true;
      }

      if (snap.ByLogicalPath.TryGetValue(normalized, out entry))
      {
         descriptor = entry.Descriptor;
         isImmutableRequest = false;
         return true;
      }

      descriptor = null;
      isImmutableRequest = false;
      return false;
   }

   /// <inheritdoc />
   public bool TryResolve(
      string requestPath,
      ReadOnlySpan<char> acceptEncoding,
      [NotNullWhen(true)] out StaticAssetPayload? payload)
   {
      var normalized = NormalizeUrlPath(requestPath);
      var snap = _snapshot;
      AssetEntry? entry;
      var isImmutable = false;

      if (snap.ByFingerprintedPath.TryGetValue(normalized, out entry))
      {
         isImmutable = true;
      }
      else if (!snap.ByLogicalPath.TryGetValue(normalized, out entry))
      {
         payload = null;
         return false;
      }

      var selected = AcceptEncodingNegotiator.Negotiate(
         acceptEncoding,
         entry.Zstd is not null,
         entry.Brotli is not null,
         entry.Gzip is not null);

      var bytes = selected switch
      {
         ContentCompression.Zstd when entry.Zstd is not null => entry.Zstd,
         ContentCompression.Brotli when entry.Brotli is not null => entry.Brotli,
         ContentCompression.Gzip when entry.Gzip is not null => entry.Gzip,
         _ => entry.Raw
      };

      payload = new StaticAssetPayload(entry.Descriptor, selected, bytes, isImmutable);
      return true;
   }

   /// <inheritdoc />
   public async ValueTask RefreshAsync(CancellationToken ct = default)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      await _refreshLock.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

         var byLogical = new Dictionary<string, AssetEntry>(StringComparer.OrdinalIgnoreCase);
         var byFingerprinted = new Dictionary<string, AssetEntry>(StringComparer.OrdinalIgnoreCase);

         for (var i = 0; i < _options.Sources.Count; i++)
         {
            var source = _options.Sources[i];
            var urlPrefix = NormalizeUrlPrefix(source.UrlPrefix);

            switch (source.Kind)
            {
               case AssetSourceKind.PhysicalDisk:
                  await IndexPhysicalDirectoryAsync(source, urlPrefix, byLogical, byFingerprinted, ct).ConfigureAwait(false);
                  break;

               case AssetSourceKind.EmbeddedResource:
                  IndexEmbeddedResources(source, urlPrefix, byLogical, byFingerprinted);
                  break;

               case AssetSourceKind.BlobStore:
                  await IndexBlobStoreAsync(source, urlPrefix, byLogical, byFingerprinted, ct).ConfigureAwait(false);
                  break;

               case AssetSourceKind.InMemory:
                  IndexInMemory(source, urlPrefix, byLogical, byFingerprinted);
                  break;
            }
         }

         var descriptors = new List<StaticAssetDescriptor>(byLogical.Count);

         foreach (var entry in byLogical.Values)
         {
            descriptors.Add(entry.Descriptor);
         }

         descriptors.Sort(static (a, b) => string.CompareOrdinal(a.LogicalPath, b.LogicalPath));
         _snapshot = new Snapshot(byLogical, byFingerprinted, descriptors);
      }
      finally
      {
         _refreshLock.Release();
      }
   }

   /// <summary>Builds a fingerprinted URL path by inserting the short content hash before the file extension.</summary>
   public static string BuildFingerprintedPath(string logicalPath, string sha256Hex, int hashLength = 12)
   {
      var clamped = Math.Clamp(hashLength, 6, 64);
      var shortHash = sha256Hex[..clamped];
      var lastSlash = logicalPath.LastIndexOf('/');
      var fileName = lastSlash >= 0 ? logicalPath[(lastSlash + 1)..] : logicalPath;
      var dot = fileName.LastIndexOf('.');

      if (dot <= 0)
      {
         return $"{logicalPath}.{shortHash}";
      }

      var dirPart = lastSlash >= 0 ? logicalPath[..(lastSlash + 1)] : "/";
      var stem = fileName[..dot];
      var ext = fileName[dot..];
      return $"{dirPart}{stem}.{shortHash}{ext}";
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      try
      {
         _disposeCts.Cancel();
      }
      catch
      {
         // ignored
      }

      for (var i = 0; i < _watchers.Count; i++)
      {
         _watchers[i].Dispose();
      }

      _watchers.Clear();

      try
      {
         _refreshLock.Wait();
         _refreshLock.Release();
      }
      catch (ObjectDisposedException)
      {
         // ignored
      }

      _refreshLock.Dispose();
      _disposeCts.Dispose();
   }

   private async ValueTask IndexPhysicalDirectoryAsync(
      StaticAssetSource source,
      string urlPrefix,
      Dictionary<string, AssetEntry> byLogical,
      Dictionary<string, AssetEntry> byFingerprinted,
      CancellationToken ct)
   {
      if (string.IsNullOrWhiteSpace(source.PhysicalDirectory) || !Directory.Exists(source.PhysicalDirectory))
      {
         return;
      }

      var rawRoot = Path.GetFullPath(source.PhysicalDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
      var realRoot = ResolveRealDirectoryPath(rawRoot);
      var realRootWithSep = realRoot + Path.DirectorySeparatorChar;
      var pathCompare = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
      var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
      var visitedDirs = new HashSet<string>(comparer) { realRoot };
      var pendingDirs = new Queue<string>();
      pendingDirs.Enqueue(realRoot);

      while (pendingDirs.Count > 0)
      {
         ct.ThrowIfCancellationRequested();
         var currentDir = pendingDirs.Dequeue();

         foreach (var subDir in Directory.EnumerateDirectories(currentDir))
         {
            var dirName = Path.GetFileName(subDir);

            if (!_options.IncludeDotFiles && !string.IsNullOrEmpty(dirName) && dirName[0] == '.')
            {
               continue;
            }

            if (!TryValidateDirectoryTarget(subDir, realRoot, realRootWithSep, pathCompare, _options.FollowExternalSymlinks, _options.IncludeDotFiles, out var realTarget))
            {
               continue;
            }

            if (!visitedDirs.Add(realTarget))
            {
               continue;
            }

            pendingDirs.Enqueue(subDir);
         }

         foreach (var filePath in Directory.EnumerateFiles(currentDir))
         {
            ct.ThrowIfCancellationRequested();
            var relative = Path.GetRelativePath(realRoot, filePath).Replace('\\', '/');

            if (!_options.IncludeDotFiles && HasDotSegment(relative))
            {
               continue;
            }

            if (!TryValidateFileTarget(filePath, realRoot, realRootWithSep, pathCompare, _options.FollowExternalSymlinks, _options.IncludeDotFiles, out var realFilePath))
            {
               continue;
            }

            byte[]? bytes;

            try
            {
               bytes = await TryReadBoundedFileAsync(realFilePath, _options.MaxCachedAssetBytes, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
               continue;
            }

            if (bytes is null)
            {
               continue;
            }

            var lastWrite = File.GetLastWriteTimeUtc(realFilePath);
            var logicalPath = CombineUrlPath(urlPrefix, relative);
            var entry = BuildAssetEntry(logicalPath, bytes, lastWrite, AssetSourceKind.PhysicalDisk);
            RegisterEntry(entry, byLogical, byFingerprinted);
         }
      }
   }

   private static string ResolveRealDirectoryPath(string fullPath)
   {
      try
      {
         var resolved = Directory.ResolveLinkTarget(fullPath, returnFinalTarget: true);
         var path = resolved is not null ? Path.GetFullPath(resolved.FullName) : fullPath;
         return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
      }
      catch
      {
         // ignored
         return fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
      }
   }

   private static bool TryValidateDirectoryTarget(
      string dirPath,
      string realRoot,
      string realRootWithSep,
      StringComparison comparison,
      bool followExternalSymlinks,
      bool includeDotFiles,
      out string realTarget)
   {
      realTarget = string.Empty;

      try
      {
         var resolved = Directory.ResolveLinkTarget(dirPath, returnFinalTarget: true);
         var targetFull = Path.GetFullPath(resolved is not null ? resolved.FullName : dirPath)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

         var insideRoot = string.Equals(targetFull, realRoot, comparison) || targetFull.StartsWith(realRootWithSep, comparison);

         if (!followExternalSymlinks && !insideRoot)
         {
            return false;
         }

         if (!includeDotFiles)
         {
            var targetName = Path.GetFileName(targetFull);

            if (!string.IsNullOrEmpty(targetName) && targetName[0] == '.')
            {
               return false;
            }

            if (insideRoot && !string.Equals(targetFull, realRoot, comparison))
            {
               var relTarget = Path.GetRelativePath(realRoot, targetFull).Replace('\\', '/');

               if (HasDotSegment(relTarget))
               {
                  return false;
               }
            }
         }

         realTarget = targetFull;
         return true;
      }
      catch
      {
         // ignored
         return false;
      }
   }

   private static bool TryValidateFileTarget(
      string filePath,
      string realRoot,
      string realRootWithSep,
      StringComparison comparison,
      bool followExternalSymlinks,
      bool includeDotFiles,
      out string realFilePath)
   {
      realFilePath = string.Empty;

      try
      {
         var resolved = File.ResolveLinkTarget(filePath, returnFinalTarget: true);
         var targetFull = Path.GetFullPath(resolved is not null ? resolved.FullName : filePath);
         var insideRoot = targetFull.StartsWith(realRootWithSep, comparison);

         if (!followExternalSymlinks && !insideRoot)
         {
            return false;
         }

         if (!includeDotFiles)
         {
            var targetName = Path.GetFileName(targetFull);

            if (!string.IsNullOrEmpty(targetName) && targetName[0] == '.')
            {
               return false;
            }

            if (insideRoot)
            {
               var relTarget = Path.GetRelativePath(realRoot, targetFull).Replace('\\', '/');

               if (HasDotSegment(relTarget))
               {
                  return false;
               }
            }
         }

         realFilePath = targetFull;
         return true;
      }
      catch
      {
         // ignored
         return false;
      }
   }

   private static async ValueTask<byte[]?> TryReadBoundedFileAsync(string path, long maxBytes, CancellationToken ct)
   {
      if (maxBytes < 0)
      {
         return null;
      }

      var effectiveMax = (int)Math.Min(maxBytes, int.MaxValue);
      await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);

      if (fs.Length > effectiveMax)
      {
         return null;
      }

      return await TryReadBoundedStreamAsync(fs, effectiveMax, (int)Math.Min(fs.Length, 65536), ct).ConfigureAwait(false);
   }

   private static async ValueTask<byte[]?> TryReadBoundedStreamAsync(Stream stream, int maxBytes, int initialCapacity, CancellationToken ct)
   {
      using var ms = new MemoryStream(Math.Clamp(initialCapacity, 0, Math.Min(maxBytes, 65536)));
      var bufferLen = maxBytes >= 65535 ? 65536 : Math.Max(4096, maxBytes + 1);
      using var buffer = new MemoryOwner<byte>(bufferLen, clearArray: false);
      long total = 0;

      while (true)
      {
         var read = await stream.ReadAsync(buffer.Memory, ct).ConfigureAwait(false);

         if (read == 0)
         {
            break;
         }

         total += read;

         if (total > maxBytes)
         {
            return null;
         }

         ms.Write(buffer.Span[..read]);
      }

      return ms.ToArray();
   }

   private static bool HasDotSegment(string relativeUnixPath)
   {
      var span = relativeUnixPath.AsSpan();

      while (!span.IsEmpty)
      {
         var slash = span.IndexOf('/');
         var seg = slash >= 0 ? span[..slash] : span;
         span = slash >= 0 ? span[(slash + 1)..] : [];

         if (!seg.IsEmpty && seg[0] == '.')
         {
            return true;
         }
      }

      return false;
   }

   private void IndexEmbeddedResources(
      StaticAssetSource source,
      string urlPrefix,
      Dictionary<string, AssetEntry> byLogical,
      Dictionary<string, AssetEntry> byFingerprinted)
   {
      if (source.EmbeddedAssembly is null)
      {
         return;
      }

      var prefix = source.EmbeddedResourcePrefix ?? string.Empty;
      var names = source.EmbeddedAssembly.GetManifestResourceNames();
      var timestamp = _timeProvider.GetUtcNow();

      for (var i = 0; i < names.Length; i++)
      {
         var resourceName = names[i];

         if (!string.IsNullOrEmpty(prefix) && !resourceName.StartsWith(prefix, StringComparison.Ordinal))
         {
            continue;
         }

         var relative = resourceName[prefix.Length..].TrimStart('.', '/', '\\').Replace('\\', '/');

         if (string.IsNullOrEmpty(relative))
         {
            continue;
         }

         using var stream = source.EmbeddedAssembly.GetManifestResourceStream(resourceName);

         if (stream is null || stream.Length > _options.MaxCachedAssetBytes)
         {
            continue;
         }

         using var ms = new MemoryStream((int)stream.Length);
         stream.CopyTo(ms);
         var logicalPath = CombineUrlPath(urlPrefix, relative);
         var entry = BuildAssetEntry(logicalPath, ms.ToArray(), timestamp, AssetSourceKind.EmbeddedResource);
         RegisterEntry(entry, byLogical, byFingerprinted);
      }
   }

   private async ValueTask IndexBlobStoreAsync(
      StaticAssetSource source,
      string urlPrefix,
      Dictionary<string, AssetEntry> byLogical,
      Dictionary<string, AssetEntry> byFingerprinted,
      CancellationToken ct)
   {
      if (source.BlobStore is null)
      {
         return;
      }

      var prefix = source.BlobPrefix ?? string.Empty;
      string? token = null;

      while (true)
      {
         var pageResult = await source.BlobStore.ListAsync(new BlobListOptions
         {
            Prefix = prefix,
            MaxResults = 250,
            ContinuationToken = token
         }, ct).ConfigureAwait(false);

         if (pageResult.Failed)
         {
            return;
         }

         var page = pageResult.Success;

         for (var i = 0; i < page.Items.Count; i++)
         {
            var meta = page.Items[i];

            if (meta.ContentLength > _options.MaxCachedAssetBytes)
            {
               continue;
            }

            var read = await source.BlobStore.OpenReadAsync(meta.Key, ct: ct).ConfigureAwait(false);

            if (read.Failed)
            {
               continue;
            }

            await using var handle = read.Success;
            var maxBytes = (int)Math.Min(_options.MaxCachedAssetBytes, int.MaxValue);
            var initialCap = meta.ContentLength > 0 ? (int)Math.Min(meta.ContentLength, 65536) : 0;
            var bytes = await TryReadBoundedStreamAsync(handle.Content, maxBytes, initialCap, ct).ConfigureAwait(false);

            if (bytes is null)
            {
               continue;
            }

            var relative = !string.IsNullOrEmpty(prefix) && meta.Key.Value.StartsWith(prefix, StringComparison.Ordinal)
               ? meta.Key.Value[prefix.Length..].TrimStart('/')
               : meta.Key.Value;

            var logicalPath = CombineUrlPath(urlPrefix, relative);
            var entry = BuildAssetEntry(logicalPath, bytes, meta.LastModifiedUtc, AssetSourceKind.BlobStore, meta.ContentType);
            RegisterEntry(entry, byLogical, byFingerprinted);
         }

         if (!page.HasMore || string.IsNullOrEmpty(page.ContinuationToken))
         {
            break;
         }

         token = page.ContinuationToken;
      }
   }

   private void IndexInMemory(
      StaticAssetSource source,
      string urlPrefix,
      Dictionary<string, AssetEntry> byLogical,
      Dictionary<string, AssetEntry> byFingerprinted)
   {
      if (source.InMemoryFiles is null)
      {
         return;
      }

      var now = _timeProvider.GetUtcNow();

      foreach (var pair in source.InMemoryFiles)
      {
         if (pair.Value.Length > _options.MaxCachedAssetBytes)
         {
            continue;
         }

         var logicalPath = CombineUrlPath(urlPrefix, pair.Key);
         var entry = BuildAssetEntry(logicalPath, pair.Value.ToArray(), now, AssetSourceKind.InMemory);
         RegisterEntry(entry, byLogical, byFingerprinted);
      }
   }

   private AssetEntry BuildAssetEntry(
      string logicalPath,
      byte[] rawBytes,
      DateTimeOffset lastModified,
      AssetSourceKind kind,
      string? explicitContentType = null)
   {
      Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
      SHA256.HashData(rawBytes, digest);
      var shaHex = Convert.ToHexStringLower(digest);
      var fingerprinted = BuildFingerprintedPath(logicalPath, shaHex, _options.FingerprintHexLength);
      var contentType = explicitContentType ?? MagicMimeInspector.GetMimeTypeForExtension(logicalPath.AsSpan());
      var etag = StorageHeaderSanitizer.FormatStrongETag(shaHex);

      byte[]? brotli = null;
      byte[]? zstd = null;
      byte[]? gzip = null;

      if (rawBytes.Length >= _options.MinimumCompressionBytes && StaticAssetCompressor.IsCompressibleMimeType(contentType))
      {
         if (_options.EnableBrotli)
         {
            brotli = StaticAssetCompressor.TryCompressBrotli(rawBytes, _options.BrotliQuality);
         }

         if (_options.EnableZstd)
         {
            zstd = StaticAssetCompressor.TryCompressZstd(rawBytes, _options.ZstdLevel);
         }

         if (_options.EnableGzip)
         {
            gzip = StaticAssetCompressor.TryCompressGzip(rawBytes);
         }
      }

      var descriptor = new StaticAssetDescriptor
      {
         LogicalPath = logicalPath,
         FingerprintedPath = fingerprinted,
         Sha256Hex = shaHex,
         ETag = etag,
         ContentType = contentType,
         RawLength = rawBytes.Length,
         LastModifiedUtc = lastModified,
         SourceKind = kind,
         HasGzip = gzip is not null,
         GzipLength = gzip?.Length ?? 0,
         HasBrotli = brotli is not null,
         BrotliLength = brotli?.Length ?? 0,
         HasZstd = zstd is not null,
         ZstdLength = zstd?.Length ?? 0
      };

      return new AssetEntry(descriptor, rawBytes, gzip, brotli, zstd);
   }

   private static void RegisterEntry(
      AssetEntry entry,
      Dictionary<string, AssetEntry> byLogical,
      Dictionary<string, AssetEntry> byFingerprinted)
   {
      if (byLogical.TryGetValue(entry.Descriptor.LogicalPath, out var existing)
         && !string.Equals(existing.Descriptor.FingerprintedPath, entry.Descriptor.FingerprintedPath, StringComparison.OrdinalIgnoreCase))
      {
         byFingerprinted.Remove(existing.Descriptor.FingerprintedPath);
      }

      byLogical[entry.Descriptor.LogicalPath] = entry;
      byFingerprinted[entry.Descriptor.FingerprintedPath] = entry;
   }

   private void StartWatchers()
   {
      for (var i = 0; i < _options.Sources.Count; i++)
      {
         var source = _options.Sources[i];

         if (source.Kind != AssetSourceKind.PhysicalDisk
            || string.IsNullOrWhiteSpace(source.PhysicalDirectory)
            || !Directory.Exists(source.PhysicalDirectory))
         {
            continue;
         }

         var watcher = new FileSystemWatcher(source.PhysicalDirectory)
         {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size
         };

         FileSystemEventHandler onChanged = (_, _) =>
         {
            if (Volatile.Read(ref _disposed) != 0)
            {
               return;
            }

            Volatile.Write(ref _watcherRefreshDirty, 1);

            if (Interlocked.Exchange(ref _watcherRefreshScheduled, 1) != 0)
            {
               return;
            }

            _ = Task.Run(RunWatcherRefreshLoopAsync);
         };

         watcher.Changed += onChanged;
         watcher.Created += onChanged;
         watcher.Deleted += onChanged;
         watcher.Renamed += (_, _) => onChanged(this, new FileSystemEventArgs(WatcherChangeTypes.Changed, source.PhysicalDirectory, string.Empty));
         watcher.EnableRaisingEvents = true;
         _watchers.Add(watcher);
      }
   }

   private async Task RunWatcherRefreshLoopAsync()
   {
      try
      {
         while (Volatile.Read(ref _disposed) == 0 && Interlocked.Exchange(ref _watcherRefreshDirty, 0) != 0)
         {
            await Task.Delay(TimeSpan.FromMilliseconds(75), _timeProvider, _disposeCts.Token).ConfigureAwait(false);

            if (Volatile.Read(ref _disposed) == 0)
            {
               await RefreshAsync(_disposeCts.Token).ConfigureAwait(false);
            }
         }
      }
      catch
      {
         // ignored
      }
      finally
      {
         Volatile.Write(ref _watcherRefreshScheduled, 0);

         if (Volatile.Read(ref _disposed) == 0
            && Volatile.Read(ref _watcherRefreshDirty) != 0
            && Interlocked.Exchange(ref _watcherRefreshScheduled, 1) == 0)
         {
            _ = Task.Run(RunWatcherRefreshLoopAsync);
         }
      }
   }

   private static string NormalizeUrlPrefix(string prefix)
   {
      if (string.IsNullOrWhiteSpace(prefix) || prefix == "/")
      {
         return string.Empty;
      }

      var trimmed = prefix.Trim().Trim('/');
      return trimmed.Length == 0 ? string.Empty : $"/{trimmed}";
   }

   private static string CombineUrlPath(string normalizedPrefix, string relativePath)
   {
      var cleanRel = relativePath.Replace('\\', '/').TrimStart('/');
      return string.IsNullOrEmpty(normalizedPrefix) ? $"/{cleanRel}" : $"{normalizedPrefix}/{cleanRel}";
   }

   private static string NormalizeUrlPath(string path)
   {
      if (string.IsNullOrEmpty(path))
      {
         return "/";
      }

      return path[0] == '/' ? path : $"/{path}";
   }

   private sealed record AssetEntry(
      StaticAssetDescriptor Descriptor,
      byte[] Raw,
      byte[]? Gzip,
      byte[]? Brotli,
      byte[]? Zstd);

   private sealed record Snapshot(
      Dictionary<string, AssetEntry> ByLogicalPath,
      Dictionary<string, AssetEntry> ByFingerprintedPath,
      List<StaticAssetDescriptor> Descriptors)
   {
      public static Snapshot Empty { get; } = new(
         new Dictionary<string, AssetEntry>(0, StringComparer.OrdinalIgnoreCase),
         new Dictionary<string, AssetEntry>(0, StringComparer.OrdinalIgnoreCase),
         []);
   }
}
