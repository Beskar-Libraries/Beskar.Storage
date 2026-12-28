namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Disposable read handle containing blob metadata, optional byte-range bounds, and the content stream.
/// </summary>
public sealed class BlobReadResult : IAsyncDisposable, IDisposable
{
   /// <summary>Initializes a new <see cref="BlobReadResult"/>.</summary>
   public BlobReadResult(
      BlobMetadata metadata,
      Stream content,
      bool isPartialContent = false,
      long rangeStart = 0,
      long rangeEnd = -1,
      long totalLength = -1,
      bool notModified = false)
   {
      ArgumentNullException.ThrowIfNull(metadata);
      ArgumentNullException.ThrowIfNull(content);

      var resolvedTotal = totalLength >= 0 ? totalLength : metadata.ContentLength;
      var resolvedEnd = rangeEnd >= 0 ? rangeEnd : (resolvedTotal > 0 ? resolvedTotal - 1 : 0);

      if (isPartialContent && (rangeStart < 0 || resolvedEnd < rangeStart))
      {
         throw new ArgumentOutOfRangeException(nameof(rangeStart), "Partial byte range bounds must satisfy 0 <= rangeStart <= rangeEnd.");
      }

      Metadata = metadata;
      Content = content;
      IsPartialContent = isPartialContent;
      RangeStart = rangeStart;
      RangeEnd = resolvedEnd;
      TotalLength = resolvedTotal;
      NotModified = notModified;
   }

   /// <summary>Gets the metadata of the opened blob.</summary>
   public BlobMetadata Metadata { get; }

   /// <summary>Gets the readable content stream (empty when <see cref="NotModified"/> is <see langword="true"/>).</summary>
   public Stream Content { get; }

   /// <summary>Gets a value indicating whether the returned stream contains a partial byte range.</summary>
   public bool IsPartialContent { get; }

   /// <summary>Gets the zero-based inclusive start byte offset of the returned slice.</summary>
   public long RangeStart { get; }

   /// <summary>Gets the zero-based inclusive end byte offset of the returned slice.</summary>
   public long RangeEnd { get; }

   /// <summary>Gets the complete underlying blob byte length.</summary>
   public long TotalLength { get; }

   /// <summary>Gets the byte count delivered by <see cref="Content"/> (0 when <see cref="NotModified"/> is true).</summary>
   public long Length => NotModified ? 0 : IsPartialContent ? RangeEnd - RangeStart + 1 : TotalLength;

   /// <summary>Gets a value indicating whether an <c>If-None-Match</c> or <c>If-Modified-Since</c> check matched and content transfer was skipped.</summary>
   public bool NotModified { get; }

   /// <summary>Creates a <c>304 Not Modified</c> read result without opening a payload stream.</summary>
   public static BlobReadResult CreateNotModified(BlobMetadata metadata)
      => new(metadata, Stream.Null, isPartialContent: false, rangeStart: 0, rangeEnd: 0, totalLength: metadata.ContentLength, notModified: true);

   /// <inheritdoc />
   public void Dispose() => Content.Dispose();

   /// <inheritdoc />
   public ValueTask DisposeAsync() => Content.DisposeAsync();
}
