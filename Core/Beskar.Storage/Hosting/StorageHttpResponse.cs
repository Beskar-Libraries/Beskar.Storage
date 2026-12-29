namespace Beskar.Storage.Hosting;

/// <summary>
/// Framework-agnostic HTTP response produced by <see cref="StorageHttpDispatcher"/> carrying status code,
/// response headers, and either an in-memory payload or a streaming body handle disposed via <see cref="IAsyncDisposable"/>.
/// </summary>
public sealed class StorageHttpResponse : IAsyncDisposable
{
   private readonly IAsyncDisposable? _ownedResource;

   /// <summary>Initializes a new <see cref="StorageHttpResponse"/>.</summary>
   public StorageHttpResponse(
      int statusCode,
      string? contentType = null,
      long? contentLength = null,
      ReadOnlyMemory<byte> bodyMemory = default,
      Stream? bodyStream = null,
      IAsyncDisposable? ownedResource = null,
      Dictionary<string, string>? headers = null)
   {
      StatusCode = statusCode;
      ContentType = contentType;
      ContentLength = contentLength;
      BodyMemory = bodyMemory;
      BodyStream = bodyStream;
      _ownedResource = ownedResource;
      Headers = headers ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
   }

   /// <summary>Gets the HTTP status code.</summary>
   public int StatusCode { get; }

   /// <summary>Gets the optional response <c>Content-Type</c> header value.</summary>
   public string? ContentType { get; }

   /// <summary>Gets the optional response <c>Content-Length</c> in bytes.</summary>
   public long? ContentLength { get; }

   /// <summary>Gets the mutable response header dictionary (case-insensitive keys).</summary>
   public IDictionary<string, string> Headers { get; }

   /// <summary>Gets the buffered response body memory when the response is buffered.</summary>
   public ReadOnlyMemory<byte> BodyMemory { get; }

   /// <summary>Gets the streaming response body when the response streams directly from a backing store.</summary>
   public Stream? BodyStream { get; }

   /// <summary>Writes the response payload (buffered or streaming) into <paramref name="destination"/>.</summary>
   public async ValueTask WriteBodyToAsync(Stream destination, CancellationToken ct = default)
   {
      ArgumentNullException.ThrowIfNull(destination);

      if (BodyStream is not null)
      {
         await BodyStream.CopyToAsync(destination, ct).ConfigureAwait(false);
         return;
      }

      if (!BodyMemory.IsEmpty)
      {
         await destination.WriteAsync(BodyMemory, ct).ConfigureAwait(false);
      }
   }

   /// <summary>Reads the full response body into a byte array (for tests or buffered adapters).</summary>
   public async ValueTask<byte[]> ReadBodyAsBytesAsync(CancellationToken ct = default)
   {
      if (BodyStream is null)
      {
         return BodyMemory.IsEmpty ? [] : BodyMemory.ToArray();
      }

      using var ms = new MemoryStream();
      await BodyStream.CopyToAsync(ms, ct).ConfigureAwait(false);
      return ms.ToArray();
   }

   /// <inheritdoc />
   public async ValueTask DisposeAsync()
   {
      if (_ownedResource is not null)
      {
         await _ownedResource.DisposeAsync().ConfigureAwait(false);
      }
      else if (BodyStream is not null)
      {
         await BodyStream.DisposeAsync().ConfigureAwait(false);
      }
   }
}
