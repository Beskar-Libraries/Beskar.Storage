using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Interfaces;

/// <summary>
/// Zero-allocation magic-byte MIME detector and content-type verifier defending against spoofed uploads.
/// </summary>
public interface IMimeInspector
{
   /// <summary>Inspects the leading header bytes and optional file name to identify the true MIME type.</summary>
   public MimeDetectionResult Inspect(ReadOnlySpan<byte> headerBytes, ReadOnlySpan<char> fileNameOrKey = default);

   /// <summary>Verifies that <paramref name="headerBytes"/> matches the declared content type and file extension according to policy.</summary>
   public Result<MimeDetectionResult, StorageError> Verify(
      ReadOnlySpan<byte> headerBytes,
      BlobKey key,
      string? declaredContentType);
}
