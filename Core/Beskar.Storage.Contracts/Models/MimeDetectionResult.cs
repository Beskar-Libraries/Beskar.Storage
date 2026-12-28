using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Result of zero-allocation magic-byte MIME signature inspection.
/// </summary>
public sealed record MimeDetectionResult(
   string MimeType,
   string PrimaryExtension,
   MimeCategory Category,
   bool IsVerifiedByMagicBytes,
   bool IsPotentiallyDangerousWebContent = false);
