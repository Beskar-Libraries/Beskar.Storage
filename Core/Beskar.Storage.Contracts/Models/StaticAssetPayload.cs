using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Resolved static asset payload ready for zero-copy HTTP response streaming.
/// </summary>
public sealed record StaticAssetPayload(
   StaticAssetDescriptor Descriptor,
   ContentCompression Encoding,
   ReadOnlyMemory<byte> Content,
   bool IsImmutableRequest);
