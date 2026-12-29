using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class CountingImageProcessor(IImageProcessor inner) : IImageProcessor
{
   private int _calls;

   public int TransformCallCount => Volatile.Read(ref _calls);

   public IReadOnlySet<ImageOutputFormat> SupportedOutputFormats => inner.SupportedOutputFormats;

   public Result<ImageProbeResult, StorageError> Probe(ReadOnlySpan<byte> sourceBytes)
      => inner.Probe(sourceBytes);

   public ValueTask<Result<ImageTransformOutput, StorageError>> TransformAsync(
      ReadOnlyMemory<byte> sourceBytes,
      ImageTransformSpec spec,
      CancellationToken ct = default)
   {
      Interlocked.Increment(ref _calls);
      return inner.TransformAsync(sourceBytes, spec, ct);
   }
}
