using System.Globalization;

namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Internal exception raised by <see cref="UploadLimitStream"/> when an incoming chunked HTTP upload exceeds <see cref="StorageApiOptions.MaxUploadBytes"/>.
/// </summary>
internal sealed class UploadLimitExceededException(long limitBytes)
   : IOException($"Upload exceeded maximum permitted limit of {limitBytes.ToString(CultureInfo.InvariantCulture)} bytes.")
{
   public long LimitBytes { get; } = limitBytes;
}
