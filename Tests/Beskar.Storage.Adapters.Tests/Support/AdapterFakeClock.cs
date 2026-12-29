namespace Beskar.Storage.Adapters.Tests.Support;

internal sealed class AdapterFakeClock : TimeProvider
{
   private DateTimeOffset _utcNow;

   public AdapterFakeClock(DateTimeOffset startUtc)
   {
      _utcNow = startUtc.ToUniversalTime();
   }

   public override DateTimeOffset GetUtcNow() => _utcNow;

   public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
}
