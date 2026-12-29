namespace Beskar.Storage.Tests.Support;

internal sealed class FakeClock : TimeProvider
{
   private DateTimeOffset _utcNow;

   public FakeClock(DateTimeOffset? initial = null)
   {
      _utcNow = initial ?? new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
   }

   public override DateTimeOffset GetUtcNow() => _utcNow;

   public void Advance(TimeSpan delta) => _utcNow += delta;
}
