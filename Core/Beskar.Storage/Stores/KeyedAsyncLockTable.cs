namespace Beskar.Storage.Stores;

/// <summary>
/// Fixed-stripe asynchronous lock table preventing per-key TOCTOU races without unbounded dictionary growth.
/// </summary>
internal sealed class KeyedAsyncLockTable : IDisposable
{
   private readonly SemaphoreSlim[] _stripes;
   private bool _disposed;

   public KeyedAsyncLockTable(int stripeCount = 128)
   {
      ArgumentOutOfRangeException.ThrowIfNegativeOrZero(stripeCount);

      _stripes = new SemaphoreSlim[stripeCount];

      for (var i = 0; i < stripeCount; i++)
      {
         _stripes[i] = new SemaphoreSlim(1, 1);
      }
   }

   public async ValueTask<Releaser> AcquireAsync(string key, CancellationToken ct)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var stripe = _stripes[GetStripeIndex(key)];
      await stripe.WaitAsync(ct).ConfigureAwait(false);
      return new Releaser(stripe);
   }

   public async ValueTask<DualReleaser> AcquireOrderedAsync(string firstKey, string secondKey, CancellationToken ct)
   {
      ObjectDisposedException.ThrowIf(_disposed, this);

      var idxA = GetStripeIndex(firstKey);
      var idxB = GetStripeIndex(secondKey);

      if (idxA == idxB)
      {
         var stripe = _stripes[idxA];
         await stripe.WaitAsync(ct).ConfigureAwait(false);
         return new DualReleaser(stripe, null);
      }

      var low = Math.Min(idxA, idxB);
      var high = Math.Max(idxA, idxB);
      var first = _stripes[low];
      var second = _stripes[high];

      await first.WaitAsync(ct).ConfigureAwait(false);

      try
      {
         await second.WaitAsync(ct).ConfigureAwait(false);
         return new DualReleaser(first, second);
      }
      catch
      {
         first.Release();
         throw;
      }
   }

   private int GetStripeIndex(string key)
   {
      var hash = StringComparer.Ordinal.GetHashCode(key);
      return (int)((uint)hash % (uint)_stripes.Length);
   }

   public void Dispose()
   {
      if (_disposed)
      {
         return;
      }

      _disposed = true;

      for (var i = 0; i < _stripes.Length; i++)
      {
         _stripes[i].Dispose();
      }
   }

   internal readonly struct Releaser : IDisposable
   {
      private readonly SemaphoreSlim _semaphore;

      public Releaser(SemaphoreSlim semaphore)
      {
         _semaphore = semaphore;
      }

      public void Dispose() => _semaphore.Release();
   }

   internal readonly struct DualReleaser : IDisposable
   {
      private readonly SemaphoreSlim _first;
      private readonly SemaphoreSlim? _second;

      public DualReleaser(SemaphoreSlim first, SemaphoreSlim? second)
      {
         _first = first;
         _second = second;
      }

      public void Dispose()
      {
         _second?.Release();
         _first.Release();
      }
   }
}
