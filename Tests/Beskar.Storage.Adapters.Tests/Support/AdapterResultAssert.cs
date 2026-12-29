using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Adapters.Tests.Support;

internal static class AdapterResultAssert
{
   public static T RequireSuccess<T>(Result<T, StorageError> result)
   {
      if (result.HasValue)
      {
         return result.Success;
      }

      throw new InvalidOperationException($"Expected storage success, got {result.Error.Code}: {result.Error.Message}");
   }

   public static T RequireNotNull<T>(T? value, string name) where T : class
   {
      if (value is not null)
      {
         return value;
      }

      throw new InvalidOperationException($"Expected non-null value for {name}.");
   }
}
