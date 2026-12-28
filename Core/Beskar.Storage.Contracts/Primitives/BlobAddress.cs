using Beskar.Memory.Results;

namespace Beskar.Storage.Contracts.Primitives;

/// <summary>
/// Fully qualified blob location pairing a target backing store with a validated <see cref="BlobKey"/>.
/// </summary>
/// <param name="Store">Target backing store name.</param>
/// <param name="Key">Canonical blob key within the store.</param>
public readonly record struct BlobAddress(StoreName Store, BlobKey Key) : ISpanFormattable, ISpanParsable<BlobAddress>
{
   /// <summary>Parses a <c>store:key</c> address string, throwing an <see cref="ArgumentException"/> on failure.</summary>
   public static BlobAddress Parse(string address)
   {
      var result = TryParse(address);

      if (result.Failed)
      {
         throw new ArgumentException(result.Error.Message, nameof(address));
      }

      return result.Success;
   }

   /// <summary>Parses a <c>store:key</c> address string, throwing a <see cref="FormatException"/> on failure.</summary>
   public static BlobAddress Parse(string address, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(address);
      return Parse(address.AsSpan(), provider);
   }

   /// <summary>Parses a <c>store:key</c> address span, throwing a <see cref="FormatException"/> on failure.</summary>
   public static BlobAddress Parse(ReadOnlySpan<char> address, IFormatProvider? provider)
   {
      var result = TryParse(address);

      if (result.Failed)
      {
         throw new FormatException(result.Error.Message);
      }

      return result.Success;
   }

   /// <summary>Parses a <c>store:key</c> address span into a structured result.</summary>
   public static Result<BlobAddress, StorageError> TryParse(ReadOnlySpan<char> address)
   {
      var separator = address.IndexOf(':');

      if (separator <= 0 || separator == address.Length - 1)
      {
         return new(StorageError.InvalidArgument("Blob address must use the format 'store:key'."));
      }

      var storeResult = StoreName.TryCreate(address[..separator]);

      if (storeResult.Failed)
      {
         return new(storeResult.Error);
      }

      var keyResult = BlobKey.TryCreate(address[(separator + 1)..]);

      if (keyResult.Failed)
      {
         return new(keyResult.Error);
      }

      return new(new BlobAddress(storeResult.Success, keyResult.Success));
   }

   /// <summary>Attempts to parse a <c>store:key</c> address span into a <see cref="BlobAddress"/>.</summary>
   public static bool TryParse(ReadOnlySpan<char> address, out BlobAddress result)
   {
      var parsed = TryParse(address);

      if (parsed.HasValue)
      {
         result = parsed.Success;
         return true;
      }

      result = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out BlobAddress result)
   {
      if (s is not null)
      {
         return TryParse(s.AsSpan(), out result);
      }

      result = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out BlobAddress result)
      => TryParse(s, out result);

   /// <inheritdoc />
   public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = null)
   {
      var storeSpan = Store.Value.AsSpan();
      var keySpan = Key.AsSpan();
      var required = storeSpan.Length + 1 + keySpan.Length;

      if (destination.Length < required)
      {
         charsWritten = 0;
         return false;
      }

      storeSpan.CopyTo(destination);
      destination[storeSpan.Length] = ':';
      keySpan.CopyTo(destination[(storeSpan.Length + 1)..]);
      charsWritten = required;
      return true;
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider) => $"{Store.Value}:{Key.Value}";

   /// <inheritdoc />
   public override string ToString() => $"{Store.Value}:{Key.Value}";
}
