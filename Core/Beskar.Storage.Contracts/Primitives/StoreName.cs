using System.Globalization;
using Beskar.Memory.Results;

namespace Beskar.Storage.Contracts.Primitives;

/// <summary>
/// Validated identifier for a named backing store (lowercase ASCII letters, digits, hyphens, and underscores).
/// </summary>
public readonly record struct StoreName : IComparable<StoreName>, ISpanFormattable, ISpanParsable<StoreName>
{
   /// <summary>Maximum character length permitted for a store identifier.</summary>
   public const int MaxLength = 63;

   private readonly string? _value;

   private StoreName(string value)
   {
      _value = value;
   }

   /// <summary>Gets the canonical store name value.</summary>
   public string Value => _value ?? string.Empty;

   /// <summary>Gets a value indicating whether this store name is empty.</summary>
   public bool IsEmpty => string.IsNullOrEmpty(_value);

   /// <summary>Parses and validates a backing store identifier, throwing an <see cref="ArgumentException"/> on failure.</summary>
   public static StoreName Parse(string name)
   {
      var result = TryCreate(name);

      if (result.Failed)
      {
         throw new ArgumentException(result.Error.Message, nameof(name));
      }

      return result.Success;
   }

   /// <summary>Parses and validates a backing store identifier, throwing a <see cref="FormatException"/> on failure.</summary>
   public static StoreName Parse(string name, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(name);
      return Parse(name.AsSpan(), provider);
   }

   /// <summary>Parses and validates a backing store identifier, throwing a <see cref="FormatException"/> on failure.</summary>
   public static StoreName Parse(ReadOnlySpan<char> name, IFormatProvider? provider)
   {
      var result = TryCreate(name);

      if (result.Failed)
      {
         throw new FormatException(result.Error.Message);
      }

      return result.Success;
   }

   /// <summary>Attempts to validate a backing store identifier.</summary>
   public static Result<StoreName, StorageError> TryCreate(ReadOnlySpan<char> rawName)
   {
      if (rawName.IsEmpty || rawName.Length > MaxLength)
      {
         return new(StorageError.InvalidStoreName(
            $"Store name length must be between 1 and {MaxLength.ToString(CultureInfo.InvariantCulture)} characters."));
      }

      if (!IsLowerAlphaNum(rawName[0]) || !IsLowerAlphaNum(rawName[^1]))
      {
         return new(StorageError.InvalidStoreName("Store name must start and end with a lowercase ASCII letter or digit."));
      }

      for (var i = 0; i < rawName.Length; i++)
      {
         var ch = rawName[i];

         if (!IsLowerAlphaNum(ch) && ch != '-' && ch != '_')
         {
            return new(StorageError.InvalidStoreName(
               "Store name may contain only lowercase ASCII letters, digits, hyphens, and underscores."));
         }
      }

      return new(new StoreName(rawName.ToString()));
   }

   /// <summary>Attempts to parse <paramref name="rawName"/> into a <see cref="StoreName"/>.</summary>
   public static bool TryParse(ReadOnlySpan<char> rawName, out StoreName storeName)
   {
      var result = TryCreate(rawName);

      if (result.HasValue)
      {
         storeName = result.Success;
         return true;
      }

      storeName = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(string? s, IFormatProvider? provider, out StoreName result)
   {
      if (s is not null)
      {
         return TryParse(s.AsSpan(), out result);
      }

      result = default;
      return false;
   }

   /// <inheritdoc />
   public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out StoreName result)
      => TryParse(s, out result);

   /// <inheritdoc />
   public int CompareTo(StoreName other) => string.CompareOrdinal(Value, other.Value);

   /// <inheritdoc />
   public bool Equals(StoreName other) => string.Equals(Value, other.Value, StringComparison.Ordinal);

   /// <inheritdoc />
   public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

   /// <inheritdoc />
   public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = null)
   {
      var span = Value.AsSpan();

      if (destination.Length < span.Length)
      {
         charsWritten = 0;
         return false;
      }

      span.CopyTo(destination);
      charsWritten = span.Length;
      return true;
   }

   /// <inheritdoc />
   public string ToString(string? format, IFormatProvider? formatProvider) => Value;

   /// <inheritdoc />
   public override string ToString() => Value;

   /// <summary>Implicitly converts a <see cref="StoreName"/> to its underlying string.</summary>
   public static implicit operator string(StoreName name) => name.Value;

   private static bool IsLowerAlphaNum(char ch)
      => ch is (>= 'a' and <= 'z') or (>= '0' and <= '9');
}
