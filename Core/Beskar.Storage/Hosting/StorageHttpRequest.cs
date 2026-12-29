using System.Collections.ObjectModel;

namespace Beskar.Storage.Hosting;

/// <summary>
/// Framework-agnostic HTTP request envelope consumed by <see cref="StorageHttpDispatcher"/> so any web host
/// (ASP.NET Core, <c>HttpListener</c>, <c>Beskar.Networking</c>, serverless, or custom transport) can embed <c>Beskar.Storage</c>.
/// </summary>
public sealed class StorageHttpRequest
{
   /// <summary>Gets or sets the HTTP method (for example <c>GET</c>, <c>HEAD</c>, <c>PUT</c>, <c>POST</c>, <c>DELETE</c>).</summary>
   public required string Method { get; init; }

   /// <summary>Gets or sets the request URL path (without query string, starting with <c>/</c>).</summary>
   public required string Path { get; init; }

   /// <summary>Gets or sets decoded query string parameters.</summary>
   public IReadOnlyDictionary<string, string> Query { get; init; } = ReadOnlyDictionary<string, string>.Empty;

   /// <summary>Gets or sets request HTTP headers (lookup is treated case-insensitively by the dispatcher).</summary>
   public IReadOnlyDictionary<string, string> Headers { get; init; } = ReadOnlyDictionary<string, string>.Empty;

   /// <summary>Gets or sets the readable request body stream (defaults to <see cref="Stream.Null"/>).</summary>
   public Stream Body { get; init; } = Stream.Null;

   /// <summary>Gets or sets the optional request <c>Content-Type</c> header value.</summary>
   public string? ContentType { get; init; }

   /// <summary>Gets or sets the optional declared request <c>Content-Length</c> in bytes.</summary>
   public long? ContentLength { get; init; }

   /// <summary>Gets or sets the optional remote client or host identifier for custom authorization policies.</summary>
   public string? RemoteAddress { get; init; }

   /// <summary>Parses a raw URL query string (with or without leading <c>?</c>) into a dictionary.</summary>
   public static IReadOnlyDictionary<string, string> ParseQueryString(string? rawQuery)
   {
      if (string.IsNullOrWhiteSpace(rawQuery))
      {
         return ReadOnlyDictionary<string, string>.Empty;
      }

      var trimmed = rawQuery[0] == '?' ? rawQuery.AsSpan(1) : rawQuery.AsSpan();

      if (trimmed.IsEmpty)
      {
         return ReadOnlyDictionary<string, string>.Empty;
      }

      var map = new Dictionary<string, string>(StringComparer.Ordinal);

      while (!trimmed.IsEmpty)
      {
         var amp = trimmed.IndexOf('&');
         var pair = amp >= 0 ? trimmed[..amp] : trimmed;
         trimmed = amp >= 0 ? trimmed[(amp + 1)..] : [];

         if (pair.IsEmpty)
         {
            continue;
         }

         var eq = pair.IndexOf('=');

         if (eq < 0)
         {
            var keyOnly = UnescapeQueryComponent(pair.ToString());
            map[keyOnly] = string.Empty;
         }
         else
         {
            var key = UnescapeQueryComponent(pair[..eq].ToString());
            var val = UnescapeQueryComponent(pair[(eq + 1)..].ToString());
            map[key] = val;
         }
      }

      return map;
   }

   internal bool TryGetHeader(string name, out string value)
   {
      if (Headers.TryGetValue(name, out var exact))
      {
         value = exact;
         return true;
      }

      foreach (var pair in Headers)
      {
         if (string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase))
         {
            value = pair.Value;
            return true;
         }
      }

      value = string.Empty;
      return false;
   }

   internal string? GetEffectiveContentType()
      => !string.IsNullOrWhiteSpace(ContentType)
         ? ContentType
         : TryGetHeader("Content-Type", out var headerCt) && !string.IsNullOrWhiteSpace(headerCt)
            ? headerCt
            : null;

   private static string UnescapeQueryComponent(string value)
   {
      try
      {
         return Uri.UnescapeDataString(value.Replace('+', ' '));
      }
      catch (UriFormatException)
      {
         return value;
      }
   }
}
