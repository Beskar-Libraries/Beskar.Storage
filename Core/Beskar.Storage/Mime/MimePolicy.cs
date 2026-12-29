namespace Beskar.Storage.Mime;

/// <summary>
/// Configurable MIME validation policy enforced during blob uploads.
/// </summary>
public sealed class MimePolicy
{
   /// <summary>Gets a permissive default policy that still blocks executables and spoofed/dangerous active web payloads.</summary>
   public static MimePolicy Default { get; } = new();

   /// <summary>Gets or sets optional allowed MIME types or wildcard patterns (for example <c>image/*</c>).</summary>
   public IReadOnlyList<string> AllowedMimeTypes { get; init; } = [];

   /// <summary>Gets or sets explicitly denied MIME types or wildcard patterns.</summary>
   public IReadOnlyList<string> DeniedMimeTypes { get; init; } =
   [
      "application/x-msdownload",
      "application/x-dosexec",
      "application/x-executable",
      "application/x-mach-binary"
   ];

   /// <summary>Gets or sets a value indicating whether uploads must match their magic-byte signature when declared or inferred by extension.</summary>
   public bool EnforceMagicByteMatch { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether active HTML and scripted SVG payloads are rejected to prevent stored XSS.</summary>
   public bool BlockDangerousActiveWebContent { get; init; } = true;

   /// <summary>Gets or sets a value indicating whether unknown binary payloads (<c>application/octet-stream</c>) are allowed.</summary>
   public bool AllowUnknownBinary { get; init; } = true;

   /// <summary>Determines whether <paramref name="mimeType"/> satisfies a pattern such as <c>image/*</c> or exact match, ignoring MIME parameters.</summary>
   public static bool MatchesPattern(ReadOnlySpan<char> mimeType, ReadOnlySpan<char> pattern)
   {
      var mimeSemi = mimeType.IndexOf(';');

      if (mimeSemi >= 0)
      {
         mimeType = mimeType[..mimeSemi];
      }

      mimeType = mimeType.Trim();

      var patSemi = pattern.IndexOf(';');

      if (patSemi >= 0)
      {
         pattern = pattern[..patSemi];
      }

      pattern = pattern.Trim();

      if (pattern is "*" || pattern is "*/*")
      {
         return true;
      }

      var slashStar = pattern.IndexOf("/*", StringComparison.Ordinal);

      if (slashStar > 0 && slashStar == pattern.Length - 2)
      {
         var prefix = pattern[..(slashStar + 1)];
         return mimeType.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
      }

      return mimeType.Equals(pattern, StringComparison.OrdinalIgnoreCase);
   }

   /// <summary>Returns <see langword="true"/> when <paramref name="allowedMimeTypes"/> is null/empty or contains a pattern matching <paramref name="contentType"/>.</summary>
   public static bool IsAllowedByList(string contentType, IReadOnlyList<string>? allowedMimeTypes)
   {
      if (allowedMimeTypes is null || allowedMimeTypes.Count == 0)
      {
         return true;
      }

      var mimeSpan = contentType.AsSpan();

      for (var i = 0; i < allowedMimeTypes.Count; i++)
      {
         if (MatchesPattern(mimeSpan, allowedMimeTypes[i].AsSpan()))
         {
            return true;
         }
      }

      return false;
   }
}
