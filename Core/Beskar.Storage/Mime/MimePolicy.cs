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

   /// <summary>Determines whether <paramref name="mimeType"/> satisfies a pattern such as <c>image/*</c> or exact match.</summary>
   public static bool MatchesPattern(ReadOnlySpan<char> mimeType, ReadOnlySpan<char> pattern)
   {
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
}
