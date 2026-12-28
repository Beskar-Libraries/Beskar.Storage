using System.Globalization;
using System.Text;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Precomputed responsive image metadata and <c>&lt;picture&gt;</c> / <c>srcset</c> sources for modern web rendering.
/// </summary>
public sealed record ResponsiveImageSet(
   string OriginalUrl,
   string FallbackSrc,
   int? IntrinsicWidth,
   int? IntrinsicHeight,
   string SizesAttribute,
   IReadOnlyDictionary<string, string> SrcSetByMimeType,
   IReadOnlyList<ResponsiveImageVariant> Variants)
{
   /// <summary>Renders an XSS-safe HTML <c>&lt;picture&gt;</c> element with negotiated modern format sources and fallback <c>&lt;img&gt;</c>.</summary>
   public string RenderPictureHtml(string altText, string? cssClass = null, bool lazyLoad = true)
   {
      var sb = new StringBuilder(512);
      sb.Append("<picture>");

      foreach (var pair in SrcSetByMimeType)
      {
         sb.Append("<source type=\"");
         AppendHtmlAttributeEncoded(sb, pair.Key);
         sb.Append("\" srcset=\"");
         AppendHtmlAttributeEncoded(sb, pair.Value);
         sb.Append("\" sizes=\"");
         AppendHtmlAttributeEncoded(sb, SizesAttribute);
         sb.Append("\" />");
      }

      sb.Append("<img src=\"");
      AppendHtmlAttributeEncoded(sb, FallbackSrc);
      sb.Append("\" alt=\"");
      AppendHtmlAttributeEncoded(sb, altText ?? string.Empty);
      sb.Append('"');

      if (!string.IsNullOrWhiteSpace(cssClass))
      {
         sb.Append(" class=\"");
         AppendHtmlAttributeEncoded(sb, cssClass);
         sb.Append('"');
      }

      if (IntrinsicWidth is > 0)
      {
         sb.Append(" width=\"");
         sb.Append(IntrinsicWidth.Value.ToString(CultureInfo.InvariantCulture));
         sb.Append('"');
      }

      if (IntrinsicHeight is > 0)
      {
         sb.Append(" height=\"");
         sb.Append(IntrinsicHeight.Value.ToString(CultureInfo.InvariantCulture));
         sb.Append('"');
      }

      sb.Append(lazyLoad ? " loading=\"lazy\" decoding=\"async\" />" : " decoding=\"async\" />");
      sb.Append("</picture>");
      return sb.ToString();
   }

   private static void AppendHtmlAttributeEncoded(StringBuilder sb, string value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         switch (ch)
         {
            case '&': sb.Append("&amp;"); break;
            case '"': sb.Append("&quot;"); break;
            case '\'': sb.Append("&#39;"); break;
            case '<': sb.Append("&lt;"); break;
            case '>': sb.Append("&gt;"); break;
            default: sb.Append(ch); break;
         }
      }
   }
}
