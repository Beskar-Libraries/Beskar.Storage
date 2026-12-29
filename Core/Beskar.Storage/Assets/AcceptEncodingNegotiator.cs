using System.Globalization;
using Beskar.Storage.Contracts.Enums;

namespace Beskar.Storage.Assets;

/// <summary>
/// Allocation-free RFC 9110 <c>Accept-Encoding</c> content negotiator selecting the highest-preference
/// available pre-compressed variant (<c>zstd</c>, <c>br</c>, <c>gzip</c>, or <c>identity</c>).
/// </summary>
public static class AcceptEncodingNegotiator
{
   /// <summary>Selects the optimal available <see cref="ContentCompression"/> for the given <c>Accept-Encoding</c> header.</summary>
   public static ContentCompression Negotiate(
      ReadOnlySpan<char> acceptEncodingHeader,
      bool hasZstd,
      bool hasBrotli,
      bool hasGzip)
   {
      if (acceptEncodingHeader.IsEmpty || (!hasZstd && !hasBrotli && !hasGzip))
      {
         return ContentCompression.None;
      }

      var zstdQ = -1.0;
      var brQ = -1.0;
      var gzipQ = -1.0;
      var identityQ = -1.0;
      var starQ = -1.0;

      var remaining = acceptEncodingHeader;

      while (!remaining.IsEmpty)
      {
         var comma = remaining.IndexOf(',');
         var item = comma >= 0 ? remaining[..comma].Trim() : remaining.Trim();
         remaining = comma >= 0 ? remaining[(comma + 1)..] : [];

         if (item.IsEmpty)
         {
            continue;
         }

         var q = 1.0;
         var semi = item.IndexOf(';');
         ReadOnlySpan<char> token;

         if (semi >= 0)
         {
            token = item[..semi].Trim();
            var paramRest = item[(semi + 1)..];
            var invalidQ = false;

            while (!paramRest.IsEmpty)
            {
               var nextSemi = paramRest.IndexOf(';');
               var param = (nextSemi >= 0 ? paramRest[..nextSemi] : paramRest).Trim();
               paramRest = nextSemi >= 0 ? paramRest[(nextSemi + 1)..] : [];

               if (param.StartsWith("q=", StringComparison.OrdinalIgnoreCase))
               {
                  if (!double.TryParse(param[2..].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out q)
                     || double.IsNaN(q) || double.IsInfinity(q) || q < 0 || q > 1)
                  {
                     invalidQ = true;
                     break;
                  }
               }
            }

            if (invalidQ)
            {
               continue;
            }
         }
         else
         {
            token = item;
         }

         if (token.Equals("zstd", StringComparison.OrdinalIgnoreCase))
         {
            zstdQ = q;
         }
         else if (token.Equals("br", StringComparison.OrdinalIgnoreCase))
         {
            brQ = q;
         }
         else if (token.Equals("gzip", StringComparison.OrdinalIgnoreCase) || token.Equals("x-gzip", StringComparison.OrdinalIgnoreCase))
         {
            gzipQ = q;
         }
         else if (token.Equals("identity", StringComparison.OrdinalIgnoreCase))
         {
            identityQ = q;
         }
         else if (token is "*")
         {
            starQ = q;
         }
      }

      var effectiveZstd = hasZstd ? (zstdQ >= 0 ? zstdQ : starQ) : 0;
      var effectiveBr = hasBrotli ? (brQ >= 0 ? brQ : starQ) : 0;
      var effectiveGzip = hasGzip ? (gzipQ >= 0 ? gzipQ : starQ) : 0;
      var effectiveIdentity = identityQ >= 0 ? identityQ : (starQ >= 0 ? starQ : 0.0001);

      var best = ContentCompression.None;
      var bestQ = effectiveIdentity;

      if (effectiveGzip > 0 && effectiveGzip >= bestQ)
      {
         best = ContentCompression.Gzip;
         bestQ = effectiveGzip;
      }

      if (effectiveBr > 0 && effectiveBr >= bestQ)
      {
         best = ContentCompression.Brotli;
         bestQ = effectiveBr;
      }

      if (effectiveZstd > 0 && effectiveZstd >= bestQ)
      {
         best = ContentCompression.Zstd;
      }

      return best;
   }

   /// <summary>Returns the canonical HTTP <c>Content-Encoding</c> header token for <paramref name="compression"/>.</summary>
   public static string? ToHeaderToken(ContentCompression compression)
      => compression switch
      {
         ContentCompression.Zstd => "zstd",
         ContentCompression.Brotli => "br",
         ContentCompression.Gzip => "gzip",
         _ => null
      };
}
