namespace Beskar.Storage.S3;

/// <summary>
/// Captures the verified authentication metadata of an incoming AWS SigV4 request,
/// enabling subsequent per-chunk, trailer, and signed-header verification.
/// </summary>
public readonly record struct AwsSigV4VerifiedRequest(
   bool IsPresignedQuery,
   string AmzDate,
   string DateStamp,
   string SignatureHex,
   string SignedHeaders = "")
{
   /// <summary>Returns <see langword="true"/> when <paramref name="headerName"/> was cryptographically bound in the verified SigV4 <c>SignedHeaders</c> list.</summary>
   public bool IsHeaderSigned(string headerName)
   {
      if (string.IsNullOrEmpty(headerName) || string.IsNullOrEmpty(SignedHeaders))
      {
         return false;
      }

      var remaining = SignedHeaders.AsSpan();

      while (!remaining.IsEmpty)
      {
         var semi = remaining.IndexOf(';');
         var seg = semi >= 0 ? remaining[..semi] : remaining;
         remaining = semi >= 0 ? remaining[(semi + 1)..] : [];

         if (seg.Equals(headerName.AsSpan(), StringComparison.OrdinalIgnoreCase))
         {
            return true;
         }
      }

      return false;
   }
}
