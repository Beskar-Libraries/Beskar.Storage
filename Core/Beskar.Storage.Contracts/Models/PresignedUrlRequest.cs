using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Request parameters for generating a time-limited presigned blob URL.
/// </summary>
public sealed record PresignedUrlRequest
{
   /// <summary>Gets or sets the optional target backing store name.</summary>
   public string? StoreName { get; init; }

   /// <summary>Gets or sets the target blob key.</summary>
   public required BlobKey Key { get; init; }

   /// <summary>Gets or sets the authorized HTTP method.</summary>
   public PresignMethod Method { get; init; } = PresignMethod.Get;

   /// <summary>Gets or sets the validity duration of the presigned URL.</summary>
   public TimeSpan ExpiresIn { get; init; } = TimeSpan.FromMinutes(15);

   /// <summary>Gets or sets an optional required MIME content type bound into PUT signatures.</summary>
   public string? ContentType { get; init; }

   /// <summary>Gets or sets an optional response <c>Content-Disposition</c> header bound into GET signatures.</summary>
   public string? ContentDisposition { get; init; }

   /// <summary>Gets or sets an optional maximum upload byte limit bound into self-hosted PUT signatures.</summary>
   public long? MaxContentLength { get; init; }

   /// <summary>Gets or sets optional extra query parameters signed into the URL.</summary>
   public IReadOnlyDictionary<string, string>? QueryParameters { get; init; }
}
