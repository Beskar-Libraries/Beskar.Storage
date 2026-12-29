namespace Beskar.Storage.AspNetCore;

/// <summary>
/// Individual SigV4 credential for the self-hosted S3 gateway supporting key rotation,
/// per-credential bucket allowlists, and read-only service accounts.
/// </summary>
public sealed class S3GatewayCredential
{
   /// <summary>Gets or sets the AWS SigV4 access key identifier.</summary>
   public required string AccessKeyId { get; init; }

   /// <summary>Gets or sets the AWS SigV4 secret access key.</summary>
   public required string SecretAccessKey { get; init; }

   /// <summary>Gets or sets an optional STS session token required alongside this credential.</summary>
   public string? SessionToken { get; init; }

   /// <summary>Gets or sets an optional allowlist of bucket (store) names accessible to this credential. Null grants access to all registered stores.</summary>
   public IReadOnlySet<string>? AllowedBuckets { get; init; }

   /// <summary>Gets or sets a value indicating whether this credential is restricted to read-only operations (<c>GET</c>/<c>HEAD</c>).</summary>
   public bool ReadOnly { get; init; }
}
