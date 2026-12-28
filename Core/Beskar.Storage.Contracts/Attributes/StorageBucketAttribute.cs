namespace Beskar.Storage.Contracts.Attributes;

/// <summary>
/// Declares a strongly-typed logical storage bucket on a partial catalog class for Roslyn source generation.
/// </summary>
[AttributeUsage(AttributeTargets.Class, AllowMultiple = true, Inherited = false)]
public sealed class StorageBucketAttribute : Attribute
{
   /// <summary>Initializes a new <see cref="StorageBucketAttribute"/> for the specified bucket name.</summary>
   public StorageBucketAttribute(string name)
   {
      Name = name;
   }

   /// <summary>Gets the logical bucket name used for generated method and helper identifiers.</summary>
   public string Name { get; }

   /// <summary>Gets or sets the target backing store name. When null, the router default store is used.</summary>
   public string? StoreName { get; set; }

   /// <summary>Gets or sets the optional key prefix automatically prepended to keys in this bucket.</summary>
   public string? KeyPrefix { get; set; }

   /// <summary>Gets or sets the maximum allowed upload size in bytes. Zero means store default.</summary>
   public long MaxBytes { get; set; }

   /// <summary>Gets or sets optional allowed MIME types or wildcard patterns (for example, <c>image/*</c>).</summary>
   public string[]? AllowedMimeTypes { get; set; }

   /// <summary>Gets or sets a value indicating whether blobs in this bucket require encryption at rest.</summary>
   public bool Encrypted { get; set; }

   /// <summary>Gets or sets the optional encryption key name used when <see cref="Encrypted"/> is enabled.</summary>
   public string? EncryptionKeyName { get; set; }

   /// <summary>Gets or sets the default <c>Cache-Control</c> header applied to uploads in this bucket.</summary>
   public string? DefaultCacheControl { get; set; }
}
