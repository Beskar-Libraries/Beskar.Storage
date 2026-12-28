namespace Beskar.Storage.Contracts.Models;

/// <summary>
/// Encryption metadata returned after protecting a blob payload.
/// </summary>
public sealed record BlobEncryptionResult(
   long CiphertextLength,
   string KeyName,
   uint KeyVersion);
