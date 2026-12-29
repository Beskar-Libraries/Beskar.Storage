using System.Globalization;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;

namespace Beskar.Storage.Tests;

public sealed class BlobKeyAndAddressTests
{
   [Test]
   public async Task ValidKeyNormalizesAndParsesComponents()
   {
      var key = BlobKey.Parse("blogs/2026/hero-image.webp");

      await Assert.That(key.Value).IsEqualTo("blogs/2026/hero-image.webp");
      await Assert.That(key.GetFileName().ToString()).IsEqualTo("hero-image.webp");
      await Assert.That(key.GetExtension().ToString()).IsEqualTo(".webp");
      await Assert.That(key.GetDirectoryPrefix().ToString()).IsEqualTo("blogs/2026");
      await Assert.That(key.ComputeSha256Hex().Length).IsEqualTo(64);
   }

   [Test]
   public async Task SpanParsablePrimitivesRoundTripWithoutAllocation()
   {
      await Assert.That(BlobKey.TryParse("media/2026/cover.png".AsSpan(), CultureInfo.InvariantCulture, out var parsedKey)).IsTrue();
      await Assert.That(parsedKey.Value).IsEqualTo("media/2026/cover.png");
      await Assert.That(BlobKey.Parse("media/2026/cover.png".AsSpan(), CultureInfo.InvariantCulture)).IsEqualTo(parsedKey);
      await Assert.That(BlobKey.TryParse("../bad.png".AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();

      await Assert.That(StoreName.TryParse("r2-primary".AsSpan(), CultureInfo.InvariantCulture, out var parsedStore)).IsTrue();
      await Assert.That(parsedStore.Value).IsEqualTo("r2-primary");
      await Assert.That(StoreName.Parse("r2-primary".AsSpan(), CultureInfo.InvariantCulture)).IsEqualTo(parsedStore);
      await Assert.That(StoreName.TryParse("BadStore".AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();

      await Assert.That(BlobAddress.TryParse("r2-primary:media/2026/cover.png".AsSpan(), CultureInfo.InvariantCulture, out var parsedAddr)).IsTrue();
      await Assert.That(parsedAddr.Store).IsEqualTo(parsedStore);
      await Assert.That(parsedAddr.Key).IsEqualTo(parsedKey);
      await Assert.That(BlobAddress.Parse("r2-primary:media/2026/cover.png".AsSpan(), CultureInfo.InvariantCulture)).IsEqualTo(parsedAddr);
      await Assert.That(BlobAddress.TryParse("missing-separator".AsSpan(), CultureInfo.InvariantCulture, out _)).IsFalse();
   }

   [Test]
   public async Task PathTraversalAndDangerousKeysFailClosed()
   {
      string[] badKeys =
      [
         "",
         "/leading.png",
         "trailing/",
         "a//b.png",
         "../etc/passwd",
         "folder/../secret.txt",
         "folder/./file.txt",
         "windows\\path.txt",
         "bad\0null.txt",
         "query?a=1",
         "fragment#hash",
         "CON",
         "folder/NUL.txt",
         "folder/COM1.png",
         "folder/LPT9.jpg",
         "space /file.txt",
         "file.txt."
      ];

      foreach (var bad in badKeys)
      {
         var result = BlobKey.TryCreate(bad);
         await Assert.That(result.Failed).IsTrue();
         await Assert.That(result.Error.Code).IsEqualTo(StorageErrorCode.InvalidKey);
      }
   }

   [Test]
   public async Task StoreNameAndBlobAddressValidateStrictly()
   {
      var valid = BlobAddress.TryParse("r2-media:avatars/user-42.avif");
      await Assert.That(valid.IsSuccess).IsTrue();
      await Assert.That(valid.Success.Store.Value).IsEqualTo("r2-media");
      await Assert.That(valid.Success.Key.Value).IsEqualTo("avatars/user-42.avif");
      await Assert.That(valid.Success.ToString()).IsEqualTo("r2-media:avatars/user-42.avif");

      await Assert.That(StoreName.TryCreate("UpperCase").Failed).IsTrue();
      await Assert.That(StoreName.TryCreate("-leading").Failed).IsTrue();
      await Assert.That(StoreName.TryCreate("bad/slash").Failed).IsTrue();
      await Assert.That(BlobAddress.TryParse("no-colon").Failed).IsTrue();
   }

   [Test]
   public async Task CombineJoinsPrefixAndChildSafely()
   {
      var combined = BlobKey.Combine("/avatars/", "/42/profile.png");
      await Assert.That(combined.IsSuccess).IsTrue();
      await Assert.That(combined.Success.Value).IsEqualTo("avatars/42/profile.png");

      var traversal = BlobKey.Combine("avatars", "../secrets.txt");
      await Assert.That(traversal.Failed).IsTrue();
   }

   [Test]
   public async Task BlobReadResultComputesDeliveredLengthAndValidatesPartialBounds()
   {
      var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
      var meta = new BlobMetadata
      {
         Key = BlobKey.Parse("docs/guide.txt"),
         StoreName = "local",
         ContentLength = 100,
         ContentType = "text/plain",
         ETag = "\"abc\"",
         Sha256Hex = new string('a', 64),
         CreatedAtUtc = now,
         LastModifiedUtc = now
      };

      await using (var full = new BlobReadResult(meta, Stream.Null))
      {
         await Assert.That(full.Length).IsEqualTo(100);
         await Assert.That(full.RangeStart).IsEqualTo(0);
         await Assert.That(full.RangeEnd).IsEqualTo(99);
      }

      await using (var partial = new BlobReadResult(meta, Stream.Null, isPartialContent: true, rangeStart: 10, rangeEnd: 29, totalLength: 100))
      {
         await Assert.That(partial.Length).IsEqualTo(20);
      }

      await using (var notMod = BlobReadResult.CreateNotModified(meta))
      {
         await Assert.That(notMod.NotModified).IsTrue();
         await Assert.That(notMod.Length).IsEqualTo(0);
      }

      await Assert.That(() => new BlobReadResult(meta, Stream.Null, isPartialContent: true, rangeStart: 20, rangeEnd: 10, totalLength: 100))
         .Throws<ArgumentOutOfRangeException>();
   }

   [Test]
   public async Task StorageErrorFactoriesPopulateExpectedCodes()
   {
      await Assert.That(StorageError.NotFound("k").Code).IsEqualTo(StorageErrorCode.NotFound);
      await Assert.That(StorageError.AlreadyExists("k").Code).IsEqualTo(StorageErrorCode.AlreadyExists);
      await Assert.That(StorageError.InvalidKey("bad").Code).IsEqualTo(StorageErrorCode.InvalidKey);
      await Assert.That(StorageError.StoreNotFound("s").Code).IsEqualTo(StorageErrorCode.StoreNotFound);
      await Assert.That(StorageError.MimeMismatch("m").Code).IsEqualTo(StorageErrorCode.MimeMismatch);
      await Assert.That(StorageError.DisallowedContentType("d").Code).IsEqualTo(StorageErrorCode.DisallowedContentType);
      await Assert.That(StorageError.PayloadTooLarge("p").Code).IsEqualTo(StorageErrorCode.PayloadTooLarge);
      await Assert.That(StorageError.ChecksumMismatch("c").Code).IsEqualTo(StorageErrorCode.ChecksumMismatch);
      await Assert.That(StorageError.PreconditionFailed("e").Code).IsEqualTo(StorageErrorCode.PreconditionFailed);
      await Assert.That(StorageError.InvalidRange("r").Code).IsEqualTo(StorageErrorCode.InvalidRange);
      await Assert.That(StorageError.SignatureInvalid("s").Code).IsEqualTo(StorageErrorCode.SignatureInvalid);
      await Assert.That(StorageError.SignatureExpired("s").Code).IsEqualTo(StorageErrorCode.SignatureExpired);
      await Assert.That(StorageError.Unauthorized("u").Code).IsEqualTo(StorageErrorCode.Unauthorized);
      await Assert.That(StorageError.QuotaExceeded("q").Code).IsEqualTo(StorageErrorCode.QuotaExceeded);
      await Assert.That(StorageError.Unsupported("o").Code).IsEqualTo(StorageErrorCode.UnsupportedOperation);
      await Assert.That(StorageError.UnsupportedMediaFormat("f").Code).IsEqualTo(StorageErrorCode.UnsupportedMediaFormat);
      await Assert.That(StorageError.ImageProcessingFailed("i").Code).IsEqualTo(StorageErrorCode.ImageProcessingFailed);
      await Assert.That(StorageError.DecompressionBomb("b").Code).IsEqualTo(StorageErrorCode.DecompressionBomb);
      await Assert.That(StorageError.BackendUnavailable("u").Code).IsEqualTo(StorageErrorCode.BackendUnavailable);
      await Assert.That(StorageError.InvalidArgument("a").Code).IsEqualTo(StorageErrorCode.InvalidArgument);
      await Assert.That(StorageError.InternalError("x").Code).IsEqualTo(StorageErrorCode.InternalError);
   }
}
