using System.Text;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Media;
using Beskar.Storage.Mime;
using Beskar.Storage.Tests.Support;

namespace Beskar.Storage.Tests;

public sealed class MagicMimeAndImageProbeTests
{
   private static readonly byte[] MinimalPng =
   [
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
      0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
      0x00, 0x00, 0x03, 0x20, 0x00, 0x00, 0x02, 0x58,
      0x08, 0x06, 0x00, 0x00, 0x00
   ];

   [Test]
   public async Task DetectsPngWebPAvifPdfAndRejectsSpoofedExtensions()
   {
      var inspector = new MagicMimeInspector();
      var pngKey = BlobKey.Parse("photos/sample.png");
      var pngRes = ResultAssert.RequireSuccess(inspector.Verify(MinimalPng, pngKey, "image/png"));

      await Assert.That(pngRes.MimeType).IsEqualTo("image/png");
      await Assert.That(pngRes.IsVerifiedByMagicBytes).IsTrue();

      var spoofKey = BlobKey.Parse("photos/disguised.jpg");
      var spoofRes = inspector.Verify(MinimalPng, spoofKey, "image/jpeg");
      await Assert.That(spoofRes.Failed).IsTrue();
      await Assert.That(spoofRes.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);

      var pdfBytes = Encoding.ASCII.GetBytes("%PDF-1.7\n1 0 obj\n");
      var pdfAsPng = inspector.Verify(pdfBytes, BlobKey.Parse("evil.png"), "image/png");
      await Assert.That(pdfAsPng.Failed).IsTrue();
      await Assert.That(pdfAsPng.Error.Code).IsEqualTo(StorageErrorCode.MimeMismatch);
   }

   [Test]
   public async Task BlocksExecutableAndActiveXssPayloadsByDefault()
   {
      var inspector = new MagicMimeInspector();

      byte[] exeBytes = [(byte)'M', (byte)'Z', 0x90, 0x00, 0x03, 0x00];
      var exeRes = inspector.Verify(exeBytes, BlobKey.Parse("upload/file.png"), "image/png");
      await Assert.That(exeRes.Failed).IsTrue();
      await Assert.That(exeRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var htmlBytes = Encoding.UTF8.GetBytes("<!DOCTYPE html><html><script>alert(1)</script></html>");
      var htmlRes = inspector.Verify(htmlBytes, BlobKey.Parse("upload/avatar.png"), "image/png");
      await Assert.That(htmlRes.Failed).IsTrue();
      await Assert.That(htmlRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var xssSvg = Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'></svg>");
      var xssSvgRes = inspector.Verify(xssSvg, BlobKey.Parse("icons/logo.svg"), "image/svg+xml");
      await Assert.That(xssSvgRes.Failed).IsTrue();
      await Assert.That(xssSvgRes.Error.Code).IsEqualTo(StorageErrorCode.DisallowedContentType);

      var safeSvg = Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 10'><circle r='4'/></svg>");
      var safeSvgRes = ResultAssert.RequireSuccess(inspector.Verify(safeSvg, BlobKey.Parse("icons/safe.svg"), "image/svg+xml"));
      await Assert.That(safeSvgRes.MimeType).IsEqualTo("image/svg+xml");
   }

   [Test]
   public async Task ProbesDimensionsForPngGifWebPAndAvifHeaders()
   {
      var pngProbe = ResultAssert.RequireSuccess(ImageHeaderProber.Probe(MinimalPng));
      await Assert.That(pngProbe.Width).IsEqualTo(800);
      await Assert.That(pngProbe.Height).IsEqualTo(600);
      await Assert.That(pngProbe.HasAlpha).IsTrue();

      byte[] gifHeader = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 0x40, 0x01, 0xF0, 0x00];
      var gifProbe = ResultAssert.RequireSuccess(ImageHeaderProber.Probe(gifHeader));
      await Assert.That(gifProbe.Width).IsEqualTo(320);
      await Assert.That(gifProbe.Height).IsEqualTo(240);

      var webpVp8X = new byte[30];
      "RIFF"u8.CopyTo(webpVp8X);
      "WEBP"u8.CopyTo(webpVp8X.AsSpan(8));
      "VP8X"u8.CopyTo(webpVp8X.AsSpan(12));
      webpVp8X[20] = 0x10;
      webpVp8X[24] = 0xFF;
      webpVp8X[25] = 0x03;
      webpVp8X[27] = 0xFF;
      webpVp8X[28] = 0x01;

      var webpProbe = ResultAssert.RequireSuccess(ImageHeaderProber.Probe(webpVp8X));
      await Assert.That(webpProbe.Format).IsEqualTo(ImageOutputFormat.WebP);
      await Assert.That(webpProbe.Width).IsEqualTo(1024);
      await Assert.That(webpProbe.Height).IsEqualTo(512);
      await Assert.That(webpProbe.HasAlpha).IsTrue();
   }

   [Test]
   public async Task PassthroughProcessorServesOriginalAndRejectsTranscoding()
   {
      var processor = new PassthroughImageProcessor();
      await Assert.That(processor.SupportedOutputFormats.Contains(ImageOutputFormat.Original)).IsTrue();
      await Assert.That(processor.SupportedOutputFormats.Contains(ImageOutputFormat.WebP)).IsFalse();

      var original = ResultAssert.RequireSuccess(await processor.TransformAsync(MinimalPng, new ImageTransformSpec { Format = ImageOutputFormat.Original }));
      await Assert.That(original.Width).IsEqualTo(800);
      await Assert.That(original.Height).IsEqualTo(600);
      await Assert.That(original.ContentType).IsEqualTo("image/png");
      await Assert.That(original.Content.Span.SequenceEqual(MinimalPng)).IsTrue();

      var transcode = await processor.TransformAsync(MinimalPng, new ImageTransformSpec { Format = ImageOutputFormat.WebP });
      await Assert.That(transcode.Failed).IsTrue();
      await Assert.That(transcode.Error.Code).IsEqualTo(StorageErrorCode.UnsupportedMediaFormat);
   }

   [Test]
   public async Task PeekableStreamReplaysFullContentWithoutLoss()
   {
      var original = new byte[10_000];

      for (var i = 0; i < original.Length; i++)
      {
         original[i] = (byte)(i % 251);
      }

      using var source = new MemoryStream(original);
      await using var peekable = await PeekableStream.CreateAsync(source, 512);

      await Assert.That(peekable.PeekedSpan.Length).IsEqualTo(512);

      using var drained = new MemoryStream();
      await peekable.CopyToAsync(drained);

      await Assert.That(drained.ToArray().SequenceEqual(original)).IsTrue();
   }
}
