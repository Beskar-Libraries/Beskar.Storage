using System.Globalization;
using System.Text;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.S3;
using Beskar.Storage.Tests.Support;

namespace Beskar.Storage.Tests;

public sealed class S3StreamingAndChecksumTests
{
   [Test]
   public async Task ChecksumHelperMatchesOfficialAwsVectorsForAllFiveAlgorithms()
   {
      var data = "123456789"u8.ToArray();

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderCrc32, data, out var crc32)).IsTrue();
      await Assert.That(crc32).IsEqualTo("y/Q5Jg==");
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderCrc32, crc32, data)).IsTrue();

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderCrc32C, data, out var crc32c)).IsTrue();
      await Assert.That(crc32c).IsEqualTo("4waSgw==");
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderCrc32C, crc32c, data)).IsTrue();

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderCrc64Nvme, data, out var crc64)).IsTrue();
      await Assert.That(crc64).IsEqualTo("rosUhgp5mIg=");
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderCrc64Nvme, crc64, data)).IsTrue();

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderSha1, data, out var sha1)).IsTrue();
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderSha1, sha1, data)).IsTrue();

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderSha256, data, out var sha256)).IsTrue();
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderSha256, sha256, data)).IsTrue();

      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderCrc64Nvme, "AAAAAAAAAAA=", data)).IsFalse();
      await Assert.That(S3ChecksumHelper.VerifyHeader(S3ChecksumHelper.HeaderCrc64Nvme, "AAAAAAAAAAA=", [])).IsTrue();
      await Assert.That(S3ChecksumHelper.VerifyHeader("x-amz-checksum-unknown", crc64, data)).IsFalse();
   }

   [Test]
   public async Task AwsChunkedDecoderDecodesUnsignedTrailerStreamWithMultipleChunksAndVerifiesCrc64Nvme()
   {
      var part1 = "Hello from "u8.ToArray();
      var part2 = "official AWS CLI v2!"u8.ToArray();
      var combined = new byte[part1.Length + part2.Length];
      Buffer.BlockCopy(part1, 0, combined, 0, part1.Length);
      Buffer.BlockCopy(part2, 0, combined, part1.Length, part2.Length);

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderCrc64Nvme, combined, out var crc64)).IsTrue();

      var wire = new MemoryStream();
      WriteAscii(wire, $"{part1.Length.ToString("x", CultureInfo.InvariantCulture)}\r\n");
      wire.Write(part1);
      WriteAscii(wire, "\r\n");
      WriteAscii(wire, $"{part2.Length.ToString("x", CultureInfo.InvariantCulture)}\r\n");
      wire.Write(part2);
      WriteAscii(wire, "\r\n0\r\n");
      WriteAscii(wire, $"x-amz-checksum-crc64nvme:{crc64}\r\n\r\n");

      var result = AwsChunkedDecoder.Decode(
         wire.ToArray(),
         AwsSigV4Signer.StreamingUnsignedPayloadTrailer,
         combined.Length,
         "x-amz-checksum-crc64nvme",
         maxDecodedBytes: 1024);

      await Assert.That(result.IsSuccess).IsTrue();
      await Assert.That(result.Payload.SequenceEqual(combined)).IsTrue();
      await Assert.That(result.VerifiedChecksums[S3ChecksumHelper.HeaderCrc64Nvme]).IsEqualTo(crc64);
   }

   [Test]
   public async Task AwsChunkedDecoderRejectsTamperedChecksumLengthMismatchAndTrailingGarbage()
   {
      var payload = "123456789"u8.ToArray();
      var badChecksumWire = Encoding.ASCII.GetBytes("9\r\n123456789\r\n0\r\nx-amz-checksum-crc64nvme:AAAAAAAAAAA=\r\n\r\n");

      var badChecksumRes = AwsChunkedDecoder.Decode(
         badChecksumWire,
         AwsSigV4Signer.StreamingUnsignedPayloadTrailer,
         payload.Length,
         "x-amz-checksum-crc64nvme",
         maxDecodedBytes: 1024);

      await Assert.That(badChecksumRes.IsSuccess).IsFalse();
      await Assert.That(badChecksumRes.ErrorCode).IsEqualTo("BadDigest");

      var mismatchLenWire = Encoding.ASCII.GetBytes("9\r\n123456789\r\n0\r\nx-amz-checksum-crc64nvme:rosUhgp5mIg=\r\n\r\n");
      var mismatchLenRes = AwsChunkedDecoder.Decode(
         mismatchLenWire,
         AwsSigV4Signer.StreamingUnsignedPayloadTrailer,
         declaredDecodedLength: 10,
         "x-amz-checksum-crc64nvme",
         maxDecodedBytes: 1024);

      await Assert.That(mismatchLenRes.IsSuccess).IsFalse();
      await Assert.That(mismatchLenRes.ErrorCode).IsEqualTo("IncompleteBody");

      var trailingGarbageWire = Encoding.ASCII.GetBytes("9\r\n123456789\r\n0\r\nx-amz-checksum-crc64nvme:rosUhgp5mIg=\r\n\r\nEXTRA");
      var trailingGarbageRes = AwsChunkedDecoder.Decode(
         trailingGarbageWire,
         AwsSigV4Signer.StreamingUnsignedPayloadTrailer,
         payload.Length,
         "x-amz-checksum-crc64nvme",
         maxDecodedBytes: 1024);

      await Assert.That(trailingGarbageRes.IsSuccess).IsFalse();
      await Assert.That(trailingGarbageRes.ErrorCode).IsEqualTo("IncompleteBody");

      var tooLargeRes = AwsChunkedDecoder.Decode(
         mismatchLenWire,
         AwsSigV4Signer.StreamingUnsignedPayloadTrailer,
         declaredDecodedLength: 9,
         "x-amz-checksum-crc64nvme",
         maxDecodedBytes: 4);

      await Assert.That(tooLargeRes.IsSuccess).IsFalse();
      await Assert.That(tooLargeRes.ErrorStatusCode).IsEqualTo(413);
   }

   [Test]
   public async Task AwsChunkedDecoderVerifiesSignedChunkAndTrailerSigV4ChainAndRejectsForgery()
   {
      using var signer = new AwsSigV4Signer("ak-stream", "sk-stream-secret", "us-east-1", "s3");
      var now = new DateTimeOffset(2026, 12, 28, 10, 0, 0, TimeSpan.Zero);
      var amzDate = now.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
      var dateStamp = amzDate[..8];

      var chunk1 = "chunk-one-"u8.ToArray();
      var chunk2 = "chunk-two"u8.ToArray();
      var combined = new byte[chunk1.Length + chunk2.Length];
      Buffer.BlockCopy(chunk1, 0, combined, 0, chunk1.Length);
      Buffer.BlockCopy(chunk2, 0, combined, chunk1.Length, chunk2.Length);

      await Assert.That(S3ChecksumHelper.TryComputeBase64(S3ChecksumHelper.HeaderSha256, combined, out var sha256B64)).IsTrue();

      var seedSig = new string('a', 64);
      var sig1 = signer.ComputeChunkSignature(amzDate, dateStamp, seedSig, chunk1);
      var sig2 = signer.ComputeChunkSignature(amzDate, dateStamp, sig1, chunk2);
      var sigEnd = signer.ComputeChunkSignature(amzDate, dateStamp, sig2, []);
      var trailerSig = signer.ComputeTrailerSignature(amzDate, dateStamp, sigEnd, [(S3ChecksumHelper.HeaderSha256, sha256B64)]);

      var wire = new MemoryStream();
      WriteAscii(wire, $"{chunk1.Length.ToString("x", CultureInfo.InvariantCulture)};chunk-signature={sig1}\r\n");
      wire.Write(chunk1);
      WriteAscii(wire, "\r\n");
      WriteAscii(wire, $"{chunk2.Length.ToString("x", CultureInfo.InvariantCulture)};chunk-signature={sig2}\r\n");
      wire.Write(chunk2);
      WriteAscii(wire, "\r\n");
      WriteAscii(wire, $"0;chunk-signature={sigEnd}\r\n");
      WriteAscii(wire, $"x-amz-checksum-sha256:{sha256B64}\r\n");
      WriteAscii(wire, $"x-amz-trailer-signature:{trailerSig}\r\n\r\n");

      var verifiedReq = new AwsSigV4VerifiedRequest(IsPresignedQuery: false, amzDate, dateStamp, seedSig);
      var validBytes = wire.ToArray();

      var okRes = AwsChunkedDecoder.Decode(
         validBytes,
         AwsSigV4Signer.StreamingSignedPayloadTrailer,
         combined.Length,
         S3ChecksumHelper.HeaderSha256,
         maxDecodedBytes: 1024,
         signer,
         verifiedReq);

      await Assert.That(okRes.IsSuccess).IsTrue();
      await Assert.That(okRes.Payload.SequenceEqual(combined)).IsTrue();
      await Assert.That(okRes.VerifiedChecksums[S3ChecksumHelper.HeaderSha256]).IsEqualTo(sha256B64);

      var forgedBytes = (byte[])validBytes.Clone();
      var payloadIdx = Encoding.ASCII.GetString(forgedBytes).IndexOf("chunk-one-", StringComparison.Ordinal);
      forgedBytes[payloadIdx] = (byte)'X';

      var forgedRes = AwsChunkedDecoder.Decode(
         forgedBytes,
         AwsSigV4Signer.StreamingSignedPayloadTrailer,
         combined.Length,
         S3ChecksumHelper.HeaderSha256,
         maxDecodedBytes: 1024,
         signer,
         verifiedReq);

      await Assert.That(forgedRes.IsSuccess).IsFalse();
      await Assert.That(forgedRes.ErrorStatusCode).IsEqualTo(403);
      await Assert.That(forgedRes.ErrorCode).IsEqualTo("SignatureDoesNotMatch");
   }

   [Test]
   public async Task StripAwsChunkedContentEncodingPreservesOtherEncodingsOnly()
   {
      await Assert.That(AwsChunkedDecoder.StripAwsChunkedContentEncoding("aws-chunked")).IsNull();
      await Assert.That(AwsChunkedDecoder.StripAwsChunkedContentEncoding("aws-chunked, gzip")).IsEqualTo("gzip");
      await Assert.That(AwsChunkedDecoder.StripAwsChunkedContentEncoding("br, AWS-CHUNKED")).IsEqualTo("br");
      await Assert.That(AwsChunkedDecoder.StripAwsChunkedContentEncoding(null)).IsNull();
   }

   [Test]
   public async Task S3BlobStoreDecodesUrlEncodedListObjectsV2KeysAndPrefixes()
   {
      const string xml = """
         <?xml version="1.0" encoding="UTF-8"?>
         <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <Name>local</Name>
            <EncodingType>url</EncodingType>
            <IsTruncated>false</IsTruncated>
            <Contents>
               <Key>tenant-a/cli/with+spaces+%26%20plus.txt</Key>
               <LastModified>2026-12-28T12:00:00.000Z</LastModified>
               <ETag>"abc"</ETag>
               <Size>12</Size>
            </Contents>
            <CommonPrefixes>
               <Prefix>tenant-a/sub%20dir/</Prefix>
            </CommonPrefixes>
         </ListBucketResult>
         """;

      using var http = new HttpClient(new StaticXmlHttpHandler(xml));
      using var s3 = new S3BlobStore(new S3BlobStoreOptions
      {
         Name = "local",
         Endpoint = new Uri("http://localhost:9000"),
         Bucket = "bucket",
         Region = "us-east-1",
         AccessKeyId = "ak",
         SecretAccessKey = "sk",
         KeyPrefix = "tenant-a",
         HttpClient = http
      });

      var page = ResultAssert.RequireSuccess(await s3.ListAsync(new BlobListOptions { Delimiter = "/" }));
      await Assert.That(page.Items.Count).IsEqualTo(1);
      await Assert.That(page.Items[0].Key.Value).IsEqualTo("cli/with spaces & plus.txt");
      await Assert.That(page.CommonPrefixes.Count).IsEqualTo(1);
      await Assert.That(page.CommonPrefixes[0]).IsEqualTo("sub dir/");
   }

   private static void WriteAscii(Stream stream, string text)
   {
      var bytes = Encoding.ASCII.GetBytes(text);
      stream.Write(bytes, 0, bytes.Length);
   }
}
