using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Beskar.Memory.Owners;
using Beskar.Memory.Results;
using Beskar.Storage.Contracts.Enums;
using Beskar.Storage.Contracts.Interfaces;
using Beskar.Storage.Contracts.Models;
using Beskar.Storage.Contracts.Primitives;
using Beskar.Storage.Security;

namespace Beskar.Storage.Mime;

/// <summary>
/// Allocation-free span-based magic-byte MIME sniffer and policy verifier preventing extension spoofing,
/// polyglot uploads, executable disguises, and active XSS payloads.
/// </summary>
public sealed class MagicMimeInspector : IMimeInspector
{
   /// <summary>Recommended number of leading bytes to inspect for reliable magic-byte detection.</summary>
   public const int RecommendedHeaderBytes = 4096;

   private static readonly MimeDetectionResult ResultPng = new("image/png", ".png", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultJpeg = new("image/jpeg", ".jpg", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultGif = new("image/gif", ".gif", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultWebP = new("image/webp", ".webp", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultWav = new("audio/wav", ".wav", MimeCategory.Audio, true);
   private static readonly MimeDetectionResult ResultAvi = new("video/x-msvideo", ".avi", MimeCategory.Video, true);
   private static readonly MimeDetectionResult ResultAvif = new("image/avif", ".avif", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultHeif = new("image/heif", ".heif", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultM4a = new("audio/mp4", ".m4a", MimeCategory.Audio, true);
   private static readonly MimeDetectionResult ResultMov = new("video/quicktime", ".mov", MimeCategory.Video, true);
   private static readonly MimeDetectionResult ResultMp4 = new("video/mp4", ".mp4", MimeCategory.Video, true);
   private static readonly MimeDetectionResult ResultBmp = new("image/bmp", ".bmp", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultIco = new("image/x-icon", ".ico", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultTiff = new("image/tiff", ".tiff", MimeCategory.Image, true);
   private static readonly MimeDetectionResult ResultPdf = new("application/pdf", ".pdf", MimeCategory.Document, true);
   private static readonly MimeDetectionResult ResultZstd = new("application/zstd", ".zst", MimeCategory.Archive, true);
   private static readonly MimeDetectionResult ResultGzip = new("application/gzip", ".gz", MimeCategory.Archive, true);
   private static readonly MimeDetectionResult ResultDocx = new("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx", MimeCategory.Document, true);
   private static readonly MimeDetectionResult ResultXlsx = new("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx", MimeCategory.Document, true);
   private static readonly MimeDetectionResult ResultPptx = new("application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx", MimeCategory.Document, true);
   private static readonly MimeDetectionResult ResultEpub = new("application/epub+zip", ".epub", MimeCategory.Document, true);
   private static readonly MimeDetectionResult ResultZip = new("application/zip", ".zip", MimeCategory.Archive, true);
   private static readonly MimeDetectionResult Result7z = new("application/x-7z-compressed", ".7z", MimeCategory.Archive, true);
   private static readonly MimeDetectionResult ResultWasm = new("application/wasm", ".wasm", MimeCategory.Binary, true);
   private static readonly MimeDetectionResult ResultWoff2 = new("font/woff2", ".woff2", MimeCategory.Font, true);
   private static readonly MimeDetectionResult ResultWoff = new("font/woff", ".woff", MimeCategory.Font, true);
   private static readonly MimeDetectionResult ResultOtf = new("font/otf", ".otf", MimeCategory.Font, true);
   private static readonly MimeDetectionResult ResultWebm = new("video/webm", ".webm", MimeCategory.Video, true);
   private static readonly MimeDetectionResult ResultMkv = new("video/x-matroska", ".mkv", MimeCategory.Video, true);
   private static readonly MimeDetectionResult ResultOgg = new("audio/ogg", ".ogg", MimeCategory.Audio, true);
   private static readonly MimeDetectionResult ResultFlac = new("audio/flac", ".flac", MimeCategory.Audio, true);
   private static readonly MimeDetectionResult ResultMp3 = new("audio/mpeg", ".mp3", MimeCategory.Audio, true);
   private static readonly MimeDetectionResult ResultSqlite = new("application/vnd.sqlite3", ".sqlite", MimeCategory.Binary, true);
   private static readonly MimeDetectionResult ResultExe = new("application/x-msdownload", ".exe", MimeCategory.Executable, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultElf = new("application/x-executable", ".elf", MimeCategory.Executable, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultMachO = new("application/x-mach-binary", ".macho", MimeCategory.Executable, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultHtmlDangerous = new("text/html", ".html", MimeCategory.Text, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultSvgSafe = new("image/svg+xml", ".svg", MimeCategory.Image, true, IsPotentiallyDangerousWebContent: false);
   private static readonly MimeDetectionResult ResultSvgDangerous = new("image/svg+xml", ".svg", MimeCategory.Image, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultXmlSafe = new("application/xml", ".xml", MimeCategory.Text, true, IsPotentiallyDangerousWebContent: false);
   private static readonly MimeDetectionResult ResultXmlDangerous = new("application/xml", ".xml", MimeCategory.Text, true, IsPotentiallyDangerousWebContent: true);
   private static readonly MimeDetectionResult ResultJsonUnverified = new("application/json", ".json", MimeCategory.Text, IsVerifiedByMagicBytes: false);
   private static readonly MimeDetectionResult ResultTextUnverified = new("text/plain", ".txt", MimeCategory.Text, IsVerifiedByMagicBytes: false);
   private static readonly MimeDetectionResult ResultOctetStream = new("application/octet-stream", ".bin", MimeCategory.Binary, IsVerifiedByMagicBytes: false);

   private readonly MimePolicy _policy;

   /// <summary>Initializes a new <see cref="MagicMimeInspector"/> with the specified policy.</summary>
   public MagicMimeInspector(MimePolicy? policy = null)
   {
      _policy = policy ?? MimePolicy.Default;
   }

   /// <inheritdoc />
   public MimeDetectionResult Inspect(ReadOnlySpan<byte> headerBytes, ReadOnlySpan<char> fileNameOrKey = default)
   {
      if (!headerBytes.IsEmpty)
      {
         if (TryDetectBinarySignature(headerBytes, out var detected))
         {
            return detected;
         }

         if (TryDetectTextSignature(headerBytes, fileNameOrKey, out detected))
         {
            return detected;
         }
      }

      var extension = ExtractExtension(fileNameOrKey);

      if (!extension.IsEmpty && TryMapExtension(extension, out var extMime, out var extCategory, out var dangerous))
      {
         return new MimeDetectionResult(extMime, extension.ToString().ToLowerInvariant(), extCategory, IsVerifiedByMagicBytes: false, dangerous);
      }

      return ResultOctetStream;
   }

   /// <inheritdoc />
   public Result<MimeDetectionResult, StorageError> Verify(
      ReadOnlySpan<byte> headerBytes,
      BlobKey key,
      string? declaredContentType)
   {
      if (declaredContentType is not null && !StorageHeaderSanitizer.IsSafeOptionalContentType(declaredContentType))
      {
         return new(StorageError.InvalidArgument(
            "Declared Content-Type is malformed or contains invalid header characters.",
            key: key.Value));
      }

      var detected = Inspect(headerBytes, key.AsSpan());
      var normalizedDeclared = NormalizeMimeType(declaredContentType);

      if (_policy.BlockDangerousActiveWebContent && detected.IsPotentiallyDangerousWebContent)
      {
         return new(StorageError.DisallowedContentType(
            $"Payload detected as potentially dangerous active web content ('{detected.MimeType}').",
            key: key.Value));
      }

      if (_policy.EnforceMagicByteMatch && detected.IsVerifiedByMagicBytes)
      {
         if (normalizedDeclared is not null
            && !string.Equals(normalizedDeclared, "application/octet-stream", StringComparison.OrdinalIgnoreCase)
            && !AreCompatibleMimeTypes(detected.MimeType, normalizedDeclared))
         {
            return new(StorageError.MimeMismatch(
               $"Declared content type '{normalizedDeclared}' does not match detected magic-byte type '{detected.MimeType}'.",
               key: key.Value));
         }

         var keyExtension = key.GetExtension();

         if (!keyExtension.IsEmpty
            && TryMapExtension(keyExtension, out var extMime, out _, out _)
            && !AreCompatibleMimeTypes(detected.MimeType, NormalizeMimeType(extMime) ?? extMime))
         {
            return new(StorageError.MimeMismatch(
               $"File extension '{keyExtension.ToString()}' implies '{extMime}' but magic bytes detected '{detected.MimeType}'.",
               key: key.Value));
         }
      }
      else if (_policy.EnforceMagicByteMatch && !detected.IsVerifiedByMagicBytes)
      {
         var keyExtension = key.GetExtension();

         if (!keyExtension.IsEmpty
            && TryMapExtension(keyExtension, out var extMime, out _, out _)
            && RequiresMagicByteSignature(NormalizeMimeType(extMime) ?? extMime))
         {
            return new(StorageError.MimeMismatch(
               $"File extension '{keyExtension.ToString()}' requires valid '{extMime}' magic bytes, which were not present in the payload.",
               key: key.Value));
         }

         if (normalizedDeclared is not null && RequiresMagicByteSignature(normalizedDeclared))
         {
            return new(StorageError.MimeMismatch(
               $"Declared content type '{normalizedDeclared}' requires valid binary magic bytes, which were not present in the payload.",
               key: key.Value));
         }
      }

      var effectiveMime = detected.IsVerifiedByMagicBytes
         ? detected.MimeType
         : normalizedDeclared ?? detected.MimeType;
      var normalizedEffective = NormalizeMimeType(effectiveMime) ?? effectiveMime;

      if (_policy.BlockDangerousActiveWebContent
         && (IsActiveWebMime(normalizedEffective)
            || (string.Equals(normalizedEffective, "image/svg+xml", StringComparison.OrdinalIgnoreCase) && !detected.IsVerifiedByMagicBytes)))
      {
         return new(StorageError.DisallowedContentType(
            $"Active web content type '{normalizedEffective}' is blocked by MIME policy.",
            key: key.Value));
      }

      if (!_policy.AllowUnknownBinary && string.Equals(normalizedEffective, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
      {
         return new(StorageError.DisallowedContentType(
            "Unrecognized binary payloads (application/octet-stream) are blocked by MIME policy.",
            key: key.Value));
      }

      for (var i = 0; i < _policy.DeniedMimeTypes.Count; i++)
      {
         if (MimePolicy.MatchesPattern(normalizedEffective, _policy.DeniedMimeTypes[i]))
         {
            return new(StorageError.DisallowedContentType(
               $"Content type '{normalizedEffective}' is denied by MIME policy.",
               key: key.Value));
         }
      }

      if (_policy.AllowedMimeTypes.Count > 0)
      {
         var matched = false;

         for (var i = 0; i < _policy.AllowedMimeTypes.Count; i++)
         {
            if (MimePolicy.MatchesPattern(normalizedEffective, _policy.AllowedMimeTypes[i]))
            {
               matched = true;
               break;
            }
         }

         if (!matched)
         {
            return new(StorageError.DisallowedContentType(
               $"Content type '{normalizedEffective}' is not permitted by the configured allowlist.",
               key: key.Value));
         }
      }

      var finalResult = string.Equals(effectiveMime, detected.MimeType, StringComparison.OrdinalIgnoreCase)
         ? detected
         : detected with { MimeType = effectiveMime };

      return new(finalResult);
   }

   /// <summary>Normalizes a MIME content-type header by validating RFC 9110 tokens and stripping parameters such as <c>; charset=utf-8</c>.</summary>
   public static string? NormalizeMimeType(string? contentType)
   {
      if (string.IsNullOrWhiteSpace(contentType) || !StorageHeaderSanitizer.IsSafeOptionalContentType(contentType))
      {
         return null;
      }

      var span = contentType.AsSpan().Trim();
      var semicolon = span.IndexOf(';');

      if (semicolon >= 0)
      {
         span = span[..semicolon].Trim();
      }

      if (span.IsEmpty || span.IndexOf('/') <= 0)
      {
         return null;
      }

      return span.ToString().ToLowerInvariant();
   }

   /// <summary>Verifies a blob upload using <paramref name="inspector"/> while enforcing compressed-payload policy when <see cref="BlobPutOptions.ContentEncoding"/> is set.</summary>
   public static Result<MimeDetectionResult, StorageError> VerifyForOptions(
      IMimeInspector inspector,
      ReadOnlySpan<byte> headerBytes,
      BlobKey key,
      BlobPutOptions options)
   {
      ArgumentNullException.ThrowIfNull(inspector);
      ArgumentNullException.ThrowIfNull(options);

      if (options.ContentEncoding != ContentCompression.None && inspector is MagicMimeInspector magic)
      {
         return magic.VerifyCompressed(headerBytes, key, options.ContentType, options.ContentEncoding);
      }

      return inspector.Verify(headerBytes, key, options.ContentType);
   }

   /// <summary>
   /// Verifies a pre-compressed payload (such as <c>gzip</c>, <c>br</c>, or <c>zstd</c>) against both container magic bytes
   /// and the configured <see cref="MimePolicy"/> for its declared or extension-inferred underlying MIME type.
   /// </summary>
   public Result<MimeDetectionResult, StorageError> VerifyCompressed(
      ReadOnlySpan<byte> headerBytes,
      BlobKey key,
      string? declaredContentType,
      ContentCompression contentEncoding)
   {
      if (contentEncoding == ContentCompression.None)
      {
         return Verify(headerBytes, key, declaredContentType);
      }

      if (declaredContentType is not null && !StorageHeaderSanitizer.IsSafeOptionalContentType(declaredContentType))
      {
         return new(StorageError.InvalidArgument(
            "Declared Content-Type is malformed or contains invalid header characters.",
            key: key.Value));
      }

      var normalizedDeclared = NormalizeMimeType(declaredContentType);
      var keyExtension = key.GetExtension();
      string? extMime = null;
      var extCategory = MimeCategory.Binary;
      var extDangerous = false;

      if (!keyExtension.IsEmpty && TryMapExtension(keyExtension, out var mappedMime, out var mappedCategory, out var mappedDangerous))
      {
         extMime = NormalizeMimeType(mappedMime) ?? mappedMime;
         extCategory = mappedCategory;
         extDangerous = mappedDangerous;
      }

      var effectiveMime = normalizedDeclared ?? extMime ?? "application/octet-stream";

      if (_policy.BlockDangerousActiveWebContent
         && (extDangerous
            || IsActiveWebMime(effectiveMime)
            || string.Equals(effectiveMime, "image/svg+xml", StringComparison.OrdinalIgnoreCase)
            || (extMime is not null && (IsActiveWebMime(extMime) || string.Equals(extMime, "image/svg+xml", StringComparison.OrdinalIgnoreCase)))
            || IsExecutableMime(effectiveMime)
            || (extMime is not null && IsExecutableMime(extMime))))
      {
         return new(StorageError.DisallowedContentType(
            $"Compressed content type '{effectiveMime}' is blocked by MIME policy.",
            key: key.Value));
      }

      if (!_policy.AllowUnknownBinary && string.Equals(effectiveMime, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
      {
         return new(StorageError.DisallowedContentType(
            "Unrecognized binary payloads (application/octet-stream) are blocked by MIME policy.",
            key: key.Value));
      }

      for (var i = 0; i < _policy.DeniedMimeTypes.Count; i++)
      {
         if (MimePolicy.MatchesPattern(effectiveMime, _policy.DeniedMimeTypes[i])
            || (extMime is not null && MimePolicy.MatchesPattern(extMime, _policy.DeniedMimeTypes[i])))
         {
            return new(StorageError.DisallowedContentType(
               $"Content type '{effectiveMime}' is denied by MIME policy.",
               key: key.Value));
         }
      }

      if (_policy.AllowedMimeTypes.Count > 0)
      {
         var matched = false;

         for (var i = 0; i < _policy.AllowedMimeTypes.Count; i++)
         {
            if (MimePolicy.MatchesPattern(effectiveMime, _policy.AllowedMimeTypes[i]))
            {
               matched = true;
               break;
            }
         }

         if (!matched)
         {
            return new(StorageError.DisallowedContentType(
               $"Content type '{effectiveMime}' is not permitted by the configured allowlist.",
               key: key.Value));
         }
      }

      if (_policy.EnforceMagicByteMatch
         && normalizedDeclared is not null
         && !string.Equals(normalizedDeclared, "application/octet-stream", StringComparison.OrdinalIgnoreCase)
         && extMime is not null
         && !AreCompatibleMimeTypes(extMime, normalizedDeclared))
      {
         return new(StorageError.MimeMismatch(
            $"Declared content type '{normalizedDeclared}' does not match file extension '{keyExtension.ToString()}' ('{extMime}').",
            key: key.Value));
      }

      if (_policy.BlockDangerousActiveWebContent && !headerBytes.IsEmpty)
      {
         var rawDetected = Inspect(headerBytes);

         if (rawDetected.IsPotentiallyDangerousWebContent
            || IsActiveWebMime(rawDetected.MimeType)
            || IsExecutableMime(rawDetected.MimeType))
         {
            return new(StorageError.DisallowedContentType(
               $"Compressed payload contains uncompressed dangerous content ('{rawDetected.MimeType}').",
               key: key.Value));
         }
      }

      return new(new MimeDetectionResult(
         effectiveMime,
         keyExtension.IsEmpty ? ".bin" : keyExtension.ToString().ToLowerInvariant(),
         extCategory,
         IsVerifiedByMagicBytes: false,
         IsPotentiallyDangerousWebContent: false));
   }

   /// <summary>Returns <see langword="true"/> when a MIME type requires an isolating sandbox <c>Content-Security-Policy</c> header when served inline.</summary>
   public static bool RequiresSandboxCsp(string? contentType)
   {
      if (string.IsNullOrWhiteSpace(contentType))
      {
         return false;
      }

      var normalized = NormalizeMimeType(contentType);

      if (normalized is null)
      {
         return true;
      }

      return string.Equals(normalized, "text/html", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "image/svg+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "application/xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "text/xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "text/xsl", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "application/xhtml+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "text/javascript", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "application/javascript", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "application/x-javascript", StringComparison.OrdinalIgnoreCase)
         || string.Equals(normalized, "text/ecmascript", StringComparison.OrdinalIgnoreCase)
         || normalized.EndsWith("+xml", StringComparison.OrdinalIgnoreCase);
   }

   /// <summary>Maps a file extension to its standard MIME content type.</summary>
   public static string GetMimeTypeForExtension(ReadOnlySpan<char> fileNameOrExtension)
   {
      var ext = ExtractExtension(fileNameOrExtension);

      if (!ext.IsEmpty && TryMapExtension(ext, out var mime, out _, out _))
      {
         return mime;
      }

      return "application/octet-stream";
   }

   private static bool TryDetectBinarySignature(ReadOnlySpan<byte> b, [NotNullWhen(true)] out MimeDetectionResult? result)
   {
      if (b.Length >= 8
         && b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47
         && b[4] == 0x0D && b[5] == 0x0A && b[6] == 0x1A && b[7] == 0x0A)
      {
         result = ResultPng;
         return true;
      }

      if (b.Length >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF)
      {
         result = ResultJpeg;
         return true;
      }

      if (b.Length >= 6
         && b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8'
         && (b[4] == '7' || b[4] == '9') && b[5] == 'a')
      {
         result = ResultGif;
         return true;
      }

      if (b.Length >= 12
         && b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F')
      {
         if (b[8] == 'W' && b[9] == 'E' && b[10] == 'B' && b[11] == 'P')
         {
            result = ResultWebP;
            return true;
         }

         if (b[8] == 'W' && b[9] == 'A' && b[10] == 'V' && b[11] == 'E')
         {
            result = ResultWav;
            return true;
         }

         if (b[8] == 'A' && b[9] == 'V' && b[10] == 'I' && b[11] == ' ')
         {
            result = ResultAvi;
            return true;
         }
      }

      if (b.Length >= 12 && b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p')
      {
         var brand = b[8..12];

         if (BrandMatches(brand, "avif"u8) || BrandMatches(brand, "avis"u8) || ContainsCompatibleIsobmffBrand(b, "avif"u8))
         {
            result = ResultAvif;
            return true;
         }

         if (BrandMatches(brand, "heic"u8) || BrandMatches(brand, "heix"u8) || BrandMatches(brand, "hevc"u8) || BrandMatches(brand, "mif1"u8))
         {
            result = ResultHeif;
            return true;
         }

         if (BrandMatches(brand, "M4A "u8))
         {
            result = ResultM4a;
            return true;
         }

         if (BrandMatches(brand, "qt  "u8))
         {
            result = ResultMov;
            return true;
         }

         result = ResultMp4;
         return true;
      }

      if (IsValidBmpHeader(b))
      {
         result = ResultBmp;
         return true;
      }

      if (b.Length >= 4 && b[0] == 0x00 && b[1] == 0x00 && b[2] == 0x01 && b[3] == 0x00)
      {
         result = ResultIco;
         return true;
      }

      if (b.Length >= 4
         && ((b[0] == 0x49 && b[1] == 0x49 && b[2] == 0x2A && b[3] == 0x00)
            || (b[0] == 0x4D && b[1] == 0x4D && b[2] == 0x00 && b[3] == 0x2A)))
      {
         result = ResultTiff;
         return true;
      }

      if (b.Length >= 5 && b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F' && b[4] == '-')
      {
         result = ResultPdf;
         return true;
      }

      if (b.Length >= 4 && b[0] == 0x28 && b[1] == 0xB5 && b[2] == 0x2F && b[3] == 0xFD)
      {
         result = ResultZstd;
         return true;
      }

      if (b.Length >= 2 && b[0] == 0x1F && b[1] == 0x8B)
      {
         result = ResultGzip;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'P' && b[1] == 'K' && ((b[2] == 0x03 && b[3] == 0x04) || (b[2] == 0x05 && b[3] == 0x06)))
      {
         if (ContainsAscii(b, "word/"u8))
         {
            result = ResultDocx;
            return true;
         }

         if (ContainsAscii(b, "xl/"u8))
         {
            result = ResultXlsx;
            return true;
         }

         if (ContainsAscii(b, "ppt/"u8))
         {
            result = ResultPptx;
            return true;
         }

         if (ContainsAscii(b, "application/epub+zip"u8))
         {
            result = ResultEpub;
            return true;
         }

         result = ResultZip;
         return true;
      }

      if (b.Length >= 6 && b[0] == 0x37 && b[1] == 0x7A && b[2] == 0xBC && b[3] == 0xAF && b[4] == 0x27 && b[5] == 0x1C)
      {
         result = Result7z;
         return true;
      }

      if (b.Length >= 4 && b[0] == 0x00 && b[1] == 'a' && b[2] == 's' && b[3] == 'm')
      {
         result = ResultWasm;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == '2')
      {
         result = ResultWoff2;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == 'F')
      {
         result = ResultWoff;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'O' && b[1] == 'T' && b[2] == 'T' && b[3] == 'O')
      {
         result = ResultOtf;
         return true;
      }

      if (b.Length >= 4 && b[0] == 0x1A && b[1] == 0x45 && b[2] == 0xDF && b[3] == 0xA3)
      {
         if (ContainsAscii(b, "webm"u8))
         {
            result = ResultWebm;
            return true;
         }

         result = ResultMkv;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S')
      {
         result = ResultOgg;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'f' && b[1] == 'L' && b[2] == 'a' && b[3] == 'C')
      {
         result = ResultFlac;
         return true;
      }

      if ((b.Length >= 3 && b[0] == 'I' && b[1] == 'D' && b[2] == '3')
         || IsValidMp3FrameSync(b))
      {
         result = ResultMp3;
         return true;
      }

      if (b.Length >= 16 && b[..16].SequenceEqual("SQLite format 3\0"u8))
      {
         result = ResultSqlite;
         return true;
      }

      if (b.Length >= 4 && b[0] == 'M' && b[1] == 'Z' && !LooksLikeText(b))
      {
         result = ResultExe;
         return true;
      }

      if (b.Length >= 4 && b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F')
      {
         result = ResultElf;
         return true;
      }

      if (b.Length >= 4)
      {
         var magicBe = BinaryPrimitives.ReadUInt32BigEndian(b[..4]);

         if (magicBe is 0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE or 0xCAFEBABE)
         {
            result = ResultMachO;
            return true;
         }
      }

      result = null;
      return false;
   }

   private static bool TryDetectTextSignature(ReadOnlySpan<byte> rawBytes, ReadOnlySpan<char> fileNameOrKey, [NotNullWhen(true)] out MimeDetectionResult? result)
   {
      if (TryDecodeUtf16ToUtf8(rawBytes, out var decodedOwner, out var decodedLength))
      {
         using (decodedOwner)
         {
            return TryDetectUtf8TextSignature(decodedOwner.Span[..decodedLength], rawBytes.Length, fileNameOrKey, out result);
         }
      }

      return TryDetectUtf8TextSignature(rawBytes, rawBytes.Length, fileNameOrKey, out result);
   }

   private static bool TryDetectUtf8TextSignature(
      ReadOnlySpan<byte> rawBytes,
      int originalLength,
      ReadOnlySpan<char> fileNameOrKey,
      [NotNullWhen(true)] out MimeDetectionResult? result)
   {
      var ext = ExtractExtension(fileNameOrKey);
      var bytes = SkipUtf8BomAndWhitespace(rawBytes);

      if (bytes.IsEmpty)
      {
         if (originalLength >= RecommendedHeaderBytes
            && (ext.Equals(".svg", StringComparison.OrdinalIgnoreCase)
               || ext.Equals(".xml", StringComparison.OrdinalIgnoreCase)
               || ext.Equals(".html", StringComparison.OrdinalIgnoreCase)
               || ext.Equals(".htm", StringComparison.OrdinalIgnoreCase)))
         {
            result = ext.Equals(".svg", StringComparison.OrdinalIgnoreCase) ? ResultSvgDangerous : ResultHtmlDangerous;
            return true;
         }

         result = null;
         return false;
      }

      if (!LooksLikeText(bytes))
      {
         result = null;
         return false;
      }

      var markupStart = SkipLeadingMarkupProlog(bytes, out var sawDoctype, out var sawXmlPi, out var sawXmlStylesheet, out var sawUnclosedComment);

      if (sawUnclosedComment && (ext.Equals(".svg", StringComparison.OrdinalIgnoreCase) || ContainsAsciiIgnoreCase(bytes, "<svg"u8)))
      {
         result = ResultSvgDangerous;
         return true;
      }

      if (StartsWithAsciiIgnoreCase(markupStart, "<!doctype html"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<html"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<script"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<head"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<body"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<iframe"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<object"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<embed"u8)
         || StartsWithAsciiIgnoreCase(markupStart, "<meta"u8))
      {
         result = ResultHtmlDangerous;
         return true;
      }

      var isSvg = StartsWithAsciiIgnoreCase(markupStart, "<svg"u8)
         || ContainsNamespacedTag(bytes, "svg"u8)
         || ContainsAsciiIgnoreCase(bytes, "http://www.w3.org/2000/svg"u8)
         || ((sawXmlPi || sawDoctype || ext.Equals(".svg", StringComparison.OrdinalIgnoreCase))
            && ContainsAsciiIgnoreCase(bytes, "<svg"u8));

      if (isSvg)
      {
         var isDangerousSvg = sawDoctype
            || sawXmlStylesheet
            || sawUnclosedComment
            || !IsSvgRootClosed(bytes)
            || ContainsDangerousSvgContent(bytes);

         result = isDangerousSvg ? ResultSvgDangerous : ResultSvgSafe;
         return true;
      }

      if (sawXmlPi || sawXmlStylesheet || StartsWithAsciiIgnoreCase(markupStart, "<?xml"u8))
      {
         var isDangerousXml = sawDoctype
            || sawXmlStylesheet
            || sawUnclosedComment
            || ContainsAsciiIgnoreCase(bytes, "<!entity"u8)
            || ContainsAsciiIgnoreCase(bytes, "<!doctype"u8)
            || ContainsAsciiIgnoreCase(bytes, "<?xml-stylesheet"u8)
            || ContainsAsciiIgnoreCase(bytes, "<script"u8)
            || ContainsNamespacedTag(bytes, "script"u8)
            || ContainsAsciiIgnoreCase(bytes, "http://www.w3.org/1999/xhtml"u8)
            || ContainsAsciiIgnoreCase(bytes, "http://www.w3.org/2000/svg"u8)
            || ContainsEntityInsideXmlns(bytes)
            || ContainsHtmlEventHandlerAttribute(bytes);

         result = isDangerousXml ? ResultXmlDangerous : ResultXmlSafe;
         return true;
      }

      if (sawDoctype)
      {
         result = ResultHtmlDangerous;
         return true;
      }

      if (!ext.IsEmpty && TryMapExtension(ext, out var extMime, out var extCat, out var dangerous)
         && (extCat == MimeCategory.Text || string.Equals(extMime, "image/svg+xml", StringComparison.OrdinalIgnoreCase)))
      {
         if (string.Equals(extMime, "image/svg+xml", StringComparison.OrdinalIgnoreCase))
         {
            result = ResultSvgDangerous;
            return true;
         }

         result = new(extMime, ext.ToString().ToLowerInvariant(), extCat, IsVerifiedByMagicBytes: false, dangerous);
         return true;
      }

      if (bytes[0] == '{' || bytes[0] == '[')
      {
         result = ResultJsonUnverified;
         return true;
      }

      result = ResultTextUnverified;
      return true;
   }

   private static bool TryDecodeUtf16ToUtf8(ReadOnlySpan<byte> rawBytes, out SpanOwner<byte> utf8Owner, out int utf8Length)
   {
      utf8Owner = default;
      utf8Length = 0;

      if (rawBytes.Length < 4)
      {
         return false;
      }

      Encoding? encoding = null;
      var start = 0;

      if (rawBytes[0] == 0xFF && rawBytes[1] == 0xFE)
      {
         encoding = Encoding.Unicode;
         start = 2;
      }
      else if (rawBytes[0] == 0xFE && rawBytes[1] == 0xFF)
      {
         encoding = Encoding.BigEndianUnicode;
         start = 2;
      }
      else if (LooksLikeBomlessUtf16Markup(rawBytes, bigEndian: false))
      {
         encoding = Encoding.Unicode;
      }
      else if (LooksLikeBomlessUtf16Markup(rawBytes, bigEndian: true))
      {
         encoding = Encoding.BigEndianUnicode;
      }

      if (encoding is null)
      {
         return false;
      }

      var payloadLen = (rawBytes.Length - start) & ~1;

      if (payloadLen <= 0)
      {
         return false;
      }

      var payload = rawBytes.Slice(start, payloadLen);
      var charCount = encoding.GetCharCount(payload);
      using var charOwner = new SpanOwner<char>(charCount, clearArray: false);
      var actualChars = encoding.GetChars(payload, charOwner.Span);
      var maxUtf8 = Encoding.UTF8.GetMaxByteCount(actualChars);
      utf8Owner = new SpanOwner<byte>(maxUtf8, clearArray: false);
      utf8Length = Encoding.UTF8.GetBytes(charOwner.Span[..actualChars], utf8Owner.Span);
      return true;
   }

   private static bool ContainsCompatibleIsobmffBrand(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> targetBrand)
   {
      if (bytes.Length < 16)
      {
         return false;
      }

      var boxSize = BinaryPrimitives.ReadUInt32BigEndian(bytes[..4]);
      var scanEnd = (int)Math.Min(bytes.Length, boxSize < 16 ? 64u : Math.Min(boxSize, 128u));

      for (var offset = 16; offset + 4 <= scanEnd; offset += 4)
      {
         if (bytes.Slice(offset, 4).SequenceEqual(targetBrand))
         {
            return true;
         }
      }

      return false;
   }

   private static bool BrandMatches(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected)
      => actual.SequenceEqual(expected);

   private static ReadOnlySpan<byte> SkipUtf8BomAndWhitespace(ReadOnlySpan<byte> bytes)
   {
      if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
      {
         bytes = bytes[3..];
      }

      var i = 0;

      while (i < bytes.Length && bytes[i] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
      {
         i++;
      }

      return bytes[i..];
   }

   private static bool LooksLikeText(ReadOnlySpan<byte> bytes)
   {
      var limit = Math.Min(bytes.Length, 512);

      for (var i = 0; i < limit; i++)
      {
         var b = bytes[i];

         if (b == 0 || (b < 0x09) || (b is > 0x0D and < 0x20 && b != 0x1B))
         {
            return false;
         }
      }

      return true;
   }

   private static bool StartsWithAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> prefix)
   {
      if (haystack.Length < prefix.Length)
      {
         return false;
      }

      for (var i = 0; i < prefix.Length; i++)
      {
         if (ToLowerAscii(haystack[i]) != ToLowerAscii(prefix[i]))
         {
            return false;
         }
      }

      return true;
   }

   private static bool ContainsAscii(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
      => haystack.IndexOf(needle) >= 0;

   private static bool ContainsAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
   {
      if (needle.IsEmpty || haystack.Length < needle.Length)
      {
         return false;
      }

      var first = ToLowerAscii(needle[0]);
      var lastStart = haystack.Length - needle.Length;

      for (var i = 0; i <= lastStart; i++)
      {
         if (ToLowerAscii(haystack[i]) != first)
         {
            continue;
         }

         var matched = true;

         for (var j = 1; j < needle.Length; j++)
         {
            if (ToLowerAscii(haystack[i + j]) != ToLowerAscii(needle[j]))
            {
               matched = false;
               break;
            }
         }

         if (matched)
         {
            return true;
         }
      }

      return false;
   }

   private static byte ToLowerAscii(byte b) => b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;

   private static bool IsValidBmpHeader(ReadOnlySpan<byte> b)
   {
      if (b.Length < 26 || b[0] != 'B' || b[1] != 'M'
         || b[6] != 0 || b[7] != 0 || b[8] != 0 || b[9] != 0)
      {
         return false;
      }

      var dibHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(b[14..18]);
      return dibHeaderSize is 12 or 40 or 52 or 56 or 64 or 108 or 124;
   }

   private static bool IsValidMp3FrameSync(ReadOnlySpan<byte> b)
   {
      if (b.Length < 4 || b[0] != 0xFF)
      {
         return false;
      }

      if (b[1] is not (0xFB or 0xFA or 0xF3 or 0xF2 or 0xE3 or 0xE2))
      {
         return false;
      }

      var bitrateIndex = (b[2] >> 4) & 0x0F;
      var sampleRateIndex = (b[2] >> 2) & 0x03;
      return bitrateIndex is not (0 or 15) && sampleRateIndex != 3;
   }

   private static ReadOnlySpan<byte> SkipLeadingMarkupProlog(
      ReadOnlySpan<byte> bytes,
      out bool sawDoctype,
      out bool sawXmlPi,
      out bool sawXmlStylesheet,
      out bool sawUnclosedComment)
   {
      sawDoctype = false;
      sawXmlPi = false;
      sawXmlStylesheet = false;
      sawUnclosedComment = false;

      var current = bytes;

      while (!current.IsEmpty)
      {
         if (current.Length >= 4 && current[0] == '<' && current[1] == '!' && current[2] == '-' && current[3] == '-')
         {
            var endIdx = current[4..].IndexOf("-->"u8);

            if (endIdx < 0)
            {
               sawUnclosedComment = true;
               break;
            }

            current = SkipUtf8BomAndWhitespace(current[(4 + endIdx + 3)..]);
            continue;
         }

         if (current.Length >= 2 && current[0] == '<' && current[1] == '?')
         {
            if (StartsWithAsciiIgnoreCase(current, "<?xml-stylesheet"u8))
            {
               sawXmlStylesheet = true;
            }
            else if (StartsWithAsciiIgnoreCase(current, "<?xml"u8))
            {
               sawXmlPi = true;
            }

            var endIdx = current[2..].IndexOf("?>"u8);

            if (endIdx < 0)
            {
               sawUnclosedComment = true;
               break;
            }

            current = SkipUtf8BomAndWhitespace(current[(2 + endIdx + 2)..]);
            continue;
         }

         if (StartsWithAsciiIgnoreCase(current, "<!doctype"u8))
         {
            if (StartsWithAsciiIgnoreCase(current, "<!doctype html"u8))
            {
               break;
            }

            sawDoctype = true;
            var endIdx = FindDoctypeEnd(current);

            if (endIdx < 0)
            {
               sawUnclosedComment = true;
               break;
            }

            current = SkipUtf8BomAndWhitespace(current[(endIdx + 1)..]);
            continue;
         }

         break;
      }

      return current;
   }

   private static int FindDoctypeEnd(ReadOnlySpan<byte> span)
   {
      var bracketDepth = 0;

      for (var i = 0; i < span.Length; i++)
      {
         var b = span[i];

         if (b == (byte)'[')
         {
            bracketDepth++;
         }
         else if (b == (byte)']' && bracketDepth > 0)
         {
            bracketDepth--;
         }
         else if (b == (byte)'>' && bracketDepth == 0)
         {
            return i;
         }
      }

      return -1;
   }

   private static bool LooksLikeBomlessUtf16Markup(ReadOnlySpan<byte> rawBytes, bool bigEndian)
   {
      var limit = Math.Min(rawBytes.Length & ~1, 128);
      var i = 0;

      while (i + 1 < limit)
      {
         var low = bigEndian ? rawBytes[i + 1] : rawBytes[i];
         var high = bigEndian ? rawBytes[i] : rawBytes[i + 1];

         if (high != 0)
         {
            return false;
         }

         if (low is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
         {
            i += 2;
            continue;
         }

         if (low == (byte)'<' && i + 3 < rawBytes.Length)
         {
            var nextLow = bigEndian ? rawBytes[i + 3] : rawBytes[i + 2];
            var nextHigh = bigEndian ? rawBytes[i + 2] : rawBytes[i + 3];
            return nextHigh == 0 && nextLow != 0;
         }

         return false;
      }

      return false;
   }

   private static bool IsExecutableMime(string mime)
      => string.Equals(mime, "application/x-msdownload", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/x-executable", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/x-mach-binary", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/x-dosexec", StringComparison.OrdinalIgnoreCase);

   private static bool IsSvgRootClosed(ReadOnlySpan<byte> bytes)
   {
      var depth = 0;
      var sawSvgRoot = false;
      var i = 0;

      while (i < bytes.Length)
      {
         if (bytes[i] != (byte)'<')
         {
            i++;
            continue;
         }

         if (StartsWithAsciiIgnoreCase(bytes[i..], "<!--"u8))
         {
            var endComment = FindAsciiIgnoreCase(bytes[(i + 4)..], "-->"u8);

            if (endComment < 0)
            {
               return false;
            }

            i += 4 + endComment + 3;
            continue;
         }

         if (StartsWithAsciiIgnoreCase(bytes[i..], "<![cdata["u8))
         {
            var endCdata = FindAsciiIgnoreCase(bytes[(i + 9)..], "]]>"u8);

            if (endCdata < 0)
            {
               return false;
            }

            i += 9 + endCdata + 3;
            continue;
         }

         if (i + 1 < bytes.Length && bytes[i + 1] == (byte)'?')
         {
            var endPi = FindAsciiIgnoreCase(bytes[(i + 2)..], "?>"u8);

            if (endPi < 0)
            {
               return false;
            }

            i += 2 + endPi + 2;
            continue;
         }

         var tagEnd = FindTagClose(bytes, i + 1);

         if (tagEnd < 0)
         {
            return false;
         }

         var inner = bytes.Slice(i + 1, tagEnd - i - 1);
         var isClosing = !inner.IsEmpty && inner[0] == (byte)'/';

         if (isClosing)
         {
            inner = inner[1..];
         }

         var isSelfClosing = !isClosing && !inner.IsEmpty && inner[^1] == (byte)'/';

         if (IsSvgTagName(inner))
         {
            if (isClosing)
            {
               if (depth <= 0)
               {
                  return false;
               }

               depth--;

               if (depth == 0)
               {
                  return !HasTrailingNonWhitespaceMarkup(bytes[(tagEnd + 1)..]);
               }
            }
            else
            {
               sawSvgRoot = true;

               if (!isSelfClosing)
               {
                  depth++;
               }
               else if (depth == 0)
               {
                  return !HasTrailingNonWhitespaceMarkup(bytes[(tagEnd + 1)..]);
               }
            }
         }

         i = tagEnd + 1;
      }

      return sawSvgRoot && depth == 0;
   }

   private static int FindTagClose(ReadOnlySpan<byte> bytes, int start)
   {
      byte quote = 0;

      for (var i = start; i < bytes.Length; i++)
      {
         var b = bytes[i];

         if (quote != 0)
         {
            if (b == quote)
            {
               quote = 0;
            }

            continue;
         }

         if (b is (byte)'"' or (byte)'\'')
         {
            quote = b;
         }
         else if (b == (byte)'>')
         {
            return i;
         }
      }

      return -1;
   }

   private static bool IsSvgTagName(ReadOnlySpan<byte> inner)
   {
      var start = 0;

      while (start < inner.Length && inner[start] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
      {
         start++;
      }

      var end = start;

      while (end < inner.Length && (IsAsciiLetter(inner[end]) || (inner[end] >= (byte)'0' && inner[end] <= (byte)'9') || inner[end] is (byte)':' or (byte)'_' or (byte)'-' or (byte)'.'))
      {
         end++;
      }

      var name = inner[start..end];
      var colon = name.LastIndexOf((byte)':');

      if (colon >= 0)
      {
         name = name[(colon + 1)..];
      }

      return name.Length == 3
         && ToLowerAscii(name[0]) == (byte)'s'
         && ToLowerAscii(name[1]) == (byte)'v'
         && ToLowerAscii(name[2]) == (byte)'g';
   }

   private static bool HasTrailingNonWhitespaceMarkup(ReadOnlySpan<byte> trailing)
   {
      for (var i = 0; i < trailing.Length; i++)
      {
         if (trailing[i] is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
         {
            return true;
         }
      }

      return false;
   }

   private static bool ContainsEntityInsideXmlns(ReadOnlySpan<byte> bytes)
   {
      var pos = 0;

      while (pos < bytes.Length)
      {
         var idx = FindAsciiIgnoreCase(bytes[pos..], "xmlns"u8);

         if (idx < 0)
         {
            return false;
         }

         var cursor = pos + idx + 5;

         while (cursor < bytes.Length && bytes[cursor] != (byte)'=' && bytes[cursor] != (byte)'>' && bytes[cursor] != (byte)'<')
         {
            cursor++;
         }

         if (cursor < bytes.Length && bytes[cursor] == (byte)'=')
         {
            cursor++;

            while (cursor < bytes.Length && bytes[cursor] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
               cursor++;
            }

            if (cursor < bytes.Length && bytes[cursor] is (byte)'"' or (byte)'\'')
            {
               var quote = bytes[cursor++];
               var valStart = cursor;

               while (cursor < bytes.Length && bytes[cursor] != quote)
               {
                  cursor++;
               }

               if (ContainsAsciiIgnoreCase(bytes[valStart..cursor], "&#"u8))
               {
                  return true;
               }
            }
         }

         pos += idx + 5;
      }

      return false;
   }

   private static bool ContainsSchemeIgnoringControls(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> scheme)
   {
      if (scheme.IsEmpty || bytes.Length < scheme.Length)
      {
         return false;
      }

      var first = ToLowerAscii(scheme[0]);

      for (var i = 0; i < bytes.Length; i++)
      {
         if (ToLowerAscii(bytes[i]) != first)
         {
            continue;
         }

         var matched = 1;
         var j = i + 1;

         while (j < bytes.Length && matched < scheme.Length)
         {
            var b = bytes[j++];

            if (b <= 0x20)
            {
               continue;
            }

            if (ToLowerAscii(b) != ToLowerAscii(scheme[matched]))
            {
               break;
            }

            matched++;
         }

         if (matched == scheme.Length)
         {
            return true;
         }
      }

      return false;
   }

   private static int FindAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
   {
      if (needle.IsEmpty || haystack.Length < needle.Length)
      {
         return -1;
      }

      var first = ToLowerAscii(needle[0]);
      var lastStart = haystack.Length - needle.Length;

      for (var i = 0; i <= lastStart; i++)
      {
         if (ToLowerAscii(haystack[i]) != first)
         {
            continue;
         }

         var matched = true;

         for (var j = 1; j < needle.Length; j++)
         {
            if (ToLowerAscii(haystack[i + j]) != ToLowerAscii(needle[j]))
            {
               matched = false;
               break;
            }
         }

         if (matched)
         {
            return i;
         }
      }

      return -1;
   }

   private static bool ContainsNamespacedTag(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> localName)
   {
      for (var i = 0; i < bytes.Length - localName.Length - 2; i++)
      {
         if (bytes[i] != (byte)'<')
         {
            continue;
         }

         var j = i + 1;

         while (j < bytes.Length && (IsAsciiLetter(bytes[j]) || (bytes[j] >= (byte)'0' && bytes[j] <= (byte)'9') || bytes[j] is (byte)'_' or (byte)'-' or (byte)'.'))
         {
            j++;
         }

         if (j > i + 1 && j < bytes.Length && bytes[j] == (byte)':')
         {
            var afterColon = bytes[(j + 1)..];

            if (StartsWithAsciiIgnoreCase(afterColon, localName))
            {
               return true;
            }
         }
      }

      return false;
   }

   private static bool ContainsDangerousSvgContent(ReadOnlySpan<byte> bytes)
   {
      if (ContainsAsciiIgnoreCase(bytes, "<script"u8)
         || ContainsNamespacedTag(bytes, "script"u8)
         || ContainsAsciiIgnoreCase(bytes, "http://www.w3.org/1999/xhtml"u8)
         || ContainsSchemeIgnoringControls(bytes, "javascript:"u8)
         || ContainsSchemeIgnoringControls(bytes, "vbscript:"u8)
         || ContainsSchemeIgnoringControls(bytes, "data:text/html"u8)
         || ContainsSchemeIgnoringControls(bytes, "data:image/svg"u8)
         || ContainsAsciiIgnoreCase(bytes, "&#"u8)
         || ContainsAsciiIgnoreCase(bytes, "<foreignobject"u8)
         || ContainsNamespacedTag(bytes, "foreignobject"u8)
         || ContainsAsciiIgnoreCase(bytes, "<iframe"u8)
         || ContainsNamespacedTag(bytes, "iframe"u8)
         || ContainsAsciiIgnoreCase(bytes, "<object"u8)
         || ContainsNamespacedTag(bytes, "object"u8)
         || ContainsAsciiIgnoreCase(bytes, "<embed"u8)
         || ContainsNamespacedTag(bytes, "embed"u8)
         || ContainsAsciiIgnoreCase(bytes, "<animate"u8)
         || ContainsNamespacedTag(bytes, "animate"u8)
         || ContainsAsciiIgnoreCase(bytes, "<set"u8)
         || ContainsNamespacedTag(bytes, "set"u8)
         || ContainsAsciiIgnoreCase(bytes, "<use"u8)
         || ContainsNamespacedTag(bytes, "use"u8)
         || ContainsAsciiIgnoreCase(bytes, "<!entity"u8)
         || ContainsAsciiIgnoreCase(bytes, "<!doctype"u8)
         || ContainsAsciiIgnoreCase(bytes, "<?xml-stylesheet"u8))
      {
         return true;
      }

      return ContainsHtmlEventHandlerAttribute(bytes);
   }

   private static bool ContainsHtmlEventHandlerAttribute(ReadOnlySpan<byte> bytes)
   {
      for (var i = 1; i + 4 <= bytes.Length; i++)
      {
         var prev = bytes[i - 1];

         if (prev is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or (byte)'/' or (byte)'"' or (byte)'\''))
         {
            continue;
         }

         if (ToLowerAscii(bytes[i]) != (byte)'o' || ToLowerAscii(bytes[i + 1]) != (byte)'n')
         {
            continue;
         }

         var j = i + 2;

         while (j < bytes.Length && IsAsciiLetter(bytes[j]))
         {
            j++;
         }

         if (j == i + 2)
         {
            continue;
         }

         while (j < bytes.Length && bytes[j] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
         {
            j++;
         }

         if (j < bytes.Length && bytes[j] == (byte)'=')
         {
            return true;
         }
      }

      return false;
   }

   private static bool IsAsciiLetter(byte b)
      => (b >= (byte)'a' && b <= (byte)'z') || (b >= (byte)'A' && b <= (byte)'Z');

   private static bool RequiresMagicByteSignature(string mime)
      => mime.ToLowerInvariant() switch
      {
         "image/png" or "image/jpeg" or "image/jpg" or "image/gif" or "image/webp" or "image/avif"
            or "image/heif" or "image/bmp" or "image/x-icon" or "image/vnd.microsoft.icon" or "image/tiff"
            or "application/pdf" or "application/zip" or "application/gzip" or "application/zstd"
            or "application/x-7z-compressed" or "application/wasm" or "font/woff" or "font/woff2"
            or "font/otf" or "video/mp4" or "video/webm" or "video/quicktime" or "video/x-msvideo"
            or "video/x-matroska" or "audio/mpeg" or "audio/wav" or "audio/ogg" or "audio/flac"
            or "audio/mp4" or "application/vnd.sqlite3" => true,
         _ => false
      };

   private static bool IsActiveWebMime(string mime)
   {
      if (string.Equals(mime, "text/html", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/xhtml+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/mathml+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/rdf+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/atom+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/rss+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "application/xslt+xml", StringComparison.OrdinalIgnoreCase)
         || string.Equals(mime, "text/xsl", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      return mime.EndsWith("+xml", StringComparison.OrdinalIgnoreCase)
         && !string.Equals(mime, "image/svg+xml", StringComparison.OrdinalIgnoreCase);
   }

   private static bool AreCompatibleMimeTypes(string detected, string other)
   {
      if (string.Equals(detected, other, StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      if (string.Equals(detected, "image/jpeg", StringComparison.OrdinalIgnoreCase)
         && string.Equals(other, "image/jpg", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      if (string.Equals(detected, "image/x-icon", StringComparison.OrdinalIgnoreCase)
         && string.Equals(other, "image/vnd.microsoft.icon", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      if (string.Equals(detected, "application/xml", StringComparison.OrdinalIgnoreCase)
         && string.Equals(other, "text/xml", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      if (string.Equals(detected, "application/zip", StringComparison.OrdinalIgnoreCase)
         && (other.StartsWith("application/vnd.openxmlformats-", StringComparison.OrdinalIgnoreCase)
            || string.Equals(other, "application/epub+zip", StringComparison.OrdinalIgnoreCase)))
      {
         return true;
      }

      if (string.Equals(detected, "video/mp4", StringComparison.OrdinalIgnoreCase)
         && string.Equals(other, "audio/mp4", StringComparison.OrdinalIgnoreCase))
      {
         return true;
      }

      return false;
   }

   private static ReadOnlySpan<char> ExtractExtension(ReadOnlySpan<char> fileNameOrExtension)
   {
      if (fileNameOrExtension.IsEmpty)
      {
         return [];
      }

      var slash = fileNameOrExtension.LastIndexOfAny('/', '\\');
      var fileName = slash >= 0 ? fileNameOrExtension[(slash + 1)..] : fileNameOrExtension;
      var dot = fileName.LastIndexOf('.');
      return dot < 0 || dot == fileName.Length - 1 ? [] : fileName[dot..];
   }

   private static bool TryMapExtension(
      ReadOnlySpan<char> extension,
      out string mimeType,
      out MimeCategory category,
      out bool dangerous)
   {
      dangerous = false;

      if (extension.Equals(".png", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/png"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".jpg", StringComparison.OrdinalIgnoreCase) || extension.Equals(".jpeg", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/jpeg"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".gif", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/gif"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".webp", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/webp"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".avif", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/avif"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".heif", StringComparison.OrdinalIgnoreCase) || extension.Equals(".heic", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/heif"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".svg", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/svg+xml"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".ico", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/x-icon"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".bmp", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/bmp"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".tif", StringComparison.OrdinalIgnoreCase) || extension.Equals(".tiff", StringComparison.OrdinalIgnoreCase)) { mimeType = "image/tiff"; category = MimeCategory.Image; return true; }
      if (extension.Equals(".css", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/css; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".js", StringComparison.OrdinalIgnoreCase) || extension.Equals(".mjs", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/javascript; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".json", StringComparison.OrdinalIgnoreCase) || extension.Equals(".map", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/json; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".html", StringComparison.OrdinalIgnoreCase) || extension.Equals(".htm", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/html"; category = MimeCategory.Text; dangerous = true; return true; }
      if (extension.Equals(".txt", StringComparison.OrdinalIgnoreCase) || extension.Equals(".log", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/plain; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".md", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/markdown; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".csv", StringComparison.OrdinalIgnoreCase)) { mimeType = "text/csv; charset=utf-8"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".xml", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/xml"; category = MimeCategory.Text; return true; }
      if (extension.Equals(".wasm", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/wasm"; category = MimeCategory.Binary; return true; }
      if (extension.Equals(".woff2", StringComparison.OrdinalIgnoreCase)) { mimeType = "font/woff2"; category = MimeCategory.Font; return true; }
      if (extension.Equals(".woff", StringComparison.OrdinalIgnoreCase)) { mimeType = "font/woff"; category = MimeCategory.Font; return true; }
      if (extension.Equals(".ttf", StringComparison.OrdinalIgnoreCase)) { mimeType = "font/ttf"; category = MimeCategory.Font; return true; }
      if (extension.Equals(".otf", StringComparison.OrdinalIgnoreCase)) { mimeType = "font/otf"; category = MimeCategory.Font; return true; }
      if (extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/pdf"; category = MimeCategory.Document; return true; }
      if (extension.Equals(".mp4", StringComparison.OrdinalIgnoreCase)) { mimeType = "video/mp4"; category = MimeCategory.Video; return true; }
      if (extension.Equals(".webm", StringComparison.OrdinalIgnoreCase)) { mimeType = "video/webm"; category = MimeCategory.Video; return true; }
      if (extension.Equals(".mov", StringComparison.OrdinalIgnoreCase)) { mimeType = "video/quicktime"; category = MimeCategory.Video; return true; }
      if (extension.Equals(".mp3", StringComparison.OrdinalIgnoreCase)) { mimeType = "audio/mpeg"; category = MimeCategory.Audio; return true; }
      if (extension.Equals(".wav", StringComparison.OrdinalIgnoreCase)) { mimeType = "audio/wav"; category = MimeCategory.Audio; return true; }
      if (extension.Equals(".ogg", StringComparison.OrdinalIgnoreCase)) { mimeType = "audio/ogg"; category = MimeCategory.Audio; return true; }
      if (extension.Equals(".flac", StringComparison.OrdinalIgnoreCase)) { mimeType = "audio/flac"; category = MimeCategory.Audio; return true; }
      if (extension.Equals(".zip", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/zip"; category = MimeCategory.Archive; return true; }
      if (extension.Equals(".gz", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/gzip"; category = MimeCategory.Archive; return true; }
      if (extension.Equals(".zst", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/zstd"; category = MimeCategory.Archive; return true; }
      if (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)) { mimeType = "application/x-msdownload"; category = MimeCategory.Executable; dangerous = true; return true; }

      mimeType = string.Empty;
      category = MimeCategory.Binary;
      return false;
   }
}
