using Microsoft.CodeAnalysis;

namespace Beskar.Storage.Generator;

public sealed partial class StorageGenerator
{
   private const string Category = "Beskar.Storage";

   internal static readonly DiagnosticDescriptor TypeMustBePartial = new(
      id: "BSST001",
      title: "Storage catalog type must be partial",
      messageFormat: "Type '{0}' annotated with [StorageBucket] or [MediaPreset] must be declared partial",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidBucketName = new(
      id: "BSST002",
      title: "Invalid storage bucket name",
      messageFormat: "Storage bucket name '{0}' must be non-empty and contain at least one letter or digit",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor DuplicateBucketName = new(
      id: "BSST003",
      title: "Duplicate storage bucket name",
      messageFormat: "Storage bucket '{0}' is declared more than once on '{1}'",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidMaxBytes = new(
      id: "BSST004",
      title: "Invalid bucket max bytes",
      messageFormat: "Storage bucket '{0}' has invalid MaxBytes value '{1}'; it must be zero or positive",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidOrDuplicatePresetName = new(
      id: "BSST005",
      title: "Invalid or duplicate media preset name",
      messageFormat: "Media preset name '{0}' on '{1}' is invalid or declared more than once",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidPresetParameters = new(
      id: "BSST006",
      title: "Invalid media preset parameters",
      messageFormat: "Media preset '{0}' has invalid parameters (Width/Height >= 0 with at least one > 0, Quality 1..100, positive ResponsiveWidths, BlurSigma 0..50, valid Mode/Format)",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor GenericCatalogNotSupported = new(
      id: "BSST007",
      title: "Generic storage catalog types are not supported",
      messageFormat: "Type '{0}' annotated with [StorageBucket] or [MediaPreset] cannot declare generic type parameters",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor FileLocalCatalogNotSupported = new(
      id: "BSST008",
      title: "File-local storage catalog types are not supported",
      messageFormat: "Type '{0}' cannot use the 'file' modifier because source generation emits a separate partial file",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidBucketKeyPrefix = new(
      id: "BSST009",
      title: "Invalid storage bucket key prefix",
      messageFormat: "Storage bucket '{0}' has an unsafe or invalid KeyPrefix '{1}'",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidBucketStoreName = new(
      id: "BSST010",
      title: "Invalid storage bucket store name",
      messageFormat: "Storage bucket '{0}' has an invalid StoreName '{1}'; store names must be 1..63 lowercase ASCII letters, digits, hyphens, or underscores starting and ending with a letter or digit",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor InvalidBucketCacheControl = new(
      id: "BSST011",
      title: "Invalid bucket Cache-Control header",
      messageFormat: "Storage bucket '{0}' has an unsafe DefaultCacheControl value containing forbidden control or non-ASCII characters",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   internal static readonly DiagnosticDescriptor MemberNameCollision = new(
      id: "BSST012",
      title: "Generated storage member name collision",
      messageFormat: "Generated identifier '{0}' collides with enclosing or reserved member name on '{1}'",
      category: Category,
      defaultSeverity: DiagnosticSeverity.Error,
      isEnabledByDefault: true);

   private static readonly Dictionary<string, DiagnosticDescriptor> DiagnosticsMap = new(StringComparer.Ordinal)
   {
      [TypeMustBePartial.Id] = TypeMustBePartial,
      [InvalidBucketName.Id] = InvalidBucketName,
      [DuplicateBucketName.Id] = DuplicateBucketName,
      [InvalidMaxBytes.Id] = InvalidMaxBytes,
      [InvalidOrDuplicatePresetName.Id] = InvalidOrDuplicatePresetName,
      [InvalidPresetParameters.Id] = InvalidPresetParameters,
      [GenericCatalogNotSupported.Id] = GenericCatalogNotSupported,
      [FileLocalCatalogNotSupported.Id] = FileLocalCatalogNotSupported,
      [InvalidBucketKeyPrefix.Id] = InvalidBucketKeyPrefix,
      [InvalidBucketStoreName.Id] = InvalidBucketStoreName,
      [InvalidBucketCacheControl.Id] = InvalidBucketCacheControl,
      [MemberNameCollision.Id] = MemberNameCollision
   };
}
