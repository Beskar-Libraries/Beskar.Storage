using System.Globalization;
using System.Text;
using Beskar.Storage.Generator.Helpers.Diagnostics;
using Beskar.Storage.Generator.Helpers.Memory;
using Beskar.Storage.Generator.Models;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Beskar.Storage.Generator;

public sealed partial class StorageGenerator
{
   private const int MaxKeyUtf8Bytes = 1024;
   private const int MaxKeySegmentDepth = 64;
   private const int MaxStoreNameLength = 63;

   private static MaybeSpec<StorageCatalogSpec> TransformCatalogFromBucketAttribute(
      GeneratorAttributeSyntaxContext context,
      CancellationToken ct)
      => TransformCatalogCore(context, skipIfHasBucketAttribute: false, ct);

   private static MaybeSpec<StorageCatalogSpec> TransformCatalogFromPresetOnlyAttribute(
      GeneratorAttributeSyntaxContext context,
      CancellationToken ct)
      => TransformCatalogCore(context, skipIfHasBucketAttribute: true, ct);

   private static MaybeSpec<StorageCatalogSpec> TransformCatalogCore(
      GeneratorAttributeSyntaxContext context,
      bool skipIfHasBucketAttribute,
      CancellationToken ct)
   {
      ct.ThrowIfCancellationRequested();

      if (context.TargetSymbol is not INamedTypeSymbol typeSymbol
         || typeSymbol.TypeKind != TypeKind.Class
         || context.TargetNode is not TypeDeclarationSyntax typeSyntax)
      {
         return DiagnosticBuilder<StorageCatalogSpec>.CreateEmpty();
      }

      if (skipIfHasBucketAttribute && HasStorageBucketAttribute(typeSymbol))
      {
         return DiagnosticBuilder<StorageCatalogSpec>.CreateEmpty();
      }

      if (typeSymbol.DeclaringSyntaxReferences.Length > 1
         && !IsCanonicalPartialDeclaration(typeSymbol, typeSyntax, matchBucket: !skipIfHasBucketAttribute, ct))
      {
         return DiagnosticBuilder<StorageCatalogSpec>.CreateEmpty();
      }

      using var builder = DiagnosticBuilder<StorageCatalogSpec>.Create();
      var location = typeSyntax.Identifier.GetLocation();

      if (typeSymbol.TypeParameters.Length > 0 || HasGenericContainingType(typeSymbol))
      {
         builder.Add(GenericCatalogNotSupported.Id, location, typeSymbol.Name);
         return builder.Build();
      }

      if (typeSymbol.IsFileLocal || HasFileLocalContainingType(typeSymbol))
      {
         builder.Add(FileLocalCatalogNotSupported.Id, location, typeSymbol.Name);
         return builder.Build();
      }

      if (!IsPartialDeclaration(typeSyntax))
      {
         builder.Add(TypeMustBePartial.Id, location, typeSymbol.Name);
         return builder.Build();
      }

      var nonPartialContaining = FindFirstNonPartialContainingType(typeSymbol, ct);

      if (nonPartialContaining is not null)
      {
         builder.Add(TypeMustBePartial.Id, location, nonPartialContaining.Name);
         return builder.Build();
      }

      var buckets = new List<StorageBucketSpec>();
      var presets = new List<MediaPresetSpec>();
      var seenBucketIdentifiers = new HashSet<string>(StringComparer.Ordinal);
      var seenPresetIdentifiers = new HashSet<string>(StringComparer.Ordinal);

      var attributes = typeSymbol.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         ct.ThrowIfCancellationRequested();
         var attr = attributes[i];
         var attrClass = attr.AttributeClass;

         if (attrClass is null)
         {
            continue;
         }

         var isBucket = IsStorageBucketAttribute(attrClass);
         var isPreset = !isBucket && IsMediaPresetAttribute(attrClass);

         if (!isBucket && !isPreset)
         {
            continue;
         }

         var attrLocation = attr.ApplicationSyntaxReference is not null
            ? attr.ApplicationSyntaxReference.GetSyntax(ct).GetLocation()
            : location;

         if (isBucket)
         {
            ParseBucketAttribute(attr, typeSymbol, attrLocation, seenBucketIdentifiers, buckets, builder);
         }
         else
         {
            ParsePresetAttribute(attr, typeSymbol.Name, attrLocation, seenPresetIdentifiers, presets, builder);
         }
      }

      if (presets.Count > 0 && seenBucketIdentifiers.Contains("Presets"))
      {
         builder.Add(DuplicateBucketName.Id, location, "Presets", typeSymbol.Name);
      }

      if (presets.Count > 0 && string.Equals(typeSymbol.Name, "Presets", StringComparison.Ordinal))
      {
         builder.Add(MemberNameCollision.Id, location, "Presets", typeSymbol.Name);
      }

      if (builder.HasDiagnostics || (buckets.Count == 0 && presets.Count == 0))
      {
         return builder.Build();
      }

      var containingTypes = CollectContainingTypes(typeSymbol);
      var ns = typeSymbol.ContainingNamespace is null || typeSymbol.ContainingNamespace.IsGlobalNamespace
         ? null
         : typeSymbol.ContainingNamespace.ToDisplayString();

      var accessibility = FormatAccessibility(typeSymbol.DeclaredAccessibility);
      var modifiers = typeSymbol.IsStatic
         ? "static "
         : typeSymbol.IsSealed
            ? "sealed "
            : typeSymbol.IsAbstract
               ? "abstract "
               : string.Empty;
      var typeKeyword = typeSymbol.IsRecord ? "record" : "class";

      var hintName = BuildHintName(ns, containingTypes, typeSymbol.Name);

      var spec = new StorageCatalogSpec(
         ns,
         accessibility,
         modifiers,
         typeKeyword,
         typeSymbol.Name,
         hintName,
         containingTypes,
         buckets.ToArray(),
         presets.ToArray());

      return builder.Build(spec);
   }

   private static bool IsCanonicalPartialDeclaration(
      INamedTypeSymbol typeSymbol,
      TypeDeclarationSyntax currentSyntax,
      bool matchBucket,
      CancellationToken ct)
   {
      var attributes = typeSymbol.GetAttributes();

      for (var i = 0; i < attributes.Length; i++)
      {
         var attr = attributes[i];
         var matched = matchBucket
            ? IsStorageBucketAttribute(attr.AttributeClass)
            : IsMediaPresetAttribute(attr.AttributeClass);

         if (!matched || attr.ApplicationSyntaxReference is null)
         {
            continue;
         }

         var attrSyntax = attr.ApplicationSyntaxReference.GetSyntax(ct);
         var ownerType = attrSyntax.Parent?.Parent as TypeDeclarationSyntax;

         if (ownerType is null)
         {
            continue;
         }

         return ownerType.SyntaxTree == currentSyntax.SyntaxTree
            && ownerType.Span == currentSyntax.Span;
      }

      return true;
   }

   private static void ParseBucketAttribute(
      AttributeData attr,
      INamedTypeSymbol typeSymbol,
      Location location,
      HashSet<string> seenIds,
      List<StorageBucketSpec> buckets,
      DiagnosticBuilder<StorageCatalogSpec> builder)
   {
      var typeName = typeSymbol.Name;
      var rawName = attr.ConstructorArguments.Length > 0 && attr.ConstructorArguments[0].Value is string s ? s : string.Empty;

      if (string.IsNullOrWhiteSpace(rawName) || !ContainsAlphaNum(rawName))
      {
         builder.Add(InvalidBucketName.Id, location, rawName);
         return;
      }

      var pascal = ToPascalIdentifier(rawName);
      var hasError = false;

      if (!seenIds.Add(pascal))
      {
         builder.Add(DuplicateBucketName.Id, location, rawName, typeName);
         hasError = true;
      }

      if (string.Equals(pascal, typeName, StringComparison.Ordinal)
         || IsReservedBucketMemberName(pascal)
         || (typeSymbol.IsRecord && IsSynthesizedRecordMemberName(typeSymbol, pascal)))
      {
         builder.Add(MemberNameCollision.Id, location, pascal, typeName);
         hasError = true;
      }

      string? storeName = null;
      var storeNameSpecified = false;
      string? keyPrefix = null;
      var keyPrefixSpecified = false;
      long maxBytes = 0;
      string[] allowedMimes = [];
      string? cacheControl = null;

      foreach (var named in attr.NamedArguments)
      {
         switch (named.Key)
         {
            case "StoreName":
               storeName = named.Value.Value as string;
               storeNameSpecified = !named.Value.IsNull;
               break;
            case "KeyPrefix":
               keyPrefix = named.Value.Value as string;
               keyPrefixSpecified = !named.Value.IsNull;
               break;
            case "MaxBytes":
               if (named.Value.Value is long mb)
               {
                  maxBytes = mb;
               }
               break;
            case "AllowedMimeTypes":
               if (!named.Value.IsNull && named.Value.Kind == TypedConstantKind.Array)
               {
                  var list = new List<string>(named.Value.Values.Length);

                  for (var j = 0; j < named.Value.Values.Length; j++)
                  {
                     if (named.Value.Values[j].Value is string mime && !string.IsNullOrWhiteSpace(mime))
                     {
                        list.Add(mime);
                     }
                  }

                  allowedMimes = list.ToArray();
               }
               break;
            case "DefaultCacheControl":
               cacheControl = named.Value.Value as string;
               break;
         }
      }

      if (maxBytes < 0)
      {
         builder.Add(InvalidMaxBytes.Id, location, rawName, maxBytes.ToString(CultureInfo.InvariantCulture));
         hasError = true;
      }

      if (storeNameSpecified && !IsValidStoreName(storeName ?? string.Empty))
      {
         builder.Add(InvalidBucketStoreName.Id, location, rawName, storeName ?? string.Empty);
         hasError = true;
      }

      if (keyPrefixSpecified && !IsSafeKeyPrefix(keyPrefix ?? string.Empty))
      {
         builder.Add(InvalidBucketKeyPrefix.Id, location, rawName, keyPrefix ?? string.Empty);
         hasError = true;
      }

      if (cacheControl is not null && !IsSafeHeaderValue(cacheControl))
      {
         builder.Add(InvalidBucketCacheControl.Id, location, rawName);
         hasError = true;
      }

      if (hasError)
      {
         return;
      }

      buckets.Add(new StorageBucketSpec(
         rawName,
         pascal,
         storeNameSpecified ? storeName : null,
         keyPrefixSpecified ? keyPrefix : null,
         maxBytes,
         allowedMimes,
         string.IsNullOrWhiteSpace(cacheControl) ? null : cacheControl));
   }

   private static void ParsePresetAttribute(
      AttributeData attr,
      string typeName,
      Location location,
      HashSet<string> seenIds,
      List<MediaPresetSpec> presets,
      DiagnosticBuilder<StorageCatalogSpec> builder)
   {
      var rawName = attr.ConstructorArguments.Length > 0 && attr.ConstructorArguments[0].Value is string s ? s : string.Empty;

      if (string.IsNullOrWhiteSpace(rawName) || !ContainsAlphaNum(rawName))
      {
         builder.Add(InvalidOrDuplicatePresetName.Id, location, rawName, typeName);
         return;
      }

      var pascal = ToPascalIdentifier(rawName);

      if (!seenIds.Add(pascal))
      {
         builder.Add(InvalidOrDuplicatePresetName.Id, location, rawName, typeName);
         return;
      }

      if (string.Equals(pascal, "All", StringComparison.Ordinal) || string.Equals(pascal, "Presets", StringComparison.Ordinal))
      {
         builder.Add(MemberNameCollision.Id, location, pascal, typeName);
         return;
      }

      var width = 0;
      var height = 0;
      byte mode = 3;
      var quality = 82;
      byte format = 0;
      int[] widths = [];
      var sizes = "100vw";
      var sharpen = false;
      var blurSigma = 0.0;
      var hasInvalidResponsiveWidth = false;

      foreach (var named in attr.NamedArguments)
      {
         switch (named.Key)
         {
            case "Width":
               if (named.Value.Value is int w)
               {
                  width = w;
               }
               break;
            case "Height":
               if (named.Value.Value is int h)
               {
                  height = h;
               }
               break;
            case "Mode":
               if (named.Value.Value is byte m)
               {
                  mode = m;
               }
               break;
            case "Quality":
               if (named.Value.Value is int q)
               {
                  quality = q;
               }
               break;
            case "Format":
               if (named.Value.Value is byte f)
               {
                  format = f;
               }
               break;
            case "ResponsiveWidths":
               if (!named.Value.IsNull && named.Value.Kind == TypedConstantKind.Array)
               {
                  var list = new List<int>(named.Value.Values.Length);

                  for (var j = 0; j < named.Value.Values.Length; j++)
                  {
                     if (named.Value.Values[j].Value is int rw)
                     {
                        if (rw <= 0)
                        {
                           hasInvalidResponsiveWidth = true;
                        }
                        else
                        {
                           list.Add(rw);
                        }
                     }
                  }

                  widths = list.ToArray();
               }
               break;
            case "DefaultSizes":
               if (named.Value.Value is string ds && !string.IsNullOrWhiteSpace(ds))
               {
                  sizes = ds;
               }
               break;
            case "Sharpen":
               if (named.Value.Value is bool sharpenValue)
               {
                  sharpen = sharpenValue;
               }
               break;
            case "BlurSigma":
               if (named.Value.Value is double blurValue)
               {
                  blurSigma = blurValue;
               }
               break;
         }
      }

      if (width < 0
         || height < 0
         || (width == 0 && height == 0)
         || quality is < 1 or > 100
         || mode > 4
         || format > 5
         || hasInvalidResponsiveWidth
         || double.IsNaN(blurSigma)
         || double.IsInfinity(blurSigma)
         || blurSigma is < 0.0 or > 50.0)
      {
         builder.Add(InvalidPresetParameters.Id, location, rawName);
         return;
      }

      var normalizedBlur = blurSigma == 0.0 ? 0.0 : blurSigma;

      presets.Add(new MediaPresetSpec(
         rawName,
         pascal,
         width,
         height,
         mode,
         quality,
         format,
         widths,
         sizes,
         sharpen,
         normalizedBlur));
   }

   private static bool HasGenericContainingType(INamedTypeSymbol symbol)
   {
      var current = symbol.ContainingType;

      while (current is not null)
      {
         if (current.TypeParameters.Length > 0)
         {
            return true;
         }

         current = current.ContainingType;
      }

      return false;
   }

   private static bool HasFileLocalContainingType(INamedTypeSymbol symbol)
   {
      var current = symbol.ContainingType;

      while (current is not null)
      {
         if (current.IsFileLocal)
         {
            return true;
         }

         current = current.ContainingType;
      }

      return false;
   }

   private static bool IsValidStoreName(string storeName)
   {
      if (storeName.Length is 0 or > MaxStoreNameLength)
      {
         return false;
      }

      if (!IsLowerAlphaNum(storeName[0]) || !IsLowerAlphaNum(storeName[storeName.Length - 1]))
      {
         return false;
      }

      for (var i = 0; i < storeName.Length; i++)
      {
         var ch = storeName[i];

         if (!IsLowerAlphaNum(ch) && ch != '-' && ch != '_')
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsSafeKeyPrefix(string prefix)
   {
      var trimmed = prefix.AsSpan().Trim('/');

      if (trimmed.IsEmpty)
      {
         return false;
      }

      var utf8Bytes = Encoding.UTF8.GetByteCount(trimmed.ToString());

      if (utf8Bytes is 0 or > MaxKeyUtf8Bytes - 2)
      {
         return false;
      }

      var segmentStart = 0;
      var segmentCount = 0;

      for (var i = 0; i <= trimmed.Length; i++)
      {
         var atEnd = i == trimmed.Length;

         if (!atEnd)
         {
            var ch = trimmed[i];

            if (char.IsHighSurrogate(ch))
            {
               if (i + 1 >= trimmed.Length || !char.IsLowSurrogate(trimmed[i + 1]))
               {
                  return false;
               }
            }
            else if (char.IsLowSurrogate(ch))
            {
               if (i == 0 || !char.IsHighSurrogate(trimmed[i - 1]))
               {
                  return false;
               }
            }

            if (ch == '\\'
               || ch == '\0'
               || ch == '?'
               || ch == '#'
               || ch == ':'
               || ch == '*'
               || ch == '"'
               || ch == '<'
               || ch == '>'
               || ch == '|'
               || char.IsControl(ch)
               || IsBidiOverrideChar(ch))
            {
               return false;
            }
         }

         if (!atEnd && trimmed[i] != '/')
         {
            continue;
         }

         var segment = trimmed.Slice(segmentStart, i - segmentStart);

         if (segment.IsEmpty)
         {
            return false;
         }

         segmentCount++;

         if (segmentCount > MaxKeySegmentDepth - 1)
         {
            return false;
         }

         if ((segment.Length == 1 && segment[0] == '.')
            || (segment.Length == 2 && segment[0] == '.' && segment[1] == '.'))
         {
            return false;
         }

         if (segment[0] == ' ' || segment[segment.Length - 1] == ' ' || segment[segment.Length - 1] == '.')
         {
            return false;
         }

         if (IsWindowsReservedSegment(segment))
         {
            return false;
         }

         segmentStart = i + 1;
      }

      return true;
   }

   private static bool IsBidiOverrideChar(char ch)
      => ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200E' or '\u200F' or '\u061C';

   private static bool IsWindowsReservedSegment(ReadOnlySpan<char> segment)
   {
      var dot = segment.IndexOf('.');
      var stem = (dot >= 0 ? segment.Slice(0, dot) : segment).TrimEnd(' ');

      if (stem.Length == 3)
      {
         return EqualsAsciiIgnoreCase(stem, "CON")
            || EqualsAsciiIgnoreCase(stem, "PRN")
            || EqualsAsciiIgnoreCase(stem, "AUX")
            || EqualsAsciiIgnoreCase(stem, "NUL");
      }

      if (stem.Length == 4)
      {
         var last = stem[3];

         if (last is (< '1' or > '9') and not '\u00B9' and not '\u00B2' and not '\u00B3')
         {
            return false;
         }

         var prefix = stem.Slice(0, 3);
         return EqualsAsciiIgnoreCase(prefix, "COM") || EqualsAsciiIgnoreCase(prefix, "LPT");
      }

      if (stem.Length == 6)
      {
         return EqualsAsciiIgnoreCase(stem, "CONIN$");
      }

      if (stem.Length == 7)
      {
         return EqualsAsciiIgnoreCase(stem, "CONOUT$");
      }

      return false;
   }

   private static bool IsSafeHeaderValue(string value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch != '\t' && (ch < 0x20 || ch > 0x7E))
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsSynthesizedRecordMemberName(INamedTypeSymbol typeSymbol, string identifier)
   {
      if (identifier is "Equals"
         or "GetHashCode"
         or "ToString"
         or "EqualityContract"
         or "PrintMembers")
      {
         return true;
      }

      if (identifier == "Deconstruct")
      {
         var members = typeSymbol.GetMembers("Deconstruct");

         for (var i = 0; i < members.Length; i++)
         {
            if (members[i] is IMethodSymbol)
            {
               return true;
            }
         }
      }

      return false;
   }

   private static bool IsReservedBucketMemberName(string identifier)
      => identifier is "BucketName"
         or "StoreName"
         or "KeyPrefix"
         or "MaxBytes"
         or "DefaultCacheControl"
         or "AllowedMimeTypes"
         or "ResolveKey"
         or "CreatePutOptions"
         or "PutAsync"
         or "OpenReadAsync"
         or "GetMetadataAsync"
         or "DeleteAsync"
         or "CreatePresignedUrlAsync";

   private static bool EqualsAsciiIgnoreCase(ReadOnlySpan<char> value, string upperAscii)
   {
      if (value.Length != upperAscii.Length)
      {
         return false;
      }

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch >= 'a' && ch <= 'z')
         {
            ch = (char)(ch - 32);
         }

         if (ch != upperAscii[i])
         {
            return false;
         }
      }

      return true;
   }

   private static bool IsLowerAlphaNum(char ch)
      => ch is (>= 'a' and <= 'z') or (>= '0' and <= '9');

   private static bool IsPartialDeclaration(TypeDeclarationSyntax syntax)
   {
      for (var i = 0; i < syntax.Modifiers.Count; i++)
      {
         if (syntax.Modifiers[i].IsKind(SyntaxKind.PartialKeyword))
         {
            return true;
         }
      }

      return false;
   }

   private static INamedTypeSymbol? FindFirstNonPartialContainingType(INamedTypeSymbol symbol, CancellationToken ct)
   {
      var current = symbol.ContainingType;

      while (current is not null)
      {
         ct.ThrowIfCancellationRequested();
         var anyPartial = false;

         for (var i = 0; i < current.DeclaringSyntaxReferences.Length; i++)
         {
            if (current.DeclaringSyntaxReferences[i].GetSyntax(ct) is TypeDeclarationSyntax tds && IsPartialDeclaration(tds))
            {
               anyPartial = true;
               break;
            }
         }

         if (!anyPartial)
         {
            return current;
         }

         current = current.ContainingType;
      }

      return null;
   }

   private static SequenceArray<ContainingTypeSpec> CollectContainingTypes(INamedTypeSymbol symbol)
   {
      var stack = new List<ContainingTypeSpec>();
      var current = symbol.ContainingType;

      while (current is not null)
      {
         var keyword = current.TypeKind switch
         {
            TypeKind.Struct => current.IsRecord ? "record struct" : "struct",
            TypeKind.Interface => "interface",
            _ => current.IsRecord ? "record class" : "class"
         };

         var mods = current.IsStatic
            ? "static "
            : current.TypeKind == TypeKind.Struct
               ? (current.IsReadOnly, current.IsRefLikeType) switch
               {
                  (true, true) => "readonly ref ",
                  (true, false) => "readonly ",
                  (false, true) => "ref ",
                  _ => string.Empty
               }
               : string.Empty;

         stack.Add(new ContainingTypeSpec(
            FormatAccessibility(current.DeclaredAccessibility),
            mods,
            keyword,
            EscapeIdentifier(current.Name)));

         current = current.ContainingType;
      }

      stack.Reverse();
      return stack.ToArray();
   }

   private static string FormatAccessibility(Accessibility accessibility)
      => accessibility switch
      {
         Accessibility.Public => "public",
         Accessibility.Internal => "internal",
         Accessibility.Private => "private",
         Accessibility.Protected => "protected",
         Accessibility.ProtectedOrInternal => "protected internal",
         Accessibility.ProtectedAndInternal => "private protected",
         _ => "internal"
      };

   private static string BuildHintName(string? ns, SequenceArray<ContainingTypeSpec> containing, string typeName)
   {
      var parts = new List<string>();
      var rawIdentity = new StringBuilder(64);

      if (ns is { Length: > 0 })
      {
         parts.Add(SanitizeHintSegment(ns));
         rawIdentity.Append(ns);
      }

      rawIdentity.Append('|');

      for (var i = 0; i < containing.Length; i++)
      {
         var rawParent = containing[i].TypeDeclarationName.TrimStart('@');
         parts.Add(SanitizeHintSegment(rawParent));

         if (i > 0)
         {
            rawIdentity.Append('+');
         }

         rawIdentity.Append(rawParent);
      }

      rawIdentity.Append('+');
      rawIdentity.Append(typeName);
      parts.Add(SanitizeHintSegment(typeName));

      var fullSanitized = string.Join(".", parts);
      var hash = ComputeFnv1a32Hex(rawIdentity.ToString());
      return $"{fullSanitized}_{hash}.StorageCatalog.g.cs";
   }

   private static string SanitizeHintSegment(string value)
   {
      var sb = new StringBuilder(value.Length);

      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if (ch == '@')
         {
            continue;
         }

         if ((ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch is '.' or '_' or '-')
         {
            sb.Append(ch);
         }
         else
         {
            sb.Append('_');
         }
      }

      return sb.ToString();
   }

   private static string ComputeFnv1a32Hex(string value)
   {
      uint hash = 2166136261u;

      for (var i = 0; i < value.Length; i++)
      {
         hash ^= value[i];
         hash *= 16777619u;
      }

      return hash.ToString("x8", CultureInfo.InvariantCulture);
   }

   private static bool ContainsAlphaNum(string value)
   {
      for (var i = 0; i < value.Length; i++)
      {
         var ch = value[i];

         if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))
         {
            return true;
         }
      }

      return false;
   }
}
