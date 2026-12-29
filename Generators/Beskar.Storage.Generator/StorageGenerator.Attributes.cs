using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Beskar.Storage.Generator;

public sealed partial class StorageGenerator
{
   internal const string StorageBucketAttributeMetadataName = "Beskar.Storage.Contracts.Attributes.StorageBucketAttribute";
   internal const string MediaPresetAttributeMetadataName = "Beskar.Storage.Contracts.Attributes.MediaPresetAttribute";

   private const string StorageBucketAttributeTypeName = "StorageBucketAttribute";
   private const string MediaPresetAttributeTypeName = "MediaPresetAttribute";

   internal static bool IsStorageBucketAttribute(INamedTypeSymbol? symbol)
      => IsContractsAttribute(symbol, StorageBucketAttributeTypeName);

   internal static bool IsMediaPresetAttribute(INamedTypeSymbol? symbol)
      => IsContractsAttribute(symbol, MediaPresetAttributeTypeName);

   internal static bool HasStorageBucketAttribute(INamedTypeSymbol symbol)
   {
      var attrs = symbol.GetAttributes();

      for (var i = 0; i < attrs.Length; i++)
      {
         if (IsStorageBucketAttribute(attrs[i].AttributeClass))
         {
            return true;
         }
      }

      return false;
   }

   internal static string ToPascalIdentifier(string rawName)
   {
      var sb = new StringBuilder(rawName.Length);
      var capitalizeNext = true;

      for (var i = 0; i < rawName.Length; i++)
      {
         var ch = rawName[i];

         if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))
         {
            if (sb.Length == 0 && ch >= '0' && ch <= '9')
            {
               sb.Append('_');
            }

            sb.Append(capitalizeNext ? char.ToUpperInvariant(ch) : ch);
            capitalizeNext = false;
         }
         else
         {
            capitalizeNext = true;
         }
      }

      return sb.Length == 0 ? "Item" : sb.ToString();
   }

   internal static string EscapeIdentifier(string identifier)
      => SyntaxFacts.GetKeywordKind(identifier) != SyntaxKind.None
         || SyntaxFacts.GetContextualKeywordKind(identifier) != SyntaxKind.None
         || string.Equals(identifier, "extension", StringComparison.Ordinal)
         ? $"@{identifier}"
         : identifier;

   internal static string EscapeStringLiteral(string value)
      => SymbolDisplay.FormatLiteral(value, quote: true);

   private static bool IsContractsAttribute(INamedTypeSymbol? symbol, string expectedMetadataName)
   {
      if (symbol is null
         || symbol.ContainingType is not null
         || !string.Equals(symbol.MetadataName, expectedMetadataName, StringComparison.Ordinal))
      {
         return false;
      }

      var ns = symbol.ContainingNamespace;

      if (ns is null || ns.IsGlobalNamespace || !string.Equals(ns.Name, "Attributes", StringComparison.Ordinal))
      {
         return false;
      }

      ns = ns.ContainingNamespace;

      if (ns is null || ns.IsGlobalNamespace || !string.Equals(ns.Name, "Contracts", StringComparison.Ordinal))
      {
         return false;
      }

      ns = ns.ContainingNamespace;

      if (ns is null || ns.IsGlobalNamespace || !string.Equals(ns.Name, "Storage", StringComparison.Ordinal))
      {
         return false;
      }

      ns = ns.ContainingNamespace;

      if (ns is null || ns.IsGlobalNamespace || !string.Equals(ns.Name, "Beskar", StringComparison.Ordinal))
      {
         return false;
      }

      return ns.ContainingNamespace is { IsGlobalNamespace: true };
   }
}
