namespace Beskar.Storage.Generator.Models;

internal readonly record struct ContainingTypeSpec(
   string Accessibility,
   string Modifiers,
   string TypeKeyword,
   string TypeDeclarationName);
