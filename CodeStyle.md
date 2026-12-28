# C# Code Style & Architecture Guidelines

This document defines the mandatory coding style, performance, security, and architecture guidelines for the `Beskar.Storage` repository.

## File & Type Organization
* **Strictly One Type Per File**: Never declare more than one top-level type (`class`, `struct`, `record`, `record struct`, `interface`, `enum`, or `delegate`) in a single `.cs` file. Small spec models, records, attributes, exceptions, and enums must each reside in their own dedicated file.
* **File Naming**: Every `.cs` file must match the name of its declared type. Partial types split by responsibility must use `<TypeName>.<Responsibility>.cs`.
* **File-Scoped Namespaces & Clean `using` Directives**: Always use file-scoped namespaces (for example, `namespace Beskar.Storage.S3;`). Never inline long namespace prefixes on type names; import namespaces with `using` directives instead.

## Indentation & Spacing
* **3-Space Indentation**: Always use exactly **3 spaces** for indentation across C# files and generated source output. Never use tabs or 4 spaces.
* **Line Endings**: Use LF (`\n`), UTF-8 without BOM, no trailing whitespace, and a final trailing newline (as enforced by `.editorconfig`).
* **Clean Vertical Spacing & Logical Blocks (No Code Blobs)**: Separate distinct conceptual sections with a single blank line (guards/validation, setup, processing phases, control-flow blocks, cleanup, and returns). Never use consecutive blank lines or leading/trailing blank lines directly inside `{` or `}`.

## Code Clarity & C# Language Features
* **Precise & Self-Explaining**: Type, method, and variable names should clearly state their intent.
* **Sharp XML Comments**: Document public APIs with concise XML summaries. Write single-line `<summary>` comments on one line for members; keep multi-line `<summary>` blocks for top-level types.
* **Implicit Typing (`var`)**: Prefer `var` for local variable declarations whenever the type is clear.
* **Explicit `public` in Interfaces**: Always write an explicit `public` access modifier on every interface member (methods, properties, indexers, events, and `static abstract` members).
* **Extension Blocks (`extension(...)`)**: Always declare extension methods and properties using C# 14 `extension(...)` blocks rather than legacy `this T` extension parameters.
* **Explicit Culture / `IFormatProvider`**: Always pass `CultureInfo.InvariantCulture` (or an explicit `IFormatProvider`) to `Parse`, `TryParse`, `ToString`, and `TryFormat` whenever an overload accepts one.
* **Collection Expressions**: Prefer C# collection expressions (`[1, 2, 3]`, `[]`) over array creation expressions (`new T[] { ... }`, `new[] { ... }`, `Array.Empty<T>()`).
* **No `.Success!` & Avoid Null-Forgiving (`!`)**: Never use `.Success!` on `Result<TSuccess, TError>` in library code, hosts, or examples, and avoid the null-forgiving operator (`!`) in normal code. Always handle results through `if (result.HasValue)` or `if (result.Failed)` and explicit null checks.
* **Explicit `// ignored` in Empty `catch` Blocks**: Never leave an intentionally empty `catch` block blank in non-test code; always place `// ignored` inside the block.
* **Source-Generated `[LoggerMessage]`**: Whenever `ILogger` is used, declare compile-time `[LoggerMessage]` partial methods in `<TypeName>.Logs.cs` instead of calling boxing logging extensions directly.
* **Security First**: Always use `CryptographicOperations.FixedTimeEquals` for MAC/signature/checksum comparisons, zero sensitive key and plaintext buffers deterministically in `finally`, fail closed on auth/path/symlink/MIME/range/streaming errors, and shield observer exceptions.

## Performance & Span-First Design
* **Prefer Span-Based Operations**: Default to `Span<T>`, `ReadOnlySpan<T>`, `Memory<T>`, `ReadOnlyMemory<T>`, and `IBufferWriter<T>` for key validation, magic-byte inspection, SigV4 signing, `aws-chunked` decoding, HMAC presigning, and image codec hot paths instead of allocating intermediate strings or arrays.
* **Stack & Pooled Memory**: Use `stackalloc` for small bounded buffers and pooled owners (`BufferWriter<T>`, `SpanOwner<T>`, `MemoryOwner<T>`) for larger buffers, disposing deterministically.
* **Zero Reflection & NativeAOT Ready**: Keep library hot paths reflection-free, trim-safe, and allocation-conscious. Avoid LINQ, boxing, and unnecessary closure captures in hot paths.

## Beskar Ecosystem Usage
* **Use `Beskar.Memory` for Low-Level Primitives**: Prefer `Beskar.Memory` (`BufferWriter<T>`, `SpanOwner<T>`, `MemoryOwner<T>`, `Result<TSuccess, TError>`, `VoidResult<TError>`) and `[FastEnum]`.
* **Isolate Internal-Only Source Generators from NuGet Consumers**: Always reference internal-only generator packages (such as `Beskar.Memory.Code.EnumGenerator`) with `PrivateAssets="analyzers;build;buildTransitive"`.
* **Optional First-Party Adapters**: Keep `Beskar.Storage.AspNetCore`, `Beskar.Storage.Secrets`, `Beskar.Storage.Sqlite`, `Beskar.Storage.PostgreSql`, `Beskar.Storage.Audit`, and `Beskar.Storage.Leases` decoupled under `Adapters/`, setting `PrivateAssets="none"` on `Beskar.Storage` where the bundled source generator should flow transitively.

## Custom Roslyn Source Generators
* **Target `netstandard2.0` with `PolySharp`**: Roslyn incremental generators target `netstandard2.0` (`<LangVersion>preview</LangVersion>`, `<EnforceExtendedAnalyzerRules>true</EnforceExtendedAnalyzerRules>`, `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>`) with `PolySharp` (`PrivateAssets="all"`).
* **Strict Incremental Cacheability**: Never store Roslyn `ISymbol`, `SyntaxNode`, `SemanticModel`, `Location`, `Compilation`, or reference-compared collections in pipeline specs; always project into immutable, value-equatable specs.
* **Clean Splitting**: Organize into `StorageGenerator.cs`, `.Attributes.cs`, `.Transform.cs`, `.Diagnostics.cs`, `.Render.cs`, `Models/`, and `Rendering/`.

## Testing Guidelines
* **Framework**: Use `TUnit` on `Microsoft.Testing.Platform`.
* **Deterministic Tests**: Keep all tests 100% deterministic via injected `TimeProvider`, fixed seeds, and isolated temp directories; never use sleeps.
* **No Underscores in Test Names**: Test method names must use PascalCase with no underscores (`_`).
* **Zero Comments in Tests**: Test files must not contain any inline, block, or XML comments.
