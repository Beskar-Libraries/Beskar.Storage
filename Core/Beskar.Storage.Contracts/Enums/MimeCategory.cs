using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// High-level MIME media category produced by magic-byte inspection.
/// </summary>
[FastEnum]
public enum MimeCategory : byte
{
   /// <summary>Unknown or opaque binary payload.</summary>
   Binary = 0,

   /// <summary>Raster or vector image payload.</summary>
   Image = 1,

   /// <summary>Video container payload.</summary>
   Video = 2,

   /// <summary>Audio payload.</summary>
   Audio = 3,

   /// <summary>Document payload such as PDF or Office files.</summary>
   Document = 4,

   /// <summary>Compressed archive or container format.</summary>
   Archive = 5,

   /// <summary>Plain text, structured text, or web source payload.</summary>
   Text = 6,

   /// <summary>Web or desktop font file.</summary>
   Font = 7,

   /// <summary>Native executable or active binary code.</summary>
   Executable = 8
}
