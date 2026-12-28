using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Storage.Contracts.Enums;

/// <summary>
/// HTTP method authorized by a presigned storage URL.
/// </summary>
[FastEnum]
public enum PresignMethod : byte
{
   /// <summary>Authorizes downloading a blob via HTTP GET.</summary>
   Get = 0,

   /// <summary>Authorizes inspecting blob metadata via HTTP HEAD.</summary>
   Head = 1,

   /// <summary>Authorizes uploading a blob via HTTP PUT.</summary>
   Put = 2,

   /// <summary>Authorizes removing a blob via HTTP DELETE.</summary>
   Delete = 3
}
