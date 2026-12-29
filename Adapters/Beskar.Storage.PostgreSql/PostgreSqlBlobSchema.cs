using System.Globalization;

namespace Beskar.Storage.PostgreSql;

/// <summary>
/// Strict SQL identifier validator and DDL builder for <see cref="PostgreSqlBlobStore"/>.
/// </summary>
public static class PostgreSqlBlobSchema
{
   /// <summary>Maximum allowed character length for PostgreSQL schema and table-prefix identifiers so derived table and index names never exceed the 63-byte PostgreSQL NAMEDATALEN limit.</summary>
   public const int MaxIdentifierLength = 40;

   /// <summary>Validates that a schema or table identifier contains only safe ASCII identifier characters.</summary>
   public static string ValidateIdentifier(string identifier, string paramName)
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(identifier, paramName);

      if (identifier.Length > MaxIdentifierLength)
      {
         throw new ArgumentException($"SQL identifier must not exceed {MaxIdentifierLength.ToString(CultureInfo.InvariantCulture)} characters.", paramName);
      }

      if (identifier[0] is not ((>= 'a' and <= 'z') or '_'))
      {
         throw new ArgumentException("SQL identifier must start with a lowercase ASCII letter or underscore.", paramName);
      }

      for (var i = 1; i < identifier.Length; i++)
      {
         var ch = identifier[i];

         if (ch is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_'))
         {
            throw new ArgumentException("SQL identifier may only contain lowercase ASCII letters, digits, and underscores.", paramName);
         }
      }

      return identifier;
   }

   /// <summary>Builds the idempotent PostgreSQL DDL creating the entries, chunks, and multipart tables for the specified schema and prefix.</summary>
   public static string BuildCreateSchemaSql(string schemaName, string tablePrefix)
   {
      var schema = ValidateIdentifier(schemaName, nameof(schemaName));
      var prefix = ValidateIdentifier(tablePrefix, nameof(tablePrefix));
      var entries = $"\"{schema}\".\"{prefix}_entries\"";
      var chunks = $"\"{schema}\".\"{prefix}_chunks\"";
      var mpSessions = $"\"{schema}\".\"{prefix}_multipart_sessions\"";
      var mpParts = $"\"{schema}\".\"{prefix}_multipart_parts\"";
      var createSchemaSql = string.Equals(schema, "public", StringComparison.Ordinal)
         ? string.Empty
         : $"""
         DO $$
         BEGIN
            IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = '{schema}') THEN
               EXECUTE 'CREATE SCHEMA "{schema}"';
            END IF;
         EXCEPTION WHEN insufficient_privilege THEN
            NULL;
         END $$;
         """;

      return $"""
         {createSchemaSql}
         CREATE TABLE IF NOT EXISTS {entries} (
            blob_key TEXT COLLATE "C" PRIMARY KEY NOT NULL,
            content_length BIGINT NOT NULL,
            chunk_size INTEGER NOT NULL,
            content_type TEXT NOT NULL,
            etag TEXT NOT NULL,
            sha256_hex TEXT NOT NULL,
            created_utc TIMESTAMPTZ NOT NULL,
            modified_utc TIMESTAMPTZ NOT NULL,
            expires_utc TIMESTAMPTZ NULL,
            cache_control TEXT NULL,
            content_disposition TEXT NULL,
            content_encoding SMALLINT NOT NULL,
            tier SMALLINT NOT NULL,
            version_id TEXT NOT NULL,
            custom_metadata BYTEA NOT NULL,
            tags BYTEA NOT NULL
         );
         CREATE TABLE IF NOT EXISTS {chunks} (
            blob_key TEXT COLLATE "C" NOT NULL REFERENCES {entries}(blob_key) ON DELETE CASCADE,
            chunk_index INTEGER NOT NULL,
            data BYTEA NOT NULL,
            PRIMARY KEY (blob_key, chunk_index)
         );
         CREATE INDEX IF NOT EXISTS "ix_{prefix}_entries_expires" ON {entries} (expires_utc) WHERE expires_utc IS NOT NULL;
         CREATE TABLE IF NOT EXISTS {mpSessions} (
            upload_id TEXT PRIMARY KEY NOT NULL,
            blob_key TEXT COLLATE "C" NOT NULL,
            content_type TEXT NOT NULL,
            cache_control TEXT NULL,
            content_disposition TEXT NULL,
            content_encoding SMALLINT NOT NULL DEFAULT 0,
            tier SMALLINT NOT NULL DEFAULT 0,
            blob_expires_utc TIMESTAMPTZ NULL,
            custom_metadata BYTEA NOT NULL,
            tags BYTEA NOT NULL,
            verify_magic BOOLEAN NOT NULL,
            initiated_utc TIMESTAMPTZ NOT NULL,
            expires_utc TIMESTAMPTZ NOT NULL,
            write_mode SMALLINT NOT NULL DEFAULT 0,
            if_match_etag TEXT NULL,
            expected_sha256_hex TEXT NULL,
            max_bytes BIGINT NULL,
            allowed_mime_types BYTEA NOT NULL DEFAULT '\x'::bytea
         );
         ALTER TABLE {mpSessions} ADD COLUMN IF NOT EXISTS write_mode SMALLINT NOT NULL DEFAULT 0;
         ALTER TABLE {mpSessions} ADD COLUMN IF NOT EXISTS if_match_etag TEXT NULL;
         ALTER TABLE {mpSessions} ADD COLUMN IF NOT EXISTS expected_sha256_hex TEXT NULL;
         ALTER TABLE {mpSessions} ADD COLUMN IF NOT EXISTS max_bytes BIGINT NULL;
         ALTER TABLE {mpSessions} ADD COLUMN IF NOT EXISTS allowed_mime_types BYTEA NOT NULL DEFAULT '\x'::bytea;
         CREATE TABLE IF NOT EXISTS {mpParts} (
            upload_id TEXT NOT NULL REFERENCES {mpSessions}(upload_id) ON DELETE CASCADE,
            part_number INTEGER NOT NULL,
            etag TEXT NOT NULL,
            sha256_hex TEXT NOT NULL,
            data BYTEA NOT NULL,
            PRIMARY KEY (upload_id, part_number)
         );
         CREATE INDEX IF NOT EXISTS "ix_{prefix}_mp_sessions_expires" ON {mpSessions} (expires_utc);
         """;
   }
}
