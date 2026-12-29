# Security Policy

## Supported Versions

We actively provide security updates for the latest release series of `Beskar.Storage`.

## Reporting a Vulnerability

We take the security of `Beskar.Storage` seriously. If you discover a potential security vulnerability, please do not disclose it publicly via GitHub issues. Instead, follow this process:

1. **Private Report:** Submit a private vulnerability report via [GitHub Security Advisories](https://github.com/Beskar-Libraries/Beskar.Storage/security/advisories/new).
2. **Details to Include:**
   * A clear description of the vulnerability and affected package/component.
   * Potential impact and attacker model.
   * Minimal reproduction steps or a Proof of Concept (PoC).
3. **Response Time:** You can expect an acknowledgment within 48-72 hours.

## Our Approach to Security Changes

* The maintainer reserves the **exclusive right** to determine whether a reported issue constitutes a security vulnerability.
* We reserve the right to accept, reject, or modify any proposed security patches or PRs.
* Security-related PRs opened without prior private coordination may be closed to prevent premature disclosure.

## Best Practices for Users

When deploying **Beskar.Storage** in production:
* Keep `VerifyMagicBytes = true` (default) on untrusted uploads to block active web content (`text/html`, `image/svg+xml`, script polyglots) masquerading behind benign file extensions.
* Scope `MediaAllowedStores` / `MediaDeniedStores` explicitly on public `/media` endpoints so internal or private backing stores are never exposed publicly.
* Configure explicit `ApiKey` or `AuthorizeAsync` on `StorageApiOptions` and `StorageHostOptions`, rotate HMAC presign and S3 gateway credentials via multi-key configurations, and never reuse development secrets in production.
* Enable `RequireSignatureForAdHocTransforms = true` on public-facing media pipelines to prevent cache-amplification DoS via arbitrary resize parameters.
* Pair `Beskar.Storage.Audit` for tamper-evident SHA-256 hash-chained storage audit logs and enforce storage-layer encryption (S3 SSE-KMS, disk encryption, or PostgreSQL TDE) where required by compliance.

## Code Integrity

To maintain the security of the codebase, ensure all contributions follow `CodeStyle.md`:
* **Indentation:** 3 spaces.
* **Language:** C# (English comments).

---
*Thank you for helping keep Beskar.Storage secure.*
