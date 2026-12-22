---
name: file_upload_security_methodology
description: Safe 12-control file upload security verification methodology covering authentication, MIME/magic-byte validation, extension allowlisting, path traversal protection, storage isolation, and access control using harmless markers.
---

# File Upload Security Assessment Methodology (Safe Verification)

## Purpose
Assess authorized file-upload endpoints systematically using strictly harmless marker files, distinguishing genuine server-side security vulnerabilities from weak validation signals.

## Mandatory 12-Control Checklist
1. **Authentication Requirement:** Test unauthenticated vs authenticated upload behavior (verify HTTP 401/403 when authentication is expected).
2. **MIME-Type Validation:** Compare `Content-Type` header against actual file magic bytes using harmless markers.
3. **Extension Validation:** Verify strict server-side allowlist enforcement rather than fragile denylists.
4. **Double Extensions:** Test safe double-extension filenames (e.g., `strix_probe.html.png`, `strix_probe.png.txt`) to check parser normalization.
5. **Filename Normalization:** Confirm server generates randomized storage identifiers and strips control characters/Unicode tricks.
6. **Path Traversal Protection:** Confirm directory traversal sequences (`../`, `..\\`) in multipart filenames are rejected or stripped.
7. **File Size Limits:** Verify bounded payload limits (HTTP 413) without causing resource exhaustion.
8. **Content-Type Mismatch:** Verify uploaded file is not served back with an executable/inline MIME type (`text/html`, `image/svg+xml`).
9. **Storage Location:** Verify uploads are stored outside executable webroots or served from an isolated sandbox domain.
10. **Access Control:** Verify User B cannot read or overwrite User A's private uploads (IDOR/BOLA check).
11. **Retrieval Behavior:** Check `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` on download routes.
12. **Safe Verification Discipline:** Never upload destructive files or webshells to production targets. A weak upload filter alone without verified impact (stored inline script execution, path write escape, or cross-user read) is at most an informational/low hardening finding — never inflate to Critical/High without verified server-side impact.
