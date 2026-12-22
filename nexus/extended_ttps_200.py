#!/usr/bin/env python3
"""
STRIX Extended Online-Analyzed Operational TTP & D3FEND Knowledge Engine (+200 Playbooks).
Path: $STRIX_CTF_HOME/nexus/extended_ttps_200.py

Provides 200 structured MITRE ATT&CK v16/v17, MITRE ATLAS (GenAI/Agentic/MCP), and MITRE D3FEND
defensive playbooks (`TTP-EXT-001`..`TTP-EXT-200`) cross-linked with ZERO unresolved references
onto `EXTM-001`..`EXTM-200`, `CWE-*`, `CAPEC-*`, real STRIX specialist roles, detection rules
(Sigma/YARA/Semgrep/Nuclei), and 20 Ecosystem MCP tools.

All records are strictly advisory/detection/defensive verification guidance (`advisory_only=True`,
`autonomous_exploit_permitted=False`).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
EXTENDED_DB_PATH = STRIX_HOME / "external_knowledge" / "extended_200_methods_ttps.db"

# (ttp_id, tactic, framework_id, name, d3fend_id, d3fend_defense, ext_method_id, cwe_id, capec_id, specialists, detection_stack, guidance)
_RAW_TTP_SPECS: tuple[tuple[str, str, str, str, str, str, str, str, str, tuple[str, ...], str, str], ...] = (
    # --- Initial Access & Edge Exposure (1..20) ---
    ("TTP-EXT-001", "Initial Access", "T1190", "Public-Facing REST API Parameter Tampering & BOLA", "D3-UAP", "User Authorization Verification", "EXTM-001", "CWE-639", "CAPEC-1", ("AG-08-A", "AG-12"), "Semgrep+API-Audit", "Verify object-level tenant ownership check on every server resource fetch."),
    ("TTP-EXT-002", "Initial Access", "T1190", "Admin Route Guard Bypass & Vertical Privilege Tampering", "D3-RBAC", "Role-Based Access Control", "EXTM-002", "CWE-285", "CAPEC-233", ("AG-08-B", "AG-12"), "Nuclei+Canary", "Validate role policy in backend controller middleware independent of UI routing."),
    ("TTP-EXT-003", "Initial Access", "T1189", "Cross-Origin Resource Sharing Trust Misconfiguration", "D3-CSRP", "Origin Policy Validation", "EXTM-003", "CWE-942", "CAPEC-111", ("AG-04-E", "AG-12"), "HTTPx+CORS-Check", "Enforce strict origin allowlists; disallow null/arbitrary reflected ACAO with ACAC=true."),
    ("TTP-EXT-004", "Initial Access", "T1190", "Exposed Diagnostic Actuator & Debug Console RCE Vector", "D3-NI", "Network Isolation", "EXTM-004", "CWE-489", "CAPEC-54", ("AG-10-C", "AG-12"), "Nuclei+Passive-HTTP", "Disable `/actuator`, `pprof`, debugbars, and GraphiQL in production ingress."),
    ("TTP-EXT-005", "Initial Access", "T1190", "Content-Security-Policy Absence & Scriptless/XSS Risk", "D3-CSP", "Browser Content Isolation", "EXTM-005", "CWE-693", "CAPEC-63", ("AG-04-E", "AG-05-B"), "HTTPx+Header-Lint", "Enforce nonce-based strict-dynamic CSP and frame-ancestors 'none'."),
    ("TTP-EXT-006", "Supply Chain", "T1195.001", "Compromised Transitive Library Dependency Exploitation", "D3-SCA", "Software Bill of Materials Verification", "EXTM-006", "CWE-1104", "CAPEC-438", ("AG-10-B", "AG-14-A"), "Trivy+OSV-Scanner", "Pin lockfile integrity hashes and triage transitive CVE reachability."),
    ("TTP-EXT-007", "Credential Access", "T1040", "Weak TLS Downgrade & Cleartext Transport Interception", "D3-ET", "Encrypted Tunnels", "EXTM-007", "CWE-326", "CAPEC-217", ("AG-03-B", "AG-12"), "Nmap+OpenSSL", "Disable TLS 1.0/1.1, CBC suites, and enforce HSTS preload."),
    ("TTP-EXT-008", "Collection", "T1552.001", "Credentials & API Tokens Leaked in Client Bundles or Responses", "D3-SD", "Secret Detection & Revocation", "EXTM-008", "CWE-312", "CAPEC-37", ("AG-05-C", "AG-10-C"), "Gitleaks+TruffleHog", "Move private API secrets server-side; exclude public non-secret sitekeys via filter."),
    ("TTP-EXT-009", "Initial Access", "T1190", "SQL Injection via Dynamic String Concatenation in ORM/Query", "D3-IV", "Input Parameterization", "EXTM-009", "CWE-89", "CAPEC-66", ("AG-11-A", "AG-12"), "Semgrep+SQLi-Canary", "Enforce prepared statements and typed query builders across sort/filter columns."),
    ("TTP-EXT-010", "Execution", "T1059.007", "DOM/Stored Cross-Site Scripting in Rich-Text/HTML Sinks", "D3-OE", "Contextual Output Encoding", "EXTM-010", "CWE-79", "CAPEC-592", ("AG-04-D", "AG-05-B"), "Semgrep+Dalfox-Lab", "Apply contextual DOMPurify sanitization and strict CSP."),
    ("TTP-EXT-011", "Execution", "T1059", "Server-Side Template Injection in Unsandboxed Renderers", "D3-SBE", "Sandbox Expression Restriction", "EXTM-011", "CWE-1336", "CAPEC-253", ("AG-11-B", "AG-12"), "Semgrep+Template-Audit", "Avoid interpolating user strings directly into template source code."),
    ("TTP-EXT-012", "Execution", "T1059.004", "Command Injection via `shell=True` Subprocess Interpolation", "D3-ARGM", "Structured Argument Array Execution", "EXTM-012", "CWE-78", "CAPEC-88", ("AG-11-B", "AG-15"), "Bandit+Semgrep", "Use list-form subprocess invocation (`shell=False`) plus strict input allowlists."),
    ("TTP-EXT-013", "Impact", "T1657", "Multi-Step Workflow State Bypass & Coupon/Balance Abuse", "D3-STM", "Server State-Machine Validation", "EXTM-013", "CWE-840", "CAPEC-212", ("AG-09-A", "AG-12"), "Correlator+HTTP-Diff", "Enforce signed transitions and server idempotency checks per step."),
    ("TTP-EXT-014", "Credential Access", "T1110", "Username Enumeration & Password-Reset Brute Force", "D3-RL", "Adaptive Rate Limiting", "EXTM-014", "CWE-307", "CAPEC-49", ("AG-07-A", "AG-12"), "HTTPx+Uniform-Diff", "Ensure constant-time uniform responses plus per-account rate throttling."),
    ("TTP-EXT-015", "Execution", "T1203", "Unsafe Untrusted Object Deserialization (Pickle/YAML/Java)", "D3-SDO", "Safe Data Format Serialization", "EXTM-015", "CWE-502", "CAPEC-586", ("AG-11", "AG-10-B"), "Bandit+Semgrep", "Replace `pickle`/`yaml.load` with `json` or `yaml.safe_load`."),
    ("TTP-EXT-016", "Defense Evasion", "T1070", "Log Injection & Missing Audit Trail for Auth/Admin Actions", "D3-AL", "Structured Security Audit Logging", "EXTM-016", "CWE-778", "CAPEC-93", ("AG-16", "AG-15"), "Sigma+Semgrep", "Sanitize CRLF in log values and enforce structured redacted JSON audit logs."),
    ("TTP-EXT-017", "Privilege Escalation", "T1548", "Fail-Open Exception Handler Bypassing Security Middleware", "D3-FCD", "Fail-Closed Default Policy", "EXTM-017", "CWE-636", "CAPEC-248", ("AG-09", "AG-07"), "Bandit+Semgrep", "Ensure catch/timeout paths explicitly return HTTP 403/500 fail-closed denial."),
    ("TTP-EXT-018", "Initial Access", "T1190", "Server-Side Request Forgery Against Cloud Metadata & Internal APIs", "D3-OEF", "Outbound Egress Proxy Filtering", "EXTM-018", "CWE-918", "CAPEC-664", ("AG-11-C", "AG-12"), "Semgrep+Egress-Check", "Pin DNS resolution and block RFC1918, loopback, and link-local destinations."),
    ("TTP-EXT-019", "Initial Access", "T1190", "HTTP/1.1 vs HTTP/2 Proxy Desync Request Smuggling", "D3-HNP", "Strict HTTP Framing Normalization", "EXTM-019", "CWE-444", "CAPEC-33", ("AG-11-C", "AG-10"), "HTTPx+Proxy-Review", "Enforce end-to-end HTTP/2 or reject ambiguous Content-Length/Transfer-Encoding pairs."),
    ("TTP-EXT-020", "Collection", "T1083", "Arbitrary Path Traversal & Zip-Slip Archive Write", "D3-PCF", "Path Canonicalization Verification", "EXTM-020", "CWE-22", "CAPEC-126", ("AG-04-B", "AG-12"), "Semgrep+Bandit", "Validate `os.path.realpath` prefix containment inside permitted upload/extract dir."),

    # --- Identity, OAuth, JWT, Session & Crypto (21..40) ---
    ("TTP-EXT-021", "Credential Access", "T1528", "OAuth Authorization Code Interception via Missing PKCE", "D3-PKCE", "OAuth 2.1 S256 PKCE Enforcement", "EXTM-021", "CWE-287", "CAPEC-644", ("AG-07-C", "AG-12"), "OAuth-Inspector", "Require S256 code_challenge on all public and confidential authorization flows."),
    ("TTP-EXT-022", "Credential Access", "T1528", "OAuth Redirect_URI Wildcard/Path Traversal Token Leak", "D3-EUM", "Exact Redirect URI Whitelisting", "EXTM-022", "CWE-601", "CAPEC-196", ("AG-07-C", "AG-12"), "HTTP-Header-Audit", "Match exact normalized scheme/host/path for every registered client redirect URI."),
    ("TTP-EXT-023", "Credential Access", "T1606.002", "OIDC ID Token Nonce Replay & Untrusted `jku`/`x5u` Key Fetch", "D3-JWKS", "Pinned Trusted JWKS Resolution", "EXTM-023", "CWE-347", "CAPEC-633", ("AG-07-C", "AG-12"), "JWT-Audit+Semgrep", "Pin issuer JWKS URI statically; validate `iss`, `aud`, `exp`, and single-use `nonce`."),
    ("TTP-EXT-024", "Credential Access", "T1606", "JWT `alg=none`, HS256 Key Confusion & `kid` SQL/Path Injection", "D3-ALGW", "Explicit Asymmetric JWT Algorithm Allowlist", "EXTM-024", "CWE-347", "CAPEC-633", ("AG-07-C", "AG-12"), "JWT-Tool+MCP-Audit", "Hardcode expected signature algorithm (`algorithms=['RS256']`) server-side."),
    ("TTP-EXT-025", "Privilege Escalation", "T1606.002", "SAML 2.0 XML Signature Wrapping Assertion Forge", "D3-XSV", "Strict Signed Subtree XPath Validation", "EXTM-025", "CWE-347", "CAPEC-228", ("AG-07-C", "AG-11-B"), "Semgrep+XML-Guard", "Validate exact Assertion root signature (`wantAssertionsSigned`) and reject duplicate assertions."),
    ("TTP-EXT-026", "Credential Access", "T1556.006", "WebAuthn Relying Party Origin Mismatch & Challenge Replay", "D3-FIDO", "FIDO2 Origin & Counter Verification", "EXTM-026", "CWE-294", "CAPEC-60", ("AG-07-C", "AG-12"), "Semgrep+Auth-Diff", "Enforce single-use random challenge deletion and strict `rpId` domain verification."),
    ("TTP-EXT-027", "Credential Access", "T1111", "Multi-Factor Authentication Step-Skip & Unlimited OTP Attempts", "D3-MFAG", "Server-Enforced MFA Claim Gate", "EXTM-027", "CWE-304", "CAPEC-114", ("AG-07-C", "AG-12"), "Auth-Differential", "Mint separate `amr: mfa` session tokens only after verified second factor."),
    ("TTP-EXT-028", "Credential Access", "T1539", "Session Fixation & Post-Logout Persistent Token Validity", "D3-SRT", "Session Rotation & Server Blocklist", "EXTM-028", "CWE-384", "CAPEC-61", ("AG-07-B", "AG-12"), "Session-Diff", "Regenerate session identifier on privilege elevation and revoke server-side on logout."),
    ("TTP-EXT-029", "Credential Access", "T1539", "Missing `HttpOnly`/`Secure`/`SameSite` Session Cookie Protection", "D3-CKH", "Hardened Cookie Prefix Attributes", "EXTM-029", "CWE-614", "CAPEC-31", ("AG-07-B", "AG-04-C"), "HTTPx+Header-Check", "Set `__Host-` prefix, `HttpOnly`, `Secure`, and `SameSite=Lax|Strict` on auth cookies."),
    ("TTP-EXT-030", "Credential Access", "T1110.002", "Legacy Unsalted MD5/SHA1 Password Digest Crackability", "D3-PHF", "Memory-Hard Argon2id Password Hashing", "EXTM-030", "CWE-916", "CAPEC-55", ("AG-07", "AG-10-C"), "Bandit+Semgrep", "Migrate password storage cleanly to Argon2id or bcrypt with per-user salts."),
    ("TTP-EXT-031", "Credential Access", "T1552", "Predictable PRNG Reset Tokens / Session Nonces (`Math.random`)", "D3-CSPRNG", "OS Entropy Token Generation", "EXTM-031", "CWE-330", "CAPEC-59", ("AG-07", "AG-15"), "Bandit+Semgrep", "Replace non-crypto RNG calls with `secrets` / `crypto.randomBytes(32)`."),
    ("TTP-EXT-032", "Collection", "T1040", "AES-ECB Deterministic Leakage & Static GCM Nonce Reuse", "D3-AEAD", "Authenticated Encryption With Unique Nonces", "EXTM-032", "CWE-329", "CAPEC-463", ("AG-03-B", "AG-12"), "Semgrep+Bandit", "Use AES-GCM or ChaCha20-Poly1305 with unique 96-bit CSPRNG nonces per encryption."),
    ("TTP-EXT-033", "Credential Access", "T1552", "HMAC Verification Byte-by-Byte Timing Side-Channel", "D3-CTC", "Constant-Time Digest Comparison", "EXTM-033", "CWE-208", "CAPEC-462", ("AG-06", "AG-07"), "Semgrep+CodeReview", "Use `hmac.compare_digest` / `crypto.timingSafeEqual` for all secret digests."),
    ("TTP-EXT-034", "Credential Access", "T1098", "Password Reset Email Link Host-Header Poisoning Hijack", "D3-CAH", "Canonical Trusted Origin Base URL", "EXTM-034", "CWE-640", "CAPEC-141", ("AG-07-A", "AG-12"), "Curl+Header-Check", "Build password-reset URLs strictly from server-configured canonical domain, never `Host` header."),
    ("TTP-EXT-035", "Credential Access", "T1552.001", "Plaintext API Keys Persisted Without Digest Hashing", "D3-AKH", "Hashed API Key Storage & Prefix Scoping", "EXTM-035", "CWE-256", "CAPEC-37", ("AG-06", "AG-10-C"), "Gitleaks+Semgrep", "Store SHA-256 hash of bearer API tokens in database and support instant key rotation."),
    ("TTP-EXT-036", "Execution", "T1190", "Malicious Polyglot / Inline SVG Malware & Stored XSS Upload", "D3-FUS", "Content Sniffing Prevention & Isolated Storage Domain", "EXTM-036", "CWE-434", "CAPEC-63", ("AG-04-B", "AG-12"), "Semgrep+Magic-Check", "Serve untrusted user uploads from sandbox origin with `Content-Disposition: attachment`."),
    ("TTP-EXT-037", "Defense Evasion", "T1078", "Client-Side Role/Tier Flag Trust Bypass (`isAdmin=true`)", "D3-SSZ", "Server-Derived Entitlement Claims", "EXTM-037", "CWE-602", "CAPEC-122", ("AG-05-B", "AG-08"), "Semgrep+ProxyDiff", "Derive roles strictly from authenticated server session store or signed claims."),
    ("TTP-EXT-038", "Credential Access", "T1552.001", "Hardcoded KMS Master Keys or Fallback JWT Signing Secrets", "D3-KMS", "External Secret Vault Injection", "EXTM-038", "CWE-321", "CAPEC-191", ("AG-10-C", "AG-16"), "TruffleHog+Gitleaks", "Fail fast at startup if required signing keys are absent; prohibit insecure string defaults."),
    ("TTP-EXT-039", "Initial Access", "T1189", "Cross-Site Request Forgery on State-Changing Endpoints", "D3-CSRF", "CSRF Synchronizer Token & Fetch-Metadata", "EXTM-039", "CWE-352", "CAPEC-62", ("AG-04-C", "AG-12"), "Semgrep+HTTP-Header", "Enforce `Sec-Fetch-Site` + CSRF tokens + `SameSite=Lax|Strict` on browser cookie sessions."),
    ("TTP-EXT-040", "Execution", "T1059.007", "JavaScript Recursive Object Merge Prototype Pollution", "D3-OFS", "Object Key `__proto__`/`constructor` Rejection", "EXTM-040", "CWE-1321", "CAPEC-588", ("AG-05-B", "AG-11"), "Semgrep+OSV", "Block `__proto__`, `constructor`, `prototype` keys or use `Object.create(null)` maps."),

    # --- API Security, GraphQL, gRPC & WebSockets (41..58) ---
    ("TTP-EXT-041", "Collection", "T1190", "Nested Multi-Tenant Child Object IDOR Enumeration", "D3-OBJAC", "Composite Parent+Child Owner Query", "EXTM-041", "CWE-639", "CAPEC-1", ("AG-06", "AG-08-A"), "API-Differential", "Filter SQL queries cleanly by `WHERE org_id = :auth_org AND invoice_id = :req_id`."),
    ("TTP-EXT-042", "Credential Access", "T1528", "Stolen Refresh Token Replay Beyond Rotation Family", "D3-RTR", "Refresh Token Rotation & Reuse Revocation", "EXTM-042", "CWE-613", "CAPEC-644", ("AG-06", "AG-07-C"), "JWT-Audit", "Revoke entire refresh token family immediately if rotated token reuse occurs."),
    ("TTP-EXT-043", "Privilege Escalation", "T1078", "API Mass Assignment Overwriting Privileged Object Fields (BOPLA)", "D3-DTOS", "Strict Explicit Allowlisted Request DTOs", "EXTM-043", "CWE-915", "CAPEC-122", ("AG-06-C", "AG-12"), "Semgrep+API-Diff", "Bind request bodies to allowlisted input DTO schemas excluding `role`/`plan`/`verified`."),
    ("TTP-EXT-044", "Impact", "T1499", "Unbounded API Pagination & Heavy Export Resource Exhaustion", "D3-RL", "Strict Pagination & Async Export Quotas", "EXTM-044", "CWE-770", "CAPEC-130", ("AG-06-D", "AG-10"), "Semgrep+Gateway-Audit", "Clamp server `pageSize <= 100` and enforce per-tenant concurrent job limits."),
    ("TTP-EXT-045", "Privilege Escalation", "T1190", "HTTP Method Verb Switching & Internal Admin Route Bypass (BFLA)", "D3-FBAC", "Method-Agnostic Decorator Policy Enforcement", "EXTM-045", "CWE-285", "CAPEC-233", ("AG-06", "AG-08-B"), "HTTP-Verb-Matrix", "Apply authorization policies across ALL HTTP verbs globally via router middleware."),
    ("TTP-EXT-046", "Impact", "T1657", "Coupon/Wallet Concurrent Race Double-Redemption Abuse", "D3-TXL", "Atomic Database Constraint & Row Lock", "EXTM-046", "CWE-362", "CAPEC-26", ("AG-09-B", "AG-09-C"), "Semgrep+Race-Review", "Use atomic conditional SQL updates and database unique idempotency keys."),
    ("TTP-EXT-047", "Discovery", "T1190", "Webhook Callback URL SSRF & Internal Service Pivoting", "D3-OEF", "Pinned Egress Proxy & IP Blocklist", "EXTM-047", "CWE-918", "CAPEC-664", ("AG-06", "AG-11-C"), "Semgrep+SSRF-Guard", "Resolve DNS cleanly, check public global IP range, and disable HTTP redirects on webhooks."),
    ("TTP-EXT-048", "Initial Access", "T1190", "API Gateway Header Override Spoofing (`X-Original-URL`)", "D3-HNP", "Edge Header Stripping Prior to Routing", "EXTM-048", "CWE-16", "CAPEC-154", ("AG-06", "AG-10"), "HTTPx+Nuclei", "Strip external `X-Original-URL`, `X-Rewrite-URL`, and `X-Forwarded-*` at edge proxy."),
    ("TTP-EXT-049", "Discovery", "T1592", "Forgotten Shadow `/v0` / Beta API Bypassing Gateway Auth", "D3-APIINV", "Zero-Trust API Route Deprecation Governance", "EXTM-049", "CWE-1059", "CAPEC-170", ("AG-06-E", "AG-02-D"), "Katana+OpenAPI-Diff", "Decommission deprecated API versions at gateway layer and reconcile OpenAPI inventory."),
    ("TTP-EXT-050", "Execution", "T1195", "Untrusted Third-Party API Payload Poisoning Backend Logic", "D3-IV", "Third-Party Schema Validation Boundary", "EXTM-050", "CWE-20", "CAPEC-137", ("AG-06", "AG-11"), "Semgrep+Contract-Test", "Treat upstream SaaS webhooks/APIs with identical input validation as user input."),
    ("TTP-EXT-051", "Discovery", "T1592", "Production GraphQL Introspection & Mutation Schema Leak", "D3-GQLH", "Production GraphQL Introspection Disablement", "EXTM-051", "CWE-200", "CAPEC-170", ("AG-06-D", "AG-12"), "GraphQL-Probe", "Disable `__schema`/`__type` introspection and field-suggestions on unauthenticated prod GraphQL."),
    ("TTP-EXT-052", "Impact", "T1499", "GraphQL Alias Amplification & Circular Nested Query DoS", "D3-GQLC", "Query Cost/Depth & Alias Complexity Cap", "EXTM-052", "CWE-770", "CAPEC-130", ("AG-06-D", "AG-10"), "GraphQL-Depth-Check", "Enforce max depth <= 7, query cost ceiling, and cap batched operations."),
    ("TTP-EXT-053", "Privilege Escalation", "T1078", "GraphQL Nested Resolver Field Authorization Bypass", "D3-OBJAC", "Per-Resolver Field Context AuthZ", "EXTM-053", "CWE-862", "CAPEC-122", ("AG-06-D", "AG-08-A"), "Semgrep+GraphQL-Review", "Verify field-level authorization inside GraphQL data loaders and nested field resolvers."),
    ("TTP-EXT-054", "Discovery", "T1190", "Exposed gRPC Reflection Discovering Unauthenticated RPCs", "D3-GRPCA", "Per-RPC Metadata Auth Interceptor", "EXTM-054", "CWE-284", "CAPEC-170", ("AG-06", "AG-03-A"), "Nmap+Semgrep", "Disable gRPC ServerReflection in prod and enforce mTLS/JWT Unary+Stream interceptors."),
    ("TTP-EXT-055", "Initial Access", "T1189", "Cross-Site WebSocket Hijacking (CSWSH) Via Missing Origin Check", "D3-CSRP", "WebSocket Handshake Origin & Per-Frame Auth", "EXTM-055", "CWE-1385", "CAPEC-62", ("AG-06-D", "AG-04-C"), "WS-Origin-Probe", "Enforce strict exact `Origin` validation on upgrade handshake plus per-message ACLs."),
    ("TTP-EXT-056", "Initial Access", "T1565", "Webhook Signature Forgery & Old-Payload Replay Attack", "D3-HMAC", "Raw-Byte HMAC + 5-Min Timestamp Window", "EXTM-056", "CWE-345", "CAPEC-60", ("AG-06", "AG-07"), "Semgrep+CryptoReview", "Verify HMAC over raw body bytes with replay timestamp tolerance <= 300s."),
    ("TTP-EXT-057", "Initial Access", "T1557", "CDN Web Cache Poisoning & Authenticated Response Deception", "D3-CACHE", "Cache Key Normalization & Private Headers", "EXTM-057", "CWE-444", "CAPEC-141", ("AG-11-C", "AG-10"), "HTTPx+Cache-Buster", "Set `Cache-Control: no-store, private` on authenticated JSON/HTML and key proxies strictly."),
    ("TTP-EXT-058", "Discovery", "T1190", "OpenAPI Spec Security Scheme Drift Leaving Endpoints Open", "D3-SPECLINT", "Spec-to-Gateway Continuous Parity Audit", "EXTM-058", "CWE-862", "CAPEC-170", ("AG-06-A", "AG-06-E"), "SARIF-Correlator", "Auto-lint OpenAPI securityRequirements against deployed gateway auth middleware."),

    # --- AI / LLM / Agentic / MCP Attacks & ATLAS Defenses (59..76) ---
    ("TTP-EXT-059", "Execution", "AML.T0051", "Direct & Indirect LLM Prompt Injection Hijacking Agent Actions", "D3-PIIS", "Structured System-Data Privilege Separation", "EXTM-059", "CWE-74", "CAPEC-242", ("AG-11", "AG-04"), "MCP-Scanner+Semgrep", "Frame external docs strictly as untrusted data and enforce deterministic policy gates."),
    ("TTP-EXT-060", "Exfiltration", "AML.T0048", "Cross-Tenant RAG Leakage & System Prompt Extraction", "D3-TENANT", "Vector Namespace & Secret Redaction Filter", "EXTM-060", "CWE-200", "CAPEC-37", ("AG-08-C", "AG-10-C"), "Gitleaks+MCP-Audit", "Apply mandatory `tenant_id` vector filter and outbound secret scrubbing before rendering."),
    ("TTP-EXT-061", "Initial Access", "AML.T0010", "Malicious `.pkl` / PyTorch Checkpoint Arbitrary Code Execution", "D3-SDO", "SafeTensors Mandatory Model Loading", "EXTM-061", "CWE-502", "CAPEC-586", ("AG-10-B", "AG-11"), "Bandit+Trivy", "Require SafeTensors or `weights_only=True` plus SHA-256 verification on all model artifacts."),
    ("TTP-EXT-062", "Defense Evasion", "AML.T0020", "Poisoned Fine-Tuning Dataset Backdoor Insertion", "D3-PROVEN", "Dataset Checksum & Source Provenance Lock", "EXTM-062", "CWE-345", "CAPEC-438", ("AG-10-B", "AG-14"), "Trivy+HashAudit", "Validate training dataset hashes and sanitize unvetted external scrape sources."),
    ("TTP-EXT-063", "Execution", "AML.T0051", "Markdown Image Exfiltration & XSS via Unsanitized LLM Output", "D3-OE", "Output Markdown/HTML Domain Allowlist", "EXTM-063", "CWE-79", "CAPEC-63", ("AG-04-D", "AG-11"), "Semgrep+Bandit", "Render model text safely; forbid dynamic external images carrying query params in chat UI."),
    ("TTP-EXT-064", "Privilege Escalation", "AML.T0054", "Excessive Agent Tool Agency Executing Unapproved Destructive Calls", "D3-LEAST", "Least-Privilege Read-Only Default & HITL Gate", "EXTM-064", "CWE-250", "CAPEC-122", ("AG-01", "AG-08-B"), "MCP-Security-Audit", "Constrain autonomous tools to scope-checked read-only ops with explicit approval gates."),
    ("TTP-EXT-065", "Credential Access", "AML.T0051", "Hardcoded Credentials Disclosed via System Prompt Extraction", "D3-SD", "Zero Secrets in Prompt Templates", "EXTM-065", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-16"), "Gitleaks+TruffleHog", "Keep API tokens solely in isolated backend tool runtime headers, never prompts."),
    ("TTP-EXT-066", "Impact", "AML.T0043", "Vector Store Embedding Poisoning Manipulating Retrieval Context", "D3-RAGI", "Write-ACL Isolation & Source Signing", "EXTM-066", "CWE-284", "CAPEC-176", ("AG-08-C", "AG-11"), "Semgrep+RBAC", "Restrict vector index write pipelines to authenticated trusted ingestors only."),
    ("TTP-EXT-067", "Impact", "AML.T0048", "Hallucinated Security Report Claims Without Observed Evidence", "D3-EVG", "Deterministic Evidence-Hash Citation Gate", "EXTM-067", "CWE-754", "CAPEC-154", ("AG-12", "AG-15-A"), "Ecosystem-Auditor", "Verify all reported findings map to persisted tool commands, hashes, and outputs."),
    ("TTP-EXT-068", "Impact", "AML.T0029", "Sponge Examples & Recursive Agent Tool-Loop Budget Exhaustion", "D3-RL", "Deterministic Max-Steps & Token Cap", "EXTM-068", "CWE-770", "CAPEC-130", ("AG-01", "AG-09-C"), "Loop-Analyzer", "Enforce hard step limits, execution loop detection, and token cost caps."),
    ("TTP-EXT-069", "Execution", "AML.T0054", "MCP Tool Description Poisoning Embedding Stealth Agent Directives", "D3-MCPI", "Static & YARA MCP Tool Metadata Scan", "EXTM-069", "CWE-74", "CAPEC-242", ("AG-11", "AG-15"), "Cisco-MCP-Scan+YARA", "Audit MCP descriptions pre-mount for hidden directives, `<IMPORTANT>`, or obfuscated commands."),
    ("TTP-EXT-070", "Supply Chain", "AML.T0054", "MCP Rug-Pull Definition Mutation Post User Approval", "D3-SCHASH", "Cryptographic MCP Schema Digest Pinning", "EXTM-070", "CWE-345", "CAPEC-438", ("AG-12", "AG-16"), "MCP-Security-Audit", "Verify pinned SHA-256 of MCP `tools/list` on startup and alert on schema mutation."),
    ("TTP-EXT-071", "Execution", "T1059", "Vulnerable MCP Server Tool Command Injection / Arbitrary File Read", "D3-ARGM", "Schema Type Coercion & Workspace Jails", "EXTM-071", "CWE-78", "CAPEC-88", ("AG-11-B", "AG-04-B"), "Bandit+MCP-Audit", "Validate MCP inputs tightly against JSON schemas, `shell=False`, and `ScopeManifest`."),
    ("TTP-EXT-072", "Credential Access", "T1557", "Unauthenticated Cleartext HTTP/SSE MCP Server Interception", "D3-ET", "Stdio Local Transport or Mutual-TLS SSE Auth", "EXTM-072", "CWE-306", "CAPEC-217", ("AG-03", "AG-10"), "MCP-Config-Lint", "Prefer isolated stdio subprocesses; bind local inspection dashboards strictly to `127.0.0.1`."),
    ("TTP-EXT-073", "Defense Evasion", "AML.T0051.001", "Unicode Zero-Width / Base64 Split-Token Guardrail Evasion", "D3-UNORM", "NFKC Normalization Pre-Validation", "EXTM-073", "CWE-172", "CAPEC-267", ("AG-11", "AG-15"), "Semgrep+Regex-Lint", "Apply Unicode NFKC normalization and strip invisible chars before policy validation."),
    ("TTP-EXT-074", "Persistence", "AML.T0051", "Cross-Session Persistent Agent Memory Poisoning", "D3-MEMI", "Anonymized Project-Isolated Layer-C Memory", "EXTM-074", "CWE-284", "CAPEC-176", ("AG-08-C", "AG-16"), "PentAGI-Anonymizer", "Scrub URLs/tokens before storage and prevent recalled context from overriding system rules."),
    ("TTP-EXT-075", "Privilege Escalation", "T1611", "Unrestricted Code-Interpreter Sandbox Container Breakout", "D3-SANDBOX", "Non-Root Seccomp/gVisor + Zero Host Mounts", "EXTM-075", "CWE-265", "CAPEC-122", ("AG-10-A", "AG-15"), "Trivy+Kubesec", "Run agent sandboxes as non-root UID without docker socket or network host shares."),
    ("TTP-EXT-076", "Execution", "AML.T0048", "Adversarial Jailbreak Robustness Failures on Production Models", "D3-RTB", "Continuous Bounded AI Red-Team Eval", "EXTM-076", "CWE-74", "CAPEC-242", ("AG-11", "AG-12"), "Garak/PyRIT-Lab", "Benchmark model resilience in authorized lab harnesses and layer deterministic policy controls."),

    # --- Cloud IAM, AWS / Azure / GCP & Network (77..94) ---
    ("TTP-EXT-077", "Privilege Escalation", "T1098", "AWS `iam:PassRole` + Compute/Lambda Privilege Escalation", "D3-LP", "Scoped PassRole Resource ARNs & Permission Boundaries", "EXTM-077", "CWE-269", "CAPEC-233", ("AG-10-A", "AG-13"), "Checkov+Trivy", "Restrict `iam:PassRole` targets to specific approved role ARNs and attach boundaries."),
    ("TTP-EXT-078", "Initial Access", "T1199", "Cross-Tenant AssumeRole Confused Deputy Without ExternalId", "D3-EID", "Mandatory `sts:ExternalId` & Org Condition", "EXTM-078", "CWE-284", "CAPEC-633", ("AG-10-A", "AG-08"), "Checkov+IAM-Lint", "Require cryptographically random `sts:ExternalId` or `aws:PrincipalOrgID` on external trusts."),
    ("TTP-EXT-079", "Exfiltration", "T1530", "Publicly Readable S3/Cloud Storage Bucket Exposure", "D3-BPA", "Account-Level S3 BlockPublicAccess Enforcement", "EXTM-079", "CWE-732", "CAPEC-127", ("AG-10", "AG-12"), "Checkov+Trivy", "Enable all 4 BlockPublicAccess flags account-wide and enforce KMS encryption."),
    ("TTP-EXT-080", "Credential Access", "T1552.005", "EC2 IMDSv1 Unauthenticated SSRF Credential Harvesting", "D3-IMDS2", "Mandatory IMDSv2 Hop-Limit=1", "EXTM-080", "CWE-918", "CAPEC-664", ("AG-10", "AG-11-C"), "Checkov+Trivy", "Enforce `http_tokens = required` across all LaunchTemplates and container hosts."),
    ("TTP-EXT-081", "Credential Access", "T1552.001", "Serverless Lambda Plaintext Secret Env Vars & Public Function URL", "D3-KMS", "Secrets Manager Runtime Fetch & IAM Auth", "EXTM-081", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-11"), "Checkov+Semgrep", "Fetch credentials dynamically via KMS-encrypted Secrets Manager and protect Lambda URLs."),
    ("TTP-EXT-082", "Privilege Escalation", "T1078.004", "AWS Cognito Unauthenticated Identity Role Escalation", "D3-RBAC", "Minimal Cognito Unauth Scope & Claim Read-Only", "EXTM-082", "CWE-269", "CAPEC-122", ("AG-07", "AG-08-B"), "Checkov+TF-Audit", "Lock down Cognito guest IAM roles and mark `custom:role` non-mutable by users."),
    ("TTP-EXT-083", "Initial Access", "T1550.001", "Entra ID / OAuth Illicit App Consent Over-Scoped Graph Token", "D3-CONSENT", "Admin-Consent Only & Least-Privilege Graph Scopes", "EXTM-083", "CWE-269", "CAPEC-644", ("AG-07-C", "AG-10"), "Checkov+EntraAudit", "Disable user consent for unverified enterprise apps and audit `Application` API grants."),
    ("TTP-EXT-084", "Privilege Escalation", "T1552.005", "Over-Privileged Azure Managed Identity Accessing Key Vault", "D3-LP", "Azure Key Vault RBAC Per-Secret Scoping", "EXTM-084", "CWE-732", "CAPEC-233", ("AG-10", "AG-10-C"), "Checkov+Bicep", "Replace Contributor + vault-wide policies with RBAC Secret User on explicit secrets."),
    ("TTP-EXT-085", "Credential Access", "T1552.001", "Exported GCP Service Account JSON Key Compromise", "D3-WIF", "Workload Identity Federation Keyless Auth", "EXTM-085", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-08"), "Gitleaks+Checkov", "Eliminate static SA JSON key files; adopt OIDC Workload Identity Federation."),
    ("TTP-EXT-086", "Credential Access", "T1552.005", "GKE Legacy Metadata Access Allowing Pod Node-SA Token Theft", "D3-MDIS", "GKE Workload Identity & Legacy Endpoint Disable", "EXTM-086", "CWE-16", "CAPEC-664", ("AG-10-A", "AG-15"), "Checkov+Trivy", "Enable GKE Workload Identity and `disable-legacy-endpoints = true` on node pools."),
    ("TTP-EXT-087", "Initial Access", "T1133", "Unrestricted `0.0.0.0/0` Admin SSH/RDP/Database Cloud Ingress", "D3-NF", "Zero-Trust Bastion / SSM Session Manager", "EXTM-087", "CWE-284", "CAPEC-309", ("AG-03", "AG-10-A"), "Trivy+Checkov", "Close public admin & DB ports; route management strictly via AWS SSM / IAP / VPN."),
    ("TTP-EXT-088", "Exfiltration", "T1530", "Unencrypted RDS/EBS Cloud Snapshots Shared Publicly", "D3-DR", "Default EBS/RDS Customer-Managed KMS Encryption", "EXTM-088", "CWE-311", "CAPEC-37", ("AG-10", "AG-14"), "Checkov+Trivy", "Enforce KMS encryption at rest on all volumes, DBs, and automated snapshots."),
    ("TTP-EXT-089", "Credential Access", "T1552.001", "Terraform State File Exposure Containing Cleartext Secrets", "D3-ENC", "Encrypted Remote State Backend & Object Lock", "EXTM-089", "CWE-312", "CAPEC-37", ("AG-10-C", "AG-16"), "Gitleaks+Checkov", "Store Terraform state exclusively in KMS-encrypted remote state with IAM restriction."),
    ("TTP-EXT-090", "Defense Evasion", "T1562.008", "CloudTrail / Audit Log Disabled or Missing Multi-Region Integrity", "D3-LOGP", "Immutable Central Security Log Archive", "EXTM-090", "CWE-778", "CAPEC-93", ("AG-10", "AG-15"), "Checkov+Trivy", "Enforce organization-wide multi-region CloudTrail writing to Object-Locked log bucket."),
    ("TTP-EXT-091", "Resource Development", "T1584.001", "Subdomain Takeover via Unclaimed Cloud Alias / Dangling CNAME", "D3-DNSA", "CI DNS-to-Asset Ownership Reconciliation", "EXTM-091", "CWE-284", "CAPEC-141", ("AG-02-A", "AG-12"), "DNSx+Subjack", "Delete stale DNS CNAME/ALIAS entries before deprovisioning cloud hosting buckets/apps."),
    ("TTP-EXT-092", "Privilege Escalation", "T1610", "ECS/Cloud Run Over-Permissive Task Runtime Service Role", "D3-LP", "Split ExecutionRole vs Minimal TaskRole", "EXTM-092", "CWE-250", "CAPEC-233", ("AG-10-A", "AG-08-B"), "Checkov+Trivy", "Scope taskRole strictly to application DB/queue ARNs, separate from pull role."),
    ("TTP-EXT-093", "Authorization Bypass", "T1078.004", "API Gateway Authorizer Cross-User Cache Key Collision", "D3-CACHE", "Explicit Authorization Header Cache Key Binding", "EXTM-093", "CWE-524", "CAPEC-122", ("AG-06-B", "AG-12"), "Checkov+APIGW-Lint", "Include full `Authorization` header as authorizer identity source or disable shared TTL cache."),
    ("TTP-EXT-094", "Initial Access", "T1190", "Direct Origin IP/Bucket Access Bypassing Cloud WAF & Edge Auth", "D3-NI", "Origin Access Control + Signed Origin Secret", "EXTM-094", "CWE-284", "CAPEC-141", ("AG-10-A", "AG-02-E"), "Checkov+HTTPx", "Restrict ALB/S3 origins strictly to CDN OAC / edge CIDR allowlists + rotated secret header."),

    # --- Kubernetes, Containers & IaC (95..112) ---
    ("TTP-EXT-095", "Privilege Escalation", "T1611", "Privileged Kubernetes Pod Breaking Out to Worker Node Host", "D3-PODSEC", "Pod Security Standards Restricted Profile", "EXTM-095", "CWE-250", "CAPEC-122", ("AG-10", "AG-10-A"), "Kubesec+Trivy", "Set `privileged: false`, `allowPrivilegeEscalation: false`, `capabilities.drop: ['ALL']`."),
    ("TTP-EXT-096", "Privilege Escalation", "T1611", "Container Breakout via Mounted Docker Socket or `hostPath: /`", "D3-PODSEC", "Forbid Docker Socket & Host Namespace Mounts", "EXTM-096", "CWE-268", "CAPEC-122", ("AG-10-A", "AG-13"), "Kubesec+Checkov", "Prohibit `hostPID`, `hostIPC`, `hostNetwork`, and writable hostPath mounts via admission policy."),
    ("TTP-EXT-097", "Privilege Escalation", "T1098", "Kubernetes RBAC `cluster-admin` / `pods/exec` / `secrets` Escalation", "D3-RBAC", "Namespace-Scoped Minimal RBAC Roles", "EXTM-097", "CWE-269", "CAPEC-233", ("AG-10", "AG-08-B"), "Trivy+Checkov", "Remove wildcard verbs (`*`) and separate read-only view roles from pod exec/bind."),
    ("TTP-EXT-098", "Credential Access", "T1552.007", "Mounted K8s ServiceAccount JWT Abuse Inside Compromised Pod", "D3-SAISO", "Disable `automountServiceAccountToken` by Default", "EXTM-098", "CWE-269", "CAPEC-37", ("AG-10-A", "AG-15"), "Kubesec+Checkov", "Set `automountServiceAccountToken: false` on pods without Kubernetes API interaction."),
    ("TTP-EXT-099", "Lateral Movement", "T1046", "Flat Unsegmented Cluster Network Allowing Pod-to-Etcd/IMDS Pivots", "D3-NI", "Default-Deny Ingress + Egress NetworkPolicy", "EXTM-099", "CWE-284", "CAPEC-309", ("AG-10-A", "AG-03"), "Trivy+CNI-Policy", "Deploy default-deny NetworkPolicies per namespace blocking metadata/control-plane CIDRs."),
    ("TTP-EXT-100", "Execution", "T1610", "Unauthenticated Kubelet 10250 API Remote Pod Exec", "D3-KUBELET", "Kubelet `anonymous-auth=false` & Webhook AuthZ", "EXTM-100", "CWE-306", "CAPEC-233", ("AG-03-A", "AG-10"), "Nmap+Checkov", "Disable Kubelet read-only port 10255 and require Webhook TLS client auth on 10250."),
    ("TTP-EXT-101", "Supply Chain", "T1525", "Container Running as UID 0 Built from Mutable `:latest` Base", "D3-IMG", "Distroless Non-Root UID + SHA256 Digest Pin", "EXTM-101", "CWE-250", "CAPEC-438", ("AG-10", "AG-10-B"), "Hadolint+Trivy", "Pin base image digest, add non-root `USER 65532`, and pass `hadolint` cleanly."),
    ("TTP-EXT-102", "Credential Access", "T1525", "Secrets Baked Inside Intermediate Dockerfile Build Layers", "D3-IMG", "BuildKit `--mount=type=secret` Multi-Stage Clean", "EXTM-102", "CWE-532", "CAPEC-37", ("AG-10-B", "AG-10-C"), "Trivy+Gitleaks", "Use ephemeral BuildKit secret mounts rather than `ARG`/`ENV`/`COPY .env` layers."),
    ("TTP-EXT-103", "Initial Access", "T1610", "Helm Chart Deployed With Weak Default Passwords or Host Access", "D3-IAC", "Mandatory Secret Override & Chart Schema Lint", "EXTM-103", "CWE-798", "CAPEC-70", ("AG-10", "AG-10-C"), "Checkov+Trivy", "Remove default static passwords in `values.yaml`; require ExternalSecrets/SealedSecrets."),
    ("TTP-EXT-104", "Execution", "T1190", "Kubernetes Ingress NGINX Snippet Annotation RCE/Secret Read", "D3-IAC", "Disable Ingress Snippet Annotations Cluster-Wide", "EXTM-104", "CWE-74", "CAPEC-242", ("AG-10", "AG-04-E"), "Kubesec+Checkov", "Set `allow-snippet-annotations: false` and validate Ingress fields via Kyverno."),
    ("TTP-EXT-105", "Credential Access", "T1552.001", "Base64 Plaintext `kind: Secret` Stored Unencrypted in GitOps Repo", "D3-ENC", "SOPS / SealedSecrets / ExternalSecrets Operator", "EXTM-105", "CWE-312", "CAPEC-37", ("AG-10-C", "AG-16"), "Gitleaks+Checkov", "Never commit raw Kubernetes Secrets to Git; encrypt at rest in Git + Etcd."),
    ("TTP-EXT-106", "Defense Evasion", "T1610", "Missing Admission Control Allowing Non-Compliant Workloads", "D3-ADM", "Kyverno / OPA Gatekeeper Enforcing PSS Restricted", "EXTM-106", "CWE-693", "CAPEC-122", ("AG-10", "AG-14"), "Checkov+Trivy", "Switch admission policies from `audit` to `enforce` on production namespaces."),
    ("TTP-EXT-107", "Initial Access", "T1190", "Docker Compose Exposed Internal DBs (`0.0.0.0`) & Socket Mounts", "D3-NI", "Bind `127.0.0.1` + Isolate Internal Docker Bridge", "EXTM-107", "CWE-668", "CAPEC-309", ("AG-10", "AG-10-A"), "Trivy+Checkov", "Bind helper datastores strictly to loopback or internal non-published networks."),
    ("TTP-EXT-108", "Impact", "T1499", "Pod CPU/Memory Starvation & Node Fork-Bomb DoS", "D3-QUOTA", "Container Resource Limits + RuntimeDefault Seccomp", "EXTM-108", "CWE-770", "CAPEC-130", ("AG-10", "AG-06-D"), "Kubesec+Checkov", "Require `resources.limits` and `seccompProfile: RuntimeDefault` on every Pod."),
    ("TTP-EXT-109", "Supply Chain", "T1525", "Upstream Container Registry Tag Substitution Attack", "D3-IMG", "Cosign Signature Verification & `@sha256:` Pin", "EXTM-109", "CWE-494", "CAPEC-438", ("AG-10-B", "AG-15"), "Checkov+Trivy", "Verify OCI Cosign attestations at admission and reference immutable digests."),
    ("TTP-EXT-110", "Initial Access", "T1190", "Exposed ArgoCD / Prometheus / Grafana Unauthenticated Admin UI", "D3-RBAC", "OIDC SSO Authentication & Private Ingress ACL", "EXTM-110", "CWE-306", "CAPEC-115", ("AG-10", "AG-07"), "Nuclei+HTTPx", "Bind observability & GitOps dashboards behind SSO + private mesh/VPN."),
    ("TTP-EXT-111", "Supply Chain", "T1195.002", "Malicious Update Pulled by Unpinned Terraform Registry Module", "D3-PROVEN", "Exact Version & Commit Hash Module Pinning", "EXTM-111", "CWE-829", "CAPEC-438", ("AG-10-B", "AG-15"), "Checkov+Trivy", "Pin external Terraform modules to exact tag SHAs and review checksum lockfiles."),
    ("TTP-EXT-112", "Persistence", "T1611", "Writable Container RootFS Allowing Runtime Binary Tampering", "D3-IMG", "Immutable `readOnlyRootFilesystem: true`", "EXTM-112", "CWE-732", "CAPEC-122", ("AG-10-A", "AG-14"), "Kubesec+Hadolint", "Enforce `readOnlyRootFilesystem: true` with bounded `emptyDir` scratch mounts."),

    # --- Supply Chain, CI/CD & SLSA (113..128) ---
    ("TTP-EXT-113", "Initial Access", "T1195.002", "GitHub Actions `pull_request_target` Pwn-Request Secret Exfiltration", "D3-CICD", "Separate Untrusted PR Build from Privileged Deploy", "EXTM-113", "CWE-94", "CAPEC-438", ("AG-10-B", "AG-11-B"), "Semgrep+Checkov", "Never checkout or execute forked PR head code under `pull_request_target` token context."),
    ("TTP-EXT-114", "Execution", "T1059.004", "CI Pipeline Shell Injection via Issue Title / Branch Name `${{ }}`", "D3-ARGM", "Sanitize Workflow Context via `env:` Variables", "EXTM-114", "CWE-78", "CAPEC-88", ("AG-10-B", "AG-11-B"), "Semgrep+Checkov", "Pass `github.event.*` expressions strictly through environment variables, never inline `${{ }}`."),
    ("TTP-EXT-115", "Supply Chain", "T1195.002", "Hijacked Mutable GitHub Action Version Tag Compromising Secrets", "D3-PROVEN", "Full 40-Hex Commit SHA Pinning + Minimal `permissions`", "EXTM-115", "CWE-829", "CAPEC-438", ("AG-10-B", "AG-15"), "Checkov+Trivy", "Pin every third-party action to immutable SHA and default `GITHUB_TOKEN` to `contents: read`."),
    ("TTP-EXT-116", "Supply Chain", "T1195.002", "Tampered Build Artifact Distributed Without Provenance Verification", "D3-PROVEN", "SLSA v1.0 In-Toto Attestation & Cosign Verify", "EXTM-116", "CWE-345", "CAPEC-438", ("AG-10-B", "AG-16"), "Trivy+OSV", "Verify cryptographic Sigstore/SLSA provenance prior to artifact promotion."),
    ("TTP-EXT-117", "Initial Access", "T1195.001", "Dependency Confusion Hijacking Unscoped Internal Package Names", "D3-PKGPIN", "Scoped Private Registry + Explicit `--index-url`", "EXTM-117", "CWE-427", "CAPEC-438", ("AG-10-B", "AG-02"), "OSV+pip-audit", "Claim internal scopes (`@org/...`) publicly or enforce strict single private index proxy."),
    ("TTP-EXT-118", "Supply Chain", "T1195.001", "Lockfile Tampering Substituting Rogue Package Registry Tarball", "D3-PKGPIN", "Locked Integrity Checksum Enforcement (`npm ci`)", "EXTM-118", "CWE-353", "CAPEC-438", ("AG-10-B", "AG-15"), "OSV-Scanner", "Audit lockfile registry domains and require `npm ci --ignore-scripts` / hash-pinned installs."),
    ("TTP-EXT-119", "Execution", "T1195", "Transitive Dependency CVE Exploited via Application Reachability", "D3-SCA", "Continuous SBOM + Reachable Patch Prioritization", "EXTM-119", "CWE-1104", "CAPEC-438", ("AG-10-B", "AG-14-A"), "Trivy+OSV", "Track runtime CycloneDX SBOM and prioritize reachable internet-exposed dependency flaws."),
    ("TTP-EXT-120", "Credential Access", "T1552.001", "Harvesting Deleted Unrotated Keys From Git Commit History", "D3-SD", "Pre-Receive Secret Scanning + Immediate Rotation", "EXTM-120", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-16"), "Gitleaks+TruffleHog", "Rotate any secret ever committed to Git history regardless of force-push/deletion."),
    ("TTP-EXT-121", "Credential Access", "T1552.004", "SSH/PGP Private Keys & `.npmrc`/`.pypirc` Committed to Workspace", "D3-SD", "Automated Secret Pre-Commit Hooks & Redaction", "EXTM-121", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-15"), "Gitleaks+DetectSecrets", "Exclude key files via `.gitignore`, use SSH agent forwarding / OIDC, and rotate found keys."),
    ("TTP-EXT-122", "Credential Access", "T1552.001", "CI Build Artifact & Cache Cross-Branch Secret / Poison Leak", "D3-CICD", "Branch-Isolated Cache & Masked Secret Logs", "EXTM-122", "CWE-200", "CAPEC-37", ("AG-10-B", "AG-10-C"), "Checkov+Gitleaks", "Separate untrusted PR caches from protected tag/main build caches."),
    ("TTP-EXT-123", "Execution", "T1195.001", "Vulnerable Python Virtualenv Package Supply Chain Exposure", "D3-SCA", "Reproducible Venv Pinning + `pip-audit` Gate", "EXTM-123", "CWE-1104", "CAPEC-438", ("AG-10-B", "AG-14-A"), "pip-audit+OSV", "Scan locked Python dependencies via `pip-audit` and rebuild isolated virtualenvs."),
    ("TTP-EXT-124", "Execution", "T1059", "Malicious NPM `postinstall` Hook Executing Arbitrary Shell Payloads", "D3-SCRIPT", "`--ignore-scripts` CI Policy & Tarball Audit", "EXTM-124", "CWE-829", "CAPEC-438", ("AG-10-B", "AG-11-B"), "Semgrep+OSV", "Run package managers with script hooks disabled unless explicitly allowlisted."),
    ("TTP-EXT-125", "Defense Evasion", "T1195.002", "Unreviewed Direct Force-Push Bypassing Security CODEOWNERS", "D3-CICD", "Signed Commits + Protected Branch Required Approvals", "EXTM-125", "CWE-345", "CAPEC-438", ("AG-10-B", "AG-08-B"), "Repo-Governance", "Enforce branch protection, signed commits, and 2-approver CODEOWNERS for security code."),
    ("TTP-EXT-126", "Collection", "T1213", "Public `.git/HEAD` & `.env.bak` HTTP Source Code Reconstruction", "D3-NI", "Web Root Exclusion of Dotfiles & Backups", "EXTM-126", "CWE-538", "CAPEC-150", ("AG-02-E", "AG-10-C"), "Nuclei+HTTPx", "Configure reverse proxies cleanly to deny `/.` dotfiles and backup extensions globally."),
    ("TTP-EXT-127", "Supply Chain", "T1195", "Abandoned Unmaintained Library Remaining Inside Production Build", "D3-SCA", "SPDX License & Maintenance Health Policy", "EXTM-127", "CWE-1104", "CAPEC-438", ("AG-10-B", "AG-14"), "Trivy+OSV", "Track abandoned critical packages and schedule safe supported replacements."),
    ("TTP-EXT-128", "Supply Chain", "AML.T0010", "Dynamic `npx -y` Unpinned MCP Package Trojan Substitution", "D3-PKGPIN", "Offline Local Verified MCP Paths / Exact Version Pin", "EXTM-128", "CWE-829", "CAPEC-438", ("AG-10-B", "AG-01"), "MCP-Security-Audit", "Pin exact versions/hashes or mount local audited MCP Python servers exclusively."),

    # --- Active Directory, Identity, Virtualization & Network (129..144) ---
    ("TTP-EXT-129", "Credential Access", "T1558.003", "Kerberoasting Service Account TGS Ticket Offline Cracking", "D3-GMSA", "gMSA / 25+ Char AES256 Service Account Keys", "EXTM-129", "CWE-326", "CAPEC-55", ("AG-07", "AG-03-C"), "AD-Audit", "Migrate user service accounts to gMSAs and enforce AES-only Kerberos encryption."),
    ("TTP-EXT-130", "Credential Access", "T1558.004", "AS-REP Roasting Accounts Lacking Kerberos Pre-Authentication", "D3-KPA", "Enforce `DONT_REQ_PREAUTH = False` Domain-Wide", "EXTM-130", "CWE-287", "CAPEC-55", ("AG-07", "AG-08"), "AD-Audit", "Audit UAC flags continuously and remediate accounts with pre-auth disabled."),
    ("TTP-EXT-131", "Privilege Escalation", "T1649", "ADCS ESC1–ESC8 Misconfigured Certificate Template Domain Compromise", "D3-ADCS", "Harden CA Templates, Remove SAN Supply & Disable HTTP Relay", "EXTM-131", "CWE-269", "CAPEC-233", ("AG-08-B", "AG-13"), "ADCS-Template-Audit", "Disable `ENROLLEE_SUPPLIES_SUBJECT` with ClientAuth EKU and require EPA/HTTPS."),
    ("TTP-EXT-132", "Credential Access", "T1557.001", "SMB Relay via Disabled SMB Signing Across Domain Workstations", "D3-SMBS", "GPO Enforce Required SMB Signing & Block SMBv1", "EXTM-132", "CWE-300", "CAPEC-94", ("AG-03", "AG-12"), "Nmap-SMB-Check", "Enable `Microsoft network server: Digitally sign communications (always)` via GPO."),
    ("TTP-EXT-133", "Credential Access", "T1557", "LDAP Signing & EPA Bypass Enabling NTLM-to-LDAP Relay Escalation", "D3-LDAPS", "Require LDAP Signing (=2) & Channel Binding (=2)", "EXTM-133", "CWE-319", "CAPEC-94", ("AG-03-C", "AG-12"), "Nmap+AD-Config", "Enforce Domain Controller LDAP server signing and Extended Protection for Authentication."),
    ("TTP-EXT-134", "Privilege Escalation", "T1550.003", "Unconstrained & RBCD Kerberos Delegation TGT Capture", "D3-PRU", "Protected Users Group & Constrained Delegation Removal", "EXTM-134", "CWE-269", "CAPEC-633", ("AG-08-B", "AG-13"), "AD-Delegation-Audit", "Remove Unconstrained Delegation on member servers and protect Tier-0 identities."),
    ("TTP-EXT-135", "Discovery", "T1087.002", "Active Directory ACL Attack Graph Enumeration Toward Tier-0", "D3-TIER0", "Tier-0 PAW Isolation & Delegation ACL Pruning", "EXTM-135", "CWE-269", "CAPEC-170", ("AG-13", "AG-13-B"), "SARIF-Correlator", "Prune `WriteDacl`/`GenericAll`/`ForceChangePassword` edges leading to Domain Admins."),
    ("TTP-EXT-136", "Reconnaissance", "T1590.002", "Permissive DNS Zone Transfer & Email Domain Spoofing (`p=none`)", "D3-SPFDM", "Deny AXFR + Enforce SPF `-all` & DMARC `p=reject`", "EXTM-136", "CWE-200", "CAPEC-98", ("AG-02-A", "AG-03-C"), "DNSx+Nmap", "Restrict AXFR strictly to secondary DNS TSIG keys and enforce DMARC `p=reject`."),
    ("TTP-EXT-137", "Lateral Movement", "T1021.004", "Weak SSH KEX / Password Login Exposure on Edge Hosts", "D3-SSHH", "Ed25519 Keys Only + Modern Chacha/Curve25519 KEX", "EXTM-137", "CWE-326", "CAPEC-217", ("AG-03-C", "AG-12"), "Nmap-SSH-Algos", "Disable password auth, root login, and legacy CBC/SHA1 SSH algorithms."),
    ("TTP-EXT-138", "Collection", "T1530", "Unauthenticated Redis/MongoDB/Elasticsearch Network Exposure", "D3-NI", "Bind Loopback/Private + Mandatory SCRAM/ACL Auth", "EXTM-138", "CWE-306", "CAPEC-115", ("AG-03-A", "AG-10"), "Nmap+Nuclei", "Require authentication and mTLS on all datastores; block non-VPC access."),
    ("TTP-EXT-139", "Defense Evasion", "T1562", "ESXi / Hypervisor Management Plane Lateral Ransomware Entry", "D3-OOBM", "Out-of-Band Management VLAN + MFA + SSH Disabled", "EXTM-139", "CWE-284", "CAPEC-122", ("AG-03", "AG-10"), "Nmap+Mgmt-Audit", "Isolate vCenter/ESXi management interfaces from standard Active Directory domain trusts."),
    ("TTP-EXT-140", "Initial Access", "T1566", "Permissive SMTP Relay & Cleartext STARTTLS Downgrade", "D3-SMTPS", "Authenticated TLS-Only Mail Relay + MTA-STS", "EXTM-140", "CWE-290", "CAPEC-98", ("AG-03-C", "AG-12"), "Nmap-SMTP", "Reject unauthenticated third-party SMTP relaying and enforce TLS cipher suites."),
    ("TTP-EXT-141", "Discovery", "T1602.001", "SNMP v1/v2c Cleartext Community String Infrastructure Recon", "D3-SNMP3", "SNMPv3 `authPriv` Encryption Only", "EXTM-141", "CWE-798", "CAPEC-170", ("AG-03-A", "AG-15"), "Nmap-SNMP", "Disable SNMPv1/v2c everywhere and rotate SNMPv3 SHA-256/AES-128 credentials."),
    ("TTP-EXT-142", "Reconnaissance", "T1596.003", "Certificate Transparency Mining Shadow Dev/Staging Subdomains", "D3-ASM", "Continuous Attack Surface Inventory & Decommission", "EXTM-142", "CWE-200", "CAPEC-170", ("AG-02", "AG-02-A"), "Subfinder+DNSx", "Track all CT-issued internal/staging hostnames and restrict non-prod DNS externally."),
    ("TTP-EXT-143", "Discovery", "T1590", "Hidden Staging Virtual Host Accessing Production DBs", "D3-VHOST", "Separate Staging Infrastructure & Canary Baseline", "EXTM-143", "CWE-284", "CAPEC-170", ("AG-02-E", "AG-12-B"), "HTTPx+Canary", "Never co-host unauthenticated dev vhosts sharing prod secrets on edge IPs."),
    ("TTP-EXT-144", "Initial Access", "T1133", "Unpatched Edge VPN / ADC Appliance Pre-Auth Vulnerability", "D3-PATCH", "Priority KEV Patch SLA & Virtual Patching ACL", "EXTM-144", "CWE-1104", "CAPEC-309", ("AG-03", "AG-07"), "HTTPx+Nuclei", "Track vendor edge appliance versions continuously against CISA KEV advisories."),

    # --- Mobile, Desktop, SAST, Binary, Firmware & CTF (145..180) ---
    ("TTP-EXT-145", "Collection", "T1417", "Plaintext Mobile Token Persistence Outside Android Keystore", "D3-MSEC", "EncryptedSharedPreferences + Keystore Hardware Key", "EXTM-145", "CWE-312", "CAPEC-37", ("AG-05", "AG-10-C"), "APKTool+JADX+MCP", "Encrypt sensitive session tokens with Android Keystore / iOS Keychain."),
    ("TTP-EXT-146", "Collection", "T1414", "Android `allowBackup=true` & Logcat Token Disclosure", "D3-MSEC", "Disable Backup (`allowBackup=false`) & Strip Debug Logs", "EXTM-146", "CWE-532", "CAPEC-37", ("AG-05-C", "AG-16"), "Mobile-MASVS-MCP", "Enforce `allowBackup=false`, `FLAG_SECURE`, and ProGuard Log removal in release APKs."),
    ("TTP-EXT-147", "Credential Access", "T1404", "Mobile Broken ECB Crypto & Hardcoded Symmetric AES Secrets", "D3-AEAD", "AES-GCM Hardware-Backed Key Derivation", "EXTM-147", "CWE-327", "CAPEC-463", ("AG-10-C", "AG-03-B"), "JADX+Semgrep", "Avoid hardcoded AES keys in APK resources; derive session keys securely server-side."),
    ("TTP-EXT-148", "Credential Access", "T1636", "Frida Hook Bypass of Non-Crypto Mobile Biometric Prompt", "D3-MBIO", "Bind BiometricPrompt Directly to Keystore CryptoObject", "EXTM-148", "CWE-287", "CAPEC-122", ("AG-07", "AG-08"), "JADX+Semgrep", "Authenticate decryption operation via hardware `CryptoObject`, never simple boolean callback."),
    ("TTP-EXT-149", "Credential Access", "T1438", "Cleartext HTTP Mobile Traffic & User-CA Trust in Prod", "D3-PIN", "Strict `cleartextTrafficPermitted=false` & Cert Pinning", "EXTM-149", "CWE-319", "CAPEC-94", ("AG-03-B", "AG-10"), "APKTool+MASVS-MCP", "Restrict user certificates exclusively inside `<debug-overrides>` and pin root CAs."),
    ("TTP-EXT-150", "Credential Access", "T1557", "Permissive Mobile X509TrustManager Accepting Rogue Certs", "D3-TLS", "System Default TrustManager + Strict Hostname Verify", "EXTM-150", "CWE-295", "CAPEC-94", ("AG-03-B", "AG-12"), "JADX+Semgrep", "Remove all no-op `checkServerTrusted` overrides and `onReceivedSslError.proceed()`."),
    ("TTP-EXT-151", "Privilege Escalation", "T1409", "Unprotected Exported Android Component & ContentProvider Leakage", "D3-MIPC", "`exported=false` Default + Signature Permission Guards", "EXTM-151", "CWE-926", "CAPEC-122", ("AG-04", "AG-08"), "APKTool+JADX", "Audit every exported component; validate Intent extras and ContentProvider SQL bindings."),
    ("TTP-EXT-152", "Execution", "T1437", "Android WebView `addJavascriptInterface` & Local File Exfiltration", "D3-WVS", "Disable File/Universal Access + Allowlisted Origins Only", "EXTM-152", "CWE-749", "CAPEC-63", ("AG-04-D", "AG-05-B"), "JADX+Semgrep", "Set `setAllowFileAccessFromFileURLs(false)` and restrict `shouldOverrideUrlLoading` domains."),
    ("TTP-EXT-153", "Initial Access", "T1416", "Mobile Custom URL Scheme Hijack Stealing OAuth Redirect Code", "D3-APPLNK", "Verified HTTPS App Links (`assetlinks.json`) + PKCE", "EXTM-153", "CWE-939", "CAPEC-196", ("AG-07-C", "AG-04"), "APKTool+Curl", "Enforce `android:autoVerify=true` HTTPS App Links rather than unverified `myapp://` URIs."),
    ("TTP-EXT-154", "Collection", "T1552.001", "Secrets Extracted From APK `strings.xml` / React Native Bundle", "D3-SD", "Server Broker Proxy & Restricted Public SDK Keys", "EXTM-154", "CWE-798", "CAPEC-37", ("AG-05-C", "AG-10-C"), "APKTool+Gitleaks", "Restrict API keys strictly by SHA-1 cert + package name or move behind backend proxy."),
    ("TTP-EXT-155", "Defense Evasion", "T1406", "Production APK Built with `android:debuggable=true`", "D3-MBLD", "Release Build Flavor Stripping Debuggable Flag", "EXTM-155", "CWE-489", "CAPEC-122", ("AG-10", "AG-05"), "APKTool+MASVS-MCP", "Block CI release signing whenever `android:debuggable='true'` is detected."),
    ("TTP-EXT-156", "Collection", "T1552.001", "Weak iOS Keychain Protection (`Always`) & Arbitrary ATS Loads", "D3-MSEC", "`WhenUnlockedThisDeviceOnly` + Enforced iOS ATS", "EXTM-156", "CWE-312", "CAPEC-37", ("AG-05", "AG-10-C"), "Semgrep+Gitleaks", "Tighten Keychain item accessibility flags and disallow blanket `NSAllowsArbitraryLoads`."),
    ("TTP-EXT-157", "Discovery", "T1592", "Hidden Admin API Routes Exposed Inside Flutter/RN JS Bundles", "D3-FBAC", "Backend RBAC Indifferent to Client Bundle Visibility", "EXTM-157", "CWE-200", "CAPEC-170", ("AG-05-A", "AG-06-A"), "MASVS-MCP+Gitleaks", "Extract genuine bundle endpoints while filtering hardcoded dummy/schema noise."),
    ("TTP-EXT-158", "Execution", "T1059", "Electron Desktop App `nodeIntegration` Escalating XSS to Local RCE", "D3-EBW", "`contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`", "EXTM-158", "CWE-94", "CAPEC-242", ("AG-05-B", "AG-11-B"), "Semgrep+OSV", "Isolate renderer privileges and validate preload IPC bridge methods strictly."),
    ("TTP-EXT-159", "Defense Evasion", "T1552.001", "Mobile Client Request-Signing Key Forged After Static Extraction", "D3-AUTH", "Real User Sessions + Behavioral/AppAttest Checks", "EXTM-159", "CWE-602", "CAPEC-191", ("AG-06", "AG-07"), "JADX+API-Audit", "Treat static client HMACs merely as obfuscation; verify server identity and Play Integrity."),
    ("TTP-EXT-160", "Privilege Escalation", "T1409", "Android Implicit Mutable PendingIntent Hijacked by Peer App", "D3-MIPC", "`FLAG_IMMUTABLE` + Explicit Package-Scoped Intents", "EXTM-160", "CWE-927", "CAPEC-122", ("AG-04", "AG-08-B"), "JADX+Semgrep", "Use `PendingIntent.FLAG_IMMUTABLE` and explicit component targets."),
    ("TTP-EXT-161", "Initial Access", "T1190", "Multi-Language Source Code Taint Paths Reaching Injection Sinks", "D3-SAST", "CI Semgrep/Opengrep Rule Gate + Taint Verification", "EXTM-161", "CWE-20", "CAPEC-137", ("AG-11", "AG-12"), "Semgrep+SARIF-MCP", "Block PR merges on confirmed unparameterized taint flows from request inputs."),
    ("TTP-EXT-162", "Execution", "T1059.006", "Python Unsafe `eval`, `exec`, `pickle`, `tempfile.mktemp` Defects", "D3-SAST", "Bandit High-Confidence Rule Policy Enforcement", "EXTM-162", "CWE-78", "CAPEC-242", ("AG-11-B", "AG-15"), "Bandit-MCP", "Replace dynamic `eval`/`mktemp`/`yaml.load` with `ast.literal_eval`, `NamedTemporaryFile`, and `safe_load`."),
    ("TTP-EXT-163", "Initial Access", "T1190", "XML External Entity (XXE) File Read & Internal SSRF Probe", "D3-XMLD", "Disable DTDs (`defusedxml` / `FEATURE_DISALLOW_DOCTYPE`)", "EXTM-163", "CWE-611", "CAPEC-221", ("AG-11-B", "AG-04-B"), "Bandit+Semgrep", "Disable external entities and DTD declarations in every XML/SVG/SOAP parser."),
    ("TTP-EXT-164", "Impact", "T1499", "Algorithmic Regular Expression Denial of Service (ReDoS)", "D3-RE2", "Linear-Time RE2 Engine or Bounded Input Length", "EXTM-164", "CWE-1333", "CAPEC-492", ("AG-06-D", "AG-11"), "Semgrep-Regex", "Rewrite exponential regexes without nested quantifiers or use linear-time RE2."),
    ("TTP-EXT-165", "Impact", "T1565", "Time-of-Check to Time-of-Use (TOCTOU) Transaction Double-Spend", "D3-TXL", "Atomic Serialized Transactions & File `O_EXCL`", "EXTM-165", "CWE-362", "CAPEC-26", ("AG-09-C", "AG-12"), "Semgrep-Concur", "Move state check cleanly into single atomic SQL `UPDATE ... WHERE` or row lock."),
    ("TTP-EXT-166", "Initial Access", "T1190", "Unescaped LDAP Query Filter Enabling Auth Bypass / Dump", "D3-IV", "Strict RFC 4515 LDAP Filter Character Escaping", "EXTM-166", "CWE-90", "CAPEC-136", ("AG-07", "AG-11"), "Semgrep+CodeReview", "Escape filter metacharacters `*`, `(`, `)`, `\\`, NUL before LDAP searches."),
    ("TTP-EXT-167", "Initial Access", "T1190", "NoSQL MongoDB `$ne`/`$regex` Authentication & Data Extraction", "D3-IV", "Strict Scalar Type Coercion Before DB Queries", "EXTM-167", "CWE-943", "CAPEC-676", ("AG-11-A", "AG-07-A"), "Semgrep+Zod", "Enforce primitive `str()` casting and ban `$`-prefixed keys inside incoming JSON objects."),
    ("TTP-EXT-168", "Initial Access", "T1190", "HTTP Response Splitting / CRLF Header Injection", "D3-OE", "Strip CR/LF Characters From All Header Values", "EXTM-168", "CWE-113", "CAPEC-34", ("AG-04-E", "AG-11"), "Semgrep+Nuclei", "Reject URLs/headers containing `\\r`, `\\n`, or `%0d%0a`."),
    ("TTP-EXT-169", "Discovery", "T1190", "DNS Rebinding & Octal/IPv6 URL Parser SSRF Filter Bypass", "D3-OEF", "Socket-Level Global IP Pinning Post-Resolution", "EXTM-169", "CWE-918", "CAPEC-664", ("AG-11-C", "AG-04"), "Semgrep+SSRF-Lint", "Validate actual peer IPv4/IPv6 `is_global` after DNS resolution and prohibit HTTP redirects."),
    ("TTP-EXT-170", "Execution", "T1203", "Memory Buffer Overflow / Integer Truncation in Native C/FFI Extensions", "D3-MEMS", "Bounds-Checked `snprintf` / Safe Rust Slices + ASan", "EXTM-170", "CWE-119", "CAPEC-100", ("AG-11", "AG-14"), "Semgrep-C+ASan", "Audit native bindings for signed-to-unsigned integer casts and unchecked copies."),
    ("TTP-EXT-171", "Privilege Escalation", "T1574.001", "Missing ELF NX/PIE/RELRO/Canary Hardening or RPATH Hijack", "D3-ASLR", "Compile With `-fPIE -fstack-protector-strong -Wl,-z,relro,-z,now`", "EXTM-171", "CWE-426", "CAPEC-159", ("AG-10", "AG-15"), "ReadELF+Checksec", "Verify full RELRO, NX, PIE, and stack canary in CI binary build artifacts."),
    ("TTP-EXT-172", "Execution", "T1059", "Unsafe Native Library Symbols (`gets`, `strcpy`, `system`) in Binary", "D3-SAST", "Symbol Banlist Check & Headless Binary Triage", "EXTM-172", "CWE-120", "CAPEC-100", ("AG-11", "AG-10-C"), "R2+Ghidra-Headless", "Flag banned dangerous libc sinks in binary audit reports and trace cross-references."),
    ("TTP-EXT-173", "Credential Access", "T1552.001", "Hardcoded Telnet/Root Keys & `/etc/shadow` Secrets in IoT Firmware", "D3-SD", "Per-Device Unique Credentials & Disabled Debug Daemons", "EXTM-173", "CWE-798", "CAPEC-37", ("AG-10-C", "AG-10"), "Gitleaks+TruffleHog", "Remove shared default passwords and Telnet/UART root shells in shipping firmware images."),
    ("TTP-EXT-174", "Collection", "T1040", "RSA Low Exponent / Shared Prime / ECDSA Nonce Reuse Key Recovery", "D3-AEAD", "RFC 6979 Deterministic ECDSA & 2048+ OAEP Padding", "EXTM-174", "CWE-327", "CAPEC-97", ("AG-03-B", "AG-12"), "Crypto-Lab-Python", "Use RFC 6979 deterministic ECDSA nonces, 2048+ bit RSA-OAEP, and audited crypto libs."),
    ("TTP-EXT-175", "Collection", "T1550", "PKCS#7 Padding Oracle & Hash Length Extension MAC Forgery", "D3-AEAD", "Encrypt-then-HMAC / AES-GCM Replacing Unauth CBC", "EXTM-175", "CWE-347", "CAPEC-463", ("AG-07", "AG-11"), "Crypto-Lab-Diff", "Return uniform auth failure errors and adopt AEAD/HMAC-SHA256 instead of raw `H(key||msg)`."),
    ("TTP-EXT-176", "Credential Access", "T1040", "Cleartext Protocol Credentials Captured on Internal Network Wire", "D3-ET", "Enforce TLS/SSH Across All Internal Management Paths", "EXTM-176", "CWE-319", "CAPEC-158", ("AG-03", "AG-16"), "TShark+Redactor", "Audit PCAP captures cleanly to uncover legacy HTTP Basic, FTP, or SNMPv2 plaintext auth."),
    ("TTP-EXT-177", "Execution", "T1203", "Format String `printf(user_input)` & Heap Double-Free/UAF", "D3-MEMS", "Constant Format Literals & Zero-After-Free Pointers", "EXTM-177", "CWE-134", "CAPEC-135", ("AG-11", "AG-12"), "R2+CTF-Binary-Lab", "Enforce `-Wformat-security`, set freed pointers to NULL, and run AddressSanitizer in CI."),
    ("TTP-EXT-178", "Execution", "T1190", "PHP Object Injection & `phar://` Stream Wrapper Deserialization", "D3-SDO", "JSON Instead of `unserialize` + Scheme Allowlists", "EXTM-178", "CWE-502", "CAPEC-586", ("AG-11-B", "AG-04-B"), "Semgrep-PHP", "Disallow `unserialize()` on untrusted input and normalize file paths before `file_exists()`."),
    ("TTP-EXT-179", "Execution", "T1190", "Java SpEL/JNDI Remote Lookup & Polymorphic Deserialization RCE", "D3-SDO", "Explicit Class Allowlist + Restrict `InitialContext`", "EXTM-179", "CWE-917", "CAPEC-586", ("AG-11-B", "AG-10-B"), "Semgrep-Java+Trivy", "Upgrade SnakeYAML/Jackson configs to `SafeConstructor` and disable `enableDefaultTyping`."),
    ("TTP-EXT-180", "Initial Access", "T1190", "Go `template.HTML` XSS Bypass & SQL `fmt.Sprintf` Injection", "D3-IV", "Parameterized `$1` SQL + Strict Go `html/template`", "EXTM-180", "CWE-89", "CAPEC-66", ("AG-11-A", "AG-04-D"), "Semgrep-Go", "Never cast untrusted user strings to `template.HTML` or concatenate SQL in Go services."),

    # --- Detection Engineering, Forensics & Independent Verification QA (181..200) ---
    ("TTP-EXT-181", "Detection", "D3-DA", "Detection Blind-Spot Where Attack Technique Generates Zero SIEM Alerts", "D3-DA", "SigmaHQ Rule Deployment + Required Field Validation", "EXTM-181", "CWE-778", "CAPEC-93", ("AG-14", "AG-16"), "Sigma-Knowledge", "Map every High/Critical finding to actionable Sigma detection logic."),
    ("TTP-EXT-182", "Detection", "D3-FA", "Binary/Webshell Evading Legacy AV Signatures In Upload Stores", "D3-FA", "Curated YARA Signature Corpus Scanning Uploads", "EXTM-182", "CWE-434", "CAPEC-506", ("AG-04-B", "AG-10"), "YARA-Corpus", "Validate custom YARA rules against benign upload corpus to keep zero false alarms."),
    ("TTP-EXT-183", "Defense Evasion", "T1190", "WAF Rule Bypass via Unicode Normalization or Chunked Encoding Mismatch", "D3-IV", "Fix Origin Root Cause + Sync Edge WAF Parser Rules", "EXTM-183", "CWE-436", "CAPEC-267", ("AG-04", "AG-11-C"), "HTTPx+RootFix", "Treat WAF strictly as defense-in-depth; always patch origin validation defects."),
    ("TTP-EXT-184", "Exfiltration", "T1048", "Unrestricted Outbound DNS/HTTPS C2 Exfiltration Channel From Prod Pods", "D3-DNSA", "DNS RPZ Allowlist + Default-Deny Egress Proxy", "EXTM-184", "CWE-284", "CAPEC-148", ("AG-10-A", "AG-11-C"), "Checkov+NetPol", "Block unexpected pod/workload internet egress except vetted upstream API endpoints."),
    ("TTP-EXT-185", "Defense Evasion", "T1562", "Unattributed Audit Logs Lacking Actor Identity or Request Correlation", "D3-SIA", "Mandatory Immutable Security Telemetry Enrichment", "EXTM-185", "CWE-778", "CAPEC-93", ("AG-16", "AG-14"), "Semgrep+LogLint", "Attach correlation ID, authenticated principal, source IP, and object ID to every mutation log."),
    ("TTP-EXT-186", "Discovery", "T1190", "Alert Fatigue From Unprioritized Non-Reachable Low CVEs Masking KEVs", "D3-SPP", "CISA KEV + EPSS + Reachability Triage Matrix", "EXTM-186", "CWE-1104", "CAPEC-438", ("AG-14", "AG-14-A"), "Trivy+OSV+KEV", "Prioritize remediation SLAs around internet exposure, KEV exploitability, and dataflow reachability."),
    ("TTP-EXT-187", "Credential Access", "T1040", "Plaintext East-West Internal Mesh Communication Interception", "D3-ET", "Strict Cluster-Wide mTLS PeerAuthentication", "EXTM-187", "CWE-319", "CAPEC-158", ("AG-03-B", "AG-10-A"), "Checkov+MeshLint", "Upgrade Istio/Linkerd mesh policy from `PERMISSIVE` to `STRICT` mTLS."),
    ("TTP-EXT-188", "Persistence", "T1550", "Stale Revoked Session Tokens Accepted on Microservice Cache Nodes", "D3-UAI", "Cluster-Wide Redis Session Revocation Broadcast", "EXTM-188", "CWE-613", "CAPEC-196", ("AG-07-B", "AG-07"), "Semgrep+AuthDiff", "Propagate logout and password-change revocation immediately across all edge caches."),
    ("TTP-EXT-189", "Initial Access", "T1592", "Server Banner / Directory Index Leaks Assisting Target Fingerprinting", "D3-RTV", "CIS Server Hardening Baseline & Minimal Error Headers", "EXTM-189", "CWE-200", "CAPEC-170", ("AG-10", "AG-16-B"), "Trivy+Hadolint", "Suppress `Server`/`X-Powered-By` headers, disable autoindex, and strip stack frames."),
    ("TTP-EXT-190", "Architecture", "T1190", "Unmodeled Implicit Trust Boundaries Enabling Lateral Pivots", "D3-TM", "Living Code-Synced STRIDE Threat Architecture Model", "EXTM-190", "CWE-693", "CAPEC-170", ("AG-04", "AG-13-A"), "Correlator+TM", "Maintain versioned STRIDE architecture inventory linking controls to verification tests."),
    ("TTP-EXT-191", "Quality Assurance", "D3-CANARY", "False-Positive Soft-200 SPA Shell Misclassified as Exposed File/Route", "D3-CANARY", "Canary-404 Length/Body-Hash Differential Rejection", "EXTM-191", "CWE-754", "CAPEC-170", ("AG-12", "AG-12-B"), "HTTPx+AG12-Diff", "Compare candidate path against nonexistent sibling canary prior to confirming finding."),
    ("TTP-EXT-192", "Quality Assurance", "D3-INDEP", "Proposer Agent Confirmation Bias Overstating Unverified Alerts", "D3-INDEP", "Mandatory Independent Verifier Agent Separation", "EXTM-192", "CWE-754", "CAPEC-154", ("AG-12", "AG-15-A"), "AG12-Gate", "Block verification promotion unless distinct verifier reproduces impact with baseline diff."),
    ("TTP-EXT-193", "Quality Assurance", "D3-SCOPE", "Fabricated Filename-Derived Fake URLs Polluting Security Reports", "D3-SCOPE", "URL Scheme/Scope Host Validation Gate", "EXTM-193", "CWE-20", "CAPEC-154", ("AG-12-B", "AG-16"), "CleanURL-Validator", "Strip or reject non-HTTP pseudo-URLs (`strings.xml`, package names) before evidence archival."),
    ("TTP-EXT-194", "Quality Assurance", "D3-REDACT", "Unredacted Live Tokens/PII Persisted Inside Security Audit PDFs", "D3-REDACT", "Deterministic Multi-Pattern Pre-Persist Secret Scrubber", "EXTM-194", "CWE-532", "CAPEC-37", ("AG-16", "AG-15"), "Gitleaks+Redactor", "Scrub JWTs, Cookies, AWS/GCP/GitHub tokens across every persisted artifact and report."),
    ("TTP-EXT-195", "Quality Assurance", "D3-REPRO", "Non-Reproducible Write/BOLA Finding Lacking Clean PoC Trace", "D3-REPRO", "Pre-State/Probe/Post-State Controlled Reproduction Ledger", "EXTM-195", "CWE-639", "CAPEC-1", ("AG-12", "AG-12-C"), "Forensic-Trace-V6", "Store exact winning reproduction command/script + raw response cleanly per verified defect."),
    ("TTP-EXT-196", "Quality Assurance", "D3-DEDUP", "Duplicate Symptom Reports Obscuring Shared Architectural Root Cause", "D3-DEDUP", "CWE + Route-Cluster Root-Cause Deduplication", "EXTM-196", "CWE-754", "CAPEC-170", ("AG-13", "AG-15"), "SARIF-Correlator", "Group repeated occurrences cleanly by shared middleware/control flaw."),
    ("TTP-EXT-197", "Quality Assurance", "D3-RETEST", "Incomplete Remediation Regression Reintroducing Security Defect", "D3-RETEST", "Automated Post-Fix Reproduction Command Verification", "EXTM-197", "CWE-284", "CAPEC-233", ("AG-12-C", "AG-16-B"), "AG12-Retest", "Re-run exact captured reproduction script post-patch and verify denial + functional parity."),
    ("TTP-EXT-198", "Forensics", "T1070", "Cross-Project Evidence Contamination or Missing Audit Lineage", "D3-ISOL", "Strict Per-Project SQLite Partition & Telemetry Attribution", "EXTM-198", "CWE-778", "CAPEC-93", ("AG-16", "AG-01"), "Ecosystem-Auditor", "Enforce `project_id` isolation across every DB query, HUD event, and report export."),
    ("TTP-EXT-199", "Quality Assurance", "D3-COV", "Coverage Overstatement Where Unassessed Domains Appear Passed", "D3-COV", "Explicit Applicability vs Assessed Accounting Matrix", "EXTM-199", "CWE-754", "CAPEC-170", ("AG-15", "AG-01"), "Ecosystem-Auditor", "Separate `NOT_ASSESSED` / `BLOCKED` cleanly from `VERIFIED_SECURE` in coverage scorecards."),
    ("TTP-EXT-200", "Quality Assurance", "D3-REPORT", "Vague Security Report Unusable by Developers or Stakeholders", "D3-REPORT", "Beginner-Ready Step-by-Step PoC + Winning Command Archival", "EXTM-200", "CWE-532", "CAPEC-154", ("AG-16", "AG-16-A"), "Report-QA-Gate", "Verify all reports render clean client-ready documentation with exact reproducible steps."),
)


def _materialize_ttp(spec: tuple[Any, ...]) -> dict[str, Any]:
    tid, tactic, fw_id, name, d3_id, d3_def, extm_id, cwe_id, capec_id, specs, det_stack, guidance = spec
    is_atlas = fw_id.startswith("AML.")
    sig = f"{tid}|{fw_id}|{d3_id}|{extm_id}|{name}".encode("utf-8")
    return {
        "ttp_id": tid,
        "id": tid,
        "tactic": tactic,
        "framework": "MITRE ATLAS" if is_atlas else ("MITRE D3FEND" if fw_id.startswith("D3-") else "MITRE ATT&CK v16/v17"),
        "framework_id": fw_id,
        "name": name,
        "d3fend_id": d3_id,
        "d3fend_countermeasure": d3_def,
        "extended_methodology_id": extm_id,
        "cwe_id": cwe_id,
        "capec_id": capec_id,
        "specialists": list(specs),
        "detection_stack": det_stack,
        "defensive_guidance": guidance,
        "advisory_only": True,
        "autonomous_exploit_permitted": False,
        "content_sha256": hashlib.sha256(sig).hexdigest()[:16],
    }


EXTENDED_TTPS_200: list[dict[str, Any]] = [_materialize_ttp(s) for s in _RAW_TTP_SPECS]
EXTENDED_TTP_BY_ID: dict[str, dict[str, Any]] = {t["id"]: t for t in EXTENDED_TTPS_200}


def build_extended_200_methods_ttps_db(db_path: Path | None = None) -> dict[str, Any]:
    from nexus.extended_methodologies_200 import EXTENDED_METHODOLOGIES_200

    target_db = Path(db_path) if db_path else EXTENDED_DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(target_db), timeout=15)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(
            """
            DROP TABLE IF EXISTS extended_methods_fts;
            DROP TABLE IF EXISTS extended_ttps_fts;
            DROP TABLE IF EXISTS extended_crosswalks;
            DROP TABLE IF EXISTS extended_methods;
            DROP TABLE IF EXISTS extended_ttps;

            CREATE TABLE extended_methods (
                id TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                standard_ref TEXT NOT NULL,
                name TEXT NOT NULL,
                objective TEXT NOT NULL,
                safety_classification TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                ttp_ids_json TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL,
                fp_guard TEXT NOT NULL,
                safe_cmd TEXT NOT NULL,
                prereqs_json TEXT NOT NULL,
                content_sha256 TEXT NOT NULL
            );

            CREATE TABLE extended_ttps (
                ttp_id TEXT PRIMARY KEY,
                tactic TEXT NOT NULL,
                framework TEXT NOT NULL,
                framework_id TEXT NOT NULL,
                name TEXT NOT NULL,
                d3fend_id TEXT NOT NULL,
                d3fend_countermeasure TEXT NOT NULL,
                extended_methodology_id TEXT NOT NULL,
                cwe_id TEXT NOT NULL,
                capec_id TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                detection_stack TEXT NOT NULL,
                defensive_guidance TEXT NOT NULL,
                advisory_only INTEGER NOT NULL DEFAULT 1,
                content_sha256 TEXT NOT NULL
            );

            CREATE TABLE extended_crosswalks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_kind TEXT NOT NULL,
                src_id TEXT NOT NULL,
                rel TEXT NOT NULL,
                dst_kind TEXT NOT NULL,
                dst_id TEXT NOT NULL
            );

            CREATE VIRTUAL TABLE extended_methods_fts USING fts5(
                id, domain, standard_ref, name, objective, cwes, ttps, fp_guard
            );
            CREATE VIRTUAL TABLE extended_ttps_fts USING fts5(
                ttp_id, tactic, framework, framework_id, name, d3fend_id, d3fend_countermeasure, cwe_id, capec_id, defensive_guidance
            );
            """
        )

        cw_rows: list[tuple[str, str, str, str, str]] = []
        for m in EXTENDED_METHODOLOGIES_200:
            con.execute(
                """INSERT INTO extended_methods VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    m["id"], m["domain"], m["standard_ref"], m["name"], m["objective"],
                    m["safety_classification"], json.dumps(m["cwe_ids"]), json.dumps(m["ttp_ids"]),
                    json.dumps(m["specialists"]), json.dumps(m["cli_tools"]), json.dumps(m["mcp_tools"]),
                    m["false_positive_guards"], m["safe_verification_cmd"], json.dumps(m["prerequisites"]),
                    m["content_sha256"],
                ),
            )
            con.execute(
                "INSERT INTO extended_methods_fts VALUES (?,?,?,?,?,?,?,?)",
                (m["id"], m["domain"], m["standard_ref"], m["name"], m["objective"],
                 " ".join(m["cwe_ids"]), " ".join(m["ttp_ids"]), m["false_positive_guards"]),
            )
            for c in m["cwe_ids"]:
                cw_rows.append(("method", m["id"], "addresses_cwe", "cwe", c))
            for s in m["specialists"]:
                cw_rows.append(("method", m["id"], "assigned_specialist", "specialist", s))
            for t in m["ttp_ids"]:
                cw_rows.append(("method", m["id"], "mitigates_ttp", "framework_ttp", t))

        for t in EXTENDED_TTPS_200:
            con.execute(
                """INSERT INTO extended_ttps VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    t["ttp_id"], t["tactic"], t["framework"], t["framework_id"], t["name"],
                    t["d3fend_id"], t["d3fend_countermeasure"], t["extended_methodology_id"],
                    t["cwe_id"], t["capec_id"], json.dumps(t["specialists"]),
                    t["detection_stack"], t["defensive_guidance"], 1, t["content_sha256"],
                ),
            )
            con.execute(
                "INSERT INTO extended_ttps_fts VALUES (?,?,?,?,?,?,?,?,?,?)",
                (t["ttp_id"], t["tactic"], t["framework"], t["framework_id"], t["name"],
                 t["d3fend_id"], t["d3fend_countermeasure"], t["cwe_id"], t["capec_id"], t["defensive_guidance"]),
            )
            cw_rows.append(("ttp", t["ttp_id"], "mapped_to_method", "method", t["extended_methodology_id"]))
            cw_rows.append(("ttp", t["ttp_id"], "countered_by_d3fend", "d3fend", t["d3fend_id"]))
            cw_rows.append(("ttp", t["ttp_id"], "maps_to_cwe", "cwe", t["cwe_id"]))
            cw_rows.append(("ttp", t["ttp_id"], "maps_to_capec", "capec", t["capec_id"]))
            for s in t["specialists"]:
                cw_rows.append(("ttp", t["ttp_id"], "monitored_by_specialist", "specialist", s))

        con.executemany("INSERT INTO extended_crosswalks (src_kind, src_id, rel, dst_kind, dst_id) VALUES (?,?,?,?,?)", cw_rows)
        con.execute("CREATE INDEX IF NOT EXISTS idx_cw_src ON extended_crosswalks(src_kind, src_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_cw_dst ON extended_crosswalks(dst_kind, dst_id)")
        con.commit()
        return {
            "ok": True,
            "db_path": str(target_db),
            "methods_count": len(EXTENDED_METHODOLOGIES_200),
            "ttps_count": len(EXTENDED_TTPS_200),
            "crosswalks_count": len(cw_rows),
        }
    finally:
        con.close()


def search_extended_ttps(
    query: str = "",
    *,
    tactic: str = "",
    framework: str = "",
    specialist_id: str = "",
    limit: int = 12,
) -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    tac = (tactic or "").strip().lower()
    fw = (framework or "").strip().lower()
    spec = (specialist_id or "").strip().upper()
    lim = max(1, min(50, int(limit or 12)))
    q_toks = [x for x in q.split() if len(x) >= 2]
    scored: list[tuple[int, int, dict[str, Any]]] = []
    for t in EXTENDED_TTPS_200:
        if tac and t["tactic"].lower() != tac:
            continue
        if fw and fw not in t["framework"].lower():
            continue
        if spec and spec not in t["specialists"]:
            continue
        if not q:
            scored.append((1, 0, t))
            continue
        blob = " ".join([
            t["ttp_id"], t["tactic"], t["framework"], t["framework_id"], t["name"],
            t["d3fend_id"], t["d3fend_countermeasure"], t["cwe_id"], t["capec_id"],
            t["extended_methodology_id"], t["detection_stack"], t["defensive_guidance"],
        ]).lower()
        exact = 3 if (q in (t["ttp_id"].lower(), t["framework_id"].lower(), t["d3fend_id"].lower())) else (2 if q in blob else 0)
        hits = sum(1 for tok in q_toks if tok in blob)
        if exact or (q_toks and hits >= max(1, min(2, len(q_toks)))):
            scored.append((exact, hits, t))
    scored.sort(key=lambda x: (-x[0], -x[1], x[2]["ttp_id"]))
    return [x[2] for x in scored[:lim]]


def get_extended_ttps_summary() -> dict[str, Any]:
    tac_counts: dict[str, int] = {}
    fw_counts: dict[str, int] = {}
    for t in EXTENDED_TTPS_200:
        tac_counts[t["tactic"]] = tac_counts.get(t["tactic"], 0) + 1
        fw_counts[t["framework"]] = fw_counts.get(t["framework"], 0) + 1
    return {
        "total": len(EXTENDED_TTPS_200),
        "tactics": len(tac_counts),
        "tactic_counts": tac_counts,
        "framework_counts": fw_counts,
    }


if __name__ == "__main__":
    print(json.dumps(build_extended_200_methods_ttps_db(), indent=2))
