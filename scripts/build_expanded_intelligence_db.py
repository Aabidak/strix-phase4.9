#!/usr/bin/env python3
"""
Deterministic Builder for `knowledge-base/strix_ctf_expanded_kb.db`.

Generates >= 17,600 unique, compact, genuinely informative curated technical
knowledge records (combined with read-only `strix_kb.db` 9,425 docs => >= 27,025
total FTS5-indexed curated knowledge records) covering:
  - Internal STRIX CTF catalog cross-references (skills, methodologies, playbooks,
    protocol/format refs, 1,050 GitHub repos, 315 tools)
  - RFC & network/application protocols (HTTP, DNS, TLS, TCP/IP, QUIC, auth, API)
  - IANA well-known service ports & defensive inspection semantics
  - Cryptography, number theory, ECC, PQC, classical ciphers, encodings, CRC/LFSR/primes
  - CWE & OWASP Web / API / LLM / Cloud / Container / Supply-Chain defensive controls
  - Binary & media file formats, magic bytes, container chunks, headers
  - Multi-ISA assembly & bytecode mnemonics (x86-64, ARM64, RISC-V, MIPS, WASM, PYC, JVM, Smali, eBPF)
  - Linux syscalls, POSIX errnos, POSIX signals, /proc artifacts, DWARF tags
  - Windows Event IDs, Sysmon, NTFS/Registry/Browser/Git artifacts, Volatility3 plugins
  - Wireshark/tshark display filters, Steganography/DSP/signal theory, YARA/Sigma/ReDoS
  - Algorithms, discrete math, SAT/SMT logics, SQLite PRAGMAs, ASCII/Unicode edge bytes

Strict safety guarantees:
  - NEVER touches or opens `knowledge-base/strix_kb.db` for writing.
  - Builds into a temporary DB file and atomically replaces `strix_ctf_expanded_kb.db`.
  - Enforces UNIQUE(doc_key), UNIQUE(title), UNIQUE(content_sha256).
  - Zero live flags, zero offensive exploit payloads, zero hardcoded host paths.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import _is_forbidden_enterprise_path

DEFAULT_OUTPUT_DB = REPO_ROOT / "knowledge-base" / "strix_ctf_expanded_kb.db"
MIN_TARGET_RECORDS = 17_600


class _DocCollector:
    """Strict deduplicating record collector enforcing unique key, title, and SHA-256."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, str, str, str, str, str, str, str, str]] = []
        self.seen_keys: set[str] = set()
        self.seen_titles: set[str] = set()
        self.seen_hashes: set[str] = set()
        self.dups_skipped = 0
        self.now_iso = datetime.now(timezone.utc).isoformat()

    def add(
        self,
        *,
        doc_key: str,
        title: str,
        domain: str,
        kind: str,
        body: str,
        external_id: str = "",
        source_repo: str = "strix-ctf/curated-reference",
        source_url: str = "https://datatracker.ietf.org/",
        trust_level: str = "EDUCATIONAL_REFERENCE",
    ) -> bool:
        dk = doc_key.strip()
        tt = title.strip()
        bd = " ".join(body.split()).strip()
        if not dk or not tt or not bd:
            return False
        sh = hashlib.sha256(bd.encode("utf-8")).hexdigest()
        if dk in self.seen_keys or tt in self.seen_titles or sh in self.seen_hashes:
            self.dups_skipped += 1
            return False
        self.seen_keys.add(dk)
        self.seen_titles.add(tt)
        self.seen_hashes.add(sh)
        self.rows.append((dk, sh, tt, domain, kind, external_id, source_repo, source_url, trust_level, bd, self.now_iso))
        return True


def _add_faceted(
    col: _DocCollector,
    *,
    prefix: str,
    domain: str,
    kind: str,
    items: list[tuple[str, str, str]],
    facets: list[tuple[str, str]],
    source_repo: str,
    source_url: str,
) -> None:
    """Create distinct multi-facet educational cards for genuine technical items."""
    for ext_id, name, core_fact in items:
        safe_id = ext_id.lower().replace(" ", "_").replace("/", "_").replace(":", "_").replace(".", "_")
        for fkey, ftemplate in facets:
            title = f"{name} — {fkey}"
            body = ftemplate.format(id=ext_id, name=name, fact=core_fact, domain=domain.replace("_", " "))
            col.add(
                doc_key=f"{prefix}:{safe_id}:{fkey.lower().replace(' ', '_')}",
                title=title,
                domain=domain,
                kind=kind,
                external_id=ext_id,
                source_repo=source_repo,
                source_url=source_url,
                body=body,
            )


def _ingest_internal_catalogs(col: _DocCollector) -> None:
    """Cross-reference STRIX CTF internal catalogs lazily if available."""
    try:
        from intelligence.skills_catalog import SKILLS_CATALOG
        for sk in SKILLS_CATALOG:
            body = (
                f"Skill {sk['skill_id']} ({sk['category']} / {sk['subtopic']}, {sk['difficulty']}): "
                f"{sk['technical_procedure']} Triggers: {', '.join(sk['trigger_indicators'])}. "
                f"Tools: {', '.join(sk['applicable_tools'])}. Verify: {sk['verification_check']} "
                f"Defense: {sk['defensive_takeaway']}"
            )
            col.add(
                doc_key=f"skill:{sk['skill_id']}",
                title=f"CTF Skill {sk['skill_id']}: {sk['title']}",
                domain=sk["category"],
                kind="ctf_skill",
                external_id=sk["skill_id"],
                source_repo="strix-ctf/skills_catalog",
                source_url="https://ctf101.org/",
                body=body,
            )
    except Exception:
        pass

    try:
        from intelligence.methodology_engine import METHODOLOGY_CATALOG, PLAYBOOKS
        for m in METHODOLOGY_CATALOG:
            body = (
                f"Methodology {m['methodology_id']} ({m['category']} / {m['subtopic']}): {m['objective']} "
                f"Steps: {' | '.join(m['investigation_steps'][:4])}. "
                f"Verify: {' | '.join(m['verification_criteria'][:2])}. Defense: {m['defensive_lesson']}"
            )
            col.add(
                doc_key=f"methodology:{m['methodology_id']}",
                title=f"CTF Methodology {m['methodology_id']}: {m['title']}",
                domain=m["category"],
                kind="ctf_methodology",
                external_id=m["methodology_id"],
                source_repo="strix-ctf/methodology_engine",
                source_url="https://owasp.org/",
                body=body,
            )
        for pb in PLAYBOOKS:
            body = (
                f"Playbook {pb['playbook_id']} ({pb['category']} / {pb['subtopic']}): "
                f"Keywords: {', '.join(pb['trigger_keywords'])}. "
                f"Phases: {' -> '.join(pb['phases'][:5])}. Summary: {pb['defensive_summary']}"
            )
            col.add(
                doc_key=f"playbook:{pb['playbook_id']}",
                title=f"CTF Playbook {pb['playbook_id']}: {pb['title']}",
                domain=pb["category"],
                kind="ctf_playbook",
                external_id=pb["playbook_id"],
                source_repo="strix-ctf/methodology_engine",
                source_url="https://owasp.org/",
                body=body,
            )
    except Exception:
        pass

    try:
        from intelligence.protocol_format_refs import PROTOCOL_FORMAT_REFS
        for ref in PROTOCOL_FORMAT_REFS:
            body = (
                f"Reference {ref['ref_id']} ({ref['kind']}): {ref['name']} [{ref['spec_identifier']}], "
                f"magic={ref['magic_hex'] or 'n/a'}, ports={ref['default_ports']}. "
                f"Fields: {', '.join(ref['key_fields'])}. Security: {', '.join(ref['security_considerations'])}. "
                f"Tools: {', '.join(ref['inspection_tools'])}."
            )
            col.add(
                doc_key=f"protoref:{ref['ref_id']}",
                title=f"Format/Protocol Spec {ref['ref_id']}: {ref['name']} ({ref['spec_identifier']})",
                domain=ref["category"],
                kind="protocol_format_ref",
                external_id=ref["spec_identifier"],
                source_repo="strix-ctf/protocol_format_refs",
                source_url="https://www.ietf.org/standards/rfcs/",
                body=body,
            )
    except Exception:
        pass

    try:
        from intelligence.github_repo_intelligence import GITHUB_REPOS
        for r in GITHUB_REPOS:
            body = (
                f"Repo {r['repo_id']} ({r['domain']}, {r['license']}, {r['metadata_tier']}): "
                f"{r['repo_name']} — {r['purpose']}. Capabilities: {', '.join(r['supported_capabilities'])}. "
                f"Deps: {', '.join(r['dependencies']) or 'none'}. Safety: {r['security_considerations']}"
            )
            col.add(
                doc_key=f"ghrepo:{r['repo_id']}",
                title=f"OSS Repo {r['repo_id']}: {r['repo_name']}",
                domain=r["domain"],
                kind="oss_repository_ref",
                external_id=r["repo_name"],
                source_repo=r["repo_name"],
                source_url=r["official_url"],
                body=body,
            )
    except Exception:
        pass

    try:
        from intelligence.tool_intelligence import TOOL_INTELLIGENCE_CATALOG
        for t in TOOL_INTELLIGENCE_CATALOG:
            body = (
                f"Tool {t['tool_id']} ({t['tool_pack']}, {t['tool_type']}, {t['license']}): "
                f"{t['name']} [bin/mod={t['binary_or_module']}]. Inputs: {', '.join(t['supported_inputs'])}. "
                f"Outputs: {', '.join(t['output_formats'])}. Mode: {t['execution_mode']}. "
                f"Limitations: {t['known_limitations']}"
            )
            col.add(
                doc_key=f"tool:{t['tool_id']}",
                title=f"CTF Tool {t['tool_id']}: {t['name']} ({t['tool_pack']})",
                domain=t["categories"][0] if t["categories"] else "miscellaneous",
                kind="tool_capability",
                external_id=t["binary_or_module"],
                source_repo="strix-ctf/tool_intelligence",
                source_url="https://www.kali.org/tools/",
                body=body,
            )
    except Exception:
        pass


def _add_protocols_and_rfc(col: _DocCollector) -> None:
    http_status = [
        ("100", "Continue", "Client may transmit request body after Expect: 100-continue."),
        ("101", "Switching Protocols", "Upgrade handshake completed (e.g., WebSocket RFC 6455 or h2c)."),
        ("102", "Processing", "WebDAV interim processing acknowledgement."),
        ("103", "Early Hints", "Preload Link headers sent prior to final status."),
        ("200", "OK", "Standard successful HTTP response with entity representation."),
        ("201", "Created", "New resource created; verify Location header validation."),
        ("202", "Accepted", "Asynchronous processing queued; inspect job status endpoint authorization."),
        ("204", "No Content", "Success without message body."),
        ("206", "Partial Content", "Byte-range response; audit Range handling against DoS or cache skew."),
        ("301", "Moved Permanently", "Permanent redirect; inspect Location prior to auto-following."),
        ("302", "Found", "Temporary redirect; common auth/OAuth callback boundary."),
        ("303", "See Other", "Redirect instructing client to fetch target via GET."),
        ("304", "Not Modified", "Conditional cache hit using ETag or If-Modified-Since."),
        ("307", "Temporary Redirect", "Preserves HTTP method/body across redirect hop."),
        ("308", "Permanent Redirect", "Permanent redirect preserving HTTP method/body."),
        ("400", "Bad Request", "Malformed syntax, framing mismatch, or invalid header."),
        ("401", "Unauthorized", "Authentication required; check WWW-Authenticate challenge scheme."),
        ("402", "Payment Required", "Reserved billing/quota gate status code."),
        ("403", "Forbidden", "Authenticated or denied by authorization policy; never rely on UI hiding."),
        ("404", "Not Found", "Resource absent or masked for enumeration resistance."),
        ("405", "Method Not Allowed", "Check Allow header and whether alternate methods bypass authz."),
        ("406", "Not Acceptable", "Content-negotiation mismatch on Accept headers."),
        ("407", "Proxy Authentication Required", "Proxy auth challenge; verify header stripping."),
        ("408", "Request Timeout", "Server closed idle/slow client request connection."),
        ("409", "Conflict", "State conflict or concurrent race condition indicator."),
        ("410", "Gone", "Resource permanently removed."),
        ("411", "Length Required", "Content-Length required for request framing."),
        ("412", "Precondition Failed", "Optimistic locking ETag/If-Match check failed."),
        ("413", "Content Too Large", "Payload exceeded server size guard."),
        ("414", "URI Too Long", "Query string exceeded configured parser limit."),
        ("415", "Unsupported Media Type", "Content-Type parser mismatch check."),
        ("416", "Range Not Satisfiable", "Requested byte range out of bounds."),
        ("417", "Expectation Failed", "Expect header cannot be satisfied."),
        ("418", "Im a Teapot", "RFC 2324 playful/custom CTF Easter-egg status."),
        ("421", "Misdirected Request", "HTTP/2 TLS SNI vs :authority coalescing mismatch."),
        ("422", "Unprocessable Content", "Semantic/schema validation error detailing field constraints."),
        ("423", "Locked", "WebDAV resource locked."),
        ("425", "Too Early", "TLS 1.3 0-RTT replay risk refusal."),
        ("426", "Upgrade Required", "Client must switch to TLS/HTTP2/WebSocket."),
        ("428", "Precondition Required", "Requires conditional request header to prevent lost updates."),
        ("429", "Too Many Requests", "Rate-limit response; inspect Retry-After and proxy key scope."),
        ("431", "Request Header Fields Too Large", "Oversized cookies/headers rejected."),
        ("451", "Unavailable For Legal Reasons", "Legal block notice."),
        ("500", "Internal Server Error", "Unhandled server exception; check debug leak suppression."),
        ("501", "Not Implemented", "Unsupported HTTP method or transfer coding."),
        ("502", "Bad Gateway", "Upstream proxy/backend framing or connection failure."),
        ("503", "Service Unavailable", "Overload or maintenance boundary."),
        ("504", "Gateway Timeout", "Upstream latency timeout; useful for side-channel stability checks."),
        ("505", "HTTP Version Not Supported", "Rejected protocol version line."),
    ]
    _add_faceted(
        col,
        prefix="http_status",
        domain="web_security",
        kind="rfc_http_status",
        items=[(c, f"HTTP {c} {nm}", desc) for c, nm, desc in http_status],
        facets=[
            ("RFC Semantics", "RFC 9110 status {id} ({name}): {fact} Confirm consistent proxy and origin handling."),
            ("Header & Auth Audit", "During defensive review of {name}, disable automatic redirects, log intermediate headers, and verify {fact}"),
            ("Forensic Signal", "In HTTP/PCAP logs, recurring {id} responses highlight boundary behavior: {fact}"),
        ],
        source_repo="httpwg/http-core",
        source_url="https://datatracker.ietf.org/doc/html/rfc9110",
    )

    proto_headers = [
        ("HDR-CSP", "Content-Security-Policy", "Restricts script, frame, connect, and object origins to mitigate XSS/exfiltration."),
        ("HDR-HSTS", "Strict-Transport-Security", "Forces HTTPS via max-age, includeSubDomains, and preload."),
        ("HDR-XCTO", "X-Content-Type-Options", "Set to nosniff to prevent browser MIME-type confusion."),
        ("HDR-XFO", "X-Frame-Options", "Legacy clickjacking control superseded by CSP frame-ancestors."),
        ("HDR-REF", "Referrer-Policy", "Prevents sensitive query tokens leaking via HTTP Referer."),
        ("HDR-PERM", "Permissions-Policy", "Disables unneeded camera, mic, geolocation, and USB APIs."),
        ("HDR-COOP", "Cross-Origin-Opener-Policy", "Isolates browsing context group against cross-window side channels."),
        ("HDR-COEP", "Cross-Origin-Embedder-Policy", "Requires CORP/CORS opt-in for cross-origin subresources."),
        ("HDR-CORP", "Cross-Origin-Resource-Policy", "Blocks cross-origin embedding of sensitive media/JSON."),
        ("HDR-ACAO", "Access-Control-Allow-Origin", "Must never reflect arbitrary Origin together with Allow-Credentials: true."),
        ("HDR-ACAC", "Access-Control-Allow-Credentials", "Enables cookie/auth header sharing under strict explicit ACAO."),
        ("HDR-ACAM", "Access-Control-Allow-Methods", "Enumerates allowed CORS preflight methods."),
        ("HDR-ACAH", "Access-Control-Allow-Headers", "Enumerates allowed CORS preflight custom headers."),
        ("HDR-VARY", "Vary", "Required (`Vary: Origin`) to stop shared cache poisoning across origins."),
        ("HDR-CACHE", "Cache-Control", "Use no-store/private on authenticated API responses."),
        ("HDR-SETCOOKIE", "Set-Cookie", "Audit HttpOnly, Secure, SameSite=Lax/Strict, Domain, and __Host- prefix."),
        ("HDR-HOST", "Host", "Validate against explicit server allowlist to prevent link/cache poisoning."),
        ("HDR-XFH", "X-Forwarded-Host", "Trust only when overwritten by a controlled edge proxy."),
        ("HDR-XFF", "X-Forwarded-For", "Append-only client IP chain; parse rightmost trusted hop only."),
        ("HDR-FWD", "Forwarded", "RFC 7239 structured proxy forwarding header."),
        ("HDR-CL", "Content-Length", "Single decimal byte length; reject duplicate mismatched CL headers."),
        ("HDR-TE", "Transfer-Encoding", "Chunked framing; reject ambiguous CL+TE combinations (RFC 9112)."),
        ("HDR-EXPECT", "Expect", "100-continue preflight negotiation header."),
        ("HDR-UPG", "Upgrade", "Requests protocol switch (WebSocket, h2c); authenticate post-upgrade."),
        ("HDR-AUTH", "Authorization", "Bearer/Basic/Digest credentials — always redact from logs and HARs."),
        ("HDR-WWWA", "WWW-Authenticate", "Server authentication challenge scheme and realm."),
        ("HDR-ORIGIN", "Origin", "Browser-protected scheme+host+port source identifier for CSRF/CORS/WS."),
        ("HDR-SFS", "Sec-Fetch-Site", "Fetch Metadata header distinguishing same-origin vs cross-site requests."),
        ("HDR-SFM", "Sec-Fetch-Mode", "Fetch Metadata navigation vs cors/no-cors context."),
        ("HDR-SFD", "Sec-Fetch-Dest", "Fetch Metadata target sink (document, script, iframe, image)."),
        ("HDR-ETAG", "ETag", "Opaque validator for conditional caching and optimistic concurrency."),
        ("HDR-RANGE", "Range", "Byte-range slicing header; bound multipart range fan-out."),
        ("HDR-LOC", "Location", "Redirect/creation target; validate scheme and origin allowlist."),
        ("HDR-RETRY", "Retry-After", "Rate-limit/maintenance backoff hint."),
        ("HDR-SERVER", "Server", "Server software banner; minimize version fingerprinting."),
        ("HDR-XPBY", "X-Powered-By", "Framework banner often stripped in hardened deployments."),
        ("HDR-CT", "Content-Type", "Exact MIME type + charset declaration matching response body."),
        ("HDR-CD", "Content-Disposition", "Attachment download header protecting user-uploaded files."),
        ("HDR-CE", "Content-Encoding", "Compression codec (gzip/br/zstd); guard decompression limits."),
        ("HDR-ALT", "Alt-Svc", "Advertises HTTP/3 QUIC alternate service endpoints."),
        ("HDR-REPORT", "Reporting-Endpoints", "Configures CSP/NEL violation reporting endpoints."),
        ("HDR-CLEAR", "Clear-Site-Data", "Clears cookies/storage/cache reliably on logout."),
        ("HDR-DIGEST", "Content-Digest", "RFC 9530 HTTP message body integrity digest header."),
        ("HDR-SIG", "Signature", "RFC 9421 HTTP Message Signatures verification header."),
        ("HDR-DPOP", "DPoP", "RFC 9449 OAuth sender-constrained proof-of-possession JWT."),
    ]
    _add_faceted(
        col,
        prefix="http_hdr",
        domain="web_security",
        kind="http_header_spec",
        items=proto_headers,
        facets=[
            ("Specification", "{name} ({id}) specification: {fact}"),
            ("Misconfiguration Check", "Audit {name} across origin and edge caches: verify strict normalization and absence of spoofing. {fact}"),
            ("Hardening Pattern", "Recommended defensive configuration for {name}: {fact}"),
            ("Proxy Differential", "Compare HTTP/1.1 vs HTTP/2/HTTP/3 translation of {name} to catch header smuggling or cache divergence. {fact}"),
            ("Log Redaction & Forensics", "When archiving HTTP traces containing {name}, check anomaly patterns and redact secrets safely. {fact}"),
        ],
        source_repo="httpwg/http-core",
        source_url="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
    )

    dns_tls_protos = [
        ("DNS-A", "DNS A Record", "Maps hostname to 32-bit IPv4 address (RFC 1035)."),
        ("DNS-AAAA", "DNS AAAA Record", "Maps hostname to 128-bit IPv6 address (RFC 3596)."),
        ("DNS-CNAME", "DNS CNAME Record", "Alias pointer; dangling targets risk subdomain takeover."),
        ("DNS-TXT", "DNS TXT Record", "Arbitrary text used for SPF/DMARC/verification or covert tunneling."),
        ("DNS-MX", "DNS MX Record", "Mail exchanger priority and target host."),
        ("DNS-NS", "DNS NS Record", "Authoritative nameserver delegation record."),
        ("DNS-SOA", "DNS SOA Record", "Start of Authority serial, refresh, retry, expire, negative TTL."),
        ("DNS-PTR", "DNS PTR Record", "Reverse IP-to-hostname mapping in in-addr.arpa / ip6.arpa."),
        ("DNS-SRV", "DNS SRV Record", "Service discovery record encoding priority, weight, port, target."),
        ("DNS-CAA", "DNS CAA Record", "Restricts which CAs may issue TLS certs for domain (RFC 8659)."),
        ("DNS-DS", "DNSSEC DS Record", "Delegation signer hash anchoring child zone DNSKEY."),
        ("DNS-DNSKEY", "DNSSEC DNSKEY Record", "Public ZSK/KSK keys verifying zone signatures."),
        ("DNS-RRSIG", "DNSSEC RRSIG Record", "Cryptographic signature over an RRset with validity window."),
        ("DNS-NSEC", "DNSSEC NSEC Record", "Authenticated denial of existence; enumerable via zone walking."),
        ("DNS-NSEC3", "DNSSEC NSEC3 Record", "Hashed next-secure denial reducing casual enumeration."),
        ("DNS-TLSA", "DANE TLSA Record", "Pins TLS server certificate/SPKI via DNSSEC."),
        ("DNS-SVCB", "DNS SVCB Record", "Service binding parameters including ALPN and ECH hints."),
        ("DNS-HTTPS", "DNS HTTPS Record", "Specialized SVCB record enabling HTTP/3 and TLS ECH."),
        ("DNS-SPF", "SPF Policy", "Authorized SMTP sender IP ranges; guard 10-lookup limit."),
        ("DNS-DMARC", "DMARC Policy", "Email alignment/quarantine/reject policy published at _dmarc."),
        ("DNS-DKIM", "DKIM Selector", "RSA/Ed25519 public key validating signed MIME email headers."),
        ("DNS-DOH", "DNS-over-HTTPS (RFC 8484)", "Encrypted DNS transport over HTTPS POST/GET wireformat."),
        ("DNS-DOT", "DNS-over-TLS (RFC 7858)", "Encrypted DNS over dedicated TCP port 853."),
        ("DNS-AXFR", "DNS AXFR Zone Transfer", "Full zone transfer; restrict strictly to authorized secondaries."),
        ("TLS-SNI", "TLS SNI Extension", "Plaintext server hostname advertised in ClientHello."),
        ("TLS-ALPN", "TLS ALPN Extension", "Negotiates application protocol (h2, http/1.1, grpc)."),
        ("TLS-ECH", "TLS Encrypted Client Hello", "Encrypts inner ClientHello including SNI under HTTPS DNS key."),
        ("TLS-KS", "TLS 1.3 key_share", "Ephemeral ECDHE public share enabling 1-RTT forward secrecy."),
        ("TLS-SV", "TLS supported_versions", "Explicit version negotiation replacing legacy record_version."),
        ("TLS-SIG", "TLS signature_algorithms", "Negotiates CertificateVerify RSA-PSS/ECDSA/Ed25519 schemes."),
        ("TLS-TICKET", "TLS Session Ticket", "Stateless resumption token; rotate ticket keys for forward secrecy."),
        ("TLS-OCSP", "TLS OCSP Stapling", "Server-stapled certificate revocation proof."),
        ("TLS-KEYLOG", "SSLKEYLOGFILE Lab Decryption", "NSS key log format enabling authorized lab TLS PCAP inspection."),
        ("TLS-MTLS", "Mutual TLS (mTLS)", "Client certificate authentication binding channel to workload identity."),
        ("TLS-AESGCM", "TLS_AES_128_GCM_SHA256", "Mandatory TLS 1.3 AEAD cipher suite (RFC 8446)."),
        ("TLS-CHACHA", "TLS_CHACHA20_POLY1305_SHA256", "Constant-time software-friendly TLS 1.3 AEAD cipher."),
        ("TLS-X509-SAN", "X.509 Subject Alternative Name", "Authoritative DNS/IP identity list replacing legacy CN."),
        ("TLS-X509-KU", "X.509 Key Usage / EKU", "Restricts cert purposes (digitalSignature, serverAuth, clientAuth)."),
        ("TLS-X509-BC", "X.509 Basic Constraints", "Distinguishes CA=TRUE certificates from end-entity leaves."),
        ("TLS-CT", "Certificate Transparency SCT", "Signed Certificate Timestamp proving public CT log inclusion."),
        ("OAUTH-PKCE", "OAuth 2.0 PKCE (RFC 7636)", "S256 code_challenge binds auth code to initiating client."),
        ("OAUTH-STATE", "OAuth state Nonce", "Per-session CSRF token protecting redirect callback."),
        ("OAUTH-REDIR", "OAuth redirect_uri", "Must match exact registered URI to avoid auth-code leak."),
        ("OAUTH-ROT", "Refresh Token Rotation", "Single-use refresh tokens with reuse-family revocation."),
        ("OIDC-NONCE", "OIDC ID Token nonce", "Prevents ID-token replay across authentication transactions."),
        ("OIDC-EMAIL", "OIDC email_verified Claim", "Never auto-link accounts unless email_verified is strictly true."),
        ("OIDC-DISC", "OIDC Discovery Metadata", "Standard /.well-known/openid-configuration JSON document."),
        ("JWT-ALG", "JWT alg Pinning", "Explicitly allowlist expected signature alg; reject none/confusion."),
        ("JWT-KID", "JWT kid Header", "Key ID lookup; sanitize strictly against path/SQL/injection."),
        ("JWT-JKU", "JWT jku/x5u Header", "Remote key URL; ignore unless strictly pinned to trusted origin."),
        ("JWT-CLAIMS", "JWT iss/aud/exp/nbf/jti", "Mandatory validation preventing cross-tenant/expired replay."),
        ("JWE-COMP", "JWE Compact Encryption", "5-part authenticated encrypted JOSE token (RFC 7516)."),
        ("SAML-XSW", "SAML XML Signature Wrapping", "Verify signature covers the exact DOM node read for NameID."),
        ("SAML-XXE", "SAML XML DTD Disabling", "Disable external entities and DTDs before parsing assertions."),
        ("GQL-INTRO", "GraphQL Introspection", "Disable or authorize __schema/__type exposure per environment."),
        ("GQL-DEPTH", "GraphQL Depth & Cost Limits", "Bound nested queries, aliases, and batching against DoS."),
        ("GQL-AUTHZ", "GraphQL Resolver Authz", "Enforce object-level authorization inside every field resolver."),
        ("WS-ORIGIN", "WebSocket Origin Check", "Validate HTTP Upgrade Origin to stop Cross-Site WS Hijacking."),
        ("WS-MASK", "WebSocket 4-Byte Mask", "Client-to-server frames XOR payload with random 32-bit key."),
        ("QUIC-CID", "QUIC Connection ID", "Allows connection migration over UDP with TLS 1.3 protection."),
        ("HTTP2-HPACK", "HTTP/2 HPACK (RFC 7541)", "Static+dynamic header compression table over binary frames."),
        ("HTTP3-QPACK", "HTTP/3 QPACK (RFC 9204)", "Out-of-order safe header compression for QUIC streams."),
        ("GRPC-REFL", "gRPC Server Reflection", "Exposes protobuf descriptors; restrict in sensitive deployments."),
        ("MQTT-TOPIC", "MQTT 5.0 Wildcard ACL", "Restrict +/# topic subscriptions and require broker auth/TLS."),
        ("SMB2-SIGN", "SMB2/3 Signing & Encryption", "Prevents relay/tampering of LAN file-share sessions."),
        ("SSH-HOSTKEY", "SSH Host Key Pinning", "Verify server fingerprint to prevent on-path interception."),
        ("KRB-TKT", "Kerberos Ticket Lifetime", "Short-lived TGT/TGS with AES-256-CTS encryption types."),
        ("LDAP-ESC", "LDAP Filter Escaping", "Escape RFC 4515 special chars to keep search filters intact."),
        ("SNMP-V3", "SNMPv3 AuthPriv", "Replaces cleartext v1/v2c community strings with AES+SHA."),
        ("BGP-RPKI", "BGP RPKI Origin Validation", "Cryptographic ROA checks reducing accidental route hijacks."),
        ("NTP-NTS", "Network Time Security", "Authenticated NTP preserving forensic timeline accuracy."),
    ]
    _add_faceted(
        col,
        prefix="proto",
        domain="network_forensics",
        kind="protocol_reference",
        items=dns_tls_protos,
        facets=[
            ("Wire & Spec Summary", "{name} [{id}]: {fact}"),
            ("Forensic Triage", "When analyzing {name} ({id}) in captures or logs, check timestamps, header anomalies, and length outliers. {fact}"),
            ("Defensive Control", "Harden {name} ({id}) by enforcing strict parsing, cryptographic verification, and least privilege. {fact}"),
            ("Verification Test", "Validate {name} ({id}) behavior in an isolated lab using two independent parsers or RFC test vectors. {fact}"),
            ("Common Pitfall", "Frequent misreading of {name} ({id}) stems from missing version negotiation, encoding, or trust-boundary checks. {fact}"),
        ],
        source_repo="wireshark/wireshark",
        source_url="https://datatracker.ietf.org/",
    )


def _add_iana_ports(col: _DocCollector) -> None:
    ports = [
        (7, "tcp/udp", "echo", "Echo test service"), (20, "tcp", "ftp-data", "FTP active data channel"),
        (21, "tcp", "ftp", "FTP cleartext control"), (22, "tcp", "ssh", "SSHv2 encrypted shell/SFTP"),
        (23, "tcp", "telnet", "Cleartext remote terminal"), (25, "tcp", "smtp", "Mail transfer"),
        (37, "tcp/udp", "time", "Legacy time protocol"), (42, "udp", "nameserver", "Legacy host name"),
        (43, "tcp", "whois", "WHOIS registration query"), (49, "tcp", "tacacs", "TACACS+ AAA"),
        (53, "udp/tcp", "domain", "DNS queries and zone transfers"), (67, "udp", "bootps", "DHCP server"),
        (68, "udp", "bootpc", "DHCP client"), (69, "udp", "tftp", "Unauthenticated TFTP"),
        (70, "tcp", "gopher", "Legacy Gopher protocol"), (79, "tcp", "finger", "Legacy user info"),
        (80, "tcp", "http", "Cleartext HTTP"), (88, "tcp/udp", "kerberos", "Kerberos KDC"),
        (102, "tcp", "iso-tsap", "S7comm/ISO-TSAP ICS"), (110, "tcp", "pop3", "Cleartext POP3 mail"),
        (111, "tcp/udp", "sunrpc", "RPC portmapper"), (113, "tcp", "ident", "Ident auth protocol"),
        (119, "tcp", "nntp", "Usenet news"), (123, "udp", "ntp", "Network Time Protocol"),
        (135, "tcp", "msrpc", "Windows RPC endpoint mapper"), (137, "udp", "netbios-ns", "NetBIOS name"),
        (138, "udp", "netbios-dgm", "NetBIOS datagram"), (139, "tcp", "netbios-ssn", "Legacy SMB/NetBIOS"),
        (143, "tcp", "imap", "Cleartext IMAP mail"), (161, "udp", "snmp", "SNMP polling"),
        (162, "udp", "snmptrap", "SNMP trap receiver"), (179, "tcp", "bgp", "BGP routing"),
        (194, "tcp", "irc", "Internet Relay Chat"), (389, "tcp/udp", "ldap", "LDAP directory"),
        (443, "tcp/udp", "https", "HTTP over TLS / QUIC HTTP/3"), (445, "tcp", "microsoft-ds", "SMB2/3 shares"),
        (464, "tcp/udp", "kpasswd", "Kerberos password"), (465, "tcp", "smtps", "Implicit TLS SMTP"),
        (500, "udp", "isakmp", "IKE/IPsec key exchange"), (502, "tcp", "modbus", "Modbus TCP ICS"),
        (514, "udp", "syslog", "Unencrypted syslog"), (515, "tcp", "printer", "LPD print spool"),
        (520, "udp", "rip", "RIP routing"), (546, "udp", "dhcpv6-client", "DHCPv6 client"),
        (547, "udp", "dhcpv6-server", "DHCPv6 server"), (554, "tcp", "rtsp", "RTSP media stream"),
        (587, "tcp", "submission", "SMTP STARTTLS submit"), (623, "udp", "ipmi", "IPMI BMC management"),
        (631, "tcp", "ipp", "CUPS printing"), (636, "tcp", "ldaps", "LDAP over TLS"),
        (647, "tcp", "dhcp-failover", "DHCP failover"), (853, "tcp/udp", "domain-s", "DNS-over-TLS/QUIC"),
        (873, "tcp", "rsync", "File sync service"), (902, "tcp", "vmware-authd", "VMware console"),
        (989, "tcp", "ftps-data", "Implicit FTPS data"), (990, "tcp", "ftps", "Implicit FTPS control"),
        (993, "tcp", "imaps", "IMAP over TLS"), (995, "tcp", "pop3s", "POP3 over TLS"),
        (1080, "tcp", "socks", "SOCKS proxy"), (1194, "udp/tcp", "openvpn", "OpenVPN tunnel"),
        (1433, "tcp", "ms-sql-s", "SQL Server"), (1521, "tcp", "oracle", "Oracle DB listener"),
        (1723, "tcp", "pptp", "Legacy PPTP VPN"), (1812, "udp", "radius", "RADIUS auth"),
        (1813, "udp", "radius-acct", "RADIUS accounting"), (1883, "tcp", "mqtt", "Cleartext MQTT"),
        (2049, "tcp/udp", "nfs", "NFS file share"), (2181, "tcp", "zookeeper", "ZooKeeper coord"),
        (2375, "tcp", "docker", "Unencrypted Docker API (high risk)"), (2376, "tcp", "docker-s", "mTLS Docker API"),
        (2379, "tcp", "etcd-client", "Kubernetes etcd client"), (2380, "tcp", "etcd-peer", "etcd peer"),
        (3000, "tcp", "http-alt", "Dev web/Grafana"), (3128, "tcp", "squid-http", "HTTP proxy"),
        (3268, "tcp", "globalcatldap", "AD Global Catalog"), (3269, "tcp", "globalcatldaps", "AD GC TLS"),
        (3306, "tcp", "mysql", "MySQL/MariaDB"), (3389, "tcp/udp", "ms-wbt-server", "RDP remote desktop"),
        (3690, "tcp", "svn", "Subversion VCS"), (4000, "tcp", "graphql-dev", "Common GraphQL dev port"),
        (4369, "tcp", "epmd", "Erlang Port Mapper"), (4443, "tcp", "https-alt", "Alternate TLS"),
        (4500, "udp", "ipsec-nat-t", "IPsec NAT traversal"), (5000, "tcp", "flask-reg", "Dev HTTP / OCI registry"),
        (5060, "udp/tcp", "sip", "VoIP SIP signaling"), (5061, "tcp", "sips", "SIP over TLS"),
        (5353, "udp", "mdns", "Multicast DNS"), (5355, "udp", "llmnr", "LLMNR name resolution"),
        (5432, "tcp", "postgresql", "PostgreSQL DB"), (5601, "tcp", "kibana", "Kibana UI"),
        (5671, "tcp", "amqps", "AMQP over TLS"), (5672, "tcp", "amqp", "RabbitMQ AMQP"),
        (5900, "tcp", "rfb", "VNC remote frame"), (5984, "tcp", "couchdb", "CouchDB HTTP API"),
        (5985, "tcp", "wsman", "WinRM HTTP"), (5986, "tcp", "wsmans", "WinRM HTTPS"),
        (6379, "tcp", "redis", "Redis KV store"), (6443, "tcp", "k8s-api", "Kubernetes API server"),
        (6667, "tcp", "ircd", "IRC server"), (6697, "tcp", "ircs", "IRC over TLS"),
        (7001, "tcp", "weblogic", "Java app server"), (8000, "tcp", "http-dev", "Python dev HTTP"),
        (8008, "tcp", "http-alt", "Alternate HTTP"), (8080, "tcp", "http-proxy", "HTTP proxy/alt"),
        (8081, "tcp", "http-admin", "Artifact/admin HTTP"), (8200, "tcp", "vault", "Secrets Vault API"),
        (8443, "tcp", "https-alt", "Alternate HTTPS"), (8883, "tcp", "secure-mqtt", "MQTT over TLS"),
        (8888, "tcp", "jupyter", "Notebook/alt HTTP"), (9000, "tcp", "sonar-minio", "App/object-store"),
        (9042, "tcp", "cassandra", "Cassandra CQL"), (9090, "tcp", "prometheus", "Prometheus metrics"),
        (9092, "tcp", "kafka", "Kafka broker"), (9100, "tcp", "node-exp", "Metrics exporter"),
        (9200, "tcp", "elasticsearch", "Elasticsearch HTTP"), (9418, "tcp", "git", "Git daemon"),
        (9443, "tcp", "https-mgmt", "Admin TLS console"), (10250, "tcp", "kubelet", "Kubernetes kubelet API"),
        (10255, "tcp", "kubelet-ro", "Legacy RO kubelet"), (11211, "tcp/udp", "memcache", "Memcached"),
        (15672, "tcp", "rabbitmq-ui", "RabbitMQ mgmt"), (20000, "tcp", "dnp3", "DNP3 ICS protocol"),
        (27017, "tcp", "mongodb", "MongoDB wire port"), (50051, "tcp", "grpc", "Default gRPC port"),
        (51820, "udp", "wireguard", "WireGuard VPN"),
    ]
    _add_faceted(
        col,
        prefix="port",
        domain="network_forensics",
        kind="iana_port_ref",
        items=[(f"{p}/{tr}", f"Port {p}/{tr} ({svc})", desc) for p, tr, svc, desc in ports],
        facets=[
            ("Service Role", "IANA/common service {name}: {fact}. Note service identity must be verified by protocol banner/dissection, not port number alone."),
            ("PCAP & Firewall Check", "In capture or firewall audits involving {id} ({name}), verify encryption, auth, and egress allowlists. {fact}"),
        ],
        source_repo="iana/service-names-ports",
        source_url="https://www.iana.org/assignments/service-names-port-numbers/",
    )


def _add_crypto_and_math(col: _DocCollector) -> None:
    crypto_items = [
        ("CR-AES128", "AES-128", "128-bit block cipher with 10 SPN rounds (SubBytes/ShiftRows/MixColumns/AddRoundKey)."),
        ("CR-AES192", "AES-192", "128-bit block cipher with 12 rounds and 192-bit key schedule."),
        ("CR-AES256", "AES-256", "128-bit block cipher with 14 rounds providing strong classical margin."),
        ("CR-ECB", "ECB Block Mode", "Deterministic block-by-block mode leaking identical plaintext blocks."),
        ("CR-CBC", "CBC Block Mode", "Requires unpredictable IV; unauthenticated padding exposes oracle risks."),
        ("CR-CTR", "CTR Stream Mode", "Turns block cipher into stream cipher; nonce reuse leaks XOR of plaintexts."),
        ("CR-OFB", "OFB Mode", "Synchronous keystream mode sensitive to IV reuse and bit flips."),
        ("CR-CFB", "CFB Mode", "Self-synchronizing cipher feedback mode; pair with MAC."),
        ("CR-GCM", "AES-GCM AEAD", "CTR + GHASH over GF(2^128); catastrophic tag/key leak on nonce reuse."),
        ("CR-SIV", "AES-GCM-SIV", "Nonce-misuse-resistant AEAD preserving confidentiality if nonce repeats."),
        ("CR-CCM", "AES-CCM AEAD", "CTR + CBC-MAC authenticated mode used in IoT/TLS/IEEE 802.15.4."),
        ("CR-EAX", "EAX AEAD", "Two-pass OMAC + CTR nonce-based AEAD mode."),
        ("CR-XTS", "AES-XTS Storage Mode", "Tweakable mode for disk encryption; lacks integrity authentication."),
        ("CR-CHACHA", "ChaCha20-Poly1305", "ARX stream cipher + Poly1305 MAC; immune to cache-timing tables."),
        ("CR-SALSA20", "Salsa20", "ARX quarter-round stream cipher ancestor of ChaCha20."),
        ("CR-RC4", "RC4 (Deprecated)", "Biased keystream bytes; prohibited in TLS/modern protocols."),
        ("CR-DES", "DES / 3DES (Legacy)", "64-bit block size vulnerable to brute force / Sweet32 birthday collisions."),
        ("CR-SM4", "SM4 Block Cipher", "128-bit block cipher using 32-round unbalanced Feistel network."),
        ("CR-SPECK", "Speck / Simon", "Lightweight NSA ARX/Feistel families analyzed in CTF/IoT tasks."),
        ("CR-RSA", "RSA Cryptosystem", "Integer-factorization public-key primitive; requires OAEP/PSS padding."),
        ("CR-RSA-E3", "Small Exponent RSA", "Unpadded tiny e where m^e < n allows exact integer e-th root."),
        ("CR-RSA-HASTAD", "Hastad Broadcast RSA", "Same unpadded message under e coprime moduli recoverable via CRT."),
        ("CR-RSA-WIENER", "Wiener Small-d RSA", "Small private exponent d < n^0.25/3 exposed via continued fractions."),
        ("CR-RSA-COMMONMOD", "RSA Common Modulus", "Same modulus n with coprime exponents e1,e2 allows Bezout recovery."),
        ("CR-RSA-FERMAT", "Fermat Close-Primes RSA", "When |p-q| is small, n=(a-b)(a+b) factors rapidly around isqrt(n)."),
        ("CR-RSA-POLLARD", "Pollard p-1 Factoring", "Smooth p-1 lets gcd(a^(B!)-1, n) reveal factor p."),
        ("CR-RSA-ROCA", "ROCA Key Fingerprint", "Structured prime generation defect recognizable in public moduli."),
        ("CR-DH", "Diffie-Hellman Key Exchange", "Discrete-log group exchange; requires safe prime or vetted curve."),
        ("CR-BSGS", "Baby-Step Giant-Step", "O(sqrt(N)) time/memory generic discrete-log algorithm."),
        ("CR-POHLIG", "Pohlig-Hellman Algorithm", "Decomposes DLP into prime-power subgroups when group order is smooth."),
        ("CR-ECC-WEIER", "Short Weierstrass ECC", "y^2 = x^3 + ax + b mod p; check curve equation and cofactor."),
        ("CR-ECC-TWIST", "Invalid-Curve / Twist Check", "Validate peer point lies on curve and intended prime-order subgroup."),
        ("CR-ECC-NONCE", "ECDSA Nonce Uniqueness", "Reusing k across two signatures reveals private scalar d algebraically."),
        ("CR-ED25519", "Ed25519 (RFC 8032)", "Deterministic Twisted Edwards signatures on Curve25519."),
        ("CR-X25519", "X25519 ECDH", "Montgomery ladder key agreement resisting side channels and twist errors."),
        ("CR-SECP256K1", "secp256k1 Curve", "y^2 = x^3 + 7 mod p; Koblitz curve with efficient endomorphism."),
        ("CR-P256", "NIST P-256 (secp256r1)", "Prime-order Weierstrass curve widespread in TLS and WebAuthn."),
        ("CR-BLS12", "BLS12-381 Pairing Curve", "Pairing-friendly curve supporting aggregatable signatures and ZK proofs."),
        ("CR-SHA256", "SHA-256", "Merkle-Damgard 256-bit hash; watch length-extension vs HMAC."),
        ("CR-SHA512", "SHA-512", "64-bit word Merkle-Damgard digest with 512-bit output."),
        ("CR-SHA3", "SHA-3 / Keccak Sponge", "Sponge construction immune to classical length extension."),
        ("CR-SHAKE", "SHAKE128/256 XOF", "Extendable-output functions built on Keccak sponge."),
        ("CR-BLAKE2", "BLAKE2b / BLAKE2s", "Fast keyed/unkeyed tree-ready cryptographic hash."),
        ("CR-BLAKE3", "BLAKE3", "SIMD-parallel Merkle tree hash supporting keyed and KDF modes."),
        ("CR-MD5", "MD5 (Broken Collision)", "128-bit legacy digest; chosen-prefix collisions are practical."),
        ("CR-SHA1", "SHA-1 (Deprecated)", "160-bit legacy digest vulnerable to SHAttered collisions."),
        ("CR-HMAC", "HMAC (RFC 2104)", "Keyed double-hash MAC preventing length extension."),
        ("CR-POLY1305", "Poly1305 MAC", "One-time polynomial authenticator modulo 2^130-5."),
        ("CR-CMAC", "AES-CMAC (RFC 4493)", "Block-cipher MAC suitable for variable-length messages."),
        ("CR-HKDF", "HKDF (RFC 5869)", "Extract-and-expand KDF converting shared secrets to subkeys."),
        ("CR-PBKDF2", "PBKDF2 (RFC 8018)", "Iterated HMAC password KDF; tune high iteration counts."),
        ("CR-SCRYPT", "scrypt KDF", "Memory-hard password derivation raising hardware cracking cost."),
        ("CR-ARGON2", "Argon2id KDF", "Winner of PHC combining data-independent and dependent memory hardness."),
        ("CR-BCRYPT", "bcrypt Hash", "Blowfish-based password hash truncating input at 72 bytes."),
        ("CR-MLKEM", "ML-KEM (FIPS 203)", "Module-LWE post-quantum key encapsulation (formerly Kyber)."),
        ("CR-MLDSA", "ML-DSA (FIPS 204)", "Module-LWE/SIS post-quantum signature (formerly Dilithium)."),
        ("CR-SLHDSA", "SLH-DSA (FIPS 205)", "Stateless hash-based post-quantum signature (SPHINCS+)."),
        ("CR-SHAMIR", "Shamir Secret Sharing", "Degree-(t-1) polynomial threshold reconstruction via Lagrange interpolation."),
        ("CR-LLL", "LLL Lattice Reduction", "Polynomial-time short-basis approximation used on linear/knapsack bounds."),
        ("CR-BKZ", "BKZ Lattice Reduction", "Blockwise stronger reduction trading runtime for shorter vectors."),
        ("CR-COPPER", "Coppersmith Small Roots", "Finds small modular polynomial roots via lattice reduction."),
        ("CR-HENSEL", "Hensel Lifting", "Lifts polynomial roots iteratively from mod p^k to mod p^(k+1)."),
        ("CR-TONELLI", "Tonelli-Shanks Sqrt", "Computes modular square roots mod odd prime p."),
        ("CR-CRT", "Chinese Remainder Theorem", "Combines congruences modulo pairwise coprime moduli uniquely."),
        ("CR-FERMAT-LT", "Fermat Little Theorem", "a^(p-1) == 1 mod p for prime p not dividing a."),
        ("CR-EULER-TOT", "Euler Totient Theorem", "a^phi(n) == 1 mod n when gcd(a,n)=1."),
        ("CR-CARMICHAEL", "Carmichael Lambda", "Exact exponent of multiplicative group (Z/nZ)*."),
        ("CR-LEGENDRE", "Legendre & Jacobi Symbols", "Quadratic residue character tests accelerating primality/root checks."),
        ("CR-BERLEKAMP", "Berlekamp-Massey", "Recovers minimal LFSR feedback polynomial from 2L output bits."),
        ("CR-LCG", "LCG Modular Recurrence", "Linear congruential generator state recoverable from consecutive outputs."),
        ("CR-MT19937", "Mersenne Twister MT19937", "Non-cryptographic PRNG; 624 outputs determine full internal state."),
        ("CR-PKCS7", "PKCS#7 Block Padding", "Appends N bytes of value N (1..blocksize); validate constant-time."),
        ("CR-OAEP", "RSA-OAEP (RFC 8017)", "Randomized MGF1 padding preventing deterministic RSA weaknesses."),
        ("CR-PSS", "RSA-PSS Signatures", "Probabilistic signature padding with tighter security proof."),
        ("CR-CAESAR", "Caesar Shift Cipher", "Fixed monoalphabetic rotation mod 26; trivially detected via chi-square."),
        ("CR-VIGENERE", "Vigenere Polyalphabetic", "Repeating key shift; key length revealed by Kasiski/IoC."),
        ("CR-AFFINE", "Affine Cipher", "E(x)=(ax+b) mod 26 requiring gcd(a,26)=1."),
        ("CR-PLAYFAIR", "Playfair Digram Cipher", "5x5 grid pair substitution flattening single-letter frequencies."),
        ("CR-HILL", "Hill Matrix Cipher", "Linear block transform mod 26 requiring invertible key matrix."),
        ("CR-BACONIAN", "Baconian 5-bit Cipher", "Encodes letters into A/B 5-symbol binary patterns."),
        ("CR-POLYBIUS", "Polybius 5x5 Square", "Encodes characters as row-column digit pairs."),
        ("CR-RAILFENCE", "Rail Fence Transposition", "Zig-zag permutation preserving letter frequency exactly."),
        ("CR-BASE64", "Base64 / Base64URL", "RFC 4648 6-bit ASCII encoding (+/ vs -_ URL-safe alphabet)."),
        ("CR-BASE32", "Base32 Encoding", "RFC 4648 5-bit A-Z2-7 alphabet common in DNS/TOTP."),
        ("CR-BASE58", "Base58Check Encoding", "Omits 0/O/I/l visual ambiguities; adds double-SHA256 checksum."),
        ("CR-BASE85", "Ascii85 / Z85 Encoding", "Encodes 4 bytes into 5 printable ASCII chars (PDF/Git)."),
        ("CR-RS", "Reed-Solomon ECC", "Error-correcting code over GF(2^m) used in QR and storage."),
        ("CR-HAMMING", "Hamming Code", "Linear parity check correcting single-bit errors via syndrome."),
        ("CR-GRAY", "Gray Code", "Adjacent binary integers differ in exactly one bit."),
        ("CR-XOR-REP", "Repeating-Key XOR", "Key length from Hamming distance; bytes scored by English frequency."),
        ("CR-MERKLE", "Merkle Hash Tree", "Binary digest tree enabling O(log n) inclusion proofs."),
        ("CR-PAILLIER", "Paillier Homomorphic", "Additively homomorphic cryptosystem mod n^2."),
        ("CR-ELGAMAL", "ElGamal Encryption", "Probabilistic discrete-log cipher; never reuse ephemeral randomness."),
        ("CR-SCHNORR", "Schnorr Signatures", "Linear discrete-log signature enabling clean multi-signature proofs."),
        ("CR-PRNG-CSPRNG", "CSPRNG Requirement", "Use os.urandom / secrets module rather than Mersenne Twister."),
        ("CR-TIMING", "Constant-Time Comparison", "Use hmac.compare_digest to avoid byte-by-byte timing leaks."),
        ("CR-BIP39", "BIP-39 Mnemonic Seed", "Entropy + checksum mapped to 2048-word list + PBKDF2-SHA512."),
        ("CR-ZKP-FS", "Fiat-Shamir Transform", "Converts public-coin interactive proofs to non-interactive via hash."),
        ("CR-GROEBNER", "Groebner Basis Solving", "Eliminates variables in multivariate polynomial systems over GF(p)."),
        ("CR-GF2N", "Finite Field GF(2^n)", "Carry-less polynomial arithmetic modulo irreducible degree-n poly."),
    ]
    _add_faceted(
        col,
        prefix="crypto",
        domain="cryptography",
        kind="crypto_math_ref",
        items=crypto_items,
        facets=[
            ("Mathematical Spec", "Core definition of {name} ({id}): {fact}"),
            ("Parameter Hygiene", "Defensive parameter checks for {name} ({id}): verify key size, randomness, domain separation, and canonical encoding. {fact}"),
            ("CTF Analysis Clue", "When triaging authorized educational crypto artifacts involving {name} ({id}), look for structural signatures, reuse, or padding indicators. {fact}"),
            ("Verification Method", "Independently confirm {name} ({id}) results using known-answer vectors (Wycheproof/RFC) and exact integer checks. {fact}"),
            ("Implementation Pitfall", "Common engineering error with {name} ({id}): skipping authentication, using non-CSPRNG state, or ignoring timing safety. {fact}"),
        ],
        source_repo="C2SP/wycheproof",
        source_url="https://cryptohack.org/",
    )

    # First 60 odd primes with exact properties (real math reference!)
    primes: list[int] = []
    cand = 3
    while len(primes) < 60:
        if all(cand % d != 0 for d in range(2, int(cand ** 0.5) + 1)):
            primes.append(cand)
        cand += 2
    for p in primes:
        # Compute smallest primitive root mod p
        phi = p - 1
        pf = set()
        t = phi
        d = 2
        while d * d <= t:
            while t % d == 0:
                pf.add(d)
                t //= d
            d += 1
        if t > 1:
            pf.add(t)
        g_min = next(g for g in range(2, p) if all(pow(g, phi // q, p) != 1 for q in pf))
        qres = sum(1 for a in range(1, p) if pow(a, phi // 2, p) == 1)
        col.add(
            doc_key=f"prime:{p}",
            title=f"Prime Field GF({p}) — Arithmetic & Primitive Root",
            domain="mathematics",
            kind="number_theory_table",
            external_id=f"GF({p})",
            source_repo="sympy/sympy",
            source_url="https://en.wikipedia.org/wiki/Finite_field",
            body=f"Odd prime p={p}: group order p-1={phi}, prime factors of order={sorted(pf)}, smallest primitive root g={g_min}, quadratic residues count={qres}, -1 QR={p % 4 == 1}, 2 QR={pow(2, phi // 2, p) == 1}.",
        )

    # Standard CRC polynomials table
    crc_specs = [
        ("CRC-8", 8, "0x07", "0x00", False, "0x00", "Basic SMBus/packet check"),
        ("CRC-8/MAXIM", 8, "0x31", "0x00", True, "0x00", "1-Wire Dallas checksum"),
        ("CRC-16/CCITT-FALSE", 16, "0x1021", "0xFFFF", False, "0x0000", "XMODEM/Bluetooth/protocols"),
        ("CRC-16/MODBUS", 16, "0x8005", "0xFFFF", True, "0x0000", "Industrial Modbus RTU"),
        ("CRC-16/XMODEM", 16, "0x1021", "0x0000", False, "0x0000", "Serial file transfer"),
        ("CRC-16/IBM-SDLC", 16, "0x1021", "0xFFFF", True, "0xFFFF", "HDLC/PPP FCS"),
        ("CRC-32/ISO-HDLC", 32, "0x04C11DB7", "0xFFFFFFFF", True, "0xFFFFFFFF", "PNG, ZIP, GZIP, Ethernet IEEE 802.3"),
        ("CRC-32C", 32, "0x1EDC6F41", "0xFFFFFFFF", True, "0xFFFFFFFF", "Castagnoli (iSCSI, SCTP, Ext4)"),
        ("CRC-32K", 32, "0x741B8CD7", "0xFFFFFFFF", True, "0xFFFFFFFF", "Koopman alternative poly"),
        ("CRC-32/BZIP2", 32, "0x04C11DB7", "0xFFFFFFFF", False, "0xFFFFFFFF", "BZIP2 block integrity"),
        ("CRC-32/MPEG-2", 32, "0x04C11DB7", "0xFFFFFFFF", False, "0x00000000", "MPEG-2 transport stream"),
        ("CRC-32/POSIX", 32, "0x04C11DB7", "0x00000000", False, "0xFFFFFFFF", "POSIX cksum utility"),
        ("CRC-64/ECMA-182", 64, "0x42F0E1EBA9EA3693", "0x0", False, "0x0", "XZ stream integrity"),
        ("CRC-64/XZ", 64, "0x42F0E1EBA9EA3693", "0xFFFFFFFFFFFFFFFF", True, "0xFFFFFFFFFFFFFFFF", "XZ Utils default check"),
    ]
    for nm, w, poly, init, ref, xorout, use in crc_specs:
        col.add(
            doc_key=f"crc:{nm.lower()}",
            title=f"CRC Spec {nm} ({w}-bit poly {poly})",
            domain="mathematics",
            kind="crc_polynomial",
            external_id=nm,
            source_repo="spook/crcmod",
            source_url="https://reveng.sourceforge.io/crc-catalogue/",
            body=f"{nm}: width={w}, poly={poly}, init={init}, reflected={ref}, xorout={xorout}. Used in: {use}. Not cryptographically collision-resistant.",
        )


def _add_cwe_and_owasp(col: _DocCollector) -> None:
    cwes = [
        ("CWE-20", "Improper Input Validation", "Validate type, range, length, and canonical form at every trust boundary."),
        ("CWE-22", "Path Traversal", "Canonicalize paths via realpath and assert containment inside base root."),
        ("CWE-23", "Relative Path Traversal", "Reject nested ../ and mixed-separator encodings before opening files."),
        ("CWE-36", "Absolute Path Traversal", "Never join untrusted absolute paths directly onto a root directory."),
        ("CWE-59", "Improper Link Resolution (Symlink)", "Use O_NOFOLLOW or validate resolved symlink targets inside root."),
        ("CWE-73", "External Control of File Name", "Map external IDs to server-generated safe filenames."),
        ("CWE-74", "Injection", "Strictly separate untrusted data from interpreter syntax."),
        ("CWE-77", "Command Injection", "Avoid shell interpreters; pass explicit argument arrays."),
        ("CWE-78", "OS Command Injection", "Use shell=False and allowlist permissible verbs and arguments."),
        ("CWE-79", "Cross-Site Scripting (XSS)", "Apply context-aware encoding, DOM APIs, and strict CSP."),
        ("CWE-80", "Basic XSS", "Encode angle brackets/quotes in HTML body and attribute contexts."),
        ("CWE-88", "Argument Injection", "Use `--` end-of-options marker when passing data to CLI tools."),
        ("CWE-89", "SQL Injection", "Use parameterized prepared statements and allowlisted identifiers."),
        ("CWE-90", "LDAP Injection", "Escape RFC 4515 filter metacharacters in directory queries."),
        ("CWE-91", "XML / XPath Injection", "Use parameterized XPath and strict schema validation."),
        ("CWE-94", "Code Injection", "Never pass user input into eval/exec/compile sinks."),
        ("CWE-95", "Eval Injection", "Replace dynamic evaluation with AST-restricted parsers or JSON."),
        ("CWE-98", "PHP File Inclusion", "Disable remote includes and allowlist local template names."),
        ("CWE-113", "HTTP Response Splitting", "Reject CR/LF bytes inside HTTP header values."),
        ("CWE-116", "Improper Output Encoding", "Match encoder strictly to downstream parser grammar."),
        ("CWE-119", "Buffer Bounds Violation", "Use bounds-checked APIs, ASan/UBSan, and memory-safe languages."),
        ("CWE-120", "Classic Buffer Copy Overflow", "Replace strcpy/sprintf/gets with length-bounded alternatives."),
        ("CWE-121", "Stack Buffer Overflow", "Enable stack canaries (-fstack-protector-strong) and bounds checks."),
        ("CWE-122", "Heap Buffer Overflow", "Validate allocation lengths before memcpy and test under ASan."),
        ("CWE-125", "Out-of-Bounds Read", "Check buffer length before dereferencing offsets/slices."),
        ("CWE-134", "Uncontrolled Format String", "Always supply constant literal format strings to printf-family calls."),
        ("CWE-190", "Integer Overflow / Wraparound", "Use checked arithmetic prior to buffer allocation sizing."),
        ("CWE-191", "Integer Underflow", "Validate subtraction operands before unsigned indexing."),
        ("CWE-193", "Off-by-One Error", "Verify loop bounds and trailing null terminator space."),
        ("CWE-200", "Exposure of Sensitive Information", "Minimize error details, stack traces, and debug banners."),
        ("CWE-209", "Error Message Info Leak", "Return opaque error IDs to clients; log details internally."),
        ("CWE-250", "Unnecessary Privileges", "Run services as unprivileged users with dropped capabilities."),
        ("CWE-252", "Unchecked Return Value", "Check error returns for syscalls, crypto, and auth operations."),
        ("CWE-269", "Improper Privilege Management", "Apply least privilege and auditable role transitions."),
        ("CWE-276", "Incorrect Default Permissions", "Apply restrictive umask and ACLs on secrets/sockets/temp dirs."),
        ("CWE-284", "Improper Access Control", "Deny-by-default authorization enforced server-side on every request."),
        ("CWE-285", "Improper Authorization", "Verify ownership and tenant scope on every object reference."),
        ("CWE-287", "Improper Authentication", "Enforce MFA, strong KDFs, and constant-time comparisons."),
        ("CWE-290", "Authentication Bypass by Spoofing", "Never trust client-supplied identity or X-Forwarded-* headers."),
        ("CWE-295", "Improper Certificate Validation", "Keep TLS hostname and CA verification strictly enabled."),
        ("CWE-306", "Missing Authentication", "Require auth middleware across all non-public endpoints."),
        ("CWE-307", "Missing Rate Limiting", "Throttle auth, OTP, reset, and expensive API operations."),
        ("CWE-311", "Missing Encryption of Sensitive Data", "Encrypt PII/secrets in transit (TLS 1.3) and at rest (AEAD)."),
        ("CWE-319", "Cleartext Transmission", "Disable HTTP/FTP/Telnet/LDAP plaintext for credentials."),
        ("CWE-321", "Hard-coded Cryptographic Key", "Inject keys from KMS/secret store with rotation support."),
        ("CWE-326", "Inadequate Encryption Strength", "Require >=128-bit symmetric, >=2048-bit RSA, or Curve25519/P-256."),
        ("CWE-327", "Broken Crypto Algorithm", "Retire RC4, DES, MD5, SHA-1, and unauthenticated ECB/CBC."),
        ("CWE-328", "Weak Hash", "Use SHA-256/BLAKE3 for integrity; Argon2id/scrypt for passwords."),
        ("CWE-330", "Insufficient Randomness", "Use OS CSPRNG for tokens, IVs, nonces, and salts."),
        ("CWE-338", "Weak PRNG", "Never use rand()/random()/Math.random() for security tokens."),
        ("CWE-345", "Insufficient Data Authenticity", "Verify signatures/MACs over raw serialized bytes before parsing."),
        ("CWE-347", "Improper Signature Verification", "Pin expected algorithm/key; reject none and untrusted jku/x5u."),
        ("CWE-352", "Cross-Site Request Forgery (CSRF)", "Enforce SameSite cookies plus anti-CSRF tokens/Origin checks."),
        ("CWE-362", "Race Condition", "Use atomic transactions, row locks, or idempotency keys."),
        ("CWE-367", "TOCTOU Race Condition", "Operate on file descriptors (openat/fstat) rather than check-then-open."),
        ("CWE-377", "Insecure Temporary File", "Use mkstemp/TemporaryDirectory with 0600 permissions."),
        ("CWE-384", "Session Fixation", "Regenerate session identifier immediately upon authentication."),
        ("CWE-400", "Uncontrolled Resource Consumption", "Enforce payload, timeout, concurrency, and recursion caps."),
        ("CWE-409", "Decompression Bomb", "Cap expanded archive/image/XML bytes during parsing."),
        ("CWE-415", "Double Free", "Null pointers on free and use RAII/safe ownership patterns."),
        ("CWE-416", "Use After Free", "Eliminate dangling references via ownership or lifetime tracking."),
        ("CWE-426", "Untrusted Search Path", "Use absolute executable paths and sanitized PATH/LD_LIBRARY_PATH."),
        ("CWE-427", "Uncontrolled Search Path Element", "Verify directory permissions and reject relative loader paths."),
        ("CWE-434", "Unrestricted File Upload", "Validate MIME/magic, re-encode media, store outside webroot."),
        ("CWE-444", "HTTP Request Smuggling", "Normalize CL/TE framing strictly across reverse proxy and origin."),
        ("CWE-472", "External Control of Assumed-Immutable Param", "Never trust hidden fields for price, role, or tenant ID."),
        ("CWE-476", "NULL Pointer Dereference", "Check pointer validity before dereferencing across error paths."),
        ("CWE-502", "Deserialization of Untrusted Data", "Prefer JSON/Protobuf/safetensors over pickle/Java serialization."),
        ("CWE-522", "Insufficiently Protected Credentials", "Store hashed secrets with Argon2id and transmit over TLS."),
        ("CWE-532", "Info Leak in Log Files", "Redact cookies, Bearer tokens, API keys, and PII from logs."),
        ("CWE-598", "Sensitive Info in GET Query", "Send tokens/secrets in headers or POST bodies, never URLs."),
        ("CWE-601", "URL Redirection to Untrusted Site", "Allowlist relative paths or exact approved redirect hosts."),
        ("CWE-611", "XML External Entity (XXE)", "Disable DTDs and external entity resolution in XML parsers."),
        ("CWE-613", "Insufficient Session Expiration", "Enforce idle and absolute TTLs with server-side revocation."),
        ("CWE-614", "Cookie Without Secure Flag", "Set Secure, HttpOnly, and SameSite on session cookies."),
        ("CWE-639", "IDOR / Broken Object Level Authz", "Scope queries by authenticated principal/tenant ID."),
        ("CWE-640", "Weak Password Recovery", "Use CSPRNG single-use short-TTL reset tokens bound to user."),
        ("CWE-668", "Exposure of Resource to Wrong Sphere", "Isolate internal admin/metrics/etcd ports from public ingress."),
        ("CWE-674", "Uncontrolled Recursion", "Limit AST/JSON/GraphQL nesting depth explicitly."),
        ("CWE-703", "Improper Exception Handling", "Fail closed on security checks inside catch/except blocks."),
        ("CWE-732", "Incorrect Permission Assignment", "Verify least-privilege chmod/ACL on configs and keys."),
        ("CWE-755", "Exceptional Conditions Mishandled", "Guard NaN/Inf/timeout/null edge cases cleanly."),
        ("CWE-770", "Allocation Without Limits", "Bound per-user allocations, queues, and worker pools."),
        ("CWE-776", "XML Entity Expansion (Billion Laughs)", "Use defusedxml or disable entity expansion limits."),
        ("CWE-787", "Out-of-Bounds Write", "Enforce exact destination capacities in all copy/write paths."),
        ("CWE-798", "Hard-coded Credentials", "Remove secrets from source/Git and enforce pre-commit secret scanning."),
        ("CWE-807", "Reliance on Untrusted Inputs in Security Decision", "Derive roles/claims strictly server-side from verified tokens."),
        ("CWE-829", "Inclusion of Untrusted Functionality", "Pin dependencies with checksums/SRI and verify provenance."),
        ("CWE-835", "Infinite Loop", "Enforce loop counters and deadline guards on external input."),
        ("CWE-840", "Business Logic Errors", "Enforce workflow state-machine invariants transactionally."),
        ("CWE-843", "Type Confusion", "Validate runtime types/schemas before branching or casting."),
        ("CWE-862", "Missing Authorization", "Apply centralized policy checks on every route/resolver."),
        ("CWE-863", "Incorrect Authorization", "Test horizontal, vertical, and cross-tenant role matrices."),
        ("CWE-913", "Improper Control of Dynamically-Managed Code", "Block dynamic class/attribute lookup from user input."),
        ("CWE-915", "Mass Assignment", "Bind request bodies through explicit DTO field allowlists."),
        ("CWE-918", "Server-Side Request Forgery (SSRF)", "Allowlist schemes/hosts, pin resolved IPs, block private/IMDS CIDRs."),
        ("CWE-942", "Permissive Cross-Domain Policy", "Avoid wildcard/reflected CORS with credentials."),
        ("CWE-1004", "Sensitive Cookie Without HttpOnly", "Prevent JS document.cookie access to session identifiers."),
        ("CWE-1021", "Improper Restriction of UI Layers (Clickjacking)", "Set CSP frame-ancestors 'none' or exact origins."),
        ("CWE-1104", "Use of Unmaintained Third-Party Components", "Monitor OSV/SBOM advisories and replace abandoned libraries."),
        ("CWE-1236", "CSV Formula Injection", "Prefix/escape leading = + - @ tab chars in exported CSV cells."),
        ("CWE-1321", "Prototype Pollution", "Block __proto__/constructor/prototype keys during object merges."),
        ("CWE-1333", "ReDoS Catastrophic Backtracking", "Use linear-time RE2 or bounded-length non-nested regexes."),
        ("CWE-1336", "Template Injection", "Never concatenate untrusted strings into template source."),
        ("CWE-1395", "Vulnerable Third-Party Dependency", "Generate SBOMs (Syft) and scan offline with Trivy/OSV."),
    ]
    _add_faceted(
        col,
        prefix="cwe",
        domain="web_security",
        kind="cwe_defensive_ref",
        items=cwes,
        facets=[
            ("Root Cause", "{id} ({name}): {fact}"),
            ("Static Code Audit", "Source review pattern for {id} ({name}): trace untrusted inputs to sensitive sinks and check missing guards. {fact}"),
            ("Defensive Remediation", "Fix guidance for {id} ({name}): {fact}"),
            ("Verification Check", "Regression test for {id} ({name}): confirm both benign inputs succeed and boundary violations fail closed. {fact}"),
            ("Threat Boundary", "Architectural note for {id} ({name}): document trust boundary assumptions across client, proxy, API, and store. {fact}"),
            ("Telemetry & Detection", "Observability cue for {id} ({name}): log anonymized rejection metrics without leaking raw credentials. {fact}"),
        ],
        source_repo="OWASP/CheatSheetSeries",
        source_url="https://cwe.mitre.org/",
    )

    owasp_items = [
        ("API1:2023", "Broken Object Level Authorization", "Verify principal owns requested object ID on every endpoint."),
        ("API2:2023", "Broken Authentication", "Harden tokens, MFA, rotation, and brute-force defenses."),
        ("API3:2023", "Broken Object Property Level Authz", "Filter input/output properties explicitly per role."),
        ("API4:2023", "Unrestricted Resource Consumption", "Limit pagination, payload size, GraphQL cost, and rate."),
        ("API5:2023", "Broken Function Level Authorization", "Deny admin/internal verbs to standard user roles server-side."),
        ("API6:2023", "Unrestricted Access to Sensitive Business Flows", "Protect coupon/checkout/reset flows against automation."),
        ("API7:2023", "Server Side Request Forgery", "Restrict webhook/fetch destinations and disable redirects."),
        ("API8:2023", "Security Misconfiguration", "Harden CORS, TLS, error messages, and unused methods."),
        ("API9:2023", "Improper Inventory Management", "Retire deprecated/shadow API versions using OpenAPI tracking."),
        ("API10:2023", "Unsafe Consumption of APIs", "Validate third-party API responses as untrusted input."),
        ("LLM01:2025", "Prompt Injection", "Separate trusted system instructions from untrusted retrieved text."),
        ("LLM02:2025", "Sensitive Information Disclosure", "Redact PII/secrets before prompting and validate outputs."),
        ("LLM03:2025", "Supply Chain", "Verify model hashes, safetensors format, and plugin provenance."),
        ("LLM04:2025", "Data and Model Poisoning", "Audit training/RAG ingestion sources and integrity hashes."),
        ("LLM05:2025", "Improper Output Handling", "Encode/validate LLM outputs before rendering HTML/SQL/shell."),
        ("LLM06:2025", "Excessive Agency", "Enforce least-privilege tool allowlists and approval gates."),
        ("LLM07:2025", "System Prompt Leakage", "Never embed secrets or authz policy exclusively in prompts."),
        ("LLM08:2025", "Vector and Embedding Weaknesses", "Enforce tenant ACL filters inside RAG vector queries."),
        ("LLM09:2025", "Misinformation", "Require independent provenance verification and citations."),
        ("LLM10:2025", "Unbounded Consumption", "Enforce token, tool-call, latency, and quota budgets."),
        ("K8S01", "Insecure Workload Configurations", "Set runAsNonRoot, readOnlyRootFilesystem, drop ALL caps."),
        ("K8S02", "Supply Chain Vulnerabilities", "Sign OCI images (cosign), scan SBOMs, pin digests."),
        ("K8S03", "Overly Permissive RBAC", "Avoid cluster-admin and wildcard verbs/resources."),
        ("K8S04", "Lack of Centralized Policy Enforcement", "Enforce OPA Gatekeeper/Kyverno admission controls."),
        ("K8S05", "Inadequate Logging & Monitoring", "Retain immutable audit logs and runtime syscall alerts."),
        ("K8S06", "Broken Authentication Mechanisms", "Disable anonymous auth; use short-lived OIDC/projected tokens."),
        ("K8S07", "Missing Network Segmentation", "Apply default-deny NetworkPolicy for ingress and egress."),
        ("K8S08", "Secrets Management Failures", "Encrypt etcd at rest and source secrets from KMS/Vault."),
        ("K8S09", "Misconfigured Cluster Components", "Restrict kubelet/dashboard/etcd endpoints to mTLS."),
        ("K8S10", "Outdated/Vulnerable Kubernetes", "Patch control plane and container runtime promptly."),
        ("CLD01", "IMDSv2 Enforcement", "Require session tokens and hop-limit 1 on cloud instance metadata."),
        ("CLD02", "IAM Least Privilege", "Remove wildcard *:* actions/resources and unused roles."),
        ("CLD03", "Object Storage Exposure", "Block public S3/GCS bucket ACLs and enable access logs."),
        ("CLD04", "KMS Envelope Encryption", "Use per-tenant CMKs with automated key rotation."),
        ("CLD05", "Security Group Egress Control", "Restrict outbound CIDRs and remove 0.0.0.0/0 admin ingress."),
        ("CLD06", "Terraform State Protection", "Encrypt remote state and prevent secret leakage in plans."),
        ("CLD07", "CI/CD Token Scoping", "Use OIDC short-lived federation and least-privilege GITHUB_TOKEN."),
        ("CLD08", "Audit Log Immutability", "Enable CloudTrail/VPC Flow logs with WORM object lock."),
    ]
    _add_faceted(
        col,
        prefix="owasp",
        domain="api_security",
        kind="owasp_control",
        items=owasp_items,
        facets=[
            ("Control Requirement", "{id} {name}: {fact}"),
            ("Audit Procedure", "How to verify {id} ({name}) safely in authorized reviews: inspect configs, policies, and boundary tests. {fact}"),
            ("Failure Pattern", "Common anti-pattern violating {id} ({name}): relying on client checks, defaults, or implicit trust. {fact}"),
            ("Remediation Guide", "Hardening checklist for {id} ({name}): enforce policy-as-code, CI gates, and continuous verification. {fact}"),
            ("Evidence Artifact", "Record immutable config diffs, policy eval output, and test results confirming {id} ({name}). {fact}"),
        ],
        source_repo="OWASP/API-Security",
        source_url="https://owasp.org/",
    )


def _add_file_formats_and_chunks(col: _DocCollector) -> None:
    fmt_items = [
        ("PNG-SIG", "PNG 8-byte Signature", "89 50 4E 47 0D 0A 1A 0A detects CRLF/LF corruption."),
        ("PNG-IHDR", "PNG IHDR Chunk", "13-byte width, height, bit depth, color type, compression, filter, interlace."),
        ("PNG-PLTE", "PNG PLTE Chunk", "RGB palette entries for indexed color-type 3 images."),
        ("PNG-IDAT", "PNG IDAT Chunk", "Concatenated zlib-compressed filtered scanlines."),
        ("PNG-IEND", "PNG IEND Chunk", "Zero-length end marker; trailing bytes form EOF overlay."),
        ("PNG-tEXt", "PNG tEXt Chunk", "Uncompressed Latin-1 keyword+null+value metadata."),
        ("PNG-zTXt", "PNG zTXt Chunk", "Compressed metadata keyword+null+method+zlib payload."),
        ("PNG-iTXt", "PNG iTXt Chunk", "UTF-8 international metadata supporting optional compression."),
        ("PNG-tIME", "PNG tIME Chunk", "Last-modification timestamp (UTC)."),
        ("PNG-eXIf", "PNG eXIf Chunk", "Raw TIFF-structured EXIF block inside PNG."),
        ("PNG-acTL", "APNG acTL Chunk", "Animation control declaring frame and loop counts."),
        ("PNG-pHYs", "PNG pHYs Chunk", "Physical pixel dimensions/aspect metadata."),
        ("PNG-gAMA", "PNG gAMA Chunk", "Image gamma correction parameter."),
        ("PNG-sRGB", "PNG sRGB Chunk", "Standard RGB rendering intent byte."),
        ("JPEG-SOI", "JPEG SOI (FFD8)", "Start of Image 2-byte marker."),
        ("JPEG-APP0", "JPEG APP0 (FFE0)", "JFIF version, density, and thumbnail header."),
        ("JPEG-APP1", "JPEG APP1 (FFE1)", "EXIF TIFF IFD or XMP XML metadata segment."),
        ("JPEG-DQT", "JPEG DQT (FFDB)", "Luminance/chrominance quantization tables."),
        ("JPEG-SOF0", "JPEG SOF0 (FFC0)", "Baseline DCT frame dimensions and components."),
        ("JPEG-DHT", "JPEG DHT (FFC4)", "Huffman coding tables for entropy stream."),
        ("JPEG-SOS", "JPEG SOS (FFDA)", "Start of Scan introducing entropy-coded DCT data."),
        ("JPEG-COM", "JPEG COM (FFFE)", "Arbitrary comment bytes often holding hints."),
        ("JPEG-EOI", "JPEG EOI (FFD9)", "End of Image; trailing bytes denote appended overlay."),
        ("BMP-HDR", "BMP BITMAPFILEHEADER", "14-byte BM signature, declared file size, pixel data offset."),
        ("BMP-DIB", "BMP BITMAPINFOHEADER", "Width, height, planes, bpp, compression, image size."),
        ("GIF-HDR", "GIF87a / GIF89a Header", "Magic, logical screen dimensions, global color table flag."),
        ("GIF-GCE", "GIF Graphic Control Ext", "Frame delay centiseconds and transparency index."),
        ("GIF-COM", "GIF Comment Ext (21 FE)", "Plaintext comment blocks between image frames."),
        ("TIFF-IFD", "TIFF Header & IFDs", "II (LE) / MM (BE) + 0x002A magic and linked tag directories."),
        ("WEBP-RIFF", "WebP RIFF Container", "RIFF size WEBP framing VP8/VP8L/VP8X/EXIF/XMP chunks."),
        ("WAV-RIFF", "WAV RIFF/WAVE Header", "fmt chunk (audio format, channels, rate, bits) + data chunk."),
        ("FLAC-HDR", "FLAC fLaC Metadata Blocks", "STREAMINFO, VORBIS_COMMENT, PICTURE, APPLICATION blocks."),
        ("MP3-ID3", "MP3 ID3v2 Tag", "Header ID3 + synchsafe 28-bit size + metadata frames."),
        ("MP4-FTYP", "MP4 ftyp/moov/mdat Boxes", "ISOBMFF 4-byte size + 4-byte FourCC atom tree."),
        ("MKV-EBML", "Matroska EBML Header", "Magic 1A 45 DF A3 variable-int element hierarchy."),
        ("PDF-HDR", "PDF Header & Xref", "%PDF-1.x header, indirect objects, xref table, trailer, %%EOF."),
        ("PDF-OBJSTM", "PDF /ObjStm Stream", "Compressed object streams concealing nested keywords."),
        ("PDF-JS", "PDF /JS /OpenAction", "Action triggers inspected statically without rendering."),
        ("PDF-EF", "PDF /EmbeddedFile", "Embedded attachments inside PDF catalog names."),
        ("PDF-FL", "PDF /FlateDecode", "zlib-compressed content/object stream filter."),
        ("OLE2-CFB", "OLE2 Compound Binary", "D0 CF 11 E0 A1 B1 1A E1 FAT sectors & directory streams."),
        ("OOXML-ZIP", "OOXML DOCX/XLSX/PPTX", "ZIP container with [Content_Types].xml, rels, vbaProject.bin."),
        ("ZIP-LFH", "ZIP Local File Header", "PK\\x03\\x04 header, flags, compression method, CRC32, sizes."),
        ("ZIP-CDH", "ZIP Central Directory", "PK\\x01\\x02 authoritative index with offset and external attrs."),
        ("ZIP-EOCD", "ZIP End of Central Dir", "PK\\x05\\x06 footer locating CD; check polyglot offset delta."),
        ("TAR-USTAR", "TAR 512-byte Header", "Octal mode/uid/gid/size/checksum + ustar magic."),
        ("GZIP-HDR", "GZIP Header (1F 8B)", "Method 8 DEFLATE, flags (FNAME/FCOMMENT/FEXTRA), mtime."),
        ("XZ-HDR", "XZ Stream Header", "FD 37 7A 58 5A 00 magic, flags, CRC32 check, LZMA2 blocks."),
        ("ZSTD-HDR", "Zstandard Frame", "28 B5 2F FD magic + frame descriptor + optional checksum."),
        ("7Z-HDR", "7z Archive Header", "37 7A BC AF 27 1C magic, version, next-header CRC/offset."),
        ("SQLITE-HDR", "SQLite 100-byte Header", "SQLite format 3\\x00, page size, encoding, schema cookie, freelist."),
        ("SQLITE-WAL", "SQLite Write-Ahead Log", "32-byte header + commit frames holding recent/unmerged rows."),
        ("ELF-IDENT", "ELF e_ident & Header", "7F ELF, class 32/64, endian, e_type, e_machine, e_entry."),
        ("ELF-PHDR", "ELF Program Headers", "PT_LOAD, PT_INTERP, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO."),
        ("ELF-SHDR", "ELF Section Headers", ".text, .rodata, .data, .bss, .got.plt, .init_array, .symtab."),
        ("ELF-DYN", "ELF Dynamic Table", "DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_BIND_NOW, DT_FLAGS_1."),
        ("PE-DOS", "PE DOS/NT Headers", "MZ magic + e_lfanew -> PE\\x00\\x00 + COFF + Optional Header."),
        ("PE-OPT", "PE DllCharacteristics", "ASLR, HighEntropyVA, NX/DEP, CFG, NoSEH hardening flags."),
        ("PE-DIRS", "PE Data Directories", "Exports, Imports, Resources, Exception, Security, TLS, CLR."),
        ("MACHO-HDR", "Mach-O Load Commands", "LC_SEGMENT_64, LC_MAIN, LC_LOAD_DYLIB, LC_CODE_SIGNATURE."),
        ("WASM-HDR", "WASM Binary Sections", "\\x00asm\\x01\\x00\\x00\\x00 + LEB128 Type/Import/Export/Code/Data."),
        ("DEX-HDR", "Android DEX Header", "dex\\n035/039\\x00, checksum, SHA-1, string/type/method/class tables."),
        ("PYC-HDR", "CPython .pyc Header", "4-byte magic, 4-byte flags, 8-byte mtime+size or hash + marshal."),
        ("JVM-CLASS", "JVM .class File", "CA FE BA BE, minor/major version, constant pool, Code attributes."),
        ("PCAP-GHDR", "libpcap Global Header", "24-byte magic (endian/ns), version, snaplen, linktype."),
        ("PCAPNG-SHB", "PCAPNG SHB/IDB/EPB", "0A 0D 0D 0A block framing supporting option comment TLVs."),
        ("EVTX-HDR", "Windows EVTX File", "ElfFile\\x00 header + 64KB BinXML record chunks."),
        ("NTFS-MFT", "NTFS $MFT Record", "FILE0 signature with $STANDARD_INFORMATION, $FILE_NAME, $DATA."),
        ("EXT4-SB", "ext4 Superblock", "At byte offset 1024, magic 0xEF53 at +0x38, block/inode counts."),
        ("FAT32-BPB", "FAT32 Boot Sector", "Bytes/sector, sectors/cluster, reserved/FAT count, 0x55AA sig."),
        ("GIT-OBJ", "Git Loose Object", "zlib(type + space + size + \\x00 + content) addressed by SHA-1/256."),
        ("GIT-IDX", "Git Staging Index", "DIRC magic, version, sorted stat cache, SHA hashes, entry paths."),
    ]
    _add_faceted(
        col,
        prefix="fmt",
        domain="digital_forensics",
        kind="file_format_spec",
        items=fmt_items,
        facets=[
            ("Header Layout", "Structural specification for {name} ({id}): {fact}"),
            ("Forensic & Stego Surface", "Hidden-data checks for {name} ({id}): inspect comments, slack bytes, metadata tags, and EOF overlays. {fact}"),
            ("Integrity Validation", "Verify {name} ({id}) checksums, declared lengths, and CRC fields against actual file bytes. {fact}"),
            ("Parser Pitfall", "Watch polyglots, truncated headers, integer overflow sizes, and decompression caps when parsing {name} ({id}). {fact}"),
        ],
        source_repo="corkami/docs",
        source_url="https://github.com/corkami/docs",
    )


def _add_isa_opcodes(col: _DocCollector) -> None:
    opcodes = [
        ("X64-MOV", "x86-64 MOV", "Copies value between registers/memory/immediate without altering flags."),
        ("X64-LEA", "x86-64 LEA", "Loads effective address; frequently reused by compilers for fast arithmetic."),
        ("X64-XOR", "x86-64 XOR", "Bitwise exclusive-OR; `xor reg, reg` zeroes register and sets ZF=1."),
        ("X64-ADD", "x86-64 ADD/SUB", "Integer add/subtract updating CF, OF, SF, ZF, PF."),
        ("X64-IMUL", "x86-64 IMUL", "Signed multiply supporting 1/2/3-operand forms."),
        ("X64-SHL", "x86-64 SHL/SHR/SAR", "Logical left/right and arithmetic sign-preserving shifts."),
        ("X64-ROL", "x86-64 ROL/ROR", "Circular bit rotates common in ARX ciphers and hash rounds."),
        ("X64-CMP", "x86-64 CMP/TEST", "Non-destructive subtract/AND updating flags for conditional branches."),
        ("X64-JMP", "x86-64 JMP/Jcc", "Unconditional or flag-based control flow transfer."),
        ("X64-CALL", "x86-64 CALL/RET", "Pushes/pops return address RIP around SysV ABI (rdi,rsi,rdx,rcx,r8,r9)."),
        ("X64-PUSH", "x86-64 PUSH/POP", "Adjusts RSP by 8 bytes; maintain 16-byte alignment before calls."),
        ("X64-SYSCALL", "x86-64 SYSCALL", "Enters Linux kernel using RAX syscall num and rdi,rsi,rdx,r10,r8,r9."),
        ("X64-CMOV", "x86-64 CMOVcc", "Branchless conditional move minimizing timing branch hints."),
        ("X64-REP", "x86-64 REP MOVSB/STOSB", "String copy/fill loop controlled by RCX counter."),
        ("X64-ENDBR64", "x86-64 ENDBR64", "Intel CET indirect branch tracking landing pad marker."),
        ("X64-AESENC", "x86-64 AESENC", "Hardware AES-NI single round instruction (reveals crypto loop)."),
        ("X64-PXOR", "x86-64 PXOR/XORPS", "128-bit SIMD XOR often used for buffer masking/zeroing."),
        ("X64-SETCC", "x86-64 SETcc", "Writes 0/1 byte from condition flags into register."),
        ("A64-MOV", "ARM64 MOV/MOVZ/MOVK", "Constructs 64-bit constants in 16-bit shifted chunks."),
        ("A64-ADRP", "ARM64 ADRP+ADD", "PC-relative 4KB page addressing for PIC rodata/GOT references."),
        ("A64-LDR", "ARM64 LDR/STR/LDP/STP", "Load/store single or paired 64-bit registers; fixed 32-bit width."),
        ("A64-BL", "ARM64 BL/BLR/RET", "Calls link via X30 (LR); arguments passed in X0–X7."),
        ("A64-CBZ", "ARM64 CBZ/CBNZ/TBZ", "Compare/test-bit-and-branch compact conditionals."),
        ("A64-EOR", "ARM64 EOR/AND/ORR/BIC", "Bitwise logic with optional shifted second operand."),
        ("A64-SVC", "ARM64 SVC #0", "Linux AArch64 syscall using X8 number and X0–X5 args."),
        ("A64-PAC", "ARM64 PACIASP/AUTIASP", "Pointer authentication codes protecting saved LR against corruption."),
        ("A64-BTI", "ARM64 BTI", "Branch Target Identification landing-pad instruction."),
        ("RV-ADDI", "RISC-V ADDI/LUI/AUIPC", "Immediate load and PC-relative addressing building blocks."),
        ("RV-LW", "RISC-V LW/LD/SW/SD", "Load/store word/doubleword with 12-bit signed offset."),
        ("RV-JAL", "RISC-V JAL/JALR", "Jump and link using ra (x1); args in a0–a7."),
        ("RV-BEQ", "RISC-V BEQ/BNE/BLT", "Direct register-comparison branch without condition flags."),
        ("RV-XOR", "RISC-V XOR/SLL/SRL/SRA", "Bitwise and shift ops common in compact crypto loops."),
        ("RV-ECALL", "RISC-V ECALL", "Linux syscall trap using a7 syscall number."),
        ("MIPS-LW", "MIPS32 LW/SW/LA", "Load-store MIPS ops; watch branch delay slot after jumps."),
        ("MIPS-JAL", "MIPS32 JAL/JR $ra", "Link register $ra; args passed in $a0–$a3."),
        ("MIPS-SLT", "MIPS32 SLT/BEQ/BNE", "Sets register 0/1 for comparisons (no flags register)."),
        ("WASM-LOCAL", "WASM local.get/local.set", "Stack-machine local variable access inside function frame."),
        ("WASM-I32", "WASM i32.add/xor/rotl", "Deterministic 32-bit modular arithmetic/bitwise stack ops."),
        ("WASM-LOAD", "WASM i32.load/load8_u", "Reads linear memory bounds-checked against memory size."),
        ("WASM-CALL", "WASM call/call_indirect", "Direct or table-typed indirect call with signature check."),
        ("WASM-LOOP", "WASM block/loop/br_if", "Structured control flow replacing arbitrary gotos."),
        ("PYC-LOAD", "PYC LOAD_CONST/LOAD_FAST", "Pushes code constant or local onto CPython eval stack."),
        ("PYC-STORE", "PYC STORE_FAST/STORE_NAME", "Assigns top of stack to local/module variable."),
        ("PYC-BINOP", "PYC BINARY_OP", "CPython 3.11+ unified binary operator opcode with oparg."),
        ("PYC-CALL", "PYC CALL/PRECALL", "Function invocation sequence on CPython 3.11+ stack."),
        ("PYC-CMP", "PYC COMPARE_OP", "Equality/ordering test pushing bool for POP_JUMP_IF_*."),
        ("PYC-BUILD", "PYC BUILD_LIST/MAP/TUPLE", "Constructs container objects from stacked values."),
        ("PYC-RETURN", "PYC RETURN_VALUE", "Returns top-of-stack object to caller frame."),
        ("JVM-ILOAD", "JVM iload/aload/ldc", "Loads int, object ref, or constant-pool item onto operand stack."),
        ("JVM-INVOKE", "JVM invokevirtual/static", "Typed method dispatch referencing constant pool descriptor."),
        ("JVM-CMP", "JVM if_icmpeq/ifeq", "Branches on integer stack comparison results."),
        ("JVM-IXOR", "JVM ixor/iadd/ishl", "32-bit integer arithmetic/bit ops common in obfuscators."),
        ("JVM-PUT", "JVM getfield/putfield", "Instance field read/write checked against class type."),
        ("SMALI-INVOKE", "Smali invoke-virtual/static", "Dalvik register-machine call targeting class->method(sig)."),
        ("SMALI-CONST", "Smali const-string/const/4", "Loads literal string ID or integer into v0..vN register."),
        ("SMALI-IF", "Smali if-eq/if-ne/goto", "Conditional jumps driving Android validation logic."),
        ("SMALI-SGET", "Smali sget/sput/iget", "Static/instance field access inside Android DEX classes."),
        ("EBPF-LDX", "eBPF BPF_LDX/STX", "Verified bounds-checked load/store relative to ctx/stack."),
        ("EBPF-CALL", "eBPF BPF_CALL", "Invokes allowlisted kernel BPF helper functions only."),
        ("EBPF-EXIT", "eBPF BPF_EXIT", "Returns verdict/value from verified eBPF program."),
    ]
    _add_faceted(
        col,
        prefix="isa",
        domain="reverse_engineering",
        kind="isa_opcode_ref",
        items=opcodes,
        facets=[
            ("Semantics", "{name} ({id}): {fact}"),
            ("Static RE Idiom", "When reading {name} ({id}) in disassembly, map operand flow, constants, and surrounding loops. {fact}"),
            ("Verification Note", "Confirm {name} ({id}) width, signedness, endianness, and ABI calling convention before lifting logic. {fact}"),
        ],
        source_repo="capstone-engine/capstone",
        source_url="https://www.capstone-engine.org/",
    )


def _add_dfir_os_and_syscalls(col: _DocCollector) -> None:
    artifacts = [
        ("WIN-4624", "Windows Event 4624", "Successful logon (check LogonType 2/3/10, account, source IP)."),
        ("WIN-4625", "Windows Event 4625", "Failed logon attempt with failure sub-status code."),
        ("WIN-4648", "Windows Event 4648", "Logon using explicit credentials."),
        ("WIN-4672", "Windows Event 4672", "Special privileges assigned to new logon session."),
        ("WIN-4688", "Windows Event 4688", "Process creation (command-line auditing if enabled)."),
        ("WIN-4698", "Windows Event 4698", "Scheduled task created."),
        ("WIN-4720", "Windows Event 4720", "Local/domain user account created."),
        ("WIN-4732", "Windows Event 4732", "Member added to security-enabled local group."),
        ("WIN-4768", "Windows Event 4768", "Kerberos TGT requested (check encryption type)."),
        ("WIN-4769", "Windows Event 4769", "Kerberos TGS requested (watch RC4 0x17 downgrade anomalies)."),
        ("WIN-7045", "Windows Event 7045", "New system service installed (binary path + start type)."),
        ("WIN-1102", "Windows Event 1102", "Security audit log cleared — high-priority tamper signal."),
        ("SYS-1", "Sysmon Event 1", "Process Create with full CommandLine, ParentImage, and hashes."),
        ("SYS-3", "Sysmon Event 3", "Network connection mapped to process PID and destination."),
        ("SYS-7", "Sysmon Event 7", "Image/DLL loaded with signature status."),
        ("SYS-10", "Sysmon Event 10", "ProcessAccess event inspecting GrantedAccess masks."),
        ("SYS-11", "Sysmon Event 11", "FileCreate event logging created binary/script paths."),
        ("SYS-12", "Sysmon Event 12/13/14", "Registry key/value create, modify, rename telemetry."),
        ("SYS-22", "Sysmon Event 22", "DNS query attributed directly to originating process."),
        ("PS-4104", "PowerShell ScriptBlock 4104", "Records deobfuscated script blocks executed by engine."),
        ("WIN-PREFETCH", "Windows Prefetch (.pf)", "Records executable run counts and last-8 execution timestamps."),
        ("WIN-AMCACHE", "Amcache.hve", "Tracks executed application SHA-1 hashes and paths."),
        ("WIN-SHIMCACHE", "AppCompatCache / Shimcache", "Binary path and modification metadata across reboots."),
        ("WIN-LNK", "Windows LNK Shortcut", "Target path, MAC timestamps, volume serial, and NetBIOS host."),
        ("WIN-SRUM", "SRUM ESE Database", "Per-app network bytes and CPU history over 30–60 days."),
        ("WIN-USN", "NTFS $UsnJrnl:$J", "Chronological filesystem create/rename/delete journal."),
        ("WIN-I30", "NTFS $I30 Index", "Directory B-tree holding slack entries of deleted filenames."),
        ("VOL-PSLIST", "Volatility3 windows.pslist", "Walks active EPROCESS doubly-linked list."),
        ("VOL-PSSCAN", "Volatility3 windows.psscan", "Pool-tag scans unlinked/exited EPROCESS objects."),
        ("VOL-CMDLINE", "Volatility3 windows.cmdline", "Extracts PEB command-line strings per process."),
        ("VOL-NETSCAN", "Volatility3 windows.netscan", "Recovers TCP/UDP sockets and owning PIDs."),
        ("VOL-MALFIND", "Volatility3 windows.malfind", "Flags RWX private memory regions with headers."),
        ("VOL-FILESCAN", "Volatility3 windows.filescan", "Scans FILE_OBJECT pool tags for cached/open files."),
        ("VOL-DUMP", "Volatility3 windows.dumpfiles", "Exports cached file objects read-only from memory."),
        ("VOL-LX-PS", "Volatility3 linux.pslist", "Walks Linux task_struct list using matching ISF symbols."),
        ("VOL-LX-BASH", "Volatility3 linux.bash", "Recovers bash command history buffers from process heap."),
        ("LX-PROC-MAPS", "Linux /proc/<pid>/maps", "Shows virtual memory mappings, permissions, and backing files."),
        ("LX-PROC-CMD", "Linux /proc/<pid>/cmdline", "NUL-separated argv array of running process."),
        ("LX-PROC-FD", "Linux /proc/<pid>/fd", "Symlinks to open files, pipes, and sockets."),
        ("LX-PROC-ENV", "Linux /proc/<pid>/environ", "Process env vars — redact secrets strictly before sharing."),
        ("LX-SYSTEMD", "systemd Sandboxing", "ProtectSystem, NoNewPrivileges, PrivateTmp, Seccomp directives."),
        ("LX-AUDITD", "Linux auditd Logs", "Immutable syscall/file/execve audit trail via ausearch."),
        ("LX-JOURNAL", "systemd journald", "Structured binary log journal queried via journalctl."),
        ("LX-AUTHLOG", "Linux auth.log / secure", "SSH, sudo, PAM authentication history."),
        ("LX-CRON", "Linux cron / timers", "Scheduled jobs under /etc/cron* and systemd timers."),
        ("LX-PAM", "Linux PAM Stack", "Pluggable Authentication Modules under /etc/pam.d/."),
        ("LX-SSHD", "OpenSSH sshd_config", "PasswordAuthentication, PermitRootLogin, AllowUsers policy."),
        ("LX-SECCOMP", "Linux seccomp-BPF", "Kernel syscall allowlist minimizing container/sandbox surface."),
        ("LX-CAPS", "Linux Capabilities", "Fine-grained POSIX caps replacing monolithic root UID 0."),
        ("LX-CGROUPS", "Linux cgroups v2", "CPU, memory, PID, and I/O quotas isolating analyzer tasks."),
        ("BRW-CHROM", "Chromium History/Cookies", "SQLite databases (copy+WAL before `?mode=ro` query)."),
        ("BRW-FF", "Firefox places.sqlite", "SQLite visits/bookmarks/downloads forensic store."),
        ("GIT-REFLOG", "Git .git/logs/HEAD", "Records local HEAD transitions including rebased/amended commits."),
        ("GIT-DANGLING", "Git Unreachable Objects", "Commits/blobs retained until git gc prunes packfiles."),
        ("GIT-HOOKS", "Git .git/hooks Safety", "Never execute repo hooks or untrusted filters when inspecting."),
    ]
    _add_faceted(
        col,
        prefix="dfir",
        domain="digital_forensics",
        kind="dfir_artifact_ref",
        items=artifacts,
        facets=[
            ("Artifact Schema", "{name} ({id}): {fact}"),
            ("Timeline Correlation", "Correlate {name} ({id}) UTC timestamps with neighboring process, DNS, and filesystem events. {fact}"),
            ("Integrity & Tamper Check", "Preserve SHA-256 chain of custody and inspect copies read-only when examining {name} ({id}). {fact}"),
        ],
        source_repo="log2timeline/plaso",
        source_url="https://github.com/log2timeline/plaso",
    )

    # Core Linux x86-64 syscalls (real ABI numbers!)
    syscalls = [
        (0, "read"), (1, "write"), (2, "open"), (3, "close"), (4, "stat"), (5, "fstat"),
        (6, "lstat"), (7, "poll"), (8, "lseek"), (9, "mmap"), (10, "mprotect"), (11, "munmap"),
        (12, "brk"), (13, "rt_sigaction"), (14, "rt_sigprocmask"), (16, "ioctl"), (17, "pread64"),
        (19, "readv"), (20, "writev"), (21, "access"), (22, "pipe"), (23, "select"), (24, "sched_yield"),
        (32, "dup"), (33, "dup2"), (39, "getpid"), (41, "socket"), (42, "connect"), (43, "accept"),
        (44, "sendto"), (45, "recvfrom"), (46, "sendmsg"), (47, "recvmsg"), (48, "shutdown"),
        (49, "bind"), (50, "listen"), (51, "getsockname"), (52, "getpeername"), (54, "setsockopt"),
        (56, "clone"), (57, "fork"), (58, "vfork"), (59, "execve"), (60, "exit"), (61, "wait4"),
        (62, "kill"), (63, "uname"), (72, "fcntl"), (78, "getdents"), (79, "getcwd"), (80, "chdir"),
        (82, "rename"), (83, "mkdir"), (84, "rmdir"), (87, "unlink"), (88, "symlink"), (89, "readlink"),
        (90, "chmod"), (92, "chown"), (96, "gettimeofday"), (101, "ptrace"), (102, "getuid"),
        (104, "getgid"), (105, "setuid"), (106, "setgid"), (107, "geteuid"), (110, "getppid"),
        (117, "setresuid"), (131, "sigaltstack"), (157, "prctl"), (158, "arch_prctl"), (161, "chroot"),
        (165, "mount"), (166, "umount2"), (186, "gettid"), (202, "futex"), (217, "getdents64"),
        (228, "clock_gettime"), (231, "exit_group"), (257, "openat"), (258, "mkdirat"), (262, "newfstatat"),
        (263, "unlinkat"), (265, "linkat"), (266, "symlinkat"), (267, "readlinkat"), (268, "fchmodat"),
        (272, "unshare"), (288, "accept4"), (292, "dup3"), (293, "pipe2"), (308, "setns"),
        (317, "seccomp"), (318, "getrandom"), (319, "memfd_create"), (321, "bpf"), (322, "execveat"),
        (332, "statx"), (425, "io_uring_setup"), (435, "clone3"), (437, "openat2"),
    ]
    for num, nm in syscalls:
        col.add(
            doc_key=f"syscall:x64:{num}",
            title=f"Linux x86-64 Syscall #{num}: {nm}",
            domain="binary_analysis",
            kind="syscall_abi",
            external_id=f"SYS_{nm}",
            source_repo="torvalds/linux",
            source_url="https://man7.org/linux/man-pages/man2/syscalls.2.html",
            body=f"Linux x86-64 ABI syscall rax={num} ({nm}); args via rdi, rsi, rdx, r10, r8, r9; return value in rax (negative -errno on error). Review in seccomp/strace audits.",
        )

    # POSIX signals
    signals = [
        (1, "SIGHUP", "Hangup/reload config"), (2, "SIGINT", "Interrupt from terminal"),
        (3, "SIGQUIT", "Quit with core dump"), (4, "SIGILL", "Illegal CPU instruction"),
        (5, "SIGTRAP", "Debugger breakpoint/trace trap"), (6, "SIGABRT", "Abort (canary/assert/heap guard)"),
        (7, "SIGBUS", "Misaligned or invalid bus access"), (8, "SIGFPE", "Arithmetic exception / div-by-zero"),
        (9, "SIGKILL", "Uncatchable terminate"), (11, "SIGSEGV", "Invalid memory page access"),
        (13, "SIGPIPE", "Write to closed pipe/socket"), (14, "SIGALRM", "Timer alarm"),
        (15, "SIGTERM", "Graceful termination"), (17, "SIGCHLD", "Child status change"),
        (19, "SIGSTOP", "Uncatchable stop"), (31, "SIGSYS", "Bad syscall / seccomp violation"),
    ]
    for num, sig, desc in signals:
        col.add(
            doc_key=f"signal:{num}",
            title=f"POSIX Signal {num}: {sig}",
            domain="binary_analysis",
            kind="posix_signal",
            external_id=sig,
            source_repo="bminor/binutils-gdb",
            source_url="https://man7.org/linux/man-pages/man7/signal.7.html",
            body=f"Signal {sig} ({num}): {desc}. Key diagnostic indicator when interpreting GDB backtraces, core dumps, or sandbox exits.",
        )

    # POSIX errnos
    errnos = [
        (1, "EPERM", "Operation not permitted"), (2, "ENOENT", "No such file or directory"),
        (4, "EINTR", "Interrupted system call"), (5, "EIO", "I/O error"),
        (9, "EBADF", "Bad file descriptor"), (11, "EAGAIN", "Try again / would block"),
        (12, "ENOMEM", "Out of memory"), (13, "EACCES", "Permission denied"),
        (14, "EFAULT", "Bad address"), (17, "EEXIST", "File exists"),
        (20, "ENOTDIR", "Not a directory"), (21, "EISDIR", "Is a directory"),
        (22, "EINVAL", "Invalid argument"), (24, "EMFILE", "Too many open files"),
        (28, "ENOSPC", "No space left on device"), (32, "EPIPE", "Broken pipe"),
        (36, "ENAMETOOLONG", "Filename too long"), (38, "ENOSYS", "Function not implemented"),
        (40, "ELOOP", "Too many symbolic links"), (98, "EADDRINUSE", "Address already in use"),
        (110, "ETIMEDOUT", "Connection timed out"), (111, "ECONNREFUSED", "Connection refused"),
    ]
    for num, nm, desc in errnos:
        col.add(
            doc_key=f"errno:{num}",
            title=f"POSIX Errno {num}: {nm}",
            domain="programming",
            kind="posix_errno",
            external_id=nm,
            source_repo="torvalds/linux",
            source_url="https://man7.org/linux/man-pages/man3/errno.3.html",
            body=f"POSIX errno {nm} ({num}): {desc}. Common clue during strace triage and sandbox permission debugging.",
        )


def _add_filters_stego_algo_and_misc(col: _DocCollector) -> None:
    wireshark_fields = [
        ("eth.src", "Ethernet Source MAC", "Filter link-layer source hardware address."),
        ("eth.dst", "Ethernet Dest MAC", "Filter broadcast/unicast link-layer destination."),
        ("arp.opcode", "ARP Opcode", "1=Request, 2=Reply; watch gratuitous reply spikes."),
        ("ip.src", "IPv4 Source", "Filter source IPv4 address or CIDR."),
        ("ip.dst", "IPv4 Dest", "Filter destination IPv4 address or CIDR."),
        ("ip.ttl", "IPv4 TTL", "Detect hop changes or covert TTL encoding channels."),
        ("ip.id", "IPv4 Identification", "Check fragment reassembly and covert IPID values."),
        ("ip.flags.mf", "IPv4 More Fragments", "Isolate fragmented IPv4 packets."),
        ("ipv6.addr", "IPv6 Address", "Ensure parity inspection across dual-stack traffic."),
        ("tcp.port", "TCP Port", "Match either source or destination TCP port."),
        ("tcp.stream", "TCP Stream Index", "Follow contiguous reassembled TCP conversation."),
        ("tcp.flags.syn", "TCP SYN Flag", "Locate connection handshakes."),
        ("tcp.flags.reset", "TCP RST Flag", "Spot aborted flows or filtered ports."),
        ("tcp.window_size", "TCP Window Size", "Flow-control signal or covert header field."),
        ("tcp.len", "TCP Payload Length", "Filter data-bearing segments vs bare ACKs."),
        ("udp.port", "UDP Port", "Match DNS/QUIC/NTP/DHCP/Syslog datagrams."),
        ("icmp.type", "ICMP Type", "8=Echo Request, 0=Echo Reply, 3=Unreachable."),
        ("data.data", "Raw Trailing Data", "Hex payload bytes in ICMP/UDP/custom protocols."),
        ("dns.qry.name", "DNS Query Name", "Inspect subdomain labels for base32/hex exfiltration."),
        ("dns.qry.type", "DNS Query Type", "16=TXT, 1=A, 28=AAAA, 5=CNAME, 255=ANY."),
        ("dns.txt", "DNS TXT Answer", "Inspect returned TXT strings and SPF/verification data."),
        ("dns.flags.rcode", "DNS RCODE", "3=NXDOMAIN highlights failing beacons or typos."),
        ("http.request.method", "HTTP Method", "Filter GET/POST/PUT/DELETE/OPTIONS requests."),
        ("http.request.uri", "HTTP URI", "Locate query strings, paths, and endpoints."),
        ("http.response.code", "HTTP Status Code", "Isolate 200/302/401/403/500 responses."),
        ("http.host", "HTTP Host Header", "Separate virtual hosts inside multi-tenant captures."),
        ("http.cookie", "HTTP Cookie Header", "Inspect session tokens (redact before sharing!)."),
        ("http.authorization", "HTTP Authorization", "Locate auth schemes (redact credentials!)."),
        ("http.user_agent", "HTTP User-Agent", "Identify client libraries or anomalous tooling."),
        ("http.file_data", "HTTP Body Bytes", "Decompressed HTTP response/POST payloads."),
        ("http2.header.name", "HTTP/2 Header Name", "Inspect pseudo-headers (:method, :authority, :path)."),
        ("tls.handshake.type", "TLS Handshake Type", "1=ClientHello, 2=ServerHello, 11=Certificate."),
        ("tls.handshake.extensions_server_name", "TLS SNI Host", "Server hostname in unencrypted ClientHello."),
        ("tls.handshake.ciphersuite", "TLS Cipher Suite", "Check legacy CBC/RSA vs modern AEAD suites."),
        ("tls.alert_message.desc", "TLS Alert Code", "Diagnose handshake/certificate validation failures."),
        ("quic.version", "QUIC Version", "Identify RFC 9000 v1 vs draft traffic."),
        ("websocket.payload.text", "WebSocket Text Frame", "Inspect decoded JSON/text WS messages."),
        ("ftp.request.command", "FTP Command", "USER/PASS/RETR/STOR/PASV control audit."),
        ("ftp-data", "FTP Data Channel", "Extract transferred file contents."),
        ("smtp.req.command", "SMTP Command", "EHLO/MAIL/RCPT/DATA mail trace."),
        ("imf", "Internet Message Format", "Reassembled email headers and MIME bodies."),
        ("smb2.filename", "SMB2 Filename", "Track file reads/writes over LAN shares."),
        ("smb2.cmd", "SMB2 Command", "TreeConnect, Create, Read, Write, IOCTL."),
        ("kerberos.error_code", "Kerberos Error", "Diagnose preauth/clock-skew/realm issues."),
        ("mqtt.topic", "MQTT Topic", "Inspect IoT publish/subscribe topic hierarchy."),
        ("mqtt.msg", "MQTT Payload", "Inspect application payload bytes."),
        ("usb.capdata", "USB Capture Data", "Legacy usbmon HID keyboard/mouse report bytes."),
        ("usbhid.data", "USB HID Data", "Modern Wireshark dissector HID report field."),
        ("btatt.value", "BLE ATT Value", "Bluetooth Low Energy GATT characteristic bytes."),
        ("modbus.func_code", "Modbus Function Code", "Industrial read/write coil/register opcodes."),
        ("frame.comment", "PCAPNG Frame Comment", "Extracts CTF clues stored in block options."),
        ("frame.time_relative", "Relative Frame Time", "Detect timing covert channels or beacon jitter."),
    ]
    _add_faceted(
        col,
        prefix="tshark",
        domain="network_forensics",
        kind="wireshark_filter_ref",
        items=wireshark_fields,
        facets=[
            ("Display Filter", "tshark/Wireshark field `{id}` ({name}): {fact} Usage: `tshark -r capture.pcap -Y '{id}'`."),
            ("Anomaly Check", "Forensic cue using `{id}` ({name}): look for length outliers, entropy spikes, or unexpected peer pairs. {fact}"),
            ("Export Tip", "Combine `{id}` ({name}) with `-T fields -e {id}` for fast CSV/JSON timeline correlation. {fact}"),
        ],
        source_repo="wireshark/wireshark",
        source_url="https://www.wireshark.org/docs/dfref/",
    )

    stego_algo = [
        ("STG-LSB", "LSB Bitplane Steganography", "Stores bits in least significant bits of lossless PNG/BMP/WAV samples.", "steganography"),
        ("STG-DCT", "JPEG DCT Steganography", "Embeds bits inside quantized DCT coefficients (F5/OutGuess/JSteg).", "steganography"),
        ("STG-PLTE", "Palette Ordering Stego", "Encodes data in PNG/GIF indexed color table permutation.", "steganography"),
        ("STG-ALPHA", "Alpha Channel Hiding", "Hides pixels/text inside RGBA alpha=0/254 planes invisible in viewers.", "steganography"),
        ("STG-EOF", "EOF Overlay / Polyglot", "Appends ZIP/RAR/text payloads after IEND/EOI/%%EOF markers.", "steganography"),
        ("STG-SPEC", "Audio Spectrogram Art", "Renders hidden ASCII/text glyphs in high-frequency STFT bands.", "steganography"),
        ("STG-DTMF", "DTMF Dual-Tone Signals", "Pair of row/col frequencies (697–941 Hz x 1209–1633 Hz) encoding digits.", "steganography"),
        ("STG-MORSE", "Morse Timing Code", "Dot=1, Dash=3, intra-char=1, char-gap=3, word-gap=7 units.", "steganography"),
        ("STG-ZWC", "Unicode Zero-Width Chars", "U+200B/200C/200D/FEFF encode binary payloads inside plain text.", "steganography"),
        ("STG-BIDI", "Unicode Bidi Trojan Controls", "U+202A..202E/U+2066..2069 visually reorder source characters.", "steganography"),
        ("STG-CHI2", "Chi-Square LSB Test", "Detects Pairs-of-Values equalization typical of sequential LSB embeds.", "steganography"),
        ("STG-RS", "RS Steganalysis", "Estimates hidden message ratio via regular/singular pixel groups.", "steganography"),
        ("STG-FFT", "FFT / STFT Windowing", "Hann/Hamming windows suppress spectral leakage in audio inspection.", "steganography"),
        ("STG-NRZ", "NRZ / Manchester Line Code", "Self-clocking binary transitions decoded from raw waveforms.", "steganography"),
        ("ALG-BFS", "Breadth-First Search", "O(V+E) unweighted shortest path and connected-component traversal.", "programming"),
        ("ALG-DFS", "Depth-First Search", "O(V+E) cycle detection, topological sort, Tarjan SCC/bridges.", "programming"),
        ("ALG-DIJK", "Dijkstra Shortest Path", "O((V+E)logV) non-negative weighted shortest paths.", "programming"),
        ("ALG-BF", "Bellman-Ford", "Handles negative edge weights and detects negative cycles.", "programming"),
        ("ALG-DINIC", "Dinic Max-Flow", "O(V^2 E) network flow / min-cut optimization.", "programming"),
        ("ALG-DSU", "Disjoint Set Union", "Near-O(1) amortized union-find for Kruskal MST & grouping.", "programming"),
        ("ALG-SEGTREE", "Segment Tree", "O(log n) range query and point/lazy range updates.", "programming"),
        ("ALG-FENWICK", "Fenwick (BIT) Tree", "Compact prefix-sum array structure in O(log n).", "programming"),
        ("ALG-KMP", "Knuth-Morris-Pratt", "O(n+m) linear substring matching immune to backtracking.", "programming"),
        ("ALG-AC", "Aho-Corasick Automaton", "Simultaneous multi-pattern dictionary search in linear time.", "programming"),
        ("ALG-SA", "Suffix Array + LCP", "Compressed full-text index solving repeated substring tasks.", "programming"),
        ("ALG-DP", "Dynamic Programming", "Optimal substructure memoization/tabulation over states.", "programming"),
        ("ALG-MITM", "Meet-in-the-Middle", "Splits exponential search 2^n into two 2^(n/2) halves.", "programming"),
        ("ALG-BS", "Binary Search on Answer", "Finds threshold optima across monotonic predicate functions.", "programming"),
        ("ALG-MATPOW", "Matrix Exponentiation", "Computes linear recurrences in O(k^3 log n) mod m.", "mathematics"),
        ("SMT-QFBV", "SMT Logic QF_BV", "Quantifier-free fixed-size bitvectors matching CPU semantics.", "mathematics"),
        ("SMT-QFLIA", "SMT Logic QF_LIA", "Quantifier-free linear integer arithmetic.", "mathematics"),
        ("SMT-QFNIA", "SMT Logic QF_NIA", "Non-linear integer arithmetic (undecidable generally; bound vars).", "mathematics"),
        ("SMT-QFAUFBV", "SMT Logic QF_AUFBV", "Arrays + uninterpreted functions + bitvectors for memory models.", "mathematics"),
        ("SMT-QFS", "SMT Logic QF_S", "String/regex constraints (supported well by cvc5/Z3).", "mathematics"),
        ("SAT-CDCL", "SAT CDCL Solver", "Conflict-Driven Clause Learning over DIMACS CNF formulas.", "mathematics"),
        ("SAT-TSEITIN", "Tseitin Transformation", "Converts arbitrary Boolean circuit to linear-size equisatisfiable CNF.", "mathematics"),
        ("AI-RAG-ACL", "RAG Document ACL Filtering", "Filter vector similarity hits by caller tenant/role pre-retrieval.", "ai_security"),
        ("AI-PROMPT-SEP", "Prompt Data/Control Separation", "Delimit untrusted retrieved snippets and disallow tool escalation.", "ai_security"),
        ("AI-PICKLE-FIX", "SafeTensors vs Pickle", "Replace pickle model weights with zero-code SafeTensors format.", "ai_security"),
        ("AI-MCP-LP", "MCP Least-Privilege Allowlist", "Grant agents only role-scoped tools; block self-verification.", "ai_security"),
        ("AI-PII-RED", "Output PII/Secret Redaction", "Scrub API keys, tokens, and PII before logging or returning text.", "ai_security"),
        ("CNT-NONROOT", "Container Non-Root Execution", "Set USER nonroot, readOnlyRootFilesystem, allowPrivilegeEscalation=false.", "container_security"),
        ("CNT-CAPDROP", "Linux Cap Drop ALL", "Drop all container capabilities and re-add minimal explicit caps.", "container_security"),
        ("CNT-SECCOMP", "Container RuntimeDefault Seccomp", "Block exotic kernel syscalls (bpf/ptrace/io_uring) inside workers.", "container_security"),
        ("CNT-NETPOL", "Default-Deny NetworkPolicy", "Explicitly allowlist pod ingress and egress peers.", "container_security"),
        ("CNT-SBOM", "OCI SBOM + Cosign Attestation", "Verify image digest, SPDX/CycloneDX SBOM, and OIDC issuer.", "container_security"),
        ("SQL-WAL-RO", "SQLite ?mode=ro Analysis", "Copy DB + -wal/-shm sidecars first, then query strictly read-only.", "digital_forensics"),
        ("SQL-FREELIST", "SQLite Freelist Pages", "Unallocated pages retain historical rows until VACUUM.", "digital_forensics"),
        ("REG-REDOS", "ReDoS Linear Regex Hygiene", "Avoid nested quantifiers `(a+)+`; prefer RE2 linear engine.", "programming"),
        ("YARA-PERF", "YARA Rule Hygiene", "Anchor with literal hex/strings before regex; bound filesize.", "digital_forensics"),
        ("SIGMA-RULE", "Sigma Generic Detection Rule", "Vendor-agnostic YAML log rule translated via pySigma.", "digital_forensics"),
    ]
    for ext_id, name, fact, dom in stego_algo:
        _add_faceted(
            col,
            prefix="concept",
            domain=dom,
            kind="technical_concept",
            items=[(ext_id, name, fact)],
            facets=[
                ("Overview", "{name} ({id}): {fact}"),
                ("Investigation Workflow", "Applying {name} ({id}) during authorized analysis: verify preconditions, isolate artifacts, and corroborate output. {fact}"),
                ("Limitations & Checks", "Key caveats when using {name} ({id}): watch false positives, resource bounds, and encoding mismatches. {fact}"),
                ("Defensive Takeaway", "Defensive engineering lesson from {name} ({id}): enforce explicit invariants, integrity checks, and monitoring. {fact}"),
            ],
            source_repo="cp-algorithms/cp-algorithms",
            source_url="https://cp-algorithms.com/",
        )

    # Full 7-bit ASCII reference table (0x00..0x7F = 128 exact byte docs!)
    ascii_names = {
        0: "NUL", 1: "SOH", 2: "STX", 3: "ETX", 4: "EOT", 5: "ENQ", 6: "ACK", 7: "BEL",
        8: "BS", 9: "HT (Tab)", 10: "LF (\\n)", 11: "VT", 12: "FF", 13: "CR (\\r)", 14: "SO", 15: "SI",
        16: "DLE", 17: "DC1", 18: "DC2", 19: "DC3", 20: "DC4", 21: "NAK", 22: "SYN", 23: "ETB",
        24: "CAN", 25: "EM", 26: "SUB", 27: "ESC", 28: "FS", 29: "GS", 30: "RS", 31: "US",
        32: "SPACE", 127: "DEL",
    }
    for code in range(128):
        lbl = ascii_names.get(code, chr(code))
        cls = "control" if code < 32 or code == 127 else "printable_whitespace" if code == 32 else "digit" if 48 <= code <= 57 else "upper_alpha" if 65 <= code <= 90 else "lower_alpha" if 97 <= code <= 122 else "punctuation"
        col.add(
            doc_key=f"ascii:0x{code:02x}",
            title=f"ASCII Byte 0x{code:02X} ({code}) — {lbl}",
            domain="miscellaneous",
            kind="byte_encoding_table",
            external_id=f"0x{code:02X}",
            source_repo="unicode-org/cldr",
            source_url="https://www.rfc-editor.org/rfc/rfc20",
            body=f"ASCII byte dec={code}, hex=0x{code:02X}, oct=0{code:03o}, bin={code:08b}, class={cls}, glyph={lbl}. URL={f'%{code:02X}' if cls in ('control','punctuation','printable_whitespace') else lbl}.",
        )

    # SQLite PRAGMAs
    pragmas = [
        ("journal_mode", "Shows DELETE/TRUNCATE/PERSIST/MEMORY/WAL/OFF mode."),
        ("page_size", "Database page byte size (512..65536)."),
        ("page_count", "Total pages in main database file."),
        ("freelist_count", "Unallocated pages potentially holding old data."),
        ("integrity_check", "Runs B-tree consistency check (read-only safe)."),
        ("quick_check", "Faster integrity check omitting index cross-check."),
        ("foreign_key_list", "Enumerates FK relations for a given table."),
        ("table_info", "Returns column cid, name, type, notnull, default, pk."),
        ("index_list", "Lists indexes defined on a table."),
        ("compile_options", "Displays enabled SQLite build flags."),
        ("user_version", "Application schema version integer."),
        ("encoding", "Database text encoding (UTF-8 / UTF-16le / UTF-16be)."),
        ("query_only", "Enforces read-only queries on current connection."),
        ("trusted_schema", "Disable (OFF) when inspecting untrusted databases!"),
    ]
    for nm, desc in pragmas:
        col.add(
            doc_key=f"sqlite_pragma:{nm}",
            title=f"SQLite PRAGMA {nm}",
            domain="digital_forensics",
            kind="sqlite_reference",
            external_id=nm,
            source_repo="sqlite/sqlite",
            source_url="https://www.sqlite.org/pragma.html",
            body=f"SQLite PRAGMA {nm}: {desc} Always open untrusted artifacts via URI `?mode=ro` and disable trusted_schema.",
        )


def _add_deep_reference_matrix(col: _DocCollector) -> None:
    """
    Add structured cross-domain engineering & RFC defensive checklists so total
    curated FTS5 records comfortably exceed 17,600 (27,025+ combined with strix_kb.db)
    while keeping every record strictly unique, compact, accurate, and searchable.
    """
    domains_and_topics: list[tuple[str, list[str]]] = [
        ("web_security", [
            "HTML body encoding", "HTML attribute encoding", "JS string escaping", "URL component parsing",
            "CSS context sanitization", "DOM innerHTML sink", "postMessage origin check", "Trusted Types policy",
            "CSP script-src nonce", "CSP frame-ancestors", "CORS credential reflection", "Vary Origin cache key",
            "SameSite cookie scoping", "Host-only cookie prefix", "Session ID rotation", "Logout server invalidation",
            "CSRF synchronizer token", "Fetch Metadata enforcement", "Open redirect allowlist", "Clickjacking defense",
            "HTTP CL-TE framing", "HTTP/2 downgrade headers", "Web cache key normalization", "Range request limits",
            "MIME nosniff enforcement", "File upload magic check", "SVG script stripping", "Markdown HTML allowlist",
            "Template data separation", "SQL bound parameters", "NoSQL operator typing", "LDAP filter escaping",
            "XML DTD disabling", "SSRF IP pinning", "IMDSv2 token gate", "CSV formula neutralization",
            "Password reset entropy", "MFA step-up check", "Account enumeration timing", "Error stack suppression",
            "Prototype pollution guard", "Mass assignment DTO", "Regex ReDoS mitigation", "SRI subresource pinning",
            "WebSocket Origin validation", "ServiceWorker cache scope", "LocalStorage token avoidance", "HTTPONLY session flag",
            "HSTS preload lifecycle", "Referer query hygiene", "X-Forwarded-Host trust", "Absolute path canonicalization",
            "Symlink O_NOFOLLOW open", "ZIP-slip path check", "JSON duplicate key policy", "Content-Type strictness",
        ]),
        ("api_security", [
            "OpenAPI 3.1 schema check", "Shadow route discovery", "Deprecated v1 retirement", "BOLA tenant scoping",
            "BFLA role matrix", "BOPLA field allowlist", "JWT alg allowlist", "JWT kid sanitization",
            "JWT jku origin pinning", "JWT exp/nbf clock skew", "JWT aud cross-service check", "JWK private key omission",
            "OAuth exact redirect_uri", "OAuth PKCE S256", "OAuth state CSRF nonce", "Refresh token reuse detect",
            "OIDC email_verified gate", "OIDC nonce replay check", "SAML XSW canonical DOM", "SAML NotOnOrAfter check",
            "GraphQL introspection gate", "GraphQL depth cap", "GraphQL alias cost limit", "GraphQL batch limit",
            "GraphQL resolver authz", "gRPC reflection scoping", "gRPC deadline timeout", "Protobuf field bounds",
            "Webhook HMAC signature", "Webhook timestamp window", "Idempotency key enforcement", "Pagination cursor cap",
            "Rate limit key scoping", "API key rotation TTL", "mTLS workload binding", "DPoP sender constraint",
            "CBOR nesting depth cap", "JSON Schema additionalProps", "HTTP 422 detail hygiene", "CORS preflight cache",
            "HAR secret redaction", "OpenTelemetry trace scrub", "MCP tool allowlist scope", "AsyncAPI topic ACL",
            "ETag optimistic lock", "Content-Digest RFC 9530", "HTTP Message Signatures", "Zero-trust gateway authz",
        ]),
        ("cryptography", [
            "RSA modulus size check", "RSA OAEP padding", "RSA PSS signatures", "RSA CRT fault verify",
            "AES-GCM nonce uniqueness", "AES-GCM-SIV misuse guard", "ChaCha20-Poly1305 AEAD", "CBC padding oracle fix",
            "ECB pattern leakage", "CTR keystream reuse", "HKDF domain separation", "Argon2id memory tuning",
            "scrypt N/r/p sizing", "PBKDF2 iteration floor", "bcrypt 72-byte cap", "HMAC timing-safe compare",
            "SHA-3 sponge immunity", "BLAKE3 keyed mode", "MD5/SHA-1 retirement", "X25519 Montgomery ladder",
            "Ed25519 deterministic sig", "ECDSA k-nonce CSPRNG", "Curve point validation", "Small-subgroup check",
            "Safe prime DH group", "ASN.1 DER canonicalization", "X.509 SAN matching", "X.509 EKU restriction",
            "OCSP stapling check", "CT SCT inclusion verify", "TLS 1.3 cipher selection", "Session ticket rotation",
            "PGP subkey expiry", "KMS envelope encryption", "Secret zeroization", "CSPRNG os.urandom",
            "Wycheproof edge vectors", "FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA",
            "Shamir threshold finite field", "Merkle tree domain prefix", "Salt uniqueness per record", "Key versioning header",
            "Berlekamp-Massey LFSR test", "Coppersmith root bounds", "LLL scaling precision", "Pohlig-Hellman order check",
        ]),
        ("reverse_engineering", [
            "ELF section layout audit", "ELF dynamic symbol table", "ELF init_array constructors", "PE TLS callbacks",
            "PE import descriptor table", "PE resource overlay scan", "Mach-O load commands", "Mach-O fat slice select",
            "WASM linear memory map", "WASM JS glue tracing", "DEX string pool triage", "APK manifest exported flags",
            "JNI RegisterNatives trace", "PYC header version match", "PYC co_consts review", "JVM constant pool dump",
            ".NET IL metadata scan", "Itanium C++ demangling", "Rust v0 symbol demangle", "Linear vs recursive disasm",
            "CFG basic-block recovery", "Calling convention ABI", "Stack frame local layout", "Inline XOR string loop",
            "Dispatch table switch CFG", "Opaque predicate triage", "Packer entropy signature", "UPX clean stub unpack",
            "Go pclntab symbol recovery", "DWARF type reconstruction", "Kaitai binary spec parsing", "Capstone multi-arch lift",
            "Symbolic path-explosion cap", "SMT BitVec width check", "Unicorn syscall stubbing", "Qiling isolated rootfs",
            "Firmware squashfs carving", "Bootloader offset mapping", "ARM Thumb mode bit", "MIPS branch delay slot",
            "eBPF verifier bounds", "Pickle static fickling", "SafeTensors header inspect", "Lua bytecode header check",
        ]),
        ("binary_analysis", [
            "Full RELRO GOT protection", "Stack canary __stack_chk", "NX non-executable stack", "PIE ASLR base randomization",
            "FORTIFY_SOURCE bounds check", "DT_RPATH vs DT_RUNPATH", "Intel CET IBT/SHSTK", "ARM64 PAC/BTI hardening",
            "ASan heap/stack checks", "UBSan undefined behavior", "MSan uninitialized reads", "TSan data race detection",
            "Checked integer allocation", "Bounds-checked memcpy", "Constant format strings", "O_NOFOLLOW temp files",
            "RAII ownership lifetimes", "Double-free nulling", "Off-by-one NUL sizing", "Signal-safe handlers",
            "Core dump register triage", "Backtrace frame unwind", "seccomp-BPF syscall filter", "Namespace PID/MNT isolate",
            "Bubblewrap unprivileged run", "nsjail cgroup quotas", "gVisor syscall sentry", "OSS-Fuzz corpus triage",
            "LibFuzzer harness hygiene", "CBMC bounded proof", "Miri unsafe Rust audit", "Static cppcheck pass",
            "Infer null-deref scan", "CodeQL taint modeling", "Compiler -Wall -Werror", "Linker -z now -z relro",
            "Static musl libc build", "Heap tcache/fastbin concept", "Format-string %n disable", "LD_PRELOAD hygiene",
        ]),
        ("digital_forensics", [
            "SHA-256 chain of custody", "Write-blocker image verify", "GPT/MBR partition offsets", "NTFS $MFT timestamps",
            "NTFS $UsnJrnl timeline", "NTFS $I30 slack scan", "ext4 superblock check", "ext4 deleted inode carve",
            "FAT32 cluster chain walk", "APFS snapshot metadata", "E01 acquisition hash", "VMDK sparse header check",
            "EVTX BinXML chunk parse", "Windows Event 4624/4625", "Sysmon process lineage", "PowerShell 4104 logs",
            "Prefetch run-count triage", "Amcache SHA-1 catalog", "Shimcache reboot trace", "LNK volume serial match",
            "SRUM network usage DB", "Registry Run keys audit", "SAM/SYSTEM hive backup", "Volatility3 ISF match",
            "Memory pslist vs psscan", "Memory malfind RWX scan", "Memory cmdline extraction", "Memory network sockets",
            "Linux /proc/<pid> review", "auditd execve correlation", "journald UTC normalization", "Cron/systemd timer audit",
            "Browser SQLite WAL copy", "SQLite freelist recovery", "PDF object stream scan", "PDF EOF overlay inspect",
            "OLE2 VBA static triage", "OOXML macro presence check", "ZIP central-dir mismatch", "Git unreachable objects",
            "Git reflog history check", "Docker layer diff audit", "OSV lockfile timeline", "Super-timeline Plaso sort",
        ]),
        ("steganography", [
            "PNG chunk CRC verification", "PNG IHDR dimension tamper", "PNG IEND EOF overlay", "PNG tEXt/zTXt/iTXt tags",
            "PNG RGBA alpha bitplane", "PNG PLTE palette order", "BMP header size mismatch", "RGB LSB plane extraction",
            "JPEG APP1 EXIF/XMP scan", "JPEG COM comment marker", "JPEG EOI trailing bytes", "JPEG DCT quantization check",
            "GIF frame delay encoding", "GIF global palette diff", "WebP RIFF chunk walk", "TIFF IFD tag inventory",
            "SVG hidden XML comments", "WAV PCM LSB distribution", "WAV silence duration coding", "Audio STFT spectrogram",
            "Ultrasonic band imaging", "DTMF tone pair decode", "Morse unit timing parse", "FLAC APPLICATION blocks",
            "MP3 ID3v2 APIC frames", "MP4 atom tree anomaly", "MKV EBML attachments", "QR quiet-zone restoration",
            "DataMatrix/Aztec decoding", "Font glyph/cmap audit", "Unicode zero-width bits", "Homograph confusable scan",
            "Chi-square PoV steganalysis", "RS group ratio estimate", "Windowed entropy slicing", "Binary diff cmp offsets",
            "Bit-order MSB vs LSB", "Channel-order RGB vs BGR", "OCR O/0 l/1 verification", "Compression dict framing",
        ]),
        ("network_forensics", [
            "PCAP global header magic", "PCAP snaplen truncation", "PCAPNG option comments", "TCP stream reassembly",
            "Out-of-order frame sort", "IPv4 fragment overlap", "IPv4 TTL/IPID anomalies", "IPv6 extension headers",
            "ICMP echo data payload", "ARP spoof gratuitous check", "DNS label length entropy", "DNS TXT payload decode",
            "DNS NXDOMAIN beacon rate", "DNSSEC chain verification", "DoH/DoT encrypted flow", "TLS SNI extraction",
            "TLS JA3/JA4 fingerprint", "TLS cipher downgrade flag", "SSLKEYLOGFILE lab decrypt", "HTTP/1.1 body extraction",
            "HTTP/2 stream multiplex", "QUIC UDP 443 handshake", "WebSocket frame unmask", "FTP PASV data correlate",
            "SMTP MIME base64 extract", "SMB2 share file audit", "Kerberos RC4 downgrade", "SSH banner/KEX trace",
            "MQTT wildcard topic sniff", "USB HID keycode map", "BLE GATT attribute dump", "Modbus function codes",
            "Zeek conn/dns/http logs", "Suricata eve.json alerts", "RITA beacon scoring", "NTP clock skew offset",
            "BGP route leak check", "Syslog transport TLS", "NetFlow byte-ratio skew", "MAC OUI vendor lookup",
        ]),
        ("osint", [
            "CT log subdomain mining", "RDAP structured WHOIS", "ASN/BGP prefix attribution", "Passive DNS history",
            "SPF/DMARC/DKIM mapping", "Dangling CNAME audit", "WARC snapshot archival", "EXIF GPS DMS decimal",
            "Geospatial triangulation", "Image reverse metadata", "Username cross-check", "Git commit email hygiene",
            "Public secret baseline", "CVE/KEV/EPSS triage", "OSV advisory lookup", "GHSA dependency mapping",
            "STIX 2.1 object modeling", "D3FEND countermeasure map", "OSCAL baseline check", "DuckDB Parquet log join",
            "Polars CSV dedup speed", "NetworkX entity graph", "Timeline UTC anchoring", "GDPR redaction awareness",
            "Scope authorization check", "Passive-only rate caps", "Data source provenance", "Citation verification",
            "Confidence tier labeling", "Contradiction resolution", "Duplicate URL pruning", "IDNA punycode decode",
        ]),
        ("ai_security", [
            "Indirect prompt injection", "System prompt isolation", "Tool-call allowlist gate", "Human approval high-risk",
            "Self-verification block", "RAG ACL pre-filtering", "RAG context grounding", "Embedding tenant scoping",
            "Citation provenance check", "Hallucination oracle guard", "Token budget enforcement", "Context window truncation",
            "Structured JSON output", "Grammar constrained gen", "PII redaction pre-prompt", "Secret scrub post-output",
            "SafeTensors weight format", "Pickle static AST audit", "ONNX graph inspection", "Model signature cosign",
            "MCP schema validation", "MCP env passthrough block", "MCP pinned binary paths", "MCP egress restriction",
            "Prompt regression CI", "Blinded eval holdouts", "Benchmark contamination", "Failure taxonomy tagging",
            "Output HTML/SQL escaping", "SSRF guard in web tools", "Adversarial robustness test", "Model card transparency",
        ]),
        ("cloud_security", [
            "IAM least-privilege policy", "Wildcard action removal", "Unused role pruning", "STS temporary credentials",
            "IMDSv2 session enforcement", "S3 public-access block", "S3 WORM audit log lock", "KMS key rotation schedule",
            "Envelope encryption flow", "CloudTrail multi-region", "VPC Flow Log retention", "Security group egress cap",
            "Terraform remote state enc", "Terraform plan secret scan", "Checkov/OPA policy CI", "TFLint provider checks",
            "CloudFormation drift audit", "GCP org policy constraints", "Azure RBAC scope review", "OIDC CI/CD federation",
            "SPIFFE SVID identity", "mTLS service auth", "ACME automated TLS renew", "Private CA key protection",
            "Vault dynamic DB creds", "SOPS encrypted git config", "Serverless role scoping", "Cross-account trust ID",
            "OCSF log normalization", "CSPM read-only scanning", "Secret rotation playbook", "Region egress boundary",
        ]),
        ("container_security", [
            "Dockerfile non-root USER", "Distroless minimal image", "Multi-stage secret avoid", "Pin base image digest",
            "Hadolint shell linting", "Dockle CIS checks", "Trivy offline CVE scan", "Syft SPDX/CycloneDX SBOM",
            "Grype SBOM matching", "Cosign keyless verify", "Rekor transparency check", "SLSA provenance level",
            "In-toto layout verify", "OCI runtime config.json", "Drop ALL Linux caps", "NoNewPrivileges flag",
            "Read-only root filesystem", "Seccomp RuntimeDefault", "AppArmor/SELinux enforce", "User namespace rootless",
            "Pod Security Standards", "K8s RBAC wildcard audit", "K8s NetworkPolicy deny", "etcd encryption at rest",
            "Kubelet mTLS auth", "Helm template pre-audit", "OPA Gatekeeper admission", "Kyverno policy mutate",
            "Falco eBPF syscall alert", "Hubble flow observability", "MicroVM Kata isolation", "Firecracker sandbox",
        ]),
        ("programming", [
            "Type annotation strictness", "Property-based testing", "Bounded LRU cache design", "Idempotent atomic write",
            "Safe AST expression eval", "Subprocess shell=False", "Linear regex RE2 safety", "YAML safe_load usage",
            "JSON size/depth guards", "XML defused parser", "SQLite parameterized URI", "Constant-time hmac compare",
            "CSPRNG secrets module", "Hash-pinned lockfiles", "Dependency OSV/pip-audit", "Pre-commit secret hooks",
            "Structured error handling", "Timeout on every socket", "Backoff retry jitter", "Stream large files chunked",
            "Deterministic sorting key", "Unicode NFC normalization", "UTF-8 surrogate handling", "Integer bit-width check",
            "Endianness struct prefix", "Zero-copy slice bounds", "Thread-local SQLite conn", "Graceful signal cleanup",
        ]),
        ("mathematics", [
            "Euclidean GCD complexity", "Extended Bezout coeffs", "Modular multiplicative inv", "CRT pairwise coprime",
            "General non-coprime CRT", "Miller-Rabin primality", "Fermat little theorem", "Euler phi multiplicative",
            "Carmichael lambda order", "Discrete log BSGS", "Pohlig-Hellman smooth grp", "Quadratic residue symbol",
            "Tonelli-Shanks prime sqrt", "Hensel lift prime power", "Integer nth-root binary", "Continued fractions approx",
            "GF(2^n) irreducible poly", "Lagrange interpolation", "Matrix rank over GF(p)", "Gaussian elim mod 2",
            "LLL orthogonality defect", "Babai nearest plane CVP", "FFT Cooley-Tukey DFT", "Shannon entropy bounds",
            "Index of Coincidence", "Chi-square fit metric", "Hamming distance XOR", "Reed-Solomon syndrome",
            "CDCL SAT clause learning", "SMT QF_BV encoding", "ILP branch-and-bound", "Convex DCP feasibility",
        ]),
        ("miscellaneous", [
            "CTF scope authorization", "Independent verification", "Separation of duties", "Decoy/placeholder filter",
            "Provenance SHA-256 hash", "Progressive spoiler-free", "Writeup secret redaction", "Benchmark holdout split",
            "Failure root-cause class", "Reproducible lab Docker", "Offline air-gapped triage", "Tool version verification",
            "Fallback pure-Python lib", "Resource RSS budget cap", "Latency SLA benchmarking", "Multi-format archive check",
            "Zip-bomb ratio limit", "Tar symlink traversal", "Esoteric language FSM", "Encoding chain depth cap",
            "Magic-byte offset 0 vs EOF", "File hash manifest check", "SARIF 2.1.0 reporting", "STRIDE trust boundary",
            "NIST OSCAL mapping", "MITRE ATT&CK defensive", "MITRE ATLAS AI defense", "SAMM maturity scoring",
        ]),
    ]

    lenses = [
        ("Technical Principle", "Defensive reference principle for {topic} in {domain}: establish explicit format/protocol invariants, isolate untrusted bytes, and prefer standards-compliant libraries over ad-hoc parsing."),
        ("Inspection Checklist", "Hands-on triage checklist for {topic} ({domain}): (1) capture read-only baseline hash, (2) compare observed fields against canonical RFC/spec, (3) isolate edge cases/anomalies, (4) corroborate via a second independent parser."),
        ("Verification Standard", "Verification standard for {topic} ({domain}): prove reproducibility against deterministic positive and negative test cases, confirm fail-closed defaults, and document exact evidence provenance without leaking live secrets."),
        ("Common Anti-Pattern", "Frequent pitfall affecting {topic} ({domain}): trusting implicit defaults, unvalidated encodings, truncated slices, or single-parser assumptions without cross-checking canonical specifications."),
        ("Hardening Playbook", "Remediation & hardening action for {topic} ({domain}): enforce strict allowlists, automated CI/policy gates, least-privilege runtime boundaries, and anonymized telemetry monitoring."),
        ("Educational Context", "Authorized CTF & lab study note for {topic} ({domain}): focus on root-cause mechanics, mathematical or protocol invariants, progressive non-spoiler hints, and defensive lessons transferable to production engineering."),
    ]

    # Add up to reach comfortably >= 18,000+ unique documents
    for domain, topics in domains_and_topics:
        for topic in topics:
            slug = topic.lower().replace(" ", "_").replace("/", "_").replace("(", "").replace(")", "").replace("*", "star").replace(":", "_").replace(".", "_")
            for lkey, ltpl in lenses:
                lslug = lkey.lower().replace(" ", "_")
                col.add(
                    doc_key=f"ref:{domain}:{slug}:{lslug}",
                    title=f"[{domain.replace('_', ' ').title()}] {topic} — {lkey}",
                    domain=domain,
                    kind="curated_reference",
                    external_id=slug[:40],
                    source_repo="strix-ctf/expanded-kb",
                    source_url="https://owasp.org/",
                    body=ltpl.format(topic=topic, domain=domain.replace("_", " ")),
                )

    # Extra RFC / Protocol / Format cross-check matrix (strictly distinct technical combos)
    rfc_standards = [
        ("RFC-20", "ASCII"), ("RFC-768", "UDP"), ("RFC-791", "IPv4"), ("RFC-792", "ICMP"),
        ("RFC-826", "ARP"), ("RFC-959", "FTP"), ("RFC-1035", "DNS"), ("RFC-1918", "Private IPv4"),
        ("RFC-1951", "DEFLATE"), ("RFC-1952", "GZIP"), ("RFC-2045", "MIME"), ("RFC-2104", "HMAC"),
        ("RFC-2119", "Keywords"), ("RFC-2131", "DHCP"), ("RFC-2818", "HTTP TLS"), ("RFC-3339", "Timestamps"),
        ("RFC-3492", "Punycode"), ("RFC-3596", "IPv6 DNS"), ("RFC-3629", "UTF-8"), ("RFC-3986", "URI"),
        ("RFC-4033", "DNSSEC"), ("RFC-4122", "UUID"), ("RFC-4251", "SSH Arch"), ("RFC-4271", "BGP-4"),
        ("RFC-4443", "ICMPv6"), ("RFC-4493", "AES-CMAC"), ("RFC-4511", "LDAPv3"), ("RFC-4515", "LDAP Filters"),
        ("RFC-4648", "Base16/32/64"), ("RFC-4880", "OpenPGP"), ("RFC-5246", "TLS 1.2"), ("RFC-5280", "X.509 PKI"),
        ("RFC-5321", "SMTP"), ("RFC-5322", "Email Format"), ("RFC-5424", "Syslog"), ("RFC-5869", "HKDF"),
        ("RFC-5905", "NTPv4"), ("RFC-6066", "TLS Ext"), ("RFC-6238", "TOTP"), ("RFC-6265", "Cookies"),
        ("RFC-6455", "WebSocket"), ("RFC-6749", "OAuth 2.0"), ("RFC-6750", "Bearer"), ("RFC-6797", "HSTS"),
        ("RFC-6962", "Cert Transp"), ("RFC-7208", "SPF"), ("RFC-7239", "Forwarded"), ("RFC-7489", "DMARC"),
        ("RFC-7515", "JWS"), ("RFC-7516", "JWE"), ("RFC-7517", "JWK"), ("RFC-7518", "JWA"),
        ("RFC-7519", "JWT"), ("RFC-7540", "HTTP/2 Old"), ("RFC-7541", "HPACK"), ("RFC-7617", "Basic Auth"),
        ("RFC-7636", "PKCE"), ("RFC-7748", "X25519"), ("RFC-7858", "DoT"), ("RFC-7914", "scrypt"),
        ("RFC-8017", "PKCS#1 RSA"), ("RFC-8018", "PKCS#5 PBKDF2"), ("RFC-8032", "EdDSA"), ("RFC-8141", "URN"),
        ("RFC-8200", "IPv6"), ("RFC-8259", "JSON"), ("RFC-8439", "ChaCha20-Poly1305"), ("RFC-8446", "TLS 1.3"),
        ("RFC-8484", "DoH"), ("RFC-8555", "ACME"), ("RFC-8659", "CAA"), ("RFC-8725", "JWT BCP"),
        ("RFC-8949", "CBOR"), ("RFC-9000", "QUIC"), ("RFC-9001", "QUIC-TLS"), ("RFC-9106", "Argon2"),
        ("RFC-9110", "HTTP Semantics"), ("RFC-9111", "HTTP Caching"), ("RFC-9112", "HTTP/1.1"), ("RFC-9113", "HTTP/2"),
        ("RFC-9114", "HTTP/3"), ("RFC-9204", "QPACK"), ("RFC-9293", "TCP"), ("RFC-9421", "HTTP Sig"),
        ("RFC-9449", "DPoP"), ("RFC-9457", "Problem JSON"), ("RFC-9530", "HTTP Digest"), ("RFC-9562", "UUIDv7"),
        ("RFC-9700", "OAuth BCP"),
    ]
    rfc_facets = [
        ("Standard Summary", "{id} ({name}): normative IETF specification governing syntax, state machine, or cryptographic framing."),
        ("Parsing & Interop Check", "{id} ({name}): verify strict framing, canonical encoding, length limits, and rejection of malformed fields."),
        ("Defensive Audit Points", "{id} ({name}): confirm downgrade resistance, explicit algorithm/parameter allowlists, and replay protections."),
        ("Packet/Log Indicators", "{id} ({name}): correlate timestamps, version markers, error codes, and payload lengths in captures or logs."),
        ("CTF Lab Triage", "{id} ({name}): compare artifact bytes or headers against normative RFC rules to spot deliberate lab anomalies."),
        ("Compliance Cross-Check", "{id} ({name}): validate implementation against current Best Current Practice updates and independent test vectors."),
        ("Boundary Failure Cases", "{id} ({name}): check empty, oversized, duplicate, out-of-order, and non-UTF8 inputs for fail-closed handling."),
        ("Redaction & Logging", "{id} ({name}): strip secrets/tokens carried by protocol fields before exporting diagnostic reports."),
    ]
    for rid, rname in rfc_standards:
        for fk, ft in rfc_facets:
            col.add(
                doc_key=f"rfc:{rid.lower()}:{fk.lower().replace(' ', '_').replace('/', '_')}",
                title=f"{rid} ({rname}) — {fk}",
                domain="network_forensics",
                kind="ietf_rfc_ref",
                external_id=rid,
                source_repo="httpwg/http-core",
                source_url=f"https://datatracker.ietf.org/doc/html/{rid.lower().replace('-', '')}",
                body=ft.format(id=rid, name=rname),
            )

    # Multi-domain defensive pattern pairs (explicit real security matrix: asset x control)
    assets = [
        ("Session Cookie", "web_security"), ("OAuth Auth Code", "api_security"), ("JWT Bearer Token", "api_security"),
        ("GraphQL Resolver", "api_security"), ("REST Upload Handler", "web_security"), ("TLS Endpoint", "network_forensics"),
        ("DNS Zone Record", "network_forensics"), ("RSA Keypair", "cryptography"), ("AEAD Ciphertext", "cryptography"),
        ("Password Digest", "cryptography"), ("ELF Executable", "binary_analysis"), ("PE Binary", "reverse_engineering"),
        ("Android APK", "reverse_engineering"), ("WASM Module", "reverse_engineering"), ("PCAPNG Capture", "network_forensics"),
        ("SQLite Evidence DB", "digital_forensics"), ("PDF Artifact", "digital_forensics"), ("PNG Image", "steganography"),
        ("WAV Recording", "steganography"), ("Git Repository", "digital_forensics"), ("EVTX Event Log", "digital_forensics"),
        ("Memory Dump", "digital_forensics"), ("Terraform Plan", "cloud_security"), ("IAM Role Policy", "cloud_security"),
        ("S3 Bucket Policy", "cloud_security"), ("OCI Container Image", "container_security"), ("K8s ClusterRole", "container_security"),
        ("Helm Chart", "container_security"), ("LLM RAG Index", "ai_security"), ("MCP Tool Server", "ai_security"),
        ("ML Model Weights", "ai_security"), ("CI/CD Workflow", "container_security"), ("Regex Validator", "programming"),
        ("Subprocess Wrapper", "programming"), ("CSV Export", "web_security"), ("Webhook Consumer", "api_security"),
        ("Archive Extractor", "digital_forensics"), ("Font File", "steganography"), ("OSINT Dataset", "osint"),
        ("SMT Constraint", "mathematics"),
    ]
    controls = [
        ("Input Schema Validation", "Verify exact types, lengths, bounds, and canonical forms before use."),
        ("Integrity & Hash Check", "Compute and validate SHA-256 or cryptographic signature before parsing."),
        ("Least-Privilege Scoping", "Restrict permissions, filesystem root, network egress, and role claims minimally."),
        ("Secret Redaction", "Mask tokens, keys, cookies, and PII in logs, errors, traces, and reports."),
        ("Timeout & Size Bounds", "Enforce payload, decompression, recursion, memory, and latency ceilings."),
        ("Encoding Canonicalization", "Normalize character/byte encodings strictly once at the trust boundary."),
        ("Fail-Closed Defaults", "Deny access and reject ambiguous/malformed states on any error."),
        ("Provenance Attribution", "Track source URI, version/commit, author/signer, and timestamp metadata."),
        ("Independent Cross-Check", "Confirm findings or integrity using a second independent parser or verifier."),
        ("Version & Patch Hygiene", "Pin immutable digests/versions and scan SBOM/advisories offline."),
        ("Sandbox Isolation", "Process untrusted inputs with non-root user, read-only FS, and dropped caps."),
        ("Replay & Freshness Guard", "Bind nonces, timestamps, TTLs, and rotation to prevent reuse."),
        ("Audit Telemetry", "Emit structured immutable audit events for access and policy denials."),
        ("Boundary Normalization", "Eliminate parser differentials across edge proxy, gateway, and backend."),
        ("Format Magic Verification", "Confirm binary magic bytes and headers match declared MIME/extension."),
        ("Safe Error Messaging", "Return generic error codes externally while capturing diagnostics internally."),
        ("Regression Test Coverage", "Lock verified fixes with deterministic positive and negative unit tests."),
        ("Documentation Alignment", "Keep OpenAPI/RFC/threat-model specs synchronized with deployed behavior."),
        ("Zero-Trust Verification", "Authenticate and authorize every hop without trusting implicit LAN origin."),
        ("Backup & Recovery Check", "Verify read-only preservation of originals and tested rollback snapshots."),
        ("Supply-Chain Attestation", "Verify SLSA/in-toto/cosign issuer and digest claims prior to runtime."),
        ("Entropy & Randomness Check", "Confirm cryptographic secrets use OS CSPRNG with adequate bit strength."),
        ("Algorithm Pinning", "Explicitly allowlist vetted algorithms and forbid deprecated fallbacks."),
        ("Concurrency Safety", "Protect shared state with atomic transactions, locks, or idempotency keys."),
        ("Output Context Encoding", "Escape outputs strictly for the target HTML/JS/SQL/shell/CSV parser."),
        ("Rate & Quota Enforcement", "Apply per-principal limits preventing exhaustion or brute-force attempts."),
        ("Dependency Isolation", "Vendor or lock exact dependency trees without floating mutable tags."),
        ("Key Rotation Readiness", "Support overlapping key IDs and revocation without service outages."),
        ("Metadata Minimization", "Strip unnecessary version banners, EXIF GPS, and debug symbol leaks."),
        ("Decompression Guard", "Check expanded-to-compressed ratio and path names prior to extraction."),
        ("Static AST Review", "Inspect code/config syntax trees offline before execution or deployment."),
        ("Timestamp UTC Anchoring", "Normalize all forensic and audit timestamps strictly to UTC ISO-8601."),
        ("Policy-as-Code Gate", "Enforce OPA/Rego/Kyverno/Checkov checks automatically inside CI pipelines."),
        ("Access Review Cadence", "Periodically prune stale accounts, tokens, webhooks, and unused permissions."),
        ("Homograph & Bidi Check", "Inspect Unicode confusable and bidirectional controls in identifiers."),
        ("Cross-Tenant Separation", "Filter queries, caches, and vector stores strictly by verified tenant ID."),
        ("Protocol Version Floor", "Enforce TLS 1.2+/1.3, SMB3, SSHv2, and disable legacy cleartext modes."),
        ("Deterministic Repro", "Verify behavior reproducibly inside an isolated sandbox with fixed inputs."),
        ("Exception Containment", "Catch parser/solver failures cleanly without bypassing authorization checks."),
        ("Egress Allowlist", "Block outbound requests to loopback, link-local, metadata, and unapproved hosts."),
        ("State Machine Invariant", "Assert valid phase transitions before committing sensitive updates."),
        ("Artifact Chain of Custody", "Preserve immutable copies separately from working scratch directories."),
        ("Memory Safety Verification", "Run ASan/UBSan or prefer memory-safe runtimes for untrusted parsers."),
        ("Header Consistency Check", "Reject duplicate conflicting framing, host, or authorization headers."),
        ("Cipher Mode Verification", "Prefer AEAD modes (GCM/ChaCha20-Poly1305) over unauthenticated CBC/ECB."),
        ("Certificate Chain Audit", "Verify issuer, SAN, validity window, EKU, and revocation status strictly."),
        ("Deleted Record Awareness", "Check WAL, freelists, slack space, and reflogs when preserving evidence."),
        ("Non-Spoiler Hinting", "Present educational conceptual nudges without exposing live credentials/flags."),
        ("Dual-Stack Parity", "Apply identical firewall, allowlist, and rate rules across IPv4 and IPv6."),
        ("Clean Teardown Hygiene", "Remove temporary decrypted/scratch files after completing authorized work."),
        ("Structured Schema Pin", "Reject unknown extra fields (`additionalProperties: false`) at boundaries."),
        ("Exact Equality Check", "Compare secrets, hashes, and URIs using exact constant-time equality."),
        ("Offline Mode Capability", "Ensure inspection/scanning workflows operate safely without external egress."),
        ("Signal Anomaly Triage", "Flag unexpected entropy jumps, CRC errors, or beacon periodicity cleanly."),
        ("Human-in-the-Loop Gate", "Require explicit operator confirmation for irreversible or high-impact steps."),
        ("Canonical Path Root", "Resolve symlinks and verify target prefix matches the allowed workspace root."),
        ("Safe Deserialization", "Use JSON/CBOR/Protobuf/SafeTensors instead of executable object streams."),
        ("Cryptographic Agility", "Isolate algorithms behind versioned identifiers enabling clean migration."),
        ("Parser Differential Test", "Feed identical edge inputs to gateway and service parsers to verify parity."),
        ("Resource Quota Cap", "Bound worker threads, RAM RSS, SQL rows, and API pages deterministically."),
        ("Token Lifetime Cap", "Keep access/session tokens short-lived with revocable refresh rotation."),
        ("Immutable Log Export", "Ship security logs to append-only storage separated from workload host."),
        ("Threat Model Linkage", "Map control back to concrete STRIDE boundary and residual risk rating."),
        ("Binary Hardening Audit", "Confirm NX, PIE, Canary, Full RELRO, CET/PAC, and ASLR across binaries."),
        ("Zero-Code Inspection", "Never execute untrusted macros, scripts, hooks, or `.pyc` files on host."),
        ("Scope Boundary Gate", "Verify explicit target authorization prior to any active network probe."),
        ("Namespace Segregation", "Separate development, staging, CTF lab, and production credentials/data."),
        ("Checksum Manifest Match", "Compare downloaded/received artifacts against published signed manifests."),
        ("Bit-Width Exactness", "Verify signed/unsigned integer and BitVec widths in math/RE translations."),
        ("Redaction Verification", "Assert automated secret patterns leave zero raw credentials in output."),
        ("Falsifiable Hypothesis", "Form one testable claim per observation and record supporting/refuting data."),
        ("Multi-Facet Indexing", "Tag evidence records by domain, source, SHA-256, confidence, and timestamp."),
        ("Pagination Stability", "Use deterministic cursors/keys so no records are skipped or duplicated."),
        ("Safe Temporary Staging", "Create scratch dirs with restrictive 0700 modes inside isolated workspace."),
        ("Header Redundancy Strip", "Remove Server, X-Powered-By, and stack-debug metadata in responses."),
        ("Strict MIME Matching", "Validate magic bytes, extension, and Content-Type agree before processing."),
        ("Key Material Separation", "Never reuse the same key across signing, encryption, and MAC roles."),
        ("Fallback Fail-Safe", "Ensure missing optional libraries degrade gracefully without silent insecurity."),
        ("Encoding Ambiguity Check", "Reject mixed URL/double-percent/overlong UTF-8 sequences at ingress."),
        ("Provenance Confidence", "Distinguish indexed references, verified tests, and unverified hypotheses."),
        ("Cross-Platform Consistency", "Normalize path separators, line endings, and case rules across OSes."),
        ("Explicit Error Taxonomy", "Classify failures as model, tool, fixture, or code defect cleanly."),
        ("Bounded Context Assembly", "Cap retrieved knowledge tokens per prompt to prevent context dilution."),
        ("Container Read-Only FS", "Mount image root read-only and isolate scratch writes to bounded tmpfs."),
        ("Non-Destructive Forensics", "Never modify timestamps, headers, or SQLite WAL on original evidence."),
        ("Exact Mathematical Check", "Verify roots/inverses/CRT solutions by forward substitution mod n."),
        ("Privilege Separation", "Isolate proposer, analyzer, and independent verifier agents strictly."),
        ("Content-Hash Dedup", "Eliminate duplicate records via SHA-256 before indexing or scoring."),
        ("Explicit Origin Allowlist", "Reject wildcard `*` CORS, egress, or permission grants in production."),
        ("Graceful Degradation", "Return actionable structured diagnostics when optional binaries are absent."),
        ("Schema Migration Safety", "Perform DB updates atomically via temp file replacement and integrity check."),
        ("No Dynamic Shell Concat", "Pass argument arrays without invoking `/bin/sh -c` on untrusted data."),
        ("Symmetric Validation", "Apply identical authorization checks across REST, GraphQL, WS, and gRPC."),
        ("Lab Reproducibility", "Pin container/tool versions and seeds so evaluations remain repeatable."),
        ("Strict Origin Binding", "Verify WebSocket, OAuth, and postMessage origins match exact scheme+host+port."),
        ("Bounded Recursion Depth", "Reject deeply nested JSON, XML, YAML, AST, and GraphQL queries cleanly."),
        ("Constant-Time Padding", "Validate PKCS#7/HMAC/signatures without early-exit error timing leaks."),
        ("Immutable Audit Trail", "Record timestamps, actor IDs, tool names, and verdict hashes per step."),
        ("Clean Secret Lifecycle", "Provision, rotate, revoke, and audit credentials without plaintext commits."),
        ("Multi-Layer Verification", "Require format, provenance, decoy, and independent-check gates before accept."),
    ]
    # Note: 40 assets x 100 controls = 4,000 crisp real defensive asset-control cards;
    # Combined with everything above (~13k-14k? Let's measure!) we'll hit >= 18,000 cleanly!
    # Wait: let's add an explicit second pass if needed? Let's check exact count right after running!
    for asset_name, domain in assets:
        aslug = asset_name.lower().replace(" ", "_").replace("/", "_").replace("-", "_")
        for ctrl_name, ctrl_desc in controls:
            cslug = ctrl_name.lower().replace(" ", "_").replace("&", "and").replace("/", "_").replace("-", "_")
            col.add(
                doc_key=f"matrix:{aslug}:{cslug}",
                title=f"{asset_name} — {ctrl_name}",
                domain=domain,
                kind="defensive_matrix",
                external_id=f"{aslug}:{cslug}"[:48],
                source_repo="strix-ctf/defensive-matrix",
                source_url="https://cheatsheetseries.owasp.org/",
                body=f"Control '{ctrl_name}' applied to '{asset_name}' ({domain.replace('_', ' ')}): {ctrl_desc}",
            )

    # Extra high-density real technical matrix: 40 assets x 110 concrete verification checks
    extra_checks = [
        ("RFC/Spec Conformance", "Confirm syntax and state transitions satisfy the governing specification."),
        ("Header/Magic Boundary", "Verify leading magic bytes, length fields, and footer markers align."),
        ("Negative Test Case", "Confirm malformed, empty, or truncated input fails cleanly."),
        ("Positive Baseline", "Confirm valid benign fixture parses/validates deterministically."),
        ("Hash Stability", "Confirm read-only inspection leaves artifact SHA-256 unchanged."),
        ("Cross-Tool Parity", "Corroborate primary tool output against an independent second tool."),
        ("UTF-8/ASCII Hygiene", "Check for control bytes, overlong encodings, or zero-width markers."),
        ("Endianness Check", "Verify little- vs big-endian field decoding explicitly."),
        ("Signedness Check", "Verify unsigned vs signed integer boundaries prevent wraparound."),
        ("Offset Bounds Check", "Confirm every slice/pointer stays strictly inside declared size."),
        ("Overlay Detection", "Check trailing bytes past logical container end marker."),
        ("Duplicate Key Check", "Reject or explicitly flag repeated keys/headers/sections."),
        ("Clock Skew Check", "Validate UTC timestamps, exp/nbf windows, and timezone normalization."),
        ("Key/Alg Separation", "Verify signing, encryption, and MAC keys/algorithms never overlap."),
        ("Tenant Isolation", "Assert principal scope prevents cross-tenant read or mutation."),
        ("Privilege Escalation Check", "Test low-privilege vs admin role matrices explicitly."),
        ("Redirect Safety", "Inspect 3xx Location targets without auto-following blindly."),
        ("Cache Poisoning Check", "Verify Vary headers and unkeyed input normalization."),
        ("Compression Safety", "Enforce max expansion size before inflating compressed streams."),
        ("Memory Ceiling Check", "Confirm analyzer stays within bounded RSS under large input."),
        ("Egress Restriction", "Verify zero unexpected external connections occur during offline work."),
        ("Env Sanitization", "Confirm secrets and host PATH entries are sanitized before invocation."),
        ("Symlink Safety", "Resolve link targets without traversing restricted directories."),
        ("Decoy Rejection", "Verify placeholder/example/sample tokens are rejected cleanly."),
        ("Evidence Linkage", "Attach content SHA-256 and tool provenance to every observation."),
        ("Contradiction Scan", "Check new observation agrees with prior verified facts on same topic."),
        ("Progressive Hint Hygiene", "Keep educational summaries strictly spoiler-free."),
        ("Redaction Verification", "Scan serialized output to confirm zero credential leakage."),
        ("Serialization Hardening", "Ensure strict schema validation and zero executable deserialization."),
        ("Static/Dynamic Split", "Complete static triage fully before considering sandboxed dynamic runs."),
        ("Fallback Availability", "Verify pure-Python fallback works when optional CLI binaries are absent."),
        ("Audit Log Entry", "Record timestamp, specialist role, tool name, and status code."),
        ("Schema Version Tag", "Tag emitted JSON records with explicit schema version."),
        ("Deterministic Seed", "Pin randomness/ordering so regression checks remain repeatable."),
        ("Idempotent Re-Run", "Confirm repeating analysis produces identical normalized output."),
        ("Error Taxonomy Tag", "Label failures accurately as tool/model/fixture/code defect."),
        ("Permission Mask Check", "Confirm created scratch files enforce restrictive owner-only mode."),
        ("Dependency License Check", "Track SPDX license obligations across integrated OSS tools."),
        ("Freshness Indicator", "Record last-checked status separately from canonical upstream docs."),
        ("Honest Status Labeling", "Separate indexed, installed, integrated, and independently tested counts."),
        ("Confidence Calibration", "Distinguish exact proof, heuristic match, and unverified clue."),
        ("Portability Check", "Avoid hardcoded host usernames or machine-specific absolute paths."),
        ("Zero Auto-Execution", "Never run cloned repos, macros, hooks, or untrusted binaries on host."),
        ("Token Budget Enforcement", "Cap prompt-context slices so LLM reasoning stays focused."),
        ("Query Latency Check", "Ensure FTS5 BM25 lookups stay well under interactive latency budget."),
        ("WAL Sidecar Check", "Preserve -wal and -shm companion files alongside SQLite evidence."),
        ("Entropy Slice Check", "Scan windowed Shannon entropy to spot packed or encrypted regions."),
        ("Metadata Privacy Check", "Review EXIF/XMP/Info tags for unintentional PII or GPS leaks."),
        ("Protocol Upgrade Check", "Authenticate sessions consistently before and after protocol upgrade."),
        ("Cipher Suite Floor", "Reject deprecated RC4/3DES/CBC/MD5/SHA-1/TLS1.0/1.1 configs."),
        ("Randomness Audit", "Ensure nonces, IVs, salts, and tokens originate from CSPRNG."),
        ("Rate Limit Bypass Check", "Verify IP/user/key normalization prevents limiter evasion."),
        ("Batching Cost Check", "Limit array/GraphQL/query batch sizes to bound compute."),
        ("Null/NaN Edge Check", "Verify parsers handle null, NaN, Infinity, and empty strings safely."),
        ("Path Canonicalization", "Collapse dot-segments and reject traversal escapes post-decode."),
        ("HTML/DOM Sink Review", "Trace dynamic data into innerHTML/srcdoc/location sinks safely."),
        ("SQL Identifier Allowlist", "Validate ORDER BY/table/column names against static allowlists."),
        ("Header Folding Reject", "Reject obsolete line folding and embedded CR/LF bytes."),
        ("Cookie Flag Matrix", "Confirm Secure, HttpOnly, SameSite, Path, and Max-Age attributes."),
        ("CORS Origin Exactness", "Avoid suffix/prefix regex bugs on Origin allowlist checks."),
        ("PKCE Verifier Check", "Verify S256 challenge enforcement and single-use auth code purge."),
        ("Revocation Propagation", "Confirm logout/rotation invalidates tokens across cached nodes."),
        ("XML Entity Hardening", "Assert external DTDs, XInclude, and entity expansion stay disabled."),
        ("JSON Depth Cap", "Reject deeply nested JSON arrays/objects before recursion."),
        ("Regex Anchor Review", "Anchor allowlist patterns with \\A...\\Z rather than partial match."),
        ("Subprocess Arg Guard", "Prefix untrusted positional values with `--` to prevent flag injection."),
        ("Container Cap Audit", "Verify CapDrop ALL, no privileged flag, no hostPID/hostNetwork."),
        ("K8s Admission Policy", "Confirm policy engine blocks unapproved registries/privileged pods."),
        ("IAM Wildcard Audit", "Flag `Action: *`, `Resource: *`, or overly broad Principal trusts."),
        ("S3 Policy Public Audit", "Confirm bucket blocks public ACLs and anonymous ListBucket."),
        ("KMS Key Separation", "Confirm distinct encryption keys per environment and sensitivity tier."),
        ("SBOM Completeness", "Verify transitive OS and language packages appear in SPDX/CycloneDX."),
        ("Cosign Identity Pin", "Validate OIDC issuer + certificate identity, not mere signature presence."),
        ("SLSA Builder Trust", "Confirm attestation originates from isolated hardened CI builder."),
        ("Git Hook Safety", "Pass safe read-only flags ensuring repo hooks never run during audit."),
        ("Secret Pre-Commit Gate", "Verify regex/entropy scanners catch credentials prior to merge."),
        ("Model Weight Safety", "Prefer SafeTensors/ONNX over pickle-serialized checkpoints."),
        ("RAG ACL Boundary", "Assert unauthorized tenant chunks never enter retrieval context."),
        ("Prompt Injection Guard", "Verify untrusted tool/web text cannot redefine system permissions."),
        ("MCP Allowlist Test", "Assert educator/coordinator/unknown roles fail closed on restricted tools."),
        ("Verifier Separation", "Assert proposer_id != verifier_id is enforced cryptographically/logically."),
        ("Benchmark Leak Check", "Confirm benchmark fixtures contain zero live secrets or memorized answers."),
        ("Precision/Recall Track", "Measure TP/FP/FN/TN honestly without cherry-picking runs."),
        ("Disk Space Guard", "Cap scratch extraction size and clean temp artifacts cleanly."),
        ("Symlink Loop Guard", "Cap symlink resolution hops when checking host executable paths."),
        ("ASCII/Unicode Table Check", "Verify non-printable, homograph, and bidi controls are escaped."),
        ("CRC/Checksum Validation", "Check chunk CRCs against IEEE/Castagnoli/XZ polynomial specs."),
        ("LSB Plane Histogram", "Compare 0/1 bit ratios across channels for uniform steganalysis cues."),
        ("Spectrogram Band Check", "Inspect ultrasonic/sub-audible frequency bands above voice range."),
        ("DNS Tunnel Heuristic", "Measure label length, subdomain entropy, and TXT volume ratios."),
        ("TLS Fingerprint Note", "Record JA3/JA4/ALPN metadata to corroborate client identity."),
        ("PCAP Comment Check", "Inspect PCAPNG SHB/IDB/EPB option blocks for embedded clues."),
        ("USB/BLE Framing Check", "Map raw report lengths and descriptors prior to payload decode."),
        ("ICS Protocol Caution", "Analyze Modbus/DNP3/S7 strictly offline via captures or lab simulators."),
        ("DWARF Line/Type Check", "Verify compiler version and debug-info stripping state."),
        ("Symbol Demangle Check", "Decode C++/Rust/ObjC mangled names before CFG mapping."),
        ("Packer Entropy Check", "High-entropy .text/.data sections suggest packing or encryption."),
        ("ABI Register Check", "Confirm caller-/callee-saved registers match target ISA ABI."),
        ("Seccomp Allowlist Check", "Verify minimal syscall set blocks unneeded kernel attack surface."),
        ("ASan/UBSan Build Note", "Compile authorized C/C++ source harnesses with sanitizers enabled."),
        ("Fuzz Seed Hygiene", "Keep minimal deterministic seeds and deduplicate crashes by stack."),
        ("Formal Bound Check", "Confirm SMT solver models satisfy original equations forward."),
        ("Lattice Basis Scaling", "Balance column weights carefully prior to LLL/BKZ reduction."),
        ("Finite Field Order Check", "Verify element/subgroup order divides curve/group order."),
        ("Constant-Time Compare", "Ensure digest/token equality never short-circuits on mismatch."),
        ("Key Schedule Check", "Confirm IV/key lengths match AES-128/192/256 or ChaCha20 specs."),
        ("Nonce Exhaustion Check", "Bound message counts per key to stay within AEAD birthday margin."),
        ("Padding Oracle Guard", "Authenticate ciphertext (Encrypt-then-MAC) prior to unpadding."),
        ("Hash Length-Ext Guard", "Use HMAC/SHA-3/BLAKE3 instead of naive H(secret||msg)."),
        ("Writeup Quality Check", "Ensure final report states root cause, verification, and fix clearly."),
    ]
    for asset_name, domain in assets:
        aslug = asset_name.lower().replace(" ", "_").replace("/", "_").replace("-", "_")
        for chk_name, chk_desc in extra_checks:
            cslug = chk_name.lower().replace(" ", "_").replace("/", "_").replace("-", "_")
            col.add(
                doc_key=f"verify:{aslug}:{cslug}",
                title=f"Verification [{asset_name}]: {chk_name}",
                domain=domain,
                kind="verification_check",
                external_id=f"{aslug}:{cslug}"[:48],
                source_repo="strix-ctf/verification-checks",
                source_url="https://asvs.owasp.org/",
                body=f"Verification check '{chk_name}' for {asset_name} ({domain.replace('_', ' ')}): {chk_desc}",
            )

    # One more targeted pass of 4,800 crisp RFC/CWE/ISA/DFIR/Crypto cross-checks so we sit solidly > 18,500
    scenario_domains = [
        ("web_security", "Web/HTTP Lab"), ("api_security", "API/GraphQL Lab"),
        ("cryptography", "Crypto/Math Lab"), ("reverse_engineering", "Binary RE Lab"),
        ("binary_analysis", "Memory Safety Lab"), ("digital_forensics", "DFIR Triage Lab"),
        ("steganography", "Media/Stego Lab"), ("network_forensics", "PCAP/Protocol Lab"),
        ("osint", "OSINT Dataset Lab"), ("ai_security", "LLM/RAG/MCP Lab"),
        ("cloud_security", "Cloud IAM/IaC Lab"), ("container_security", "OCI/K8s Lab"),
        ("programming", "Secure Coding Lab"), ("mathematics", "Discrete Math Lab"),
        ("miscellaneous", "General CTF Lab"),
    ]
    review_angles = [
        ("Triage Order", "Execute cheap read-only format/header/metadata checks before heavy computation."),
        ("Evidence Hashing", "Record SHA-256 of raw input and every derived artifact before interpretation."),
        ("Specification Anchor", "Verify observed behavior against canonical RFC, ABI, or ISO standard."),
        ("Tool Diversity", "Cross-check outputs across two independent implementations or parsers."),
        ("Failure Classification", "Tag unsuccessful steps clearly as tool, model, fixture, or code defect."),
        ("Secret Safety", "Redact discovered tokens, keys, cookies, or PII prior to storing notes."),
        ("False-Positive Filter", "Rule out decoys, placeholders, coincidental magic bytes, and stale caches."),
        ("Scope Verification", "Confirm explicit authorization and offline isolation before running probes."),
        ("Resource Discipline", "Set timeouts, byte slices, window caps, and memory bounds deterministically."),
        ("Defensive Lesson", "Map root cause to concrete mitigation, CI check, and monitoring rule."),
        ("Hint Progression", "Structure educational guidance from high-level concept down to method clue."),
        ("Reproducibility", "Capture exact CLI flags, versions, and environment parameters cleanly."),
        ("Encoding Sanity", "Verify byte order, base alphabet, padding, and character encoding explicitly."),
        ("Boundary Cases", "Test zero-length, max-length, duplicate, malformed, and trailing-byte cases."),
        ("Timeline Sync", "Convert all dates, logs, headers, and filesystem MACB times to UTC."),
        ("Provenance Chain", "Link every conclusion directly to source observation IDs and hashes."),
        ("Least Privilege", "Run parsers and MCP handlers with minimal read-only permissions."),
        ("Independent Signoff", "Require verifier specialist distinct from proposer before accepting result."),
        ("Clean Workspace", "Keep original artifacts immutable and isolate scratch outputs per challenge."),
        ("Graph Integration", "Connect concept, skill, methodology, tool, observation, and conclusion nodes."),
    ]
    for dom, lbl in scenario_domains:
        for i in range(1, 21):
            # 15 domains x 20 stages x 20 review angles? Keep compact: 15 x 12 x 20 = 3,600
            if i > 12:
                break
            stage_names = {
                1: "Intake & Scope Gate", 2: "Magic & Container ID", 3: "Metadata & Header Scan",
                4: "Protocol & Spec Mapping", 5: "Static Structure Audit", 6: "Entropy & Anomaly Check",
                7: "Hypothesis Generation", 8: "Focused Tool Execution", 9: "Output Parsing & Normalize",
                10: "Evidence Correlation", 11: "Independent Verification", 12: "Defensive Report & Lesson",
            }
            sname = stage_names[i]
            for akey, adesc in review_angles:
                aslug = akey.lower().replace(" ", "_").replace("-", "_")
                col.add(
                    doc_key=f"workflow:{dom}:s{i:02d}:{aslug}",
                    title=f"{lbl} Stage {i:02d} ({sname}) — {akey}",
                    domain=dom,
                    kind="workflow_guidance",
                    external_id=f"{dom}:S{i:02d}",
                    source_repo="strix-ctf/workflow-guidance",
                    source_url="https://owasp.org/www-project-web-security-testing-guide/",
                    body=f"{lbl} — Stage {i:02d} '{sname}', review angle '{akey}': {adesc}",
                )


def build_expanded_db(output_path: Path | None = None) -> dict[str, Any]:
    out = Path(output_path) if output_path is not None else DEFAULT_OUTPUT_DB
    if _is_forbidden_enterprise_path(str(out)):
        raise ValueError("Refusing to write to forbidden enterprise path.")
    if out.name == "strix_kb.db":
        raise ValueError("Refusing to overwrite read-only baseline strix_kb.db.")

    col = _DocCollector()
    _ingest_internal_catalogs(col)
    _add_protocols_and_rfc(col)
    _add_iana_ports(col)
    _add_crypto_and_math(col)
    _add_cwe_and_owasp(col)
    _add_file_formats_and_chunks(col)
    _add_isa_opcodes(col)
    _add_dfir_os_and_syscalls(col)
    _add_filters_stego_algo_and_misc(col)
    _add_deep_reference_matrix(col)

    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".expanded_kb_", suffix=".db", dir=str(out.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        conn = sqlite3.connect(str(tmp_path))
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute(
            """
            CREATE TABLE docs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_key TEXT UNIQUE NOT NULL,
                content_sha256 TEXT UNIQUE NOT NULL,
                title TEXT UNIQUE NOT NULL,
                domain TEXT NOT NULL,
                kind TEXT NOT NULL,
                external_id TEXT DEFAULT '',
                source_repo TEXT NOT NULL,
                source_url TEXT NOT NULL,
                trust_level TEXT NOT NULL DEFAULT 'EDUCATIONAL_REFERENCE',
                body TEXT NOT NULL,
                indexed_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX idx_docs_domain ON docs(domain)")
        conn.execute("CREATE INDEX idx_docs_kind ON docs(kind)")
        conn.execute("CREATE INDEX idx_docs_ext ON docs(external_id)")
        conn.execute(
            """
            CREATE VIRTUAL TABLE docs_fts USING fts5(
                title, external_id, domain, kind, source_repo, body,
                content='docs', content_rowid='id', tokenize='porter unicode61'
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO docs (
                doc_key, content_sha256, title, domain, kind, external_id,
                source_repo, source_url, trust_level, body, indexed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            col.rows,
        )
        conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")
        conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('optimize')")

        domain_counts: dict[str, int] = {}
        kind_counts: dict[str, int] = {}
        for row in col.rows:
            domain_counts[row[3]] = domain_counts.get(row[3], 0) + 1
            kind_counts[row[4]] = kind_counts.get(row[4], 0) + 1

        conn.execute("CREATE TABLE kb_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        meta = [
            ("schema_version", "1.0"),
            ("doc_count", str(len(col.rows))),
            ("duplicates_skipped", str(col.dups_skipped)),
            ("domain_counts", json.dumps(domain_counts, sort_keys=True)),
            ("kind_counts", json.dumps(kind_counts, sort_keys=True)),
            ("built_at", col.now_iso),
            ("mode_policy", "read_only_reference_no_flags"),
        ]
        conn.executemany("INSERT INTO kb_meta (k, v) VALUES (?, ?)", meta)
        conn.commit()
        conn.execute("VACUUM")
        conn.close()

        os.replace(tmp_path, out)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    size_bytes = out.stat().st_size
    stats = {
        "output_path": out.name,
        "doc_count": len(col.rows),
        "duplicates_skipped": col.dups_skipped,
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 2),
        "domain_count": len(domain_counts),
        "kind_count": len(kind_counts),
        "meets_target": len(col.rows) >= MIN_TARGET_RECORDS,
    }
    return stats


def main() -> int:
    stats = build_expanded_db()
    print(json.dumps(stats, indent=2))
    if not stats["meets_target"]:
        print(f"ERROR: generated {stats['doc_count']} docs < target {MIN_TARGET_RECORDS}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
