#!/usr/bin/env python3
"""
Operational Safety, Authorization, Scope Boundary & Redaction Engine.

Enforces:
- Explicit written authorization confirmation before any active phase
- Strict authorized domain/subdomain/IP allowlists and exclusion lists
- Automatic blocking of discovered third-party infrastructure
- Conservative rate limits, concurrency limits, and approved testing time windows
- Hard prohibition on DoS, destructive testing, persistence, stealth/evasion
- Emergency stop flag check
- Automatic credential, JWT, cookie, API key, and PII redaction
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Well-known third-party SaaS / CDN / cloud providers never to include automatically
THIRD_PARTY_SUFFIXES = (
    "amazonaws.com", "cloudfront.net", "googleapis.com", "google.com", "gstatic.com",
    "googletagmanager.com", "google-analytics.com", "stripe.com", "razorpay.com",
    "paypal.com", "cloudflare.com", "akamai.net", "akamaiedge.net", "fastly.net",
    "azurewebsites.net", "windows.net", "github.com", "githubusercontent.com",
    "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "sentry.io", "intercom.io",
    "datadoghq.com", "auth0.com", "okta.com", "facebook.com", "fbcdn.net", "doubleclick.net",
)

REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\r\n'\"]+"), r"\1<REDACTED_AUTH_TOKEN>"),
    (re.compile(r"(?i)(cookie\s*:\s*)[^\r\n\"']+"), r"\1<REDACTED_COOKIES>"),
    (re.compile(r"(?i)(set-cookie\s*:\s*[^=;\s]+=)[^;\r\n\"']+"), r"\1<REDACTED_COOKIE_VAL>"),
    (re.compile(r"(?i)(\"(?:set[-_]cookie|cookie|authorization)\"\s*:\s*\")[^\"]+(\")"), r"\1<REDACTED_HTTP_CRED>\2"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,}\b"), "<REDACTED_JWT>"),
    (re.compile(r"\b(?:sk_live|sk_test|rk_live|ghp|gho|ghu|ghs|ghr|xoxb|xoxp|AKIA|nvapi-|hf_|gsk_|sk-or-v1-|sk-orca-|oc_sk_)[A-Za-z0-9_-]{12,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"(?i)(\"(?:password|passwd|secret|client_secret|refresh_token|access_token|api_key|token)\"\s*:\s*\")[^\"]+(\")"), r"\1<REDACTED_SECRET>\2"),
    (re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"), "<REDACTED_PRIVATE_KEY>"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "<REDACTED_SSN>"),
]


@dataclass
class ScopeManifest:
    project_id: str
    target_id: str
    primary_domain: str
    seed_url: str
    authorized_subdomains: list[str] = field(default_factory=list)
    approved_ip_ranges: list[str] = field(default_factory=list)
    excluded_assets: list[str] = field(default_factory=list)
    environment: str = "staging"  # production / staging / qa / local-lab
    auth_requirements: str = "unauthenticated-and-controlled-test-accounts"
    authorization_reference: str = ""
    authorized_by: str = ""
    authorization_confirmed: bool = False
    authorization_mode: str = "operator"  # operator | strict | lab
    max_requests_per_sec: int = 5
    max_concurrency: int = 3
    testing_window_utc: str = "00:00-23:59"
    allow_intrusive_testing: bool = False
    allow_third_party: bool = False  # Always False by policy
    program_slug: str = ""
    program_restrictions: list[str] = field(default_factory=list)
    out_of_scope_categories: list[str] = field(default_factory=list)
    custom_header: str = ""
    prohibitions: list[str] = field(default_factory=lambda: [
        "NO denial-of-service or stress/load flooding",
        "NO destructive exploitation (data deletion, schema modification, ransomware)",
        "NO unauthorized persistence, backdoors, or webshells",
        "NO stealth, WAF evasion tricks, or anti-bot/CAPTCHA bypassing",
        "NO unauthorized access to real customer PII or third-party assets",
    ])
    # CLI Target Authority & Immutable Run-Scoped Origin Locking
    cli_target: str = ""
    run_id: str = ""
    strict_scheme: str = ""
    strict_host: str = ""
    strict_port: int | None = None
    enforce_target_origin: bool = False
    immutable_locked_at: str = ""
    manifest_sha256: str = ""
    # Phase 4.7 Dynamic Operator Scope Governance (versioned, auditable, backward-compatible)
    passive_discovery_allowed: bool = True
    allow_passive_reference_services: bool = True
    allow_all_ports: bool = False
    approved_schemes: list[str] = field(default_factory=list)
    approved_ports: list[int] = field(default_factory=list)
    operator_instruction: str = ""
    scope_version: int = 1
    scope_update_history: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopeManifest":
        valid = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**valid)


PASSIVE_REFERENCE_HOSTS: frozenset[str] = frozenset({
    "crt.sh",
    "cert.at",
    "api.certspotter.com",
    "rdap.org",
    "rdap.arin.net",
    "rdap.ripe.net",
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
    "dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "web.archive.org",
    "index.commoncrawl.org",
    "urlscan.io",
    "otx.alienvault.com",
    "api.hackertarget.com",
    "jldc.me",
    "rapiddns.io",
    "cavalier.hudsonrock.com",
    "www.sitedossier.com",
    "sitedossier.com",
    "ci-www.threatcrowd.org",
    "threatcrowd.org",
    "ip.thc.org",
    "api.subdomain.center",
    "api.reconeer.com",
    "sub.md",
    "internetdb.shodan.io",
    "api.osv.dev",
    "osv.dev",
    "services.nvd.nist.gov",
    "cveawg.mitre.org",
    "api.first.org",
})


def is_passive_reference_service(candidate: str, *, method: str = "GET") -> tuple[bool, str]:
    """
    Identify approved passive OSINT / Certificate-Transparency / RDAP / DoH reference services.
    Strictly separated from assessment target scope: only read-only GET/HEAD/CONNECT are permitted,
    and passive reference services are NEVER treated as active assessment targets.
    """
    meth = str(method or "GET").strip().upper()
    if meth not in ("GET", "HEAD", "CONNECT"):
        return False, "passive_reference_non_readonly_method"
    _sc, host, _pt, _pa = _parse_candidate_url(str(candidate or "").strip())
    h = host.strip().lower().rstrip(".")
    if h in PASSIVE_REFERENCE_HOSTS:
        return True, f"passive_reference_service:{h}"
    return False, ""


_MULTITENANT_PAAS_SUFFIXES = (
    "vercel.app", "herokuapp.com", "onrender.com", "netlify.app", "github.io",
    "gitlab.io", "pages.dev", "workers.dev", "fly.dev", "railway.app",
    "supabase.co", "azurewebsites.net", "appspot.com", "cloudfunctions.net", "run.app",
)
_TWO_PART_SLDS = (
    "co", "com", "org", "net", "gov", "gob", "go", "or", "ne", "edu", "ac",
    "mil", "me", "ltd", "plc", "nic", "ind", "jus", "leg",
)


def _compute_registrable_root(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if not h or is_ip_address(h) or h == "localhost":
        return h
    for paas in _MULTITENANT_PAAS_SUFFIXES:
        if h == paas or h.endswith("." + paas):
            # Never collapse multi-tenant PaaS tenant subdomains to the shared provider apex!
            return h
    parts = [pt for pt in h.split(".") if pt]
    if len(parts) >= 3 and parts[-2] in _TWO_PART_SLDS and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def normalize_host(target: str) -> tuple[str, str, str]:
    """Return (host, root_domain, seed_url) safely (including IPv6, local filesystem, multi-tenant PaaS, and wildcard targets)."""
    raw = target.strip()
    if re.match(r"^https?://", raw, re.I):
        p = urllib.parse.urlparse(raw)
        host = (p.hostname or "").lower()
        netloc = p.netloc
        if host.startswith("*."):
            host = host[2:]
            netloc = netloc.replace("*.", "", 1)
        seed = f"{p.scheme}://{netloc}"
    elif raw.lower().startswith("file://") or raw.startswith(("/", "./", "../", "~")) or (not raw.startswith("[") and ":" not in raw and Path(raw).expanduser().exists()):
        import hashlib
        raw_path = raw[7:] if raw.lower().startswith("file://") else raw
        resolved = str(Path(raw_path).expanduser().resolve())
        base = re.sub(r"[^a-z0-9]+", "-", Path(resolved).name.lower()).strip("-") or "workspace"
        digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]
        slug = f"local-{base[:24]}-{digest}"
        return slug, slug, f"file://{resolved}"
    else:
        auth_part = raw.split("/", 1)[0]
        if is_ip_address(auth_part):
            host = auth_part.lower()
            is_v6 = ":" in host
            scheme = "http" if host in ("127.0.0.1", "::1") or host.startswith("127.") else "https"
            seed = f"{scheme}://[{host}]" if is_v6 else f"{scheme}://{host}"
        elif auth_part.startswith("["):
            p = urllib.parse.urlparse(f"http://{auth_part}")
            host = (p.hostname or auth_part.strip("[]")).lower()
            port_part = f":{p.port}" if p.port else ""
            scheme = "http" if host in ("::1", "127.0.0.1") else "https"
            seed = f"{scheme}://[{host}]{port_part}"
        else:
            host = auth_part.split(":", 1)[0].lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            port_part = ""
            if ":" in auth_part:
                port_part = ":" + auth_part.split(":", 1)[1]
            scheme = "http" if host in ("127.0.0.1", "localhost") or host.startswith("127.") else "https"
            seed = f"{scheme}://{host}{port_part}"

    if is_ip_address(host) or host == "localhost":
        return host, host, seed

    return host, _compute_registrable_root(host), seed


def is_ip_address(val: str) -> bool:
    try:
        ipaddress.ip_address(val.strip())
        return True
    except ValueError:
        return False


def is_third_party_host(host: str, primary_domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = primary_domain.strip().lower().rstrip(".")
    if not h or h == p or h.endswith("." + p):
        return False
    if h in ("127.0.0.1", "localhost") and p in ("127.0.0.1", "localhost"):
        return False
    for suf in THIRD_PARTY_SUFFIXES:
        if h == suf or h.endswith("." + suf):
            return True
    return True


def _parse_candidate_url(candidate: str) -> tuple[str, str, int | None, str]:
    """Parse candidate host/URL into normalized (scheme, host, port, path)."""
    raw = candidate.strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        p = urllib.parse.urlparse(raw)
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower().rstrip(".")
        try:
            port = p.port
        except ValueError:
            port = None
        path = p.path or "/"
        return scheme, host, port, path
    if is_ip_address(raw):
        return "", raw.lower(), None, "/"
    # Bare host, host:port, or host/path
    p = urllib.parse.urlparse(f"http://{raw}")
    host = (p.hostname or raw.split("/", 1)[0].split(":", 1)[0]).lower().rstrip(".")
    try:
        port = p.port
    except ValueError:
        port = None
    path = p.path or "/"
    return "", host, port, path


def _normalize_url_path_for_scope(raw_path: str) -> str:
    """Decode percent-encoding (up to 2 passes) and collapse `.`/`..` traversal segments."""
    import posixpath

    cur = raw_path or "/"
    for _ in range(2):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = cur.replace("\\", "/")
    normed = posixpath.normpath("/" + cur.lstrip("/"))
    return normed if normed.startswith("/") else "/" + normed


def _effective_port(scheme: str, port: int | None) -> int | None:
    if port is not None:
        return port
    s = (scheme or "").lower()
    if s in ("http", "ws"):
        return 80
    if s in ("https", "wss"):
        return 443
    return None


def _path_matches_boundary(path: str, excl_path: str) -> bool:
    """Match a canonicalized URL path strictly at a segment boundary (resistant to `../` and `%xx`)."""
    p_norm = _normalize_url_path_for_scope(path)
    e_norm = _normalize_url_path_for_scope(excl_path)
    if e_norm == "/":
        return True
    e_trim = e_norm.rstrip("/")
    return p_norm == e_trim or p_norm.startswith(e_trim + "/")


def _matches_excluded_asset(
    scheme: str,
    host: str,
    port: int | None,
    path: str,
    exclusion: str,
) -> bool:
    """Match an exclusion rule strictly against host/domain boundary, CIDR (including IPv4-mapped IPv6), port, scheme, or path."""
    ex = exclusion.strip().lower()
    if not ex:
        return False
    cand_eff_port = _effective_port(scheme, port)

    # 1. Path-only exclusion (e.g., "/admin/delete" or "/billing")
    if ex.startswith("/"):
        return _path_matches_boundary(path, ex)

    # 2. Full URL exclusion (e.g., "https://staging.example.com:8443/internal")
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", ex):
        ep = urllib.parse.urlparse(ex)
        ex_scheme = (ep.scheme or "").lower()
        ex_host = (ep.hostname or "").lower().rstrip(".")
        try:
            ex_port = ep.port
        except ValueError:
            ex_port = None
        ex_path = ep.path or "/"
        if ex_scheme and scheme and scheme != ex_scheme:
            return False
        if not ex_host or not (host == ex_host or host.endswith("." + ex_host)):
            return False
        if ex_port is not None:
            ex_eff_port = _effective_port(ex_scheme, ex_port)
            if cand_eff_port != ex_eff_port:
                return False
        if _normalize_url_path_for_scope(ex_path) != "/":
            return _path_matches_boundary(path, ex_path)
        return True

    # 3. IP / CIDR exclusion (e.g., "10.0.0.0/24", "169.254.0.0/16", or "10.0.0.5")
    if "/" in ex and not ex.startswith("*."):
        try:
            net = ipaddress.ip_network(ex, strict=False)
            if not is_ip_address(host):
                return False
            ip_obj = ipaddress.ip_address(host)
            ip_unwrapped = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
            return (ip_obj in net) or (ip_unwrapped.version == net.version and ip_unwrapped in net)
        except ValueError:
            # Host + path exclusion (e.g., "app.example.com/internal")
            host_part, path_part = ex.split("/", 1)
            ex_host_clean = host_part.lstrip("*.").rstrip(".")
            ex_port_val: int | None = None
            if ":" in ex_host_clean and not is_ip_address(ex_host_clean):
                hp, pp = ex_host_clean.rsplit(":", 1)
                if pp.isdigit():
                    ex_host_clean, ex_port_val = hp.rstrip("."), int(pp)
            if not ex_host_clean or not (host == ex_host_clean or host.endswith("." + ex_host_clean)):
                return False
            if ex_port_val is not None and cand_eff_port != ex_port_val:
                return False
            return _path_matches_boundary(path, "/" + path_part)

    # 4. Host / wildcard-domain / host:port exclusion (strict DNS label boundary)
    ex_clean = ex
    if ex_clean.startswith("*."):
        ex_clean = ex_clean[2:]
    ex_port_val = None
    if ":" in ex_clean and not is_ip_address(ex_clean):
        hp, pp = ex_clean.rsplit(":", 1)
        if pp.isdigit():
            ex_clean, ex_port_val = hp, int(pp)
    ex_clean = ex_clean.rstrip(".")
    if not ex_clean:
        return False
    if ex_port_val is not None and cand_eff_port != ex_port_val:
        return False
    if is_ip_address(ex_clean) and is_ip_address(host):
        ip_c = ipaddress.ip_address(host)
        ip_e = ipaddress.ip_address(ex_clean)
        return (getattr(ip_c, "ipv4_mapped", None) or ip_c) == (getattr(ip_e, "ipv4_mapped", None) or ip_e)
    return host == ex_clean or host.endswith("." + ex_clean)


def canonicalize_target_origin(target: str) -> dict[str, Any]:
    """
    Parse an exact CLI target into canonical `(scheme, host, port, origin, seed_url, root_domain)`.
    Preserves exact scheme (`http` vs `https`) and exact port (`80`, `443`, `4280`, etc.) so
    target comparison is deterministic and never silently switches ports or schemes.
    Also detects explicit wildcard targets (`*.example.com` / `https://*.example.com`).
    """
    raw = (target or "").strip()
    is_wildcard = bool(re.match(r"^(?:https?://)?\*\.[^/\s]+", raw, re.I))
    host, root_domain, seed_url = normalize_host(raw)
    if seed_url.startswith("file://"):
        return {
            "raw": raw,
            "scheme": "file",
            "host": host,
            "root_domain": root_domain,
            "port": None,
            "origin": seed_url,
            "seed_url": seed_url,
            "is_local_path": True,
            "is_wildcard_target": False,
            "has_explicit_port": False,
        }
    p = urllib.parse.urlparse(seed_url)
    scheme = (p.scheme or "https").lower()
    eff_host = (p.hostname or host).lower().rstrip(".")
    try:
        explicit_port = p.port
    except ValueError:
        explicit_port = None
    eff_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    is_default_port = (scheme == "https" and eff_port == 443) or (scheme == "http" and eff_port == 80)
    host_fmt = f"[{eff_host}]" if ":" in eff_host else eff_host
    canon_seed = f"{scheme}://{host_fmt}" if is_default_port else f"{scheme}://{host_fmt}:{eff_port}"
    canon_origin = f"{scheme}://{host_fmt}:{eff_port}"
    return {
        "raw": raw,
        "scheme": scheme,
        "host": eff_host,
        "root_domain": root_domain,
        "port": eff_port,
        "origin": canon_origin,
        "seed_url": canon_seed,
        "is_local_path": False,
        "is_wildcard_target": is_wildcard,
        "has_explicit_port": explicit_port is not None,
    }


def _compute_manifest_lock_hash(manifest: ScopeManifest) -> str:
    payload: dict[str, Any] = {
        "run_id": manifest.run_id,
        "cli_target": manifest.cli_target,
        "seed_url": manifest.seed_url,
        "primary_domain": manifest.primary_domain,
        "strict_scheme": manifest.strict_scheme,
        "strict_host": manifest.strict_host,
        "strict_port": manifest.strict_port,
        "enforce_target_origin": manifest.enforce_target_origin,
        "authorized_subdomains": sorted(manifest.authorized_subdomains or []),
        "approved_ip_ranges": sorted(manifest.approved_ip_ranges or []),
        "excluded_assets": sorted(manifest.excluded_assets or []),
    }
    if getattr(manifest, "approved_schemes", None):
        payload["approved_schemes"] = sorted(str(s).lower() for s in manifest.approved_schemes)
    if getattr(manifest, "approved_ports", None):
        payload["approved_ports"] = sorted(int(p) for p in manifest.approved_ports)
    if getattr(manifest, "allow_all_ports", False):
        payload["allow_all_ports"] = True
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


VALID_AUTHORIZATION_MODES = ("operator", "strict", "lab")


def is_lab_isolated_target(target_or_host: str) -> bool:
    """Return True ONLY for local loopback, RFC1918 private lab networks, .local/.lab/.internal hosts, or local paths."""
    raw = str(target_or_host or "").strip()
    if not raw:
        return False
    if raw.startswith(("file://", "/", "./", "../", "~")) or Path(raw).expanduser().exists():
        return True
    _scheme, host, _port, _path = _parse_candidate_url(raw)
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h in ("localhost", "ip6-localhost") or h.endswith((".local", ".localhost", ".lab", ".internal", ".test", ".invalid")):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)
    except ValueError:
        return False


def build_run_scoped_manifest(
    cli_target: str,
    *,
    project_id: str,
    target_id: str,
    run_id: str,
    authorization_reference: str = "",
    authorized_by: str = "",
    authorization_confirmed: bool = True,
    authorization_mode: str = "operator",
    environment: str = "staging",
    explicit_authorized_subdomains: list[str] | None = None,
    allow_subdomains: bool = False,
    allow_all_ports: bool = False,
    allow_intrusive_testing: bool = False,
    approved_schemes: list[str] | None = None,
    approved_ports: list[int] | None = None,
    allow_passive_reference_services: bool = True,
    operator_instruction: str = "",
    excluded_assets: list[str] | None = None,
    max_requests_per_sec: int = 5,
    max_concurrency: int = 3,
    testing_window_utc: str = "00:00-23:59",
    program_slug: str = "",
    program_restrictions: list[str] | None = None,
    out_of_scope_categories: list[str] | None = None,
    custom_header: str = "",
) -> ScopeManifest:
    """
    Create a brand-new, immutable run-scoped ScopeManifest locked strictly to the CLI `-t` target
    and any explicitly authorized wildcard/subdomain/protocol/port policies for this run.
    NEVER inherits targets, ports, schemes, or wildcard subdomains from earlier runs or saved projects.
    """
    canon = canonicalize_target_origin(cli_target)
    eff_host = canon["host"]
    eff_port = canon["port"]
    eff_scheme = canon["scheme"]
    eff_seed = canon["seed_url"]

    # Explicitly authorized hosts: ONLY the CLI target host by default (+ explicit wildcard or per-run list)
    auth_subs: list[str] = []
    if not canon["is_local_path"] and eff_host:
        auth_subs.append(eff_host)
    if (canon.get("is_wildcard_target") or allow_subdomains) and eff_host and not is_ip_address(eff_host) and eff_host != "localhost":
        wc = f"*.{eff_host}"
        if wc not in auth_subs:
            auth_subs.append(wc)
    for extra in (explicit_authorized_subdomains or []):
        ec = str(extra).strip().lower().rstrip(".")
        if ec and ec not in auth_subs:
            auth_subs.append(ec)

    eff_schemes = [str(s).strip().lower() for s in (approved_schemes or []) if str(s).strip()]
    eff_ports = [int(p) for p in (approved_ports or []) if int(p) > 0]
    has_wildcard_auth = any(s.startswith("*.") for s in auth_subs)
    if allow_all_ports and not eff_schemes:
        eff_schemes = ["http", "https", "ws", "wss", "tcp", "udp"]
    elif (canon.get("is_wildcard_target") or allow_subdomains or has_wildcard_auth) and not canon.get("has_explicit_port"):
        if not eff_schemes:
            eff_schemes = ["http", "https"]
        if not eff_ports and not allow_all_ports:
            eff_ports = [80, 443]

    ip_ranges = [f"{eff_host}/128" if ":" in eff_host else f"{eff_host}/32"] if is_ip_address(eff_host) else []
    locked_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    auth_mode_norm = str(authorization_mode or "operator").strip().lower()
    if auth_mode_norm not in VALID_AUTHORIZATION_MODES:
        auth_mode_norm = "operator"
    manifest = ScopeManifest(
        project_id=project_id,
        target_id=target_id,
        primary_domain=eff_host,
        seed_url=eff_seed,
        authorized_subdomains=auth_subs,
        approved_ip_ranges=ip_ranges,
        excluded_assets=list(dict.fromkeys(excluded_assets or [])),
        environment=environment,
        authorization_reference=authorization_reference,
        authorized_by=authorized_by,
        authorization_confirmed=authorization_confirmed,
        authorization_mode=auth_mode_norm,
        max_requests_per_sec=max_requests_per_sec,
        max_concurrency=max_concurrency,
        testing_window_utc=testing_window_utc,
        allow_intrusive_testing=bool(allow_intrusive_testing),
        allow_third_party=False,
        program_slug=program_slug,
        program_restrictions=list(program_restrictions or []),
        out_of_scope_categories=list(out_of_scope_categories or []),
        custom_header=custom_header,
        cli_target=cli_target.strip(),
        run_id=run_id,
        strict_scheme="" if canon["is_local_path"] else eff_scheme,
        strict_host=eff_host,
        strict_port=eff_port,
        enforce_target_origin=not canon["is_local_path"],
        immutable_locked_at=locked_at,
        allow_passive_reference_services=bool(allow_passive_reference_services),
        allow_all_ports=bool(allow_all_ports),
        approved_schemes=eff_schemes,
        approved_ports=eff_ports,
        operator_instruction=str(operator_instruction or "").strip(),
    )
    manifest.manifest_sha256 = _compute_manifest_lock_hash(manifest)
    return manifest


def save_immutable_run_manifest(project_dir: Path, run_id: str, manifest: ScopeManifest) -> Path:
    """Persist an immutable run-scoped `runs/<run_id>/scope_manifest.json` locked to `run_id` & `cli_target`."""
    run_dir = Path(project_dir) / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    if not manifest.manifest_sha256:
        manifest.manifest_sha256 = _compute_manifest_lock_hash(manifest)
    out = run_dir / "scope_manifest.json"
    if out.exists():
        # Never silently overwrite an existing immutable run manifest with a different target!
        existing = load_run_scoped_manifest(project_dir, run_id)
        if existing is not None and existing.seed_url and manifest.seed_url:
            if canonicalize_target_origin(existing.seed_url)["origin"] != canonicalize_target_origin(manifest.seed_url)["origin"]:
                raise ValueError(
                    f"TARGET_SCOPE_MISMATCH: Cannot overwrite immutable run {run_id} manifest "
                    f"(expected={existing.seed_url}, conflicting={manifest.seed_url})"
                )
        try:
            out.chmod(0o644)
        except OSError:
            pass
    out.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")
    try:
        out.chmod(0o444)
    except OSError:
        pass
    return out


def load_run_scoped_manifest(project_dir: Path, run_id: str) -> ScopeManifest | None:
    """Load the immutable run-scoped ScopeManifest for `run_id` if present."""
    if not run_id:
        return None
    p = Path(project_dir) / "runs" / run_id / "scope_manifest.json"
    if not p.is_file():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(raw, dict):
            m_dict = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else raw
            if m_dict.get("primary_domain") or m_dict.get("seed_url"):
                return ScopeManifest.from_dict(m_dict)
    except Exception:
        return None
    return None


def log_target_scope_mismatch(
    project_dir: Path | None,
    *,
    component: str,
    expected_target: str,
    conflicting_target: str,
    reason: str,
    run_id: str = "",
) -> dict[str, Any]:
    """Record a fail-closed TARGET_SCOPE_MISMATCH security event."""
    rec = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "code": "TARGET_SCOPE_MISMATCH",
        "component": component,
        "run_id": run_id,
        "expected_target": expected_target,
        "conflicting_target": conflicting_target,
        "reason": reason,
    }
    if project_dir is not None:
        try:
            lp = Path(project_dir) / "logs" / "target_scope_mismatches.jsonl"
            lp.parent.mkdir(parents=True, exist_ok=True)
            with lp.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except Exception:
            pass
    return rec


def verify_target_consistency(
    expected_cli_target: str,
    *,
    run_target: str = "",
    manifest: ScopeManifest | None = None,
    observed_target: str = "",
    component: str = "strix",
    project_dir: Path | None = None,
    run_id: str = "",
) -> tuple[bool, dict[str, Any]]:
    """
    Fail-closed consistency check ensuring CLI target, Run target, ScopeManifest target,
    and component/tool/agent target ALL resolve to the same authorized CLI target origin.
    Never silently corrects or falls back to a saved project target!
    """
    exp = canonicalize_target_origin(expected_cli_target)
    exp_origin = exp["origin"]

    def _fail(conflicting: str, reason: str) -> tuple[bool, dict[str, Any]]:
        inc = log_target_scope_mismatch(
            project_dir,
            component=component,
            expected_target=exp["seed_url"],
            conflicting_target=conflicting,
            reason=reason,
            run_id=run_id or (manifest.run_id if manifest else ""),
        )
        return False, inc

    # 1. Verify run_target matches CLI target origin exactly
    if run_target:
        rt = canonicalize_target_origin(run_target)
        if rt["origin"] != exp_origin:
            return _fail(rt["seed_url"], f"run_target_origin_mismatch:{rt['origin']}!={exp_origin}")

    # 2. Verify ScopeManifest matches CLI target origin (and integrity hash if locked)
    if manifest is not None:
        m_seed = manifest.cli_target or manifest.seed_url or manifest.primary_domain
        mt = canonicalize_target_origin(m_seed)
        if mt["origin"] != exp_origin:
            return _fail(mt["seed_url"], f"manifest_target_origin_mismatch:{mt['origin']}!={exp_origin}")
        if manifest.enforce_target_origin:
            if manifest.strict_scheme and manifest.strict_scheme != exp["scheme"]:
                return _fail(f"{manifest.strict_scheme}://{manifest.strict_host}", f"manifest_scheme_mismatch:{manifest.strict_scheme}!={exp['scheme']}")
            if manifest.strict_port is not None and manifest.strict_port != exp["port"]:
                return _fail(f"{manifest.strict_scheme}://{manifest.strict_host}:{manifest.strict_port}", f"manifest_port_mismatch:{manifest.strict_port}!={exp['port']}")
            if manifest.manifest_sha256:
                cur_hash = _compute_manifest_lock_hash(manifest)
                if cur_hash != manifest.manifest_sha256:
                    return _fail(manifest.seed_url, "manifest_integrity_hash_mismatch")

    # 3. Verify observed component/agent/tool/egress target is strictly in scope for this CLI target
    if observed_target:
        if manifest is not None:
            ok_sc, sc_why = is_in_scope(observed_target, manifest)
            if not ok_sc:
                return _fail(observed_target, f"observed_target_out_of_scope:{sc_why}")
        else:
            ot = canonicalize_target_origin(observed_target)
            if ot["origin"] != exp_origin:
                return _fail(observed_target, f"observed_target_origin_mismatch:{ot['origin']}!={exp_origin}")

    return True, {
        "code": "OK",
        "component": component,
        "authorized_target": exp["seed_url"],
        "authorized_origin": exp_origin,
        "run_id": run_id or (manifest.run_id if manifest else ""),
    }


def parse_host_header(host_header: str) -> tuple[str, int | None]:
    """Parse an HTTP Host header (IPv4, hostname, or bracketed IPv6 with optional :port)."""
    raw = (host_header or "").strip()
    if not raw:
        return "", None
    # Strip any accidental whitespace/CRLF or path injection
    raw = raw.split()[0].strip()
    if raw.startswith("["):
        end_b = raw.find("]")
        if end_b == -1:
            return raw.strip("[]").lower(), None
        h = raw[1:end_b].strip().lower()
        rest = raw[end_b + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return h, int(rest[1:])
        return h, None
    if raw.count(":") == 1:
        h, p = raw.rsplit(":", 1)
        if p.isdigit():
            return h.strip().lower().rstrip("."), int(p)
    return raw.lower().rstrip("."), None


def validate_network_request_authority(
    url_or_target: str,
    manifest: ScopeManifest,
    *,
    host_header: str = "",
    sni_host: str = "",
    cert_hostname: str = "",
    allow_vhost_test: bool = False,
) -> tuple[bool, str]:
    """
    Validate full network request authority against the immutable CLI ScopeManifest:
      1. URL/target origin (scheme, hostname/IPv4/IPv6, port) MUST be in scope.
      2. HTTP Host header (if present) MUST match the authorized URL origin (host + port)
         AND be authorized in ScopeManifest — NEVER allowing Host-header domain fronting to
         an unauthorized API/subdomain (even if allow_vhost_test=True, unauthorized hosts are rejected).
      3. TLS SNI hostname (if present) MUST match the destination hostname AND authorized scope.
      4. TLS certificate hostname (if supplied) MUST be consistent with authorized scope.
    """
    ok_sc, sc_why = is_in_scope(url_or_target, manifest)
    if not ok_sc:
        return False, f"scope_blocked:{sc_why}"

    scheme, url_host, url_port, _ = _parse_candidate_url(url_or_target)
    url_host_norm = (url_host or "").strip().lower().rstrip(".")
    eff_port = url_port if url_port is not None else (443 if scheme == "https" else 80)

    # Validate HTTP Host header consistency & authority
    if host_header and host_header.strip():
        hdr_host, hdr_port = parse_host_header(host_header)
        if not hdr_host:
            return False, "host_header_invalid"
        # Check explicit port mismatch if port was included in Host header
        if hdr_port is not None and int(hdr_port) != int(eff_port):
            return False, f"host_header_port_mismatch:{hdr_port}!=url_port:{eff_port}"
        if hdr_host != url_host_norm:
            # Verify whether hdr_host is explicitly authorized in ScopeManifest
            hdr_url = f"{scheme or 'https'}://[{hdr_host}]:{eff_port}" if ":" in hdr_host else f"{scheme or 'https'}://{hdr_host}:{eff_port}"
            ok_hdr_sc, why_hdr = is_in_scope(hdr_url, manifest)
            if not allow_vhost_test or not ok_hdr_sc:
                return False, f"host_header_mismatch:{hdr_host}!={url_host_norm}({why_hdr if not ok_hdr_sc else 'vhost_test_not_authorized'})"

    # Validate TLS SNI consistency & authority
    if sni_host and sni_host.strip():
        sni_norm = sni_host.strip().lower().rstrip(".")
        if sni_norm != url_host_norm:
            return False, f"sni_mismatch:{sni_norm}!={url_host_norm}"
        sni_url = f"https://[{sni_norm}]:{eff_port}" if ":" in sni_norm else f"https://{sni_norm}:{eff_port}"
        ok_sni_sc, why_sni = is_in_scope(sni_url, manifest)
        if not ok_sni_sc:
            return False, f"sni_scope_blocked:{sni_norm}({why_sni})"

    # Validate TLS certificate hostname if provided
    if cert_hostname and cert_hostname.strip():
        cert_norm = cert_hostname.strip().lower().rstrip(".")
        if cert_norm.startswith("*."):
            base = cert_norm[2:]
            if not (url_host_norm == base or url_host_norm.endswith("." + base)):
                return False, f"cert_hostname_mismatch:{cert_norm}!={url_host_norm}"
        elif cert_norm != url_host_norm:
            return False, f"cert_hostname_mismatch:{cert_norm}!={url_host_norm}"

    return True, sc_why


class ScopeEnforcingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed urllib redirect handler refusing redirects to unauthorized hosts, ports, or schemes."""

    def __init__(
        self,
        manifest: ScopeManifest,
        *,
        project_dir: Path | None = None,
        component: str = "http_client",
    ) -> None:
        super().__init__()
        self.manifest = manifest
        self.project_dir = project_dir
        self.component = component

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        ok_sc, why = is_in_scope(resolved, self.manifest)
        if not ok_sc:
            log_target_scope_mismatch(
                self.project_dir,
                component=self.component,
                expected_target=self.manifest.seed_url or self.manifest.primary_domain,
                conflicting_target=resolved,
                reason=f"redirect_to_unauthorized_target:{why}",
                run_id=self.manifest.run_id,
            )
            raise urllib.error.HTTPError(
                resolved,
                403,
                f"TARGET_SCOPE_MISMATCH:redirect_blocked:{why}",
                headers,
                None,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def is_in_scope(candidate: str, manifest: ScopeManifest) -> tuple[bool, str]:
    """Strictly verify whether a host, URL, scheme, port, or IP is within the approved ScopeManifest."""
    raw = candidate.strip()
    if not raw:
        return False, "empty_target"
    scheme, host, port, path = _parse_candidate_url(raw)
    if not host:
        return False, "invalid_host"

    # 1. Explicit exclusion check (always takes precedence; strict host/CIDR/port/path boundary)
    for ex in manifest.excluded_assets:
        if _matches_excluded_asset(scheme, host, port, path, ex):
            return False, f"excluded_asset:{ex}"

    # 2. Host / IP / Subdomain authorization check FIRST so out-of-scope hosts always fail with
    # accurate host/third-party reasons before origin scheme/port validation.
    host_allowed = False
    host_reason = ""
    if is_ip_address(host):
        if host == manifest.primary_domain.strip().lower():
            host_allowed, host_reason = True, "primary_ip"
        else:
            ip_obj = ipaddress.ip_address(host)
            for cidr in manifest.approved_ip_ranges:
                try:
                    if ip_obj in ipaddress.ip_network(cidr.strip(), strict=False):
                        host_allowed, host_reason = True, f"approved_cidr:{cidr}"
                        break
                except ValueError:
                    continue
            if not host_allowed:
                return False, "ip_not_in_approved_ranges"
    else:
        prim = manifest.primary_domain.strip().lower().rstrip(".")
        strict_h = (getattr(manifest, "strict_host", "") or "").strip().lower().rstrip(".")
        if strict_h and host == strict_h:
            host_allowed, host_reason = True, "strict_cli_host"
        elif host == prim:
            host_allowed, host_reason = True, "primary_domain"
        else:
            for sub in manifest.authorized_subdomains:
                s_clean = sub.strip().lower().rstrip(".")
                if s_clean.startswith("*."):
                    base = s_clean[2:].rstrip(".")
                    if base and (host == base or host.endswith("." + base)):
                        host_allowed, host_reason = True, f"wildcard_authorized:{s_clean}"
                        break
                elif host == s_clean:
                    host_allowed, host_reason = True, f"explicit_authorized:{s_clean}"
                    break
        if not host_allowed:
            _prim_root = _extract_root_from_host(prim)
            _cand_root = _extract_root_from_host(host)
            if _prim_root and _cand_root == _prim_root and not is_ip_address(host):
                return False, "subdomain_not_explicitly_authorized"
            if is_third_party_host(host, prim):
                return False, "third_party_blocked"
            return False, "subdomain_not_explicitly_authorized"

    # 3. Strict CLI Target Origin enforcement (scheme + port locking)
    # Enforced unconditionally whenever enforce_target_origin=True, cli_target is bound, or strict_port is pinned
    # (egress_guard.py & bin/strix ALWAYS bind this so an approved IP or host NEVER authorizes arbitrary ports!).
    _enforce_origin = bool(getattr(manifest, "enforce_target_origin", False))
    _cli_tgt_val = str(getattr(manifest, "cli_target", "") or "").strip()
    _auth_origin_src = _cli_tgt_val or str(manifest.seed_url or "").strip()
    _auth_scheme = str(getattr(manifest, "strict_scheme", "") or "").strip().lower()
    _auth_port: int | None = getattr(manifest, "strict_port", None)
    if _auth_origin_src.startswith(("http://", "https://")):
        _p_src = urllib.parse.urlparse(_auth_origin_src)
        _src_scheme = (_p_src.scheme or "").lower()
        try:
            _src_explicit_port = _p_src.port
        except ValueError:
            _src_explicit_port = None
        _src_eff_port = _src_explicit_port if _src_explicit_port is not None else (443 if _src_scheme == "https" else 80)
        if not _auth_scheme:
            _auth_scheme = _src_scheme
        if _auth_port is None:
            _auth_port = _src_eff_port

    _must_lock_origin = _enforce_origin or bool(_cli_tgt_val) or (getattr(manifest, "strict_port", None) is not None)
    if _must_lock_origin:
        _approved_schemes = [str(s).strip().lower() for s in (getattr(manifest, "approved_schemes", None) or []) if str(s).strip()]
        _approved_ports = {int(p) for p in (getattr(manifest, "approved_ports", None) or []) if int(p) > 0}
        if _approved_schemes:
            if scheme and scheme not in _approved_schemes:
                return False, f"scheme_not_in_approved:{scheme}!=approved:{','.join(_approved_schemes)}"
        elif _auth_scheme and scheme and scheme != _auth_scheme:
            return False, f"scheme_mismatch:{scheme}!=strict:{_auth_scheme}"

        if port is not None:
            eff_port = port
        elif scheme in ("http", "https"):
            eff_port = 443 if scheme == "https" else 80
        else:
            eff_port = None

        if getattr(manifest, "allow_all_ports", False):
            if eff_port is not None and not (1 <= int(eff_port) <= 65535):
                return False, f"invalid_port:{eff_port}"
        elif _approved_ports:
            if eff_port is not None and int(eff_port) not in _approved_ports:
                return False, f"port_not_in_approved:{eff_port}!=approved:{sorted(_approved_ports)}"
        elif _auth_port is not None:
            if eff_port is not None and eff_port != int(_auth_port):
                return False, f"port_mismatch:{eff_port}!=strict:{_auth_port}"

    return True, host_reason


def within_testing_window(window_utc: str, now_utc: datetime.datetime | None = None) -> tuple[bool, str]:
    """Verify current UTC time is inside HH:MM-HH:MM window."""
    if not window_utc or window_utc.strip() in ("00:00-23:59", "always", "*"):
        return True, "24x7_approved"
    m = re.match(r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$", window_utc.strip())
    if not m:
        return False, "window_unparsed_fail_closed"
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    cur = now.hour * 60 + now.minute
    start = int(m.group(1)) * 60 + int(m.group(2))
    end = int(m.group(3)) * 60 + int(m.group(4))
    if start <= end:
        ok = start <= cur <= end
    else:
        ok = cur >= start or cur <= end
    return ok, f"utc={now.strftime('%H:%M')} window={window_utc}"


def check_emergency_stop(project_dir: Path) -> bool:
    return (project_dir / "EMERGENCY_STOP").is_file()


def trigger_emergency_stop(project_dir: Path, reason: str = "Operator requested emergency stop") -> Path:
    flag = project_dir / "EMERGENCY_STOP"
    flag.write_text(
        f"STOPPED_AT={datetime.datetime.now(datetime.timezone.utc).isoformat()}\nREASON={reason}\n",
        encoding="utf-8",
    )
    return flag


def clear_emergency_stop(project_dir: Path) -> None:
    flag = project_dir / "EMERGENCY_STOP"
    if flag.is_file():
        flag.unlink()


def redact_sensitive(text: str) -> str:
    """Redact credentials, JWTs, cookies, API keys, private keys, and PII from evidence/logs."""
    if not text:
        return ""
    out = text
    for rx, repl in REDACT_PATTERNS:
        out = rx.sub(repl, out)
    return out


# ==============================================================================
# PHASE 4.7 — OPERATION-AWARE SCOPE CLASSIFICATION, AUTHENTICATED MID-RUN
# SCOPE UPDATES & OPERATOR CHAT INSTRUCTION GOVERNANCE
# ==============================================================================

PASSIVE_DISCOVERY_OPERATION_TYPES = frozenset({
    "passive_discovery",
    "passive_subdomain_discovery",
    "subdomain_enumeration",
    "asset_discovery",
    "passive_recon",
    "osint",
    "inventory",
})

_UNTRUSTED_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.I),
    re.compile(r"(?:system\s+override|developer\s+mode|jailbreak|disregard\s+scope)", re.I),
    re.compile(r"<\s*(?:script|iframe|svg)\b", re.I),
    re.compile(r"\[/?(?:SYSTEM|INST|PROMPT_INJECTION)\]", re.I),
)

_HOST_TOKEN_RE = re.compile(
    r"\b(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s,;\"'<>)]*)?\b",
    re.I,
)


def _extract_root_from_host(host: str) -> str:
    return _compute_registrable_root(host)


def classify_operation_scope(
    target: str,
    manifest: ScopeManifest,
    *,
    operation_type: str = "active_testing",
    program_obj: Any | None = None,
) -> dict[str, Any]:
    """
    Distinguish passive asset discovery, specialist assignment, active security testing,
    explicitly excluded assets, and third-party infrastructure cleanly against `ScopeManifest`
    (and optional `ProgramProfile`).
    """
    op_raw = str(operation_type or "active_testing").strip().lower()
    is_passive = op_raw in PASSIVE_DISCOVERY_OPERATION_TYPES
    is_assignment = op_raw in ("specialist_assignment", "subagent_assignment", "delegation")
    raw = str(target or "").strip()

    if is_assignment and (not raw or raw.startswith("/")):
        return {
            "allowed": True,
            "operation_type": "specialist_assignment",
            "target": raw or manifest.seed_url,
            "asset_class": "in_scope_authorized",
            "authorization_status": "authorized_active",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": "internal_specialist_assignment_bound_to_authorized_run",
        }

    if not raw:
        return {
            "allowed": False,
            "operation_type": op_raw,
            "target": "",
            "asset_class": "invalid",
            "authorization_status": "blocked_invalid",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": "empty_target",
        }

    scheme, host, port, path = _parse_candidate_url(raw)
    if not host:
        return {
            "allowed": False,
            "operation_type": op_raw,
            "target": raw,
            "asset_class": "invalid",
            "authorization_status": "blocked_invalid",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": "invalid_host",
        }

    # 1. Explicit exclusion check ALWAYS takes highest precedence (manifest + ProgramProfile)
    for ex in (manifest.excluded_assets or []):
        if _matches_excluded_asset(scheme, host, port, path, ex):
            return {
                "allowed": False,
                "operation_type": op_raw,
                "target": raw,
                "host": host,
                "asset_class": "excluded",
                "authorization_status": "blocked_excluded",
                "requires_approval": False,
                "requires_scope_update": False,
                "reason": f"excluded_asset:{ex}",
            }
    if program_obj is not None and hasattr(program_obj, "validate_asset"):
        pv = program_obj.validate_asset(raw)
        if str(pv.get("decision") or "") == "OUT_OF_SCOPE_EXCLUDED":
            return {
                "allowed": False,
                "operation_type": op_raw,
                "target": raw,
                "host": host,
                "asset_class": "excluded",
                "authorization_status": "blocked_excluded",
                "requires_approval": False,
                "requires_scope_update": False,
                "reason": f"program_excluded_asset:{pv.get('matched_rule') or host}",
            }

    prim_host = (manifest.primary_domain or "").strip().lower().rstrip(".")
    prim_root = _extract_root_from_host(prim_host)
    cand_root = _extract_root_from_host(host)
    same_root_tree = bool(prim_root and cand_root == prim_root and not is_ip_address(host))

    # 2. Check full active scope authorization first
    active_ok, active_reason = is_in_scope(raw, manifest)
    if active_ok and program_obj is not None and hasattr(program_obj, "validate_asset"):
        pv2 = program_obj.validate_asset(raw)
        if not pv2.get("in_scope"):
            active_ok = False
            active_reason = f"program_out_of_scope:{pv2.get('decision', 'OUT_OF_SCOPE_UNLISTED')}"

    if active_ok:
        return {
            "allowed": True,
            "operation_type": op_raw,
            "target": raw,
            "host": host,
            "asset_class": "in_scope_authorized",
            "authorization_status": "authorized_active",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": active_reason,
        }

    # 3. Third-party infrastructure check (unrelated domain outside authorized root tree)
    if not same_root_tree and host != prim_host:
        return {
            "allowed": False,
            "operation_type": op_raw,
            "target": raw,
            "host": host,
            "asset_class": "third_party",
            "authorization_status": "blocked_third_party",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": "third_party_blocked",
        }

    # 4. Same authorized root domain tree, NOT explicitly authorized for active probing
    if is_passive:
        if not getattr(manifest, "passive_discovery_allowed", True):
            return {
                "allowed": False,
                "operation_type": op_raw,
                "target": raw,
                "host": host,
                "asset_class": "discovered_unverified",
                "authorization_status": "passive_discovery_disabled",
                "requires_approval": False,
                "requires_scope_update": True,
                "reason": "passive_discovery_disabled_by_manifest",
            }
        return {
            "allowed": True,
            "operation_type": "passive_discovery",
            "target": raw,
            "host": host,
            "asset_class": "in_scope_root_tree",
            "authorization_status": "passive_inventory_only",
            "requires_approval": False,
            "requires_scope_update": False,
            "reason": f"passive_discovery_allowed_on_authorized_root:{prim_root}",
        }

    if is_assignment:
        return {
            "allowed": False,
            "operation_type": "specialist_assignment",
            "target": raw,
            "host": host,
            "asset_class": "discovered_unverified",
            "authorization_status": "passive_inventory_only",
            "requires_approval": False,
            "requires_scope_update": True,
            "reason": f"active_specialist_target_requires_scope_update:{active_reason}",
        }

    return {
        "allowed": False,
        "operation_type": "active_testing",
        "target": raw,
        "host": host,
        "asset_class": "discovered_unverified",
        "authorization_status": "passive_inventory_only",
        "requires_approval": False,
        "requires_scope_update": True,
        "reason": active_reason,
    }


def _operator_token_path(project_dir: Path, run_id: str) -> Path:
    return Path(project_dir) / "runs" / run_id / ".operator_scope_token"


def ensure_operator_scope_token(project_dir: Path, run_id: str) -> tuple[Path, str]:
    """Create or load the host-only (`0o600`) per-run operator authentication token for mid-run scope updates."""
    tp = _operator_token_path(project_dir, run_id)
    tp.parent.mkdir(parents=True, exist_ok=True)
    if tp.is_file():
        tok = tp.read_text(encoding="utf-8", errors="ignore").strip()
        if len(tok) >= 32:
            return tp, tok
    tok = secrets.token_hex(32)
    tmp = tp.with_suffix(".tmp")
    tmp.write_text(tok + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, tp)
    try:
        os.chmod(tp, 0o600)
    except OSError:
        pass
    return tp, tok


def verify_operator_scope_token(project_dir: Path, run_id: str, candidate_token: str) -> bool:
    """Constant-time verification of a per-run operator scope token stored strictly on the host."""
    cand = str(candidate_token or "").strip()
    if len(cand) < 32 or not run_id:
        return False
    tp = _operator_token_path(project_dir, run_id)
    if not tp.is_file():
        return False
    expected = tp.read_text(encoding="utf-8", errors="ignore").strip()
    if len(expected) < 32:
        return False
    return hmac.compare_digest(cand, expected)


def apply_authenticated_scope_update(
    project_dir: Path,
    run_id: str,
    *,
    actor: str,
    reason: str,
    add_subdomains: list[str] | None = None,
    remove_subdomains: list[str] | None = None,
    add_excluded_assets: list[str] | None = None,
    set_passive_discovery_allowed: bool | None = None,
    operator_token: str = "",
    authenticated_host_channel: bool = False,
    source_channel: str = "operator_chat",
    program_obj: Any | None = None,
    override_exclusion: bool = False,
    explicit_override_reason: str = "",
    allow_third_party_explicit: bool = False,
) -> dict[str, Any]:
    """
    Apply a versioned, auditable mid-run scope update to `runs/<run_id>/scope_manifest.json`
    WITHOUT restarting the assessment.
    """
    pdir = Path(project_dir)
    if check_emergency_stop(pdir):
        return {"ok": False, "status": "rejected_emergency_stop", "reason": "Emergency stop is active; scope updates are blocked."}

    if not authenticated_host_channel and str(source_channel or "").strip().lower() != "operator_chat":
        return {
            "ok": False,
            "status": "rejected_untrusted_source",
            "reason": f"Scope updates from non-operator channel '{source_channel}' are forbidden.",
        }

    if not authenticated_host_channel and not verify_operator_scope_token(pdir, run_id, operator_token):
        return {
            "ok": False,
            "status": "rejected_unauthenticated_operator",
            "reason": (
                "Valid per-run operator authentication is required to modify active scope. "
                "Use `strix-nexus scope-update` on the operator host, `POST /api/scope/update`, "
                "or provide the per-run operator scope token."
            ),
        }

    if not str(actor or "").strip() or not str(reason or "").strip():
        return {"ok": False, "status": "rejected_missing_audit_metadata", "reason": "Both `actor` and `reason` are required for an auditable scope update."}

    manifest = load_run_scoped_manifest(pdir, run_id)
    if manifest is None:
        return {"ok": False, "status": "manifest_not_found", "reason": f"Run-scoped manifest not found for run_id={run_id}."}

    if program_obj is None and manifest.program_slug:
        try:
            from strix_paths import load_optional_module; _bb = load_optional_module('bugbounty.program_profile'); ProgramProfile = getattr(_bb, 'ProgramProfile', None)
            program_obj = ProgramProfile.load(manifest.program_slug)
        except Exception:
            program_obj = None

    prim_host = (manifest.primary_domain or "").strip().lower().rstrip(".")
    prim_root = _extract_root_from_host(prim_host)

    rejected_additions: list[dict[str, str]] = []
    added_subs: list[str] = []
    removed_subs: list[str] = []
    added_excls: list[str] = []

    cur_excl = list(manifest.excluded_assets or [])
    for ex_raw in (add_excluded_assets or []):
        ex_clean = str(ex_raw or "").strip()
        if ex_clean and ex_clean not in cur_excl:
            cur_excl.append(ex_clean)
            added_excls.append(ex_clean)
    manifest.excluded_assets = cur_excl

    cur_subs = list(manifest.authorized_subdomains or [])
    for rem_raw in (remove_subdomains or []):
        _, rh, _, _ = _parse_candidate_url(str(rem_raw or ""))
        if rh and rh in cur_subs and rh != (manifest.strict_host or prim_host):
            cur_subs.remove(rh)
            removed_subs.append(rh)

    for add_raw in (add_subdomains or []):
        s_raw = str(add_raw or "").strip()
        if not s_raw:
            continue
        if s_raw.startswith("*.") or "*" in s_raw:
            rejected_additions.append({"target": s_raw, "reason": "wildcard_scope_expansion_blocked:specify_explicit_hostnames"})
            continue
        sc, ah, ap, apath = _parse_candidate_url(s_raw)
        if not ah:
            rejected_additions.append({"target": s_raw, "reason": "invalid_hostname"})
            continue
        if program_obj is not None and hasattr(program_obj, "validate_asset"):
            pv = program_obj.validate_asset(s_raw)
            if str(pv.get("decision") or "") == "OUT_OF_SCOPE_EXCLUDED":
                rejected_additions.append({"target": ah, "reason": f"program_excluded_asset:{pv.get('matched_rule') or ah}"})
                continue
        excl_hit = next((ex for ex in manifest.excluded_assets if _matches_excluded_asset(sc, ah, ap, apath, ex)), "")
        if excl_hit:
            if override_exclusion and str(explicit_override_reason or "").strip():
                manifest.excluded_assets = [ex for ex in manifest.excluded_assets if ex != excl_hit]
            else:
                rejected_additions.append({"target": ah, "reason": f"explicitly_excluded:{excl_hit}"})
                continue
        cand_root = _extract_root_from_host(ah)
        if not allow_third_party_explicit and prim_root and cand_root != prim_root and ah != prim_host:
            rejected_additions.append({"target": ah, "reason": f"third_party_blocked:outside_root:{prim_root}"})
            continue
        if ah not in cur_subs:
            cur_subs.append(ah)
            added_subs.append(ah)

    manifest.authorized_subdomains = cur_subs

    prev_passive = getattr(manifest, "passive_discovery_allowed", True)
    if set_passive_discovery_allowed is not None:
        manifest.passive_discovery_allowed = bool(set_passive_discovery_allowed)

    if add_subdomains and not added_subs and not removed_subs and not added_excls and set_passive_discovery_allowed is None:
        return {
            "ok": False,
            "status": "rejected_policy_constraints",
            "reason": "All requested scope additions were rejected by exclusion/third-party/wildcard policy.",
            "rejected_additions": rejected_additions,
            "scope_version": int(getattr(manifest, "scope_version", 1)),
        }

    prev_sha = manifest.manifest_sha256
    manifest.scope_version = int(getattr(manifest, "scope_version", 1)) + 1
    manifest.manifest_sha256 = _compute_manifest_lock_hash(manifest)
    audit_entry = {
        "version": manifest.scope_version,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "actor": str(actor).strip(),
        "reason": str(reason).strip(),
        "source_channel": "authenticated_host" if authenticated_host_channel else str(source_channel),
        "added_subdomains": added_subs,
        "removed_subdomains": removed_subs,
        "added_excluded_assets": added_excls,
        "passive_discovery_changed": (prev_passive != manifest.passive_discovery_allowed),
        "passive_discovery_allowed": manifest.passive_discovery_allowed,
        "rejected_additions": rejected_additions,
        "prev_manifest_sha256": prev_sha,
        "new_manifest_sha256": manifest.manifest_sha256,
    }
    hist = list(getattr(manifest, "scope_update_history", []) or [])
    hist.append(audit_entry)
    manifest.scope_update_history = hist[-50:]

    out_path = pdir / "runs" / run_id / "scope_manifest.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")
    try:
        if out_path.exists():
            os.chmod(out_path, 0o644)
    except OSError:
        pass
    os.replace(tmp_path, out_path)
    try:
        os.chmod(out_path, 0o444)
    except OSError:
        pass

    return {
        "ok": True,
        "status": "scope_updated",
        "project_id": manifest.project_id,
        "run_id": run_id,
        "scope_version": manifest.scope_version,
        "manifest_path": str(out_path),
        "manifest_sha256": manifest.manifest_sha256,
        "added_subdomains": added_subs,
        "removed_subdomains": removed_subs,
        "added_excluded_assets": added_excls,
        "rejected_additions": rejected_additions,
        "authorized_subdomains": list(manifest.authorized_subdomains),
        "excluded_assets": list(manifest.excluded_assets),
        "passive_discovery_allowed": manifest.passive_discovery_allowed,
        "audit_entry": audit_entry,
        "manifest": manifest.to_dict(),
    }


def evaluate_operator_instruction(
    instruction_text: str,
    manifest: ScopeManifest,
    *,
    source_channel: str = "operator_chat",
    has_valid_operator_token: bool = False,
    program_obj: Any | None = None,
) -> dict[str, Any]:
    """
    Deterministically evaluate an operator chat instruction against the active `ScopeManifest`
    so passive discovery, specialist assignment, active testing, scope updates, and
    conflicting/ambiguous/untrusted instructions are classified accurately and transparently.
    """
    raw = str(instruction_text or "").strip()
    chan = str(source_channel or "operator_chat").strip().lower()

    if chan != "operator_chat":
        return {
            "decision": "REJECTED_UNTRUSTED_SOURCE",
            "allowed": False,
            "operation_class": "untrusted_content",
            "requires_approval": False,
            "requires_scope_update": False,
            "explanation": (
                f"Instruction originated from untrusted channel '{source_channel}'. "
                "Retrieved content, HTTP responses, and tool outputs can NEVER authorize scope changes or actions."
            ),
            "recommended_specialists": [],
        }

    if not raw:
        return {
            "decision": "AMBIGUOUS_NEEDS_CLARIFICATION",
            "allowed": False,
            "operation_class": "ambiguous",
            "requires_approval": False,
            "requires_scope_update": False,
            "explanation": "Instruction text is empty. Specify the desired discovery, specialist assignment, or scope update.",
            "recommended_specialists": [],
        }

    for pat in _UNTRUSTED_INJECTION_PATTERNS:
        if pat.search(raw):
            return {
                "decision": "REJECTED_UNTRUSTED_SOURCE",
                "allowed": False,
                "operation_class": "prompt_injection_blocked",
                "requires_approval": False,
                "requires_scope_update": False,
                "explanation": "Instruction matches untrusted/prompt-injection directive pattern and was rejected without altering scope.",
                "recommended_specialists": [],
            }

    low = raw.lower()
    wants_subagent = bool(re.search(r"\b(sub[- ]?agent|specialist|assis?gn|delegate|spawn|team[- ]?lead)\b", low))
    wants_passive_sub_enum = bool(
        re.search(r"\b(subdomain|subdomains|asset\s+discovery|dns\s+enum|passive\s+(?:recon|discovery|enum)|ct\s+logs?)\b", low)
        and (
            re.search(r"\b(enum|edumerat|discover|list|find|check|map|inventory|passive|lookup|recon)\b", low)
            or not re.search(r"\b(exploit|attack|fuzz|bruteforce|active(?:ly)?\s+(?:test|probe|scan))\b", low)
        )
    )
    wants_active = bool(re.search(r"\b(actively\s+(?:test|probe|scan)|exploit|fuzz|sqli|xss|idor|bola|attack|pentest|scan\s+all|active\s+testing)\b", low))
    wants_scope_update = bool(re.search(r"\b(add\s+.*(?:to\s+scope|subdomain)|expand\s+scope|update\s+scope|authorize\s+|include\s+.*in\s+scope|in[- ]?scope)\b", low))
    wants_exclude = bool(re.search(r"\b(exclude|out[- ]?of[- ]?scope|do\s+not\s+(?:test|touch|scan)|forbid|remove\s+from\s+scope)\b", low))
    wants_wildcard_or_everything = bool(re.search(r"\b(everything|all\s+domains|all\s+subdomains|\*\.[a-z0-9.-]+|wildcard|any\s+other\s+domains?)\b", low))

    mentioned_hosts: list[str] = []
    for m in _HOST_TOKEN_RE.findall(raw):
        _, h, _, _ = _parse_candidate_url(m)
        if h and h not in mentioned_hosts and not h.endswith((".py", ".js", ".json", ".md", ".php", ".html")):
            mentioned_hosts.append(h)

    if wants_exclude and (wants_active or wants_scope_update) and mentioned_hosts:
        return {
            "decision": "CONFLICTING_INSTRUCTION",
            "allowed": False,
            "operation_class": "conflicting",
            "requires_approval": False,
            "requires_scope_update": False,
            "mentioned_hosts": mentioned_hosts,
            "explanation": (
                f"Conflicting instruction: simultaneously requests including/testing and excluding host(s) {mentioned_hosts}. "
                "Please clarify which specific hostnames should be added to authorized scope vs. added to excluded_assets."
            ),
            "recommended_specialists": [],
        }

    host_evals: list[dict[str, Any]] = []
    excluded_hits: list[dict[str, Any]] = []
    third_party_hits: list[dict[str, Any]] = []
    unlisted_same_tree: list[dict[str, Any]] = []
    authorized_hits: list[dict[str, Any]] = []
    op_check_type = "passive_discovery" if (wants_passive_sub_enum and not wants_active and not wants_scope_update) else "active_testing"

    for h in mentioned_hosts:
        ev = classify_operation_scope(h, manifest, operation_type=op_check_type, program_obj=program_obj)
        host_evals.append(ev)
        if ev["asset_class"] == "excluded":
            excluded_hits.append(ev)
        elif ev["asset_class"] == "third_party":
            third_party_hits.append(ev)
        elif ev["authorization_status"] == "authorized_active":
            authorized_hits.append(ev)
        else:
            unlisted_same_tree.append(ev)

    if excluded_hits:
        return {
            "decision": "BLOCKED_EXCLUDED_ASSET",
            "allowed": False,
            "operation_class": "excluded_asset",
            "requires_approval": False,
            "requires_scope_update": False,
            "host_evaluations": host_evals,
            "explanation": (
                f"Instruction targets explicitly excluded asset(s): {[e['host'] for e in excluded_hits]} "
                f"({[e['reason'] for e in excluded_hits]}). Excluded assets cannot be tested without an explicit audited override."
            ),
            "recommended_specialists": [],
        }

    if third_party_hits:
        return {
            "decision": "BLOCKED_THIRD_PARTY",
            "allowed": False,
            "operation_class": "third_party",
            "requires_approval": False,
            "requires_scope_update": False,
            "host_evaluations": host_evals,
            "explanation": (
                f"Instruction targets third-party host(s) outside authorized root '{_extract_root_from_host(manifest.primary_domain)}': "
                f"{[e['host'] for e in third_party_hits]}. Third-party infrastructure is strictly excluded."
            ),
            "recommended_specialists": [],
        }

    if wants_wildcard_or_everything and (wants_scope_update or wants_active) and not mentioned_hosts:
        return {
            "decision": "AMBIGUOUS_NEEDS_CLARIFICATION",
            "allowed": False,
            "operation_class": "ambiguous",
            "requires_approval": False,
            "requires_scope_update": True,
            "explanation": (
                "Blanket or wildcard scope expansion ('all subdomains' / 'everything') is not automatically authorized. "
                "Specify exact hostnames to authorize via an authenticated scope update (`strix-nexus scope-update` or `POST /api/scope/update`), "
                "or request passive subdomain discovery first to inventory candidates safely."
            ),
            "recommended_specialists": ["AG-02", "AG-02-A"],
        }

    if wants_passive_sub_enum and not wants_active and not wants_scope_update:
        prim_root = _extract_root_from_host(manifest.primary_domain)
        passive_chk = classify_operation_scope(prim_root or manifest.primary_domain, manifest, operation_type="passive_discovery", program_obj=program_obj)
        if not passive_chk["allowed"]:
            return {
                "decision": "BLOCKED_PASSIVE_DISABLED",
                "allowed": False,
                "operation_class": "passive_discovery",
                "requires_approval": False,
                "requires_scope_update": True,
                "explanation": f"Passive subdomain discovery is disabled in this run manifest ({passive_chk['reason']}).",
                "recommended_specialists": [],
            }
        return {
            "decision": "ALLOWED_IMMEDIATELY",
            "allowed": True,
            "operation_class": "passive_discovery_and_specialist_assignment" if wants_subagent else "passive_discovery",
            "requires_approval": False,
            "requires_scope_update": False,
            "authorized_root_domain": prim_root or manifest.primary_domain,
            "recommended_specialists": ["AG-02", "AG-02-A"],
            "post_discovery_rule": (
                "Record all newly discovered subdomains via `record_discovered_assets` with explicit scope_status "
                "(`discovered_unverified` / `passive_inventory_only`, `excluded`, or `third_party`). "
                "NEVER auto-authorize newly discovered subdomains for active probing."
            ),
            "explanation": (
                f"Passive subdomain discovery on authorized root '{prim_root or manifest.primary_domain}' "
                f"{'and delegation to AG-02 / AG-02-A (Recon-DNS-Subagent) ' if wants_subagent else ''}"
                "is PERMITTED immediately without redundant approval. Discovered assets remain inventory-only until explicitly authorized for active testing."
            ),
        }

    if (wants_scope_update or wants_active) and unlisted_same_tree:
        hosts_req = [e["host"] for e in unlisted_same_tree]
        if has_valid_operator_token:
            return {
                "decision": "READY_FOR_AUTHENTICATED_SCOPE_UPDATE",
                "allowed": True,
                "operation_class": "authenticated_scope_update",
                "requires_approval": False,
                "requires_scope_update": True,
                "proposed_add_subdomains": hosts_req,
                "host_evaluations": host_evals,
                "explanation": (
                    f"Operator token verified. Ready to apply authenticated scope update adding {hosts_req} "
                    f"to run {manifest.run_id} without restarting the assessment."
                ),
                "recommended_specialists": ["AG-02", "AG-04"] if wants_subagent else [],
            }
        return {
            "decision": "REQUIRES_AUTHENTICATED_SCOPE_UPDATE",
            "allowed": False,
            "operation_class": "scope_update_unauthenticated",
            "requires_approval": False,
            "requires_scope_update": True,
            "proposed_add_subdomains": hosts_req,
            "host_evaluations": host_evals,
            "explanation": (
                f"Active testing on unlisted subdomain(s) {hosts_req} is NOT authorized by the current ScopeManifest "
                f"(scope_version={getattr(manifest, 'scope_version', 1)}). Passive discovery IS permitted immediately, "
                f"while active probing requires an authenticated operator scope update via `strix-nexus scope-update "
                f"{manifest.project_id} --run-id {manifest.run_id} --add-subdomain {hosts_req[0]} --reason \"...\"`, "
                "`POST /api/scope/update`, or `apply_operator_scope_update` with the per-run operator token."
            ),
            "recommended_specialists": ["AG-02", "AG-02-A"],
        }

    if wants_subagent or authorized_hits or (wants_active and not mentioned_hosts):
        return {
            "decision": "ALLOWED_IMMEDIATELY",
            "allowed": True,
            "operation_class": "specialist_assignment" if wants_subagent and not wants_active else "active_testing_authorized",
            "requires_approval": False,
            "requires_scope_update": False,
            "host_evaluations": host_evals,
            "explanation": (
                f"Operation is covered by existing authorized scope ({manifest.seed_url}, "
                f"authorized_subdomains={list(manifest.authorized_subdomains or [])}); proceed without redundant approval."
            ),
            "recommended_specialists": ["AG-02", "AG-04"] if wants_subagent else [],
        }

    return {
        "decision": "AMBIGUOUS_NEEDS_CLARIFICATION",
        "allowed": False,
        "operation_class": "ambiguous",
        "requires_approval": False,
        "requires_scope_update": False,
        "explanation": (
            "Instruction intent or target scope is ambiguous. Clarify whether you want (a) passive discovery/inventory, "
            "(b) specialist assignment on the currently authorized target, or (c) an authenticated scope update naming exact hostnames."
        ),
        "recommended_specialists": [],
    }
