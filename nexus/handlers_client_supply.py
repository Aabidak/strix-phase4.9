#!/usr/bin/env python3
"""
STRIX — Defensive Client-Side Static Analysis, Remote & Local Supply-Chain Discovery,
Dependency Vulnerability Intelligence, and Redacted Passive Secret Scanning Handlers.

Dual-Path Architecture:
  Path A — Remote Web / API Assessment (NO local_source_dir required):
    - In-scope HTML, JS bundles, sourcemaps (.js.map), public manifests, public SBOMs
      (CycloneDX / SPDX), CDN script tags, SRI attributes, dev build signals, and
      passive read-only secret exposure scanning (strictly auto-redacted; never reuses
      discovered credentials).
  Path B — Local Source / Container / Infrastructure Assessment (explicit local input required):
    - Lockfile parsing (`audit_lockfile_analysis`) -> BLOCKED_CONFIG without local_source_dir
    - Container image & Dockerfile audit (`audit_container_images`) -> BLOCKED_CONFIG without container_image or local_source_dir
    - Infrastructure/IaC dependency review (`audit_infra_dependencies`) -> BLOCKED_CONFIG without infra_source_dir or local_source_dir
    - Complete license & SBOM inventory (`audit_license_supply_chain`) -> BLOCKED_CONFIG without local_source_dir

Registered Handlers (15):
  1.  audit_browser_storage_security
  2.  audit_local_storage_exposure
  3.  audit_session_storage_exposure
  4.  audit_postmessage_security
  5.  audit_package_integrity
  6.  audit_exposed_dev_dependencies
  7.  audit_container_images
  8.  audit_license_supply_chain
  9.  audit_remote_dependency_inventory
  10. audit_dependency_vulnerabilities
  11. audit_outdated_packages
  12. audit_supply_chain_cve_mapping
  13. audit_secret_scanning
  14. audit_lockfile_analysis
  15. audit_infra_dependencies
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from nexus.handlers_network_recon import _archive, _emit_candidate_finding, _guard, _http_get, _run_cmd

_SENSITIVE_KEY_RE = re.compile(
    r"(token|jwt|auth|secret|pass|pwd|credential|apikey|api_key|session|refresh|bearer|ssn|card)",
    re.I,
)
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>", re.I)
_LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.I)
_SRC_ATTR_RE = re.compile(r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]""", re.I)
_INTEGRITY_ATTR_RE = re.compile(r"""integrity\s*=\s*['"](sha(?:256|384|512)-[^'"]+)['"]""", re.I)

_PUBLIC_MANIFEST_PATHS: tuple[str, ...] = (
    "/package.json",
    "/composer.json",
    "/package-lock.json",
    "/yarn.lock",
    "/sbom.json",
    "/bom.json",
    "/cyclonedx.json",
    "/.well-known/sbom",
    "/spdx.json",
    "/manifest.json",
    "/asset-manifest.json",
    "/.env.example",
)

_PUBLIC_CONFIG_PATHS: tuple[str, ...] = (
    "/config.js",
    "/env.js",
    "/app-config.json",
    "/config.json",
    "/.env.example",
)

# Deterministic offline semver CVE/GHSA/OSV advisory intelligence (merged with live osv-scanner)
_KNOWN_VULN_ADVISORIES: dict[tuple[str, str], list[dict[str, Any]]] = {
    ("npm", "jquery"): [
        {
            "fixed_version": "3.5.0",
            "cve_ids": ["CVE-2020-11022", "CVE-2020-11023"],
            "ghsa_ids": ["GHSA-gxr4-xjj5-5px2", "GHSA-jpcq-cgw6-v4j6"],
            "osv_ids": ["GHSA-gxr4-xjj5-5px2"],
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": "jQuery < 3.5.0 HTML parsing XSS via htmlPrefilter.",
        },
        {
            "fixed_version": "3.4.0",
            "cve_ids": ["CVE-2019-11358"],
            "ghsa_ids": ["GHSA-6c3j-c64m-qhgq"],
            "osv_ids": ["GHSA-6c3j-c64m-qhgq"],
            "severity": "medium",
            "cwe": "CWE-1321",
            "summary": "jQuery < 3.4.0 Prototype Pollution in jQuery.extend.",
        },
    ],
    ("npm", "lodash"): [
        {
            "fixed_version": "4.17.21",
            "cve_ids": ["CVE-2021-23337", "CVE-2020-28500"],
            "ghsa_ids": ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"],
            "osv_ids": ["GHSA-35jh-r3h4-6jhm"],
            "severity": "high",
            "cwe": "CWE-94",
            "summary": "Lodash < 4.17.21 command/template injection & ReDoS.",
        },
        {
            "fixed_version": "4.17.19",
            "cve_ids": ["CVE-2020-8203"],
            "ghsa_ids": ["GHSA-p6mc-m468-83gw"],
            "osv_ids": ["GHSA-p6mc-m468-83gw"],
            "severity": "high",
            "cwe": "CWE-1321",
            "summary": "Lodash < 4.17.19 Prototype Pollution via zipObjectDeep.",
        },
    ],
    ("npm", "moment"): [
        {
            "fixed_version": "2.29.4",
            "cve_ids": ["CVE-2022-31129", "CVE-2022-24785"],
            "ghsa_ids": ["GHSA-wc69-rhjr-hc9g", "GHSA-8hfj-j24r-96c4"],
            "osv_ids": ["GHSA-wc69-rhjr-hc9g"],
            "severity": "high",
            "cwe": "CWE-1333",
            "summary": "Moment.js < 2.29.4 inefficient regex complexity & path traversal in locale loading.",
        },
    ],
    ("npm", "axios"): [
        {
            "fixed_version": "0.21.2",
            "cve_ids": ["CVE-2021-3749"],
            "ghsa_ids": ["GHSA-cph5-m8f7-6c5x"],
            "osv_ids": ["GHSA-cph5-m8f7-6c5x"],
            "severity": "high",
            "cwe": "CWE-1333",
            "summary": "Axios < 0.21.2 ReDoS via trim utility.",
        },
        {
            "fixed_version": "1.6.0",
            "cve_ids": ["CVE-2023-45857"],
            "ghsa_ids": ["GHSA-wf5p-g6vw-rhxx"],
            "osv_ids": ["GHSA-wf5p-g6vw-rhxx"],
            "severity": "medium",
            "cwe": "CWE-352",
            "summary": "Axios < 1.6.0 XSRF-TOKEN exposure on cross-origin requests.",
        },
    ],
    ("npm", "handlebars"): [
        {
            "fixed_version": "4.7.7",
            "cve_ids": ["CVE-2021-23369", "CVE-2019-19919"],
            "ghsa_ids": ["GHSA-f2jv-r9rf-7988", "GHSA-w457-6q6x-cgp9"],
            "osv_ids": ["GHSA-f2jv-r9rf-7988"],
            "severity": "high",
            "cwe": "CWE-1321",
            "summary": "Handlebars < 4.7.7 prototype pollution / arbitrary code execution.",
        },
    ],
    ("npm", "angular"): [
        {
            "fixed_version": "1.8.0",
            "cve_ids": ["CVE-2020-7676"],
            "ghsa_ids": ["GHSA-5cp4-xmrw-59wf"],
            "osv_ids": ["GHSA-5cp4-xmrw-59wf"],
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": "AngularJS < 1.8.0 XSS via jqLite regex parsing (AngularJS is also End-of-Life).",
        },
    ],
    ("npm", "bootstrap"): [
        {
            "fixed_version": "4.3.1",
            "cve_ids": ["CVE-2019-8331"],
            "ghsa_ids": ["GHSA-9v3m-8fp8-mj99"],
            "osv_ids": ["GHSA-9v3m-8fp8-mj99"],
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": "Bootstrap < 4.3.1 XSS in tooltip/popover data-template attribute.",
        },
    ],
    ("npm", "dompurify"): [
        {
            "fixed_version": "2.2.3",
            "cve_ids": ["CVE-2020-26870"],
            "ghsa_ids": ["GHSA-v2wj-7wpq-c8vv"],
            "osv_ids": ["GHSA-v2wj-7wpq-c8vv"],
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": "DOMPurify < 2.2.3 mutation XSS bypass.",
        },
    ],
    ("npm", "marked"): [
        {
            "fixed_version": "4.0.10",
            "cve_ids": ["CVE-2022-21680"],
            "ghsa_ids": ["GHSA-rrrm-qjm4-v8hf"],
            "osv_ids": ["GHSA-rrrm-qjm4-v8hf"],
            "severity": "high",
            "cwe": "CWE-1333",
            "summary": "marked < 4.0.10 ReDoS in inline lexer.",
        },
    ],
    ("npm", "minimist"): [
        {
            "fixed_version": "1.2.6",
            "cve_ids": ["CVE-2021-44906"],
            "ghsa_ids": ["GHSA-xvch-5gv4-984h"],
            "osv_ids": ["GHSA-xvch-5gv4-984h"],
            "severity": "critical",
            "cwe": "CWE-1321",
            "summary": "minimist < 1.2.6 Prototype Pollution.",
        },
    ],
    ("npm", "underscore"): [
        {
            "fixed_version": "1.12.1",
            "cve_ids": ["CVE-2021-23358"],
            "ghsa_ids": ["GHSA-cf4h-3jhx-xvhq"],
            "osv_ids": ["GHSA-cf4h-3jhx-xvhq"],
            "severity": "high",
            "cwe": "CWE-94",
            "summary": "Underscore < 1.12.1 arbitrary code execution via template variable.",
        },
    ],
    ("npm", "express"): [
        {
            "fixed_version": "4.19.2",
            "cve_ids": ["CVE-2024-29041"],
            "ghsa_ids": ["GHSA-rv95-896h-c2vc"],
            "osv_ids": ["GHSA-rv95-896h-c2vc"],
            "severity": "medium",
            "cwe": "CWE-601",
            "summary": "Express < 4.19.2 open redirect via malformed URL in res.location.",
        },
    ],
    ("npm", "serialize-javascript"): [
        {
            "fixed_version": "3.1.0",
            "cve_ids": ["CVE-2020-7660"],
            "ghsa_ids": ["GHSA-hxcc-f52p-wc94"],
            "osv_ids": ["GHSA-hxcc-f52p-wc94"],
            "severity": "high",
            "cwe": "CWE-502",
            "summary": "serialize-javascript < 3.1.0 remote code execution via RegExp serialization.",
        },
    ],
    ("pypi", "requests"): [
        {
            "fixed_version": "2.32.0",
            "cve_ids": ["CVE-2024-35195"],
            "ghsa_ids": ["GHSA-9wx4-h78v-vm56"],
            "osv_ids": ["GHSA-9wx4-h78v-vm56"],
            "severity": "medium",
            "cwe": "CWE-295",
            "summary": "Python requests < 2.32.0 session TLS verify=False persistence across redirects.",
        },
    ],
    ("pypi", "jinja2"): [
        {
            "fixed_version": "3.1.4",
            "cve_ids": ["CVE-2024-34064"],
            "ghsa_ids": ["GHSA-h75v-3vvj-5mfj"],
            "osv_ids": ["GHSA-h75v-3vvj-5mfj"],
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": "Jinja2 < 3.1.4 XSS via xmlattr filter key validation.",
        },
    ],
}

# Security-maintained / EoL baselines for outdated package detection
_OUTDATED_BASELINES: dict[tuple[str, str], dict[str, Any]] = {
    ("npm", "jquery"): {"recommended": "3.7.1", "eol_below": "3.5.0", "note": "Upgrade jQuery to >=3.7.1 to remediate HTML XSS & legacy branch risk."},
    ("npm", "lodash"): {"recommended": "4.17.21", "eol_below": "4.17.21", "note": "Upgrade Lodash to >=4.17.21."},
    ("npm", "moment"): {"recommended": "2.30.1 (or migrate to Luxon/date-fns)", "eol_below": "2.29.4", "note": "Moment.js is in legacy maintenance mode; <2.29.4 has known CVEs."},
    ("npm", "axios"): {"recommended": "1.7.7", "eol_below": "1.6.0", "note": "Upgrade Axios to >=1.6.0."},
    ("npm", "handlebars"): {"recommended": "4.7.8", "eol_below": "4.7.7", "note": "Upgrade Handlebars to >=4.7.8."},
    ("npm", "angular"): {"recommended": "Migrate off AngularJS 1.x (End-of-Life)", "eol_below": "2.0.0", "note": "AngularJS 1.x reached End-of-Life and no longer receives security patches."},
    ("npm", "bootstrap"): {"recommended": "5.3.3", "eol_below": "4.6.2", "note": "Bootstrap <4.6.2 is outdated and affected by legacy tooltip/popover XSS."},
    ("npm", "vue"): {"recommended": "3.5.x", "eol_below": "3.0.0", "note": "Vue 2.x reached End-of-Life on 2023-12-31."},
    ("npm", "express"): {"recommended": "4.21.x", "eol_below": "4.19.2", "note": "Upgrade Express to >=4.19.2."},
    ("npm", "marked"): {"recommended": "14.x", "eol_below": "4.0.10", "note": "Upgrade marked to remediate ReDoS advisories."},
    ("npm", "dompurify"): {"recommended": "3.1.x", "eol_below": "2.4.0", "note": "Upgrade DOMPurify to >=3.x."},
    ("npm", "minimist"): {"recommended": "1.2.8", "eol_below": "1.2.6", "note": "Upgrade minimist to >=1.2.6."},
    ("npm", "underscore"): {"recommended": "1.13.7", "eol_below": "1.12.1", "note": "Upgrade Underscore to >=1.13.x."},
    ("pypi", "requests"): {"recommended": "2.32.3", "eol_below": "2.32.0", "note": "Upgrade requests to >=2.32.3."},
    ("pypi", "jinja2"): {"recommended": "3.1.4", "eol_below": "3.1.4", "note": "Upgrade Jinja2 to >=3.1.4."},
}

# JS bundle banner & inline library version signatures (confirmed when explicit version is matched)
_JS_VERSION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("npm", "jquery", re.compile(r"jQuery\s+(?:JavaScript Library\s+)?v?(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.I)),
    ("npm", "lodash", re.compile(r"(?:lodash(?:\.js)?[\s@:/v-]+|@license\s+Lodash\s+v?)(\d+\.\d+\.\d+)", re.I)),
    ("npm", "moment", re.compile(r"moment(?:\.js)?[\s:@v/-]{1,16}(?:version\s*[:=]\s*['\"]?)?(\d+\.\d+\.\d+)", re.I)),
    ("npm", "axios", re.compile(r"axios[\s@:/v-]+(\d+\.\d+\.\d+)", re.I)),
    ("npm", "handlebars", re.compile(r"handlebars(?:\.js)?[\s@:/v-]+(\d+\.\d+\.\d+)", re.I)),
    ("npm", "angular", re.compile(r"AngularJS\s+v?(\d+\.\d+\.\d+)|angular\.version\s*=\s*\{[^}]*full\s*:\s*['\"](\d+\.\d+\.\d+)['\"]", re.I)),
    ("npm", "bootstrap", re.compile(r"Bootstrap\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("npm", "dompurify", re.compile(r"DOMPurify[\s@:/v-]+(\d+\.\d+\.\d+)", re.I)),
    ("npm", "marked", re.compile(r"marked(?:\.js)?[\s@:/v-]+(\d+\.\d+\.\d+)", re.I)),
    ("npm", "vue", re.compile(r"Vue\.js\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("npm", "react", re.compile(r"React\s+v?(\d+\.\d+\.\d+)|react@(\d+\.\d+\.\d+)", re.I)),
    ("npm", "underscore", re.compile(r"Underscore\.js\s+v?(\d+\.\d+\.\d+)", re.I)),
    ("npm", "express", re.compile(r"express@(\d+\.\d+\.\d+)", re.I)),
)

# Library presence markers WITHOUT version (explicitly recorded as version_status="unknown", NEVER claimed vulnerable!)
_JS_NAME_ONLY_MARKERS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("npm", "jquery", re.compile(r"\bjQuery\b|\$\.fn\.jquery")),
    ("npm", "lodash", re.compile(r"\b_\.chunk\b|\blodash\b", re.I)),
    ("npm", "moment", re.compile(r"\bmoment\s*\(\s*\)|\bmoment\.locale\b")),
    ("npm", "axios", re.compile(r"\baxios\.(?:get|post|create|interceptors)\b")),
    ("npm", "react", re.compile(r"\bReact\.createElement\b|\b__REACT_DEVTOOLS_GLOBAL_HOOK__\b")),
    ("npm", "vue", re.compile(r"\b__VUE__\b|\bnew\s+Vue\s*\(")),
    ("npm", "angular", re.compile(r"\bangular\.module\b")),
)

# Passive secret detection rules (strictly redacted; synthetic/test values separated from sensitive secrets)
_SECRET_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "aws_access_key_id",
        "label": "AWS Access Key ID",
        "regex": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "high",
        "cwe": "CWE-798",
    },
    {
        "id": "github_pat",
        "label": "GitHub Personal Access Token",
        "regex": re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "high",
        "cwe": "CWE-798",
    },
    {
        "id": "stripe_live_secret",
        "label": "Stripe Live Secret Key",
        "regex": re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b"),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "high",
        "cwe": "CWE-798",
    },
    {
        "id": "stripe_test_or_publishable",
        "label": "Stripe Test or Publishable Key",
        "regex": re.compile(r"\b((?:sk_test|pk_test|pk_live)_[0-9A-Za-z_]{16,})\b"),
        "default_exposure": "synthetic_or_test_value",
        "severity": "info",
        "cwe": "CWE-200",
    },
    {
        "id": "slack_token",
        "label": "Slack API Token",
        "regex": re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b"),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "high",
        "cwe": "CWE-798",
    },
    {
        "id": "private_key_pem",
        "label": "PEM Private Key Material",
        "regex": re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "critical",
        "cwe": "CWE-321",
    },
    {
        "id": "google_api_key",
        "label": "Google API Key",
        "regex": re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "default_exposure": "public_client_identifier",
        "severity": "low",
        "cwe": "CWE-200",
    },
    {
        "id": "generic_secret_assignment",
        "label": "Hardcoded Secret / API Token Assignment",
        "regex": re.compile(
            r"""(?:api[_-]?secret|client[_-]?secret|jwt[_-]?secret|webhook[_-]?secret|private[_-]?token|auth[_-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{12,120})['"]""",
            re.I,
        ),
        "default_exposure": "potentially_sensitive_secret",
        "severity": "medium",
        "cwe": "CWE-798",
    },
)

_TEST_MARKER_RE = re.compile(
    r"(example|test|dummy|fake|synthetic|fixture|placeholder|sample|demo|changeme|your[_-]?key|000000|123456|not[_-]?a[_-]?real)",
    re.I,
)


def _parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(ver or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _normalize_version(raw: str) -> tuple[str, str]:
    """Normalize a raw version specifier into (normalized_semver, version_status)."""
    s = str(raw or "").strip()
    if not s or s.lower() in ("*", "latest", "next", "unknown", "n/a", "none"):
        return "", "unknown"
    exact = re.match(r"^v?(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)$", s)
    if exact:
        return exact.group(1), "confirmed"
    prefixed = re.match(r"^[\^~=<> ]+v?(\d+\.\d+(?:\.\d+)?)$", s)
    if prefixed:
        return prefixed.group(1), "confirmed"
    embedded = re.search(r"(\d+\.\d+\.\d+)", s)
    if embedded:
        return embedded.group(1), "inferred"
    return "", "unknown"


def _normalize_pkg_name(name: str, ecosystem: str = "npm") -> str:
    n = str(name or "").strip().lower()
    if ecosystem == "npm":
        n = re.sub(r"\.min\.js$|\.js$", "", n)
    return n


def _build_purl(ecosystem: str, name: str, version: str) -> str:
    eco = (ecosystem or "generic").lower()
    n = _normalize_pkg_name(name, eco)
    return f"pkg:{eco}/{n}@{version}" if version else f"pkg:{eco}/{n}"


def _redact_secret(raw: str) -> str:
    """Strictly redact any secret value so raw credentials NEVER appear in logs, state, or reports."""
    s = str(raw or "").strip()
    if not s:
        return "[REDACTED]"
    if "BEGIN " in s and "PRIVATE KEY" in s:
        return "-----BEGIN PRIVATE KEY----- [REDACTED]"
    if len(s) <= 10:
        return f"{s[:2]}***[REDACTED]"
    return f"{s[:4]}****{s[-4:]}"


def _classify_secret_exposure(rule: dict[str, Any], raw_val: str, context_line: str) -> tuple[str, str, str]:
    """Return (exposure_type, confidence, severity) distinguishing synthetic/test values from sensitive secrets."""
    val = str(raw_val or "")
    ctx = str(context_line or "")
    if val.startswith(("pk_test_", "sk_test_")) or _TEST_MARKER_RE.search(val) or _TEST_MARKER_RE.search(ctx):
        return "synthetic_or_test_value", "low", "info"
    if val.startswith("pk_live_"):
        return "public_client_identifier", "medium", "info"
    default_exp = str(rule.get("default_exposure") or "potentially_sensitive_secret")
    if default_exp == "public_client_identifier":
        return "public_client_identifier", "medium", str(rule.get("severity") or "low")
    return "potentially_sensitive_secret", "high", str(rule.get("severity") or "high")


def _fetch_client_corpus(core: Any) -> list[dict[str, str]]:
    """Fetch landing HTML and up to 12 in-scope JavaScript/sourcemap bundles for passive analysis."""
    items: list[dict[str, str]] = []
    seed = str(core.manifest.seed_url or "").strip()
    if not seed.startswith(("http://", "https://")):
        return items
    root = _http_get(seed)
    if root.get("ok") and root.get("body"):
        items.append({
            "url": seed,
            "kind": "html",
            "content": root["body"],
            "headers": json.dumps(root.get("headers") or {}),
        })
        script_srcs = re.findall(r"""<script[^>]+src=['"]([^'"]+)['"]""", root["body"], re.I)
        seen: set[str] = set()
        for src in script_srcs[:12]:
            abs_url = urllib.parse.urljoin(seed, src)
            if abs_url in seen:
                continue
            seen.add(abs_url)
            ok, _ = _guard(core, abs_url)
            if not ok:
                continue
            rjs = _http_get(abs_url)
            if rjs.get("ok") and rjs.get("body"):
                items.append({"url": abs_url, "kind": "js", "content": rjs["body"]})
                m_map = re.search(r"sourceMappingURL\s*=\s*([^\s'\"*]+)", rjs["body"])
                if m_map:
                    map_ref = m_map.group(1).strip()
                    if not map_ref.startswith("data:"):
                        map_url = urllib.parse.urljoin(abs_url, map_ref)
                        if map_url not in seen:
                            seen.add(map_url)
                            ok_m, _ = _guard(core, map_url)
                            if ok_m:
                                rmap = _http_get(map_url)
                                if rmap.get("ok") and rmap.get("status") == 200 and rmap.get("body", "").lstrip().startswith("{"):
                                    items.append({"url": map_url, "kind": "sourcemap", "content": rmap["body"]})
    return items


def _fetch_public_supply_artifacts(core: Any, extra_paths: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Probe strictly in-scope public manifests, SBOMs, and public configuration artifacts."""
    seed = str(core.manifest.seed_url or "").strip()
    if not seed.startswith(("http://", "https://")):
        return []
    base = seed.rstrip("/")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in list(_PUBLIC_MANIFEST_PATHS) + list(extra_paths):
        u = f"{base}{path}"
        if u in seen:
            continue
        seen.add(u)
        ok, _ = _guard(core, u)
        if not ok:
            continue
        r = _http_get(u)
        if not (r.get("ok") and r.get("status") == 200):
            continue
        body = str(r.get("body") or "")
        trimmed = body.lstrip()
        if not trimmed or trimmed.lower().startswith(("<!doctype html", "<html")):
            continue
        ct = str((r.get("headers") or {}).get("content-type", "")).lower()
        out.append({
            "url": u,
            "path": path,
            "content_type": ct,
            "size": int(r.get("body_len") or len(body)),
            "content": body,
        })
    return out


def _global_external_inputs_bound_to_target(core: Any, ext_in: dict[str, Any]) -> bool:
    """
    Prevent host-global `strix_config.json` `local_source_dir`/`infra_source_dir`/`container_image`
    from leaking onto unrelated remote HTTP/HTTPS web targets unless explicitly bound to the
    active target via `external_inputs.authorized_target`.
    """
    seed = str(getattr(core.manifest, "seed_url", "") or "").strip()
    if not seed.startswith(("http://", "https://")):
        return True
    auth_t = str((ext_in or {}).get("authorized_target") or "").strip().lower()
    prim_d = str(getattr(core.manifest, "primary_domain", "") or "").strip().lower()
    return bool(auth_t and (auth_t == seed.lower() or (prim_d and prim_d in auth_t)))


def _resolve_local_dir(core: Any) -> Path | None:
    seed = str(core.manifest.seed_url or "").strip()
    if seed and not seed.startswith(("http://", "https://")):
        p = Path(seed).expanduser()
        if p.is_dir():
            return p
    env_dir = str(os.environ.get("STRIX_LOCAL_SOURCE_DIR") or "").strip()
    if env_dir and Path(env_dir).expanduser().is_dir():
        return Path(env_dir).expanduser()
    try:
        from nexus.config_manager import load_config
        ext_in = load_config().get("external_inputs") or {}
        if _global_external_inputs_bound_to_target(core, ext_in):
            cfg_dir = str(ext_in.get("local_source_dir") or "").strip()
            if cfg_dir and Path(cfg_dir).expanduser().is_dir():
                return Path(cfg_dir).expanduser()
    except Exception:
        pass
    return None


def _resolve_infra_dir(core: Any) -> Path | None:
    env_infra = str(os.environ.get("STRIX_INFRA_SOURCE_DIR") or "").strip()
    if env_infra and Path(env_infra).expanduser().is_dir():
        return Path(env_infra).expanduser()
    try:
        from nexus.config_manager import load_config
        ext_in = load_config().get("external_inputs") or {}
        if _global_external_inputs_bound_to_target(core, ext_in):
            cfg_infra = str(ext_in.get("infra_source_dir") or "").strip()
            if cfg_infra and Path(cfg_infra).expanduser().is_dir():
                return Path(cfg_infra).expanduser()
    except Exception:
        pass
    return _resolve_local_dir(core)


def _resolve_container_input(core: Any) -> tuple[str, Path | None]:
    """Return (container_image_ref, local_dockerfile_dir)."""
    env_img = str(os.environ.get("STRIX_CONTAINER_IMAGE") or "").strip()
    if env_img:
        return env_img, _resolve_local_dir(core)
    try:
        from nexus.config_manager import load_config
        ext_in = load_config().get("external_inputs") or {}
        if _global_external_inputs_bound_to_target(core, ext_in):
            cfg_img = str(ext_in.get("container_image") or "").strip()
            if cfg_img:
                return cfg_img, _resolve_local_dir(core)
    except Exception:
        pass
    seed = str(core.manifest.seed_url or "").strip()
    if seed and not seed.startswith(("http://", "https://")) and Path(seed).expanduser().is_file() and seed.endswith((".tar", ".tar.gz", ".tgz", ".oci")):
        return seed, None
    return "", _resolve_local_dir(core)


def _merge_dep_record(store_map: dict[tuple[str, str], dict[str, Any]], rec: dict[str, Any]) -> None:
    """Keep the highest-confidence record per (ecosystem, name) while preserving confirmed versions over unknown."""
    key = (rec["ecosystem"], rec["name"])
    rank = {"confirmed": 3, "inferred": 2, "unknown": 1}
    prev = store_map.get(key)
    if prev is None:
        store_map[key] = rec
        return
    if rank.get(rec["version_status"], 0) > rank.get(prev["version_status"], 0):
        store_map[key] = rec


def extract_dependencies_from_web_assets(
    corpus: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Extract & normalize dependencies from in-scope HTML, JS bundles, sourcemaps, CDN tags,
    public package manifests, and public CycloneDX/SPDX SBOMs.
    Explicitly distinguishes confirmed versions from inferred and unknown versions.
    """
    found: dict[tuple[str, str], dict[str, Any]] = {}

    # 1. Public manifests & SBOMs (highest fidelity)
    for art in artifacts:
        path = art["path"]
        url = art["url"]
        txt = art["content"]
        if not txt.lstrip().startswith("{"):
            continue
        try:
            doc = json.loads(txt)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        # CycloneDX SBOM
        if doc.get("bomFormat") == "CycloneDX" or isinstance(doc.get("components"), list):
            for comp in (doc.get("components") or []):
                if not isinstance(comp, dict) or not comp.get("name"):
                    continue
                purl_raw = str(comp.get("purl") or "")
                eco = "npm"
                m_eco = re.match(r"pkg:([a-z0-9+.-]+)/", purl_raw.lower())
                if m_eco:
                    eco = m_eco.group(1)
                cname = _normalize_pkg_name(str(comp["name"]), eco)
                nver, vstat = _normalize_version(str(comp.get("version") or ""))
                _merge_dep_record(found, {
                    "ecosystem": eco,
                    "name": cname,
                    "purl": purl_raw or _build_purl(eco, cname, nver),
                    "version": nver,
                    "raw_specifier": str(comp.get("version") or ""),
                    "version_status": vstat,
                    "confidence": "high" if vstat == "confirmed" else ("medium" if vstat == "inferred" else "low"),
                    "verification_status": "confirmed_sbom" if vstat == "confirmed" else "unverified_version_unknown",
                    "source_url": url,
                    "source_type": "public_sbom",
                    "evidence_excerpt": f"CycloneDX component {cname}@{comp.get('version', 'unknown')} in {path}",
                })

        # SPDX SBOM
        if doc.get("spdxVersion") and isinstance(doc.get("packages"), list):
            for pkg in (doc.get("packages") or []):
                if not isinstance(pkg, dict) or not pkg.get("name"):
                    continue
                cname = _normalize_pkg_name(str(pkg["name"]), "npm")
                nver, vstat = _normalize_version(str(pkg.get("versionInfo") or ""))
                _merge_dep_record(found, {
                    "ecosystem": "npm",
                    "name": cname,
                    "purl": _build_purl("npm", cname, nver),
                    "version": nver,
                    "raw_specifier": str(pkg.get("versionInfo") or ""),
                    "version_status": vstat,
                    "confidence": "high" if vstat == "confirmed" else "low",
                    "verification_status": "confirmed_sbom" if vstat == "confirmed" else "unverified_version_unknown",
                    "source_url": url,
                    "source_type": "public_sbom",
                    "evidence_excerpt": f"SPDX package {cname}@{pkg.get('versionInfo', 'unknown')} in {path}",
                })

        # package.json
        if path.endswith("package.json") or isinstance(doc.get("dependencies"), dict) or isinstance(doc.get("devDependencies"), dict):
            for section in ("dependencies", "devDependencies"):
                deps_obj = doc.get(section)
                if not isinstance(deps_obj, dict):
                    continue
                for pkg_name, raw_v in deps_obj.items():
                    cname = _normalize_pkg_name(str(pkg_name), "npm")
                    nver, vstat = _normalize_version(str(raw_v or ""))
                    _merge_dep_record(found, {
                        "ecosystem": "npm",
                        "name": cname,
                        "purl": _build_purl("npm", cname, nver),
                        "version": nver,
                        "raw_specifier": str(raw_v or ""),
                        "version_status": vstat,
                        "confidence": "high" if vstat == "confirmed" else ("medium" if vstat == "inferred" else "low"),
                        "verification_status": "confirmed_manifest" if vstat == "confirmed" else "unverified_version_unknown",
                        "source_url": url,
                        "source_type": "public_manifest",
                        "is_dev_dependency": section == "devDependencies",
                        "evidence_excerpt": f"{path} {section}: {pkg_name}={raw_v}",
                    })

        # composer.json
        if path.endswith("composer.json") or isinstance(doc.get("require"), dict):
            for section in ("require", "require-dev"):
                req_obj = doc.get(section)
                if not isinstance(req_obj, dict):
                    continue
                for pkg_name, raw_v in req_obj.items():
                    if str(pkg_name).lower() == "php" or str(pkg_name).startswith("ext-"):
                        continue
                    cname = _normalize_pkg_name(str(pkg_name), "composer")
                    nver, vstat = _normalize_version(str(raw_v or ""))
                    _merge_dep_record(found, {
                        "ecosystem": "composer",
                        "name": cname,
                        "purl": _build_purl("composer", cname, nver),
                        "version": nver,
                        "raw_specifier": str(raw_v or ""),
                        "version_status": vstat,
                        "confidence": "high" if vstat == "confirmed" else "low",
                        "verification_status": "confirmed_manifest" if vstat == "confirmed" else "unverified_version_unknown",
                        "source_url": url,
                        "source_type": "public_manifest",
                        "is_dev_dependency": section == "require-dev",
                        "evidence_excerpt": f"{path} {section}: {pkg_name}={raw_v}",
                    })

    # 2. HTML CDN script URLs, JS bundle version banners, & sourcemaps
    cdn_ver_re = re.compile(
        r"(?:/npm/|/ajax/libs/|/gh/[^/]+/|/)([a-z0-9@._-]{2,40})[@/-]v?(\d+\.\d+\.\d+)(?:[./-]|$)",
        re.I,
    )
    for item in corpus:
        url = item["url"]
        kind = item["kind"]
        txt = item["content"]

        if kind == "html":
            for tag in _SCRIPT_TAG_RE.findall(txt) + _LINK_TAG_RE.findall(txt):
                m_src = _SRC_ATTR_RE.search(tag)
                if not m_src:
                    continue
                ref = m_src.group(1)
                m_cdn = cdn_ver_re.search(ref)
                if m_cdn:
                    raw_n, raw_v = m_cdn.group(1), m_cdn.group(2)
                    cname = _normalize_pkg_name(raw_n.lstrip("@").split("/")[-1], "npm")
                    if cname and cname not in ("js", "css", "dist", "lib", "libs", "static", "assets"):
                        _merge_dep_record(found, {
                            "ecosystem": "npm",
                            "name": cname,
                            "purl": _build_purl("npm", cname, raw_v),
                            "version": raw_v,
                            "raw_specifier": raw_v,
                            "version_status": "confirmed",
                            "confidence": "high",
                            "verification_status": "confirmed_cdn_url",
                            "source_url": urllib.parse.urljoin(url, ref),
                            "source_type": "cdn_url",
                            "evidence_excerpt": f"Script/asset URL version disclosure: {ref[:160]}",
                        })

        if kind == "sourcemap":
            try:
                smap = json.loads(txt)
                for src_entry in (smap.get("sources") or [])[:400]:
                    m_nm = re.search(r"node_modules/((?:@[^/]+/)?[^/]+)/", str(src_entry))
                    if m_nm:
                        cname = _normalize_pkg_name(m_nm.group(1), "npm")
                        _merge_dep_record(found, {
                            "ecosystem": "npm",
                            "name": cname,
                            "purl": _build_purl("npm", cname, ""),
                            "version": "",
                            "raw_specifier": "",
                            "version_status": "unknown",
                            "confidence": "low",
                            "verification_status": "unverified_version_unknown",
                            "source_url": url,
                            "source_type": "sourcemap",
                            "evidence_excerpt": f"Sourcemap references {src_entry[:140]} (version unknown)",
                        })
            except Exception:
                pass
            continue

        if kind in ("js", "html"):
            # Confirmed version banners/exports
            for eco, pkg_name, pat in _JS_VERSION_PATTERNS:
                m = pat.search(txt)
                if m:
                    ver = next((g for g in m.groups() if g), "")
                    if ver:
                        _merge_dep_record(found, {
                            "ecosystem": eco,
                            "name": pkg_name,
                            "purl": _build_purl(eco, pkg_name, ver),
                            "version": ver,
                            "raw_specifier": ver,
                            "version_status": "confirmed",
                            "confidence": "high",
                            "verification_status": "confirmed_bundle_banner",
                            "source_url": url,
                            "source_type": "js_bundle" if kind == "js" else "html_inline",
                            "evidence_excerpt": m.group(0)[:180],
                        })
            # Name-only library markers -> explicitly version_status="unknown" (NEVER claimed vulnerable!)
            for eco, pkg_name, pat in _JS_NAME_ONLY_MARKERS:
                if (eco, pkg_name) in found:
                    continue
                m = pat.search(txt)
                if m:
                    _merge_dep_record(found, {
                        "ecosystem": eco,
                        "name": pkg_name,
                        "purl": _build_purl(eco, pkg_name, ""),
                        "version": "",
                        "raw_specifier": "",
                        "version_status": "unknown",
                        "confidence": "low",
                        "verification_status": "unverified_version_unknown",
                        "source_url": url,
                        "source_type": "js_bundle" if kind == "js" else "html_inline",
                        "evidence_excerpt": f"Library indicator '{m.group(0)[:80]}' without version disclosure",
                    })

    return sorted(found.values(), key=lambda x: (x["version_status"] != "confirmed", x["ecosystem"], x["name"]))


def _run_osv_on_virtual_sbom(deps: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """
    Invoke real `osv-scanner` against a temporary CycloneDX 1.5 SBOM built ONLY from
    confirmed/inferred versioned dependencies. Returns (advisories, tool_invoked).
    """
    osv_bin = shutil.which("osv-scanner")
    versioned = [d for d in deps if d.get("version") and d.get("version_status") in ("confirmed", "inferred")]
    if not osv_bin or not versioned:
        return [], False

    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": d["name"],
                "version": d["version"],
                "purl": d.get("purl") or _build_purl(d["ecosystem"], d["name"], d["version"]),
            }
            for d in versioned
        ],
    }
    advisories: list[dict[str, Any]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="strix_remote_sbom_") as td:
            sp = Path(td) / "discovered.cdx.json"
            sp.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
            rc, out, _ = _run_cmd([osv_bin, "scan", "--format", "json", "--sbom", str(sp)], timeout=20)
            if out.strip().startswith("{"):
                data = json.loads(out)
                for res in (data.get("results") or []):
                    for pkg_entry in (res.get("packages") or []):
                        pinfo = pkg_entry.get("package") or {}
                        pname = str(pinfo.get("name") or "").lower()
                        pver = str(pinfo.get("version") or "")
                        peco = str(pinfo.get("ecosystem") or "npm").lower()
                        for v in (pkg_entry.get("vulnerabilities") or []):
                            vid = str(v.get("id") or "")
                            aliases = [str(a) for a in (v.get("aliases") or [])]
                            cves = [a for a in ([vid] + aliases) if a.startswith("CVE-")]
                            ghsas = [a for a in ([vid] + aliases) if a.startswith("GHSA-")]
                            advisories.append({
                                "ecosystem": peco,
                                "name": pname,
                                "version": pver,
                                "cve_ids": sorted(set(cves)),
                                "ghsa_ids": sorted(set(ghsas)),
                                "osv_ids": [vid] if vid else [],
                                "severity": "high",
                                "cwe": "CWE-1395",
                                "fixed_version": "",
                                "summary": str(v.get("summary") or vid)[:220],
                                "advisory_source": "osv-scanner",
                            })
    except Exception:
        pass
    return advisories, True


def evaluate_dependency_vulnerabilities(deps: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Evaluate discovered dependencies against OSV & deterministic semver advisories.
    STRICT: Never claims a dependency is vulnerable when its version is unknown.
    """
    vulnerable: list[dict[str, Any]] = []
    skipped_unknown: list[dict[str, Any]] = []
    osv_hits, osv_invoked = _run_osv_on_virtual_sbom(deps)
    osv_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for h in osv_hits:
        osv_by_key.setdefault((h["ecosystem"], h["name"]), []).append(h)

    for d in deps:
        ver = str(d.get("version") or "").strip()
        vstat = str(d.get("version_status") or "unknown")
        if not ver or vstat == "unknown":
            skipped_unknown.append({
                "ecosystem": d["ecosystem"],
                "name": d["name"],
                "source_url": d.get("source_url", ""),
                "reason": "version_unknown_never_claimed_vulnerable",
            })
            continue

        cur_sv = _parse_semver(ver)
        matched_cves: list[str] = []
        matched_ghsas: list[str] = []
        matched_osvs: list[str] = []
        fixed_versions: list[str] = []
        summaries: list[str] = []
        severity = "medium"
        cwe = "CWE-1395"
        sources: set[str] = set()

        # 1. Deterministic offline advisory database
        for adv in _KNOWN_VULN_ADVISORIES.get((d["ecosystem"], d["name"]), []):
            fix_sv = _parse_semver(adv["fixed_version"])
            if cur_sv and fix_sv and cur_sv < fix_sv:
                matched_cves.extend(adv.get("cve_ids") or [])
                matched_ghsas.extend(adv.get("ghsa_ids") or [])
                matched_osvs.extend(adv.get("osv_ids") or [])
                fixed_versions.append(adv["fixed_version"])
                summaries.append(adv["summary"])
                cwe = adv.get("cwe") or cwe
                if adv.get("severity") in ("critical", "high"):
                    severity = adv["severity"]
                sources.add("strix_advisory_db")

        # 2. Live osv-scanner hits
        for oh in osv_by_key.get((d["ecosystem"], d["name"]), []):
            matched_cves.extend(oh.get("cve_ids") or [])
            matched_ghsas.extend(oh.get("ghsa_ids") or [])
            matched_osvs.extend(oh.get("osv_ids") or [])
            if oh.get("summary"):
                summaries.append(oh["summary"])
            sources.add("osv-scanner")

        if matched_cves or matched_ghsas or matched_osvs:
            vulnerable.append({
                "ecosystem": d["ecosystem"],
                "name": d["name"],
                "purl": d.get("purl") or _build_purl(d["ecosystem"], d["name"], ver),
                "version": ver,
                "version_status": vstat,
                "confidence": "high" if vstat == "confirmed" else "medium",
                "verification_status": "verified_version_advisory" if vstat == "confirmed" else "inferred_version_needs_confirmation",
                "cve_ids": sorted(set(matched_cves)),
                "ghsa_ids": sorted(set(matched_ghsas)),
                "osv_ids": sorted(set(matched_osvs)),
                "fixed_version": sorted(set(fixed_versions))[-1] if fixed_versions else "",
                "severity": severity,
                "cwe": cwe,
                "summary": "; ".join(dict.fromkeys(summaries))[:300],
                "advisory_sources": sorted(sources),
                "source_url": d.get("source_url", ""),
                "source_type": d.get("source_type", ""),
                "evidence_excerpt": d.get("evidence_excerpt", ""),
            })

    return {
        "vulnerable_dependencies": vulnerable,
        "skipped_unknown_version": skipped_unknown,
        "osv_scanner_invoked": osv_invoked,
    }


def scan_passive_secrets_from_assets(assets: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Passive, read-only secret scanner over in-scope web assets (JS, sourcemaps, HTML, public configs).
    - Invokes real `gitleaks detect --no-git` on a temporary read-only snapshot + curated rules.
    - ALWAYS redacts all secret values before returning or persisting.
    - NEVER uses discovered credentials automatically.
    - Distinguishes synthetic/public test values from potentially sensitive secrets.
    """
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    gitleaks_invoked = False

    # 1. Curated deterministic secret pattern engine (redacted, classified)
    for asset in assets:
        url = str(asset.get("url") or "")
        content = str(asset.get("content") or "")
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            if len(line) > 4000:
                line_scan = line[:4000]
            else:
                line_scan = line
            for rule in _SECRET_RULES:
                for m in rule["regex"].finditer(line_scan):
                    raw_val = m.group(1) if m.groups() else m.group(0)
                    redacted = _redact_secret(raw_val)
                    dedup = (url, rule["id"], redacted)
                    if dedup in seen_keys:
                        continue
                    seen_keys.add(dedup)
                    exp_type, conf, sev = _classify_secret_exposure(rule, raw_val, line_scan)
                    redacted_line = line_scan.replace(raw_val, redacted).strip()[:180]
                    findings.append({
                        "rule_id": rule["id"],
                        "pattern_name": rule["label"],
                        "source_url": url,
                        "line_number": idx,
                        "redacted_value": redacted,
                        "exposure_type": exp_type,
                        "confidence": conf,
                        "severity": sev,
                        "cwe": rule["cwe"],
                        "verification_status": "passive_redacted_observation",
                        "auto_use_prohibited": True,
                        "detector": "strix_secret_classifier",
                        "evidence_excerpt": redacted_line,
                    })

    # 2. Real `gitleaks detect --no-git` on passive fetched snapshot (strictly redacted!)
    gl_bin = shutil.which("gitleaks")
    if gl_bin and assets:
        try:
            with tempfile.TemporaryDirectory(prefix="strix_passive_gl_") as td:
                snap_dir = Path(td) / "assets"
                snap_dir.mkdir()
                file_to_url: dict[str, str] = {}
                for i, asset in enumerate(assets[:20]):
                    fname = f"asset_{i:02d}.txt"
                    (snap_dir / fname).write_text(str(asset.get("content") or "")[:300000], encoding="utf-8", errors="ignore")
                    file_to_url[fname] = str(asset.get("url") or fname)
                rep_file = Path(td) / "gitleaks_report.json"
                _run_cmd([gl_bin, "detect", "--no-git", "--source", str(snap_dir), "--report-format", "json", "--report-path", str(rep_file)], timeout=20)
                gitleaks_invoked = True
                if rep_file.is_file():
                    raw_gl = json.loads(rep_file.read_text(encoding="utf-8", errors="ignore") or "[]")
                    if isinstance(raw_gl, list):
                        for hit in raw_gl:
                            if not isinstance(hit, dict):
                                continue
                            raw_sec = str(hit.get("Secret") or hit.get("Match") or "")
                            redacted = _redact_secret(raw_sec)
                            src_file = Path(str(hit.get("File") or "")).name
                            src_url = file_to_url.get(src_file, src_file)
                            rule_id = str(hit.get("RuleID") or "gitleaks_rule")
                            line_no = int(hit.get("StartLine") or 0)
                            # Deduplicate if already captured on same URL + redacted value
                            if any(f["source_url"] == src_url and f["redacted_value"] == redacted for f in findings):
                                for f in findings:
                                    if f["source_url"] == src_url and f["redacted_value"] == redacted and "gitleaks" not in f["detector"]:
                                        f["detector"] = f"{f['detector']}+gitleaks"
                                continue
                            dedup = (src_url, rule_id, redacted)
                            if dedup in seen_keys:
                                continue
                            seen_keys.add(dedup)
                            exp_type, conf, sev = _classify_secret_exposure(
                                {"default_exposure": "potentially_sensitive_secret", "severity": "high"},
                                raw_sec,
                                str(hit.get("Match") or ""),
                            )
                            findings.append({
                                "rule_id": rule_id,
                                "pattern_name": str(hit.get("Description") or rule_id),
                                "source_url": src_url,
                                "line_number": line_no,
                                "redacted_value": redacted,
                                "exposure_type": exp_type,
                                "confidence": conf,
                                "severity": sev,
                                "cwe": "CWE-798",
                                "verification_status": "passive_redacted_observation",
                                "auto_use_prohibited": True,
                                "detector": "gitleaks",
                                "evidence_excerpt": f"gitleaks:{rule_id} line {line_no} -> {redacted}",
                            })
        except Exception:
            pass

    sensitive = [f for f in findings if f["exposure_type"] == "potentially_sensitive_secret"]
    synthetic = [f for f in findings if f["exposure_type"] == "synthetic_or_test_value"]
    public_id = [f for f in findings if f["exposure_type"] == "public_client_identifier"]

    return {
        "total_matches": len(findings),
        "sensitive_count": len(sensitive),
        "synthetic_or_test_count": len(synthetic),
        "public_client_identifier_count": len(public_id),
        "gitleaks_invoked": gitleaks_invoked,
        "auto_use_prohibited": True,
        "findings": findings[:60],
    }


def _extract_local_repo_deps(local_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract normalized dependencies from local manifests + run osv-scanner on local_dir."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    tools_used: list[str] = []

    pkg_json = local_dir / "package.json"
    if pkg_json.is_file():
        try:
            pj = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            for section in ("dependencies", "devDependencies"):
                for k, v in (pj.get(section) or {}).items():
                    cname = _normalize_pkg_name(k, "npm")
                    nver, vstat = _normalize_version(str(v or ""))
                    _merge_dep_record(found, {
                        "ecosystem": "npm",
                        "name": cname,
                        "purl": _build_purl("npm", cname, nver),
                        "version": nver,
                        "raw_specifier": str(v or ""),
                        "version_status": vstat,
                        "confidence": "high" if vstat == "confirmed" else "low",
                        "verification_status": "confirmed_local_manifest" if vstat == "confirmed" else "unverified_version_unknown",
                        "source_url": str(pkg_json),
                        "source_type": "local_repo",
                        "is_dev_dependency": section == "devDependencies",
                        "evidence_excerpt": f"local package.json {section}: {k}={v}",
                    })
        except Exception:
            pass

    req_txt = local_dir / "requirements.txt"
    if req_txt.is_file():
        for ln in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:([=<>!~]+)\s*([0-9A-Za-z._-]+))?", s)
            if m:
                cname = _normalize_pkg_name(m.group(1), "pypi")
                nver, vstat = _normalize_version(m.group(3) or "")
                _merge_dep_record(found, {
                    "ecosystem": "pypi",
                    "name": cname,
                    "purl": _build_purl("pypi", cname, nver),
                    "version": nver,
                    "raw_specifier": s,
                    "version_status": vstat,
                    "confidence": "high" if vstat == "confirmed" else "low",
                    "verification_status": "confirmed_local_manifest" if vstat == "confirmed" else "unverified_version_unknown",
                    "source_url": str(req_txt),
                    "source_type": "local_repo",
                    "evidence_excerpt": f"local requirements.txt: {s}",
                })

    osv_bin = shutil.which("osv-scanner")
    if osv_bin:
        tools_used.append("osv-scanner")
        _run_cmd([osv_bin, "scan", "--format", "json", "-r", str(local_dir)], timeout=25)
    return list(found.values()), tools_used


def build_client_supply_handlers(core: Any, state_ctx: dict[str, Any]) -> dict[str, Any]:
    """Return all 15 client-side static analysis, dual-path supply-chain & redacted secret handlers."""

    def h_browser_storage(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        corpus = _fetch_client_corpus(core)
        hits: list[dict[str, Any]] = []
        for item in corpus:
            txt = item["content"]
            for api in ("localStorage", "sessionStorage", "indexedDB", "document.cookie"):
                for m in re.finditer(rf"\b{re.escape(api)}\b[^\n;]{{0,120}}", txt):
                    snippet = m.group(0).strip()
                    hits.append({
                        "url": item["url"],
                        "api": api,
                        "sensitive_key_indicator": bool(_SENSITIVE_KEY_RE.search(snippet)),
                        "snippet": snippet[:140],
                    })
        sens = [h for h in hits if h["sensitive_key_indicator"]]
        res = {"methodology_id": "browser_storage_security", "files_analyzed": len(corpus), "total_refs": len(hits), "sensitive_refs": len(sens), "findings": hits[:40]}
        ev_id = _archive(core, state_ctx, "AG-05", "P04", core.manifest.seed_url, "js_storage_audit", f"Analyzed {len(corpus)} asset(s): {len(hits)} browser storage refs ({len(sens)} sensitive)", res)
        return {"summary": f"Browser storage audit checked {len(corpus)} file(s): {len(hits)} ref(s), {len(sens)} sensitive", "items": len(hits), "evidence_id": ev_id}

    def h_local_storage(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        corpus = _fetch_client_corpus(core)
        keys: list[dict[str, Any]] = []
        pat = re.compile(r"""localStorage\.(setItem|getItem|removeItem)\s*\(\s*['"]([^'"]{1,80})['"]""")
        for item in corpus:
            for op, kname in pat.findall(item["content"]):
                keys.append({"url": item["url"], "operation": op, "key": kname, "sensitive": bool(_SENSITIVE_KEY_RE.search(kname))})
        sens = [k for k in keys if k["sensitive"]]
        res = {"methodology_id": "local_storage_exposure", "files_analyzed": len(corpus), "keys": keys[:40], "sensitive_count": len(sens)}
        ev_id = _archive(core, state_ctx, "AG-05", "P04", core.manifest.seed_url, "localstorage_static_audit", f"localStorage audit found {len(keys)} key access(es) ({len(sens)} sensitive)", res)
        cands = 0
        if sens:
            _emit_candidate_finding(
                core,
                methodology_id="local_storage_exposure",
                finding_class="js_storage_postmessage",
                title=f"Sensitive Key Stored in Browser localStorage ({sens[0]['key']})",
                severity="medium",
                cwe="CWE-922",
                endpoint=urllib.parse.urlparse(sens[0]["url"]).path or "/",
                tool_used="localstorage_static_audit",
                evidence_id=ev_id,
                evidence_excerpt=f"localStorage.{sens[0]['operation']}('{sens[0]['key']}') in {sens[0]['url']}",
                remediation="Store authentication tokens in HttpOnly, Secure, SameSite cookies rather than localStorage.",
                requires_impact_review=True,
            )
            cands = 1
        return {"summary": f"localStorage static audit inspected {len(corpus)} file(s): {len(keys)} key(s), {len(sens)} sensitive", "items": len(keys), "candidates": cands, "evidence_id": ev_id}

    def h_session_storage(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        corpus = _fetch_client_corpus(core)
        keys: list[dict[str, Any]] = []
        pat = re.compile(r"""sessionStorage\.(setItem|getItem|removeItem)\s*\(\s*['"]([^'"]{1,80})['"]""")
        for item in corpus:
            for op, kname in pat.findall(item["content"]):
                keys.append({"url": item["url"], "operation": op, "key": kname, "sensitive": bool(_SENSITIVE_KEY_RE.search(kname))})
        sens = [k for k in keys if k["sensitive"]]
        res = {"methodology_id": "session_storage_exposure", "files_analyzed": len(corpus), "keys": keys[:40], "sensitive_count": len(sens)}
        ev_id = _archive(core, state_ctx, "AG-05", "P04", core.manifest.seed_url, "sessionstorage_static_audit", f"sessionStorage audit found {len(keys)} key access(es) ({len(sens)} sensitive)", res)
        return {"summary": f"sessionStorage static audit inspected {len(corpus)} file(s): {len(keys)} key(s), {len(sens)} sensitive", "items": len(keys), "evidence_id": ev_id}

    def h_postmessage(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        corpus = _fetch_client_corpus(core)
        listeners: list[dict[str, Any]] = []
        senders: list[dict[str, Any]] = []
        for item in corpus:
            txt = item["content"]
            for m in re.finditer(r"""(?:addEventListener\s*\(\s*['"]message['"]|window\.onmessage\s*=)""", txt):
                win = txt[m.start():m.start() + 350]
                has_origin_check = bool(re.search(r"\.\s*origin\b", win))
                weak_origin = bool(re.search(r"\.origin\.(?:includes|indexOf)\s*\(", win))
                listeners.append({"url": item["url"], "has_origin_check": has_origin_check, "weak_origin_check": weak_origin})
            for m in re.finditer(r"""\.postMessage\s*\([^)]{0,160}\)""", txt):
                call = m.group(0)
                wildcard = bool(re.search(r""",\s*['"]\*['"]\s*\)$""", call))
                senders.append({"url": item["url"], "wildcard_target_origin": wildcard, "snippet": call[:120]})
        res = {"methodology_id": "postmessage_security", "files_analyzed": len(corpus), "listeners": listeners[:25], "senders": senders[:25]}
        ev_id = _archive(core, state_ctx, "AG-05", "P04", core.manifest.seed_url, "postmessage_static_audit", f"postMessage audit: {len(listeners)} listener(s), {len(senders)} sender(s)", res)
        cands = 0
        wild_senders = [s for s in senders if s.get("wildcard_target_origin")]
        unverified_listeners = [l for l in listeners if not l.get("has_origin_check") or l.get("weak_origin_check")]
        if wild_senders or unverified_listeners:
            src_u = (wild_senders[0]["url"] if wild_senders else unverified_listeners[0]["url"])
            _emit_candidate_finding(
                core,
                methodology_id="postmessage_security",
                finding_class="js_storage_postmessage",
                title="Candidate Unvalidated postMessage Origin / Wildcard TargetOrigin",
                severity="medium",
                cwe="CWE-345",
                endpoint=urllib.parse.urlparse(src_u).path or "/",
                tool_used="postmessage_static_audit",
                evidence_id=ev_id,
                evidence_excerpt=f"wildcard_senders={len(wild_senders)}, unverified_listeners={len(unverified_listeners)} in {src_u}",
                remediation="Enforce strict exact-match event.origin validation on message listeners and specify an explicit targetOrigin instead of '*'.",
                requires_impact_review=True,
            )
            cands = 1
        return {"summary": f"postMessage static audit found {len(listeners)} listener(s) & {len(senders)} sender(s)", "items": len(listeners) + len(senders), "candidates": cands, "evidence_id": ev_id}

    def _gather_all_dependencies() -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Dual-path dependency inventory (Remote Web + Local Repo when supplied)."""
        seed = str(core.manifest.seed_url or "").strip()
        is_remote = seed.startswith(("http://", "https://"))
        local_dir = _resolve_local_dir(core)
        corpus: list[dict[str, Any]] = []
        artifacts: list[dict[str, Any]] = []
        combined: dict[tuple[str, str], dict[str, Any]] = {}
        tools_invoked: list[str] = ["python3"]
        exec_paths: list[str] = []

        if is_remote:
            exec_paths.append("remote_web")
            corpus = _fetch_client_corpus(core)
            artifacts = _fetch_public_supply_artifacts(core)
            for d in extract_dependencies_from_web_assets(corpus, artifacts):
                _merge_dep_record(combined, d)

        if local_dir:
            exec_paths.append("local_repo")
            ldeps, ltools = _extract_local_repo_deps(local_dir)
            tools_invoked.extend(ltools)
            for d in ldeps:
                _merge_dep_record(combined, d)

        deps_list = sorted(combined.values(), key=lambda x: (x["version_status"] != "confirmed", x["ecosystem"], x["name"]))
        meta_info = {
            "execution_path": "+".join(exec_paths) if exec_paths else "remote_web",
            "remote_assets_inspected": len(corpus),
            "public_artifacts_discovered": [a["path"] for a in artifacts],
            "local_dir": str(local_dir) if local_dir else "",
            "tools_invoked": sorted(set(tools_invoked)),
        }
        return deps_list, meta_info

    def h_remote_dependency_inventory(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        deps, meta = _gather_all_dependencies()
        confirmed = [d for d in deps if d["version_status"] == "confirmed"]
        inferred = [d for d in deps if d["version_status"] == "inferred"]
        unknown = [d for d in deps if d["version_status"] == "unknown"]
        res = {
            "methodology_id": "dependency_inventory",
            "execution_path": meta["execution_path"],
            "total_dependencies": len(deps),
            "confirmed_version_count": len(confirmed),
            "inferred_version_count": len(inferred),
            "unknown_version_count": len(unknown),
            "remote_assets_inspected": meta["remote_assets_inspected"],
            "public_artifacts_discovered": meta["public_artifacts_discovered"],
            "local_dir": meta["local_dir"],
            "tools_invoked": meta["tools_invoked"],
            "dependencies": deps[:100],
        }
        core.store.save_dataset("nexus_dependency_inventory", res)
        state_ctx["dependency_inventory"] = res
        ev_id = _archive(
            core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "remote_dependency_inventory",
            f"Dependency inventory ({meta['execution_path']}): {len(deps)} package(s) ({len(confirmed)} confirmed, {len(inferred)} inferred, {len(unknown)} unknown)",
            res,
        )
        return {
            "summary": f"Dependency inventory ({meta['execution_path']}): {len(deps)} package(s) ({len(confirmed)} confirmed, {len(unknown)} unknown version)",
            "items": len(deps),
            "execution_path": meta["execution_path"],
            "tools": meta["tools_invoked"],
            "evidence_id": ev_id,
        }

    def h_dependency_vulnerabilities(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        cached = state_ctx.get("dependency_inventory") or core.store.load_dataset("nexus_dependency_inventory", {})
        if cached and isinstance(cached.get("dependencies"), list) and cached.get("dependencies"):
            deps = list(cached["dependencies"])
            exec_path = str(cached.get("execution_path") or "remote_web")
            tools_invoked = list(cached.get("tools_invoked") or ["python3"])
        else:
            deps, meta = _gather_all_dependencies()
            exec_path = meta["execution_path"]
            tools_invoked = list(meta["tools_invoked"])
            core.store.save_dataset("nexus_dependency_inventory", {"dependencies": deps, **meta})

        eval_res = evaluate_dependency_vulnerabilities(deps)
        if eval_res.get("osv_scanner_invoked") and "osv-scanner" not in tools_invoked:
            tools_invoked.append("osv-scanner")
        vulns = eval_res["vulnerable_dependencies"]
        skipped_unk = eval_res["skipped_unknown_version"]

        res = {
            "methodology_id": "dependency_vuln_analysis",
            "execution_path": exec_path,
            "dependencies_evaluated": len(deps),
            "vulnerable_count": len(vulns),
            "skipped_unknown_version_count": len(skipped_unk),
            "tools_invoked": sorted(set(tools_invoked)),
            "vulnerable_dependencies": vulns,
            "skipped_unknown_version": skipped_unk,
        }
        core.store.save_dataset("nexus_dependency_vulnerabilities", res)
        state_ctx["dependency_vulnerabilities"] = res
        ev_id = _archive(
            core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "osv-scanner/remote_sca",
            f"Dependency vulnerability audit ({exec_path}): {len(vulns)} vulnerable package(s), {len(skipped_unk)} unknown-version skipped",
            res,
        )
        cands = 0
        for v in vulns[:10]:
            cves_txt = ", ".join(v["cve_ids"][:3]) if v["cve_ids"] else (", ".join(v["ghsa_ids"][:2]) or "Advisory")
            _emit_candidate_finding(
                core,
                methodology_id="dependency_vuln_analysis",
                finding_class="vulnerable_dependency",
                title=f"Known Vulnerable Dependency: {v['name']}@{v['version']} ({cves_txt})",
                severity=v["severity"],
                cwe=v["cwe"],
                endpoint=urllib.parse.urlparse(v["source_url"]).path or "/" if v["source_url"].startswith("http") else v["source_url"],
                tool_used=",".join(v["advisory_sources"]),
                evidence_id=ev_id,
                evidence_excerpt=f"{v['purl']} ({v['version_status']}, {v['verification_status']}) from {v['source_url']}: {v['summary']}",
                remediation=f"Upgrade {v['name']} to >= {v['fixed_version']}." if v.get("fixed_version") else f"Upgrade {v['name']} to a patched release.",
                requires_impact_review=(v["version_status"] != "confirmed"),
            )
            cands += 1
        return {
            "summary": f"Dependency vulnerability audit ({exec_path}): {len(vulns)} vulnerable, {len(skipped_unk)} unknown-version skipped",
            "items": len(vulns),
            "candidates": cands,
            "execution_path": exec_path,
            "tools": sorted(set(tools_invoked)),
            "evidence_id": ev_id,
        }

    def h_outdated_packages(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        cached = state_ctx.get("dependency_inventory") or core.store.load_dataset("nexus_dependency_inventory", {})
        if cached and isinstance(cached.get("dependencies"), list) and cached.get("dependencies"):
            deps = list(cached["dependencies"])
            exec_path = str(cached.get("execution_path") or "remote_web")
        else:
            deps, meta = _gather_all_dependencies()
            exec_path = meta["execution_path"]

        outdated: list[dict[str, Any]] = []
        skipped_unk = 0
        for d in deps:
            ver = str(d.get("version") or "").strip()
            vstat = str(d.get("version_status") or "unknown")
            if not ver or vstat == "unknown":
                skipped_unk += 1
                continue
            baseline = _OUTDATED_BASELINES.get((d["ecosystem"], d["name"]))
            if not baseline:
                continue
            cur_sv = _parse_semver(ver)
            eol_sv = _parse_semver(baseline["eol_below"])
            if cur_sv and eol_sv and cur_sv < eol_sv:
                outdated.append({
                    "ecosystem": d["ecosystem"],
                    "name": d["name"],
                    "purl": d.get("purl") or _build_purl(d["ecosystem"], d["name"], ver),
                    "current_version": ver,
                    "version_status": vstat,
                    "recommended_version": baseline["recommended"],
                    "note": baseline["note"],
                    "source_url": d.get("source_url", ""),
                    "confidence": d.get("confidence", "high"),
                    "verification_status": d.get("verification_status", "confirmed_manifest"),
                })

        res = {
            "methodology_id": "outdated_package_detection",
            "execution_path": exec_path,
            "dependencies_checked": len(deps),
            "outdated_count": len(outdated),
            "skipped_unknown_version_count": skipped_unk,
            "outdated_packages": outdated,
        }
        core.store.save_dataset("nexus_outdated_packages", res)
        ev_id = _archive(
            core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "outdated_package_audit",
            f"Outdated package detection ({exec_path}): {len(outdated)} outdated package(s) flagged ({skipped_unk} unknown-version skipped)",
            res,
        )
        return {
            "summary": f"Outdated package detection ({exec_path}): {len(outdated)} outdated package(s) flagged",
            "items": len(outdated),
            "execution_path": exec_path,
            "evidence_id": ev_id,
        }

    def h_supply_chain_cve_mapping(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        vdata = state_ctx.get("dependency_vulnerabilities") or core.store.load_dataset("nexus_dependency_vulnerabilities", {})
        if not vdata or "vulnerable_dependencies" not in vdata:
            h_dependency_vulnerabilities(task, bus)
            vdata = state_ctx.get("dependency_vulnerabilities") or core.store.load_dataset("nexus_dependency_vulnerabilities", {})
        vulns = list(vdata.get("vulnerable_dependencies") or [])
        exec_path = str(vdata.get("execution_path") or "remote_web")
        mapped: list[dict[str, Any]] = []
        for v in vulns:
            for cve in (v.get("cve_ids") or v.get("ghsa_ids") or v.get("osv_ids") or []):
                mapped.append({
                    "advisory_id": cve,
                    "package": v["name"],
                    "purl": v["purl"],
                    "version": v["version"],
                    "version_status": v["version_status"],
                    "confidence": v["confidence"],
                    "verification_status": v["verification_status"],
                    "severity": v["severity"],
                    "cwe": v["cwe"],
                    "fixed_version": v.get("fixed_version", ""),
                    "source_url": v.get("source_url", ""),
                    "evidence_excerpt": v.get("evidence_excerpt", ""),
                })
        res = {
            "methodology_id": "supply_chain_cve_mapping",
            "execution_path": exec_path,
            "mapped_count": len(mapped),
            "cve_mappings": mapped,
        }
        core.store.save_dataset("nexus_supply_chain_cve_map", res)
        ev_id = _archive(
            core, state_ctx, "AG-11", "P05", core.manifest.seed_url, "supply_chain_cve_mapper",
            f"Supply-chain CVE mapping ({exec_path}): mapped {len(mapped)} advisory record(s) across {len(vulns)} vulnerable package(s)",
            res,
        )
        return {
            "summary": f"Supply-chain CVE mapping ({exec_path}): {len(mapped)} CVE/GHSA advisory record(s) mapped",
            "items": len(mapped),
            "mapped": len(mapped),
            "execution_path": exec_path,
            "evidence_id": ev_id,
        }

    def h_secret_scanning(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        seed = str(core.manifest.seed_url or "").strip()
        is_remote = seed.startswith(("http://", "https://"))
        local_dir = _resolve_local_dir(core)
        assets: list[dict[str, Any]] = []
        exec_paths: list[str] = []
        tools_invoked: list[str] = ["python3"]

        if is_remote:
            exec_paths.append("remote_web")
            assets.extend(_fetch_client_corpus(core))
            assets.extend(_fetch_public_supply_artifacts(core, extra_paths=_PUBLIC_CONFIG_PATHS))

        if local_dir:
            exec_paths.append("local_repo")
            for p in list(local_dir.rglob("*"))[:80]:
                if p.is_file() and p.stat().st_size <= 250000 and p.suffix.lower() in (
                    ".js", ".ts", ".json", ".env", ".yaml", ".yml", ".py", ".tf", ".conf", ".ini", ".txt", ".example", ""
                ):
                    try:
                        assets.append({"url": str(p), "content": p.read_text(encoding="utf-8", errors="ignore")})
                    except Exception:
                        pass

        scan = scan_passive_secrets_from_assets(assets)
        if scan.get("gitleaks_invoked"):
            tools_invoked.append("gitleaks")
        exec_path = "+".join(exec_paths) if exec_paths else "remote_web"
        res = {
            "methodology_id": "secret_scanning",
            "execution_path": exec_path,
            "assets_scanned": len(assets),
            "tools_invoked": sorted(set(tools_invoked)),
            **scan,
        }
        core.store.save_dataset("nexus_secret_scanning", res)
        ev_id = _archive(
            core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "gitleaks/passive_secret_audit",
            f"Passive secret scan ({exec_path}): {len(assets)} asset(s), {scan['sensitive_count']} sensitive, {scan['synthetic_or_test_count']} synthetic/test (all auto-redacted; zero credential reuse)",
            res,
        )
        cands = 0
        for f in scan["findings"][:10]:
            if f["exposure_type"] == "potentially_sensitive_secret":
                _emit_candidate_finding(
                    core,
                    methodology_id="secret_scanning",
                    finding_class="exposed_secret",
                    title=f"Exposed {f['pattern_name']} in Public Asset ({f['redacted_value']})",
                    severity=f["severity"],
                    cwe=f["cwe"],
                    endpoint=urllib.parse.urlparse(f["source_url"]).path or "/" if f["source_url"].startswith("http") else f["source_url"],
                    tool_used=f["detector"],
                    evidence_id=ev_id,
                    evidence_excerpt=f"[{f['exposure_type']}] {f['source_url']}:{f['line_number']} -> {f['redacted_value']} (auto_use_prohibited=true)",
                    remediation="Rotate and revoke the exposed secret immediately, remove it from public assets, and load secrets strictly server-side.",
                    requires_impact_review=True,
                )
                cands += 1
        return {
            "summary": f"Passive secret scan ({exec_path}): {len(assets)} asset(s), {scan['sensitive_count']} sensitive, {scan['synthetic_or_test_count']} synthetic/test (redacted)",
            "items": scan["total_matches"],
            "candidates": cands,
            "execution_path": exec_path,
            "tools": sorted(set(tools_invoked)),
            "evidence_id": ev_id,
        }

    def h_package_integrity(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        sri_checks: list[dict[str, Any]] = []
        unpinned_cdn: list[dict[str, Any]] = []
        lockfile_checks: list[dict[str, Any]] = []
        exec_paths: list[str] = []

        # 1. Remote Web Subresource Integrity (SRI) & CDN version pinning check
        if str(core.manifest.seed_url or "").startswith(("http://", "https://")):
            exec_paths.append("remote_web")
            root = _http_get(core.manifest.seed_url)
            if root.get("ok") and root.get("body"):
                seed_host = urllib.parse.urlparse(core.manifest.seed_url).hostname or ""
                for tag in _SCRIPT_TAG_RE.findall(root["body"]) + _LINK_TAG_RE.findall(root["body"]):
                    m_src = _SRC_ATTR_RE.search(tag)
                    if not m_src:
                        continue
                    ref = m_src.group(1)
                    abs_u = urllib.parse.urljoin(core.manifest.seed_url, ref)
                    ref_host = urllib.parse.urlparse(abs_u).hostname or ""
                    is_external = bool(ref_host and ref_host != seed_host)
                    has_sri = bool(_INTEGRITY_ATTR_RE.search(tag))
                    if is_external:
                        is_unpinned = bool(re.search(r"(@latest|/latest/|@\d+(?:/|$))", abs_u, re.I))
                        sri_checks.append({
                            "asset": abs_u,
                            "has_sri": has_sri,
                            "insecure_http": abs_u.startswith("http://"),
                            "unpinned_version": is_unpinned,
                        })
                        if is_unpinned:
                            unpinned_cdn.append({"asset": abs_u, "reason": "unpinned_cdn_tag"})

        # 2. Local lockfile hash integrity verification if local repo configured
        local_dir = _resolve_local_dir(core)
        if local_dir:
            exec_paths.append("local_repo")
            for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum", "requirements.txt"):
                p = local_dir / lf
                if p.is_file():
                    txt = p.read_text(encoding="utf-8", errors="ignore")[:200000]
                    has_hashes = bool(re.search(r"(sha512-|sha256-|sha384-|h1:|--hash=)", txt))
                    lockfile_checks.append({"file": lf, "present": True, "has_cryptographic_hashes": has_hashes})

        exec_path = "+".join(exec_paths) if exec_paths else "remote_web"
        res = {
            "methodology_id": "package_integrity_review",
            "execution_path": exec_path,
            "external_assets_checked": len(sri_checks),
            "missing_sri_count": sum(1 for x in sri_checks if not x["has_sri"]),
            "unpinned_cdn_count": len(unpinned_cdn),
            "sri_checks": sri_checks[:30],
            "local_dir": str(local_dir) if local_dir else "",
            "lockfile_checks": lockfile_checks,
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "package_sri_integrity", f"Checked {len(sri_checks)} external CDN asset(s) & {len(lockfile_checks)} lockfile(s) ({exec_path})", res)
        cands = 0
        missing_sri = [x for x in sri_checks if not x["has_sri"]]
        if missing_sri:
            _emit_candidate_finding(
                core,
                methodology_id="package_integrity_review",
                finding_class="sri_missing",
                title=f"External Script/Stylesheet Loaded Without Subresource Integrity ({len(missing_sri)} asset(s))",
                severity="low",
                cwe="CWE-353",
                endpoint="/",
                tool_used="package_sri_integrity",
                evidence_id=ev_id,
                evidence_excerpt=f"External assets missing integrity= attribute: {[x['asset'] for x in missing_sri[:5]]}",
                remediation="Add cryptographic Subresource Integrity (integrity='sha384-...') and crossorigin='anonymous' to all external CDN scripts and stylesheets.",
            )
            cands = 1
        return {"summary": f"Package integrity audit ({exec_path}) checked {len(sri_checks)} external asset(s) & {len(lockfile_checks)} lockfile(s)", "items": len(sri_checks) + len(lockfile_checks), "candidates": cands, "execution_path": exec_path, "evidence_id": ev_id}

    def h_exposed_dev_deps(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        artifacts = _fetch_public_supply_artifacts(core)
        exposed: list[dict[str, Any]] = []
        dev_packages_found: list[str] = []
        for art in artifacts:
            exposed.append({
                "path": art["path"],
                "url": art["url"],
                "status": 200,
                "content_type": art["content_type"],
                "size": art["size"],
            })
            if art["path"].endswith("package.json") and art["content"].lstrip().startswith("{"):
                try:
                    pj = json.loads(art["content"])
                    for dk, dv in (pj.get("devDependencies") or {}).items():
                        dev_packages_found.append(f"{dk}@{dv}")
                except Exception:
                    pass

        corpus = _fetch_client_corpus(core)
        dev_signals: list[dict[str, Any]] = []
        for item in corpus:
            if "sourceMappingURL=" in item["content"]:
                dev_signals.append({"url": item["url"], "indicator": "sourceMappingURL_present"})
            if "NODE_ENV" in item["content"] and "development" in item["content"]:
                dev_signals.append({"url": item["url"], "indicator": "development_build_marker"})
            if "webpackHotUpdate" in item["content"] or "@vite/client" in item["content"]:
                dev_signals.append({"url": item["url"], "indicator": "dev_hmr_client_shipped"})

        res = {
            "methodology_id": "exposed_dev_dependencies",
            "execution_path": "remote_web",
            "exposed_manifests": exposed,
            "dev_dependencies_disclosed": dev_packages_found[:40],
            "dev_build_signals": dev_signals,
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "dev_artifact_audit", f"Checked public manifests/SBOMs ({len(exposed)} exposed) & JS dev signals ({len(dev_signals)})", res)
        cands = 0
        for ex in exposed[:4]:
            _emit_candidate_finding(
                core,
                methodology_id="exposed_dev_dependencies",
                finding_class="dev_manifest",
                title=f"Exposed Public Manifest / Build Artifact ({ex['path']})",
                severity="low",
                cwe="CWE-200",
                endpoint=ex["path"],
                tool_used="dev_artifact_audit",
                evidence_id=ev_id,
                evidence_excerpt=f"HTTP 200 ({ex['content_type']}, {ex['size']}B) serving {ex['path']}",
                remediation="Block public web server access to package manifests, lockfiles, SBOMs, and development artifacts.",
            )
            cands += 1
        return {"summary": f"Exposed dev-dependency check: {len(exposed)} manifest/artifact(s), {len(dev_signals)} dev signal(s)", "items": len(exposed) + len(dev_signals), "candidates": cands, "execution_path": "remote_web", "evidence_id": ev_id}

    def h_lockfile_analysis(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        """Repository-only lockfile analysis (strictly reports BLOCKED_CONFIG without local_source_dir)."""
        local_dir = _resolve_local_dir(core)
        if not local_dir:
            return {
                "status": "blocked_config",
                "missing_input": "local_source_dir",
                "summary": "BLOCKED_CONFIG: lockfile_analysis requires a local source repository (`local_source_dir` or `strix -t /path/to/repo`).",
            }
        lockfiles: list[dict[str, Any]] = []
        for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum", "Pipfile.lock", "composer.lock"):
            p = local_dir / lf
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="ignore")[:300000]
                has_hashes = bool(re.search(r"(sha512-|sha256-|sha384-|h1:)", txt))
                lockfiles.append({"file": lf, "size": p.stat().st_size, "has_integrity_hashes": has_hashes})

        osv_bin = shutil.which("osv-scanner")
        osv_vulns = 0
        if osv_bin:
            rc, out, _ = _run_cmd([osv_bin, "scan", "--format", "json", "-r", str(local_dir)], timeout=30)
            if out.strip().startswith("{"):
                try:
                    data = json.loads(out)
                    for r in (data.get("results") or []):
                        for pe in (r.get("packages") or []):
                            osv_vulns += len(pe.get("vulnerabilities") or [])
                except Exception:
                    pass

        res = {
            "methodology_id": "lockfile_analysis",
            "execution_path": "local_repo",
            "local_dir": str(local_dir),
            "lockfiles": lockfiles,
            "osv_vulnerabilities": osv_vulns,
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", str(local_dir), "osv-scanner/lockfile_audit", f"Lockfile analysis: {len(lockfiles)} lockfile(s), {osv_vulns} OSV finding(s)", res)
        return {"summary": f"Lockfile analysis parsed {len(lockfiles)} lockfile(s) & {osv_vulns} OSV finding(s)", "items": len(lockfiles) + osv_vulns, "execution_path": "local_repo", "tools": ["osv-scanner"] if osv_bin else ["python3"], "evidence_id": ev_id}

    def h_container_images(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        """Container/Dockerfile vulnerability audit (strictly reports BLOCKED_CONFIG without container_image or local_source_dir)."""
        img_ref, local_dir = _resolve_container_input(core)
        if not img_ref and not local_dir:
            return {
                "status": "blocked_config",
                "missing_input": "container_image",
                "summary": "BLOCKED_CONFIG: container_image_vulnerabilities requires `container_image` or `local_source_dir` containing Dockerfiles.",
            }

        dockerfiles = list(local_dir.rglob("Dockerfile*"))[:10] if local_dir else []
        findings: list[dict[str, Any]] = []
        for df in dockerfiles:
            txt = df.read_text(encoding="utf-8", errors="ignore")
            for ln in txt.splitlines():
                s = ln.strip()
                if s.upper().startswith("FROM ") and (":latest" in s.lower() or (len(s.split()) > 1 and ":" not in s.split()[1])):
                    findings.append({"file": str(df.relative_to(local_dir)), "issue": "unpinned_base_image", "detail": s[:120]})
            if "USER " not in txt.upper():
                findings.append({"file": str(df.relative_to(local_dir)), "issue": "missing_non_root_user", "detail": "No USER directive found"})

        trivy_bin = shutil.which("trivy")
        trivy_misconfigs = 0
        if trivy_bin and local_dir:
            rc, out, _ = _run_cmd([trivy_bin, "config", "--format", "json", "--quiet", str(local_dir)], timeout=45)
            if rc == 0 and out.strip().startswith("{"):
                try:
                    data = json.loads(out)
                    for r in (data.get("Results") or []):
                        trivy_misconfigs += len(r.get("Misconfigurations") or [])
                except Exception:
                    pass

        target_ref = img_ref or str(local_dir)
        exec_path = "container_image" if img_ref else "local_repo"
        res = {"methodology_id": "container_image_vulnerabilities", "execution_path": exec_path, "container_image": img_ref, "local_dir": str(local_dir) if local_dir else "", "dockerfiles": len(dockerfiles), "static_findings": findings, "trivy_misconfigurations": trivy_misconfigs}
        ev_id = _archive(core, state_ctx, "AG-10", "P05", target_ref, "trivy/dockerfile_audit", f"Container audit ({exec_path}): {len(dockerfiles)} Dockerfile(s), {len(findings)} static issue(s), {trivy_misconfigs} trivy misconfig(s)", res)
        cands = 0
        if findings or trivy_misconfigs > 0:
            _emit_candidate_finding(
                core,
                methodology_id="container_image_vulnerabilities",
                finding_class="container_iac",
                title=f"Container Hardening / IaC Misconfiguration ({len(findings)} static, {trivy_misconfigs} Trivy)",
                severity="medium",
                cwe="CWE-250",
                endpoint=target_ref,
                tool_used="trivy/dockerfile_audit",
                evidence_id=ev_id,
                evidence_excerpt=json.dumps(findings[:5], default=str),
                remediation="Pin container base images to immutable digests and run workloads as a non-root USER.",
            )
            cands = 1
        return {"summary": f"Container image & Dockerfile audit checked {len(dockerfiles)} file(s) ({len(findings)} static, {trivy_misconfigs} trivy)", "items": len(findings) + trivy_misconfigs, "candidates": cands, "execution_path": exec_path, "tools": ["trivy"] if trivy_bin else ["python3"], "evidence_id": ev_id}

    def h_infra_dependencies(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        """Infrastructure-as-Code dependency review (strictly reports BLOCKED_CONFIG without infra_source_dir or local_source_dir)."""
        infra_dir = _resolve_infra_dir(core)
        if not infra_dir:
            return {
                "status": "blocked_config",
                "missing_input": "infra_source_dir",
                "summary": "BLOCKED_CONFIG: infra_dependency_review requires `infra_source_dir` or `local_source_dir` containing IaC manifests.",
            }
        iac_files = [
            str(p.relative_to(infra_dir))
            for p in list(infra_dir.rglob("*"))[:200]
            if p.is_file() and (p.suffix.lower() in (".tf", ".tfvars", ".yaml", ".yml") or p.name.startswith("Dockerfile"))
        ]
        trivy_bin = shutil.which("trivy")
        trivy_misconfigs = 0
        if trivy_bin:
            rc, out, _ = _run_cmd([trivy_bin, "config", "--format", "json", "--quiet", str(infra_dir)], timeout=45)
            if rc == 0 and out.strip().startswith("{"):
                try:
                    data = json.loads(out)
                    for r in (data.get("Results") or []):
                        trivy_misconfigs += len(r.get("Misconfigurations") or [])
                except Exception:
                    pass
        res = {
            "methodology_id": "infra_dependency_review",
            "execution_path": "infra_source",
            "infra_dir": str(infra_dir),
            "iac_files": iac_files[:50],
            "trivy_misconfigurations": trivy_misconfigs,
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", str(infra_dir), "trivy/iac_audit", f"IaC dependency review: {len(iac_files)} file(s), {trivy_misconfigs} Trivy finding(s)", res)
        return {"summary": f"Infrastructure dependency review scanned {len(iac_files)} IaC file(s) ({trivy_misconfigs} Trivy findings)", "items": len(iac_files) + trivy_misconfigs, "execution_path": "infra_source", "tools": ["trivy"] if trivy_bin else ["python3"], "evidence_id": ev_id}

    def h_license_supply_chain(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        """Local repository license & SBOM inventory (strictly reports BLOCKED_CONFIG without local_source_dir)."""
        local_dir = _resolve_local_dir(core)
        if not local_dir:
            return {
                "status": "blocked_config",
                "missing_input": "local_source_dir",
                "summary": "BLOCKED_CONFIG: license_supply_chain_inventory requires `local_source_dir` for complete license & SBOM inventory.",
            }

        manifests: list[dict[str, Any]] = []
        pkg_json = local_dir / "package.json"
        if pkg_json.is_file():
            try:
                pj = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
                manifests.append({
                    "ecosystem": "npm",
                    "file": "package.json",
                    "project_license": pj.get("license", "UNSPECIFIED"),
                    "dependencies_count": len(pj.get("dependencies") or {}),
                    "dev_dependencies_count": len(pj.get("devDependencies") or {}),
                })
            except Exception:
                pass
        req_txt = local_dir / "requirements.txt"
        if req_txt.is_file():
            pkgs = [ln.strip() for ln in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#")]
            manifests.append({"ecosystem": "pypi", "file": "requirements.txt", "dependencies_count": len(pkgs), "unpinned_count": sum(1 for x in pkgs if "==" not in x)})
        pyproj = local_dir / "pyproject.toml"
        if pyproj.is_file():
            manifests.append({"ecosystem": "pypi", "file": "pyproject.toml", "present": True})

        trivy_components = 0
        trivy_bin = shutil.which("trivy")
        if trivy_bin:
            rc_sb, out_sb, _ = _run_cmd([trivy_bin, "fs", "--format", "cyclonedx", "--quiet", str(local_dir)], timeout=35)
            if rc_sb == 0 and out_sb.strip().startswith("{"):
                try:
                    sbom = json.loads(out_sb)
                    trivy_components = len(sbom.get("components") or [])
                except Exception:
                    pass

        res = {"methodology_id": "license_supply_chain_inventory", "execution_path": "local_repo", "local_dir": str(local_dir), "manifests": manifests, "manifest_count": len(manifests), "trivy_sbom_components": trivy_components}
        ev_id = _archive(core, state_ctx, "AG-10", "P05", str(local_dir), "trivy/sbom_license_audit", f"Supply-chain license/SBOM inventory: {len(manifests)} manifest(s), {trivy_components} CycloneDX component(s)", res)
        return {"summary": f"License & SBOM inventory parsed {len(manifests)} manifest(s) & {trivy_components} Trivy CycloneDX component(s)", "items": len(manifests) + trivy_components, "execution_path": "local_repo", "tools": ["trivy"] if trivy_bin else ["python3"], "evidence_id": ev_id}

    return {
        "audit_browser_storage_security": h_browser_storage,
        "audit_local_storage_exposure": h_local_storage,
        "audit_session_storage_exposure": h_session_storage,
        "audit_postmessage_security": h_postmessage,
        "audit_package_integrity": h_package_integrity,
        "audit_exposed_dev_dependencies": h_exposed_dev_deps,
        "audit_container_images": h_container_images,
        "audit_license_supply_chain": h_license_supply_chain,
        "audit_remote_dependency_inventory": h_remote_dependency_inventory,
        "audit_dependency_vulnerabilities": h_dependency_vulnerabilities,
        "audit_outdated_packages": h_outdated_packages,
        "audit_supply_chain_cve_mapping": h_supply_chain_cve_mapping,
        "audit_secret_scanning": h_secret_scanning,
        "audit_lockfile_analysis": h_lockfile_analysis,
        "audit_infra_dependencies": h_infra_dependencies,
    }
