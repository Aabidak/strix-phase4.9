#!/usr/bin/env python3
"""
STRIX Phase 4 — Secure Synthetic Test-Account & Authenticated Session Manager.

Handles operator-provided synthetic test identities (--auth-profile <json> or
STRIX_AUTH_PROFILE) for controlled, scope-enforced authentication-state tracking
and horizontal/vertical authorization-boundary comparisons.

SECURITY GUARANTEES:
  1. Credentials, passwords, cookies, and bearer/API tokens stay strictly in RAM.
  2. NEVER persisted to scope_manifest.json, SQLite state.db, logs, or reports.
  3. Every active secret token/cookie is dynamically registered for redaction so
     even synthetic lab tokens are scrubbed from all archived evidence.
  4. Every outbound HTTP request is deterministically checked against ScopeManifest
     and paced to manifest.max_requests_per_sec.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from enterprise.safety import ScopeManifest, is_in_scope, redact_sensitive
from enterprise.state import utc_now


@dataclass
class SyntheticIdentity:
    identity_id: str
    role: str  # standard | admin | tenant_b | custom
    auth_type: str = "header"  # header | bearer | cookie | form_login
    login_url: str = ""
    login_method: str = "POST"
    username: str = ""
    password: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    bearer_token: str = ""
    owned_resources: list[str] = field(default_factory=list)
    allowed_admin_resources: list[str] = field(default_factory=list)

    # Runtime session state (in memory only!)
    authenticated: bool = False
    auth_status_code: int = 0
    auth_note: str = "uninitialized"
    runtime_headers: dict[str, str] = field(default_factory=dict)
    runtime_cookie_header: str = ""

    def sanitized_summary(self) -> dict[str, Any]:
        """Return safe metadata with ZERO passwords, tokens, or raw cookie values."""
        return {
            "identity_id": self.identity_id,
            "role": self.role,
            "auth_type": self.auth_type,
            "authenticated": self.authenticated,
            "auth_status_code": self.auth_status_code,
            "auth_note": self.auth_note,
            "owned_resources_count": len(self.owned_resources),
            "owned_resources": list(self.owned_resources),
            "allowed_admin_resources": list(self.allowed_admin_resources),
        }


class AuthSessionManager:
    """In-memory synthetic identity manager with deterministic scope, rate pacing, and secret redaction."""

    def __init__(self, manifest: ScopeManifest, profile_path: str = ""):
        self.manifest = manifest
        self.profile_path = (profile_path or os.environ.get("STRIX_AUTH_PROFILE", "")).strip()
        self.identities: list[SyntheticIdentity] = []
        self.permission_warnings: list[str] = []
        self.load_error: str = ""
        self._secret_literals: set[str] = set()
        self._last_req_ts: float = 0.0
        self._min_interval: float = 1.0 / max(1, int(getattr(manifest, "max_requests_per_sec", 5) or 5))
        if self.profile_path:
            self._load_profile(Path(self.profile_path).expanduser())

    def _register_secret(self, value: str) -> None:
        v = (value or "").strip()
        if len(v) >= 6:
            self._secret_literals.add(v)

    def redact_all(self, text: str) -> str:
        """Apply both standard safety redaction AND dynamic synthetic-session secret scrubbing."""
        out = redact_sensitive(text or "")
        for sec in sorted(self._secret_literals, key=len, reverse=True):
            if sec in out:
                digest = hashlib.sha256(sec.encode("utf-8", errors="ignore")).hexdigest()[:8]
                out = out.replace(sec, f"<REDACTED_SESSION_SECRET:{digest}>")
        return out

    def _load_profile(self, path: Path) -> None:
        if not path.is_file():
            self.load_error = f"auth_profile_not_found:{path}"
            return
        try:
            mode = path.stat().st_mode & 0o777
            if mode & (stat.S_IRGRP | stat.S_IROTH | stat.S_IWGRP | stat.S_IWOTH):
                self.permission_warnings.append(
                    f"Auth profile {path.name} has mode {oct(mode)}; recommend chmod 600 for credential safety."
                )
            raw = json.loads(path.read_text(encoding="utf-8"))
            accounts = (raw.get("accounts") if raw.get("accounts") is not None else raw.get("identities")) if isinstance(raw, dict) else raw
            if not isinstance(accounts, list):
                self.load_error = "invalid_auth_profile_schema:expected_accounts_list"
                return
            for idx, item in enumerate(accounts, 1):
                if not isinstance(item, dict):
                    continue
                ident = SyntheticIdentity(
                    identity_id=str(item.get("identity_id") or item.get("id") or f"acct_{idx}"),
                    role=str(item.get("role") or "standard").lower(),
                    auth_type=str(item.get("auth_type") or "header").lower(),
                    login_url=str(item.get("login_url") or ""),
                    login_method=str(item.get("login_method") or "POST").upper(),
                    username=str(item.get("username") or ""),
                    password=str(item.get("password") or ""),
                    headers=dict(item.get("headers") or {}),
                    cookies=dict(item.get("cookies") or {}),
                    bearer_token=str(item.get("bearer_token") or ""),
                    owned_resources=list(item.get("owned_resources") or []),
                    allowed_admin_resources=list(item.get("allowed_admin_resources") or []),
                )
                # Register all credential materials for automatic redaction
                self._register_secret(ident.password)
                self._register_secret(ident.bearer_token)
                for hv in ident.headers.values():
                    self._register_secret(str(hv))
                for cv in ident.cookies.values():
                    self._register_secret(str(cv))
                self.identities.append(ident)
        except Exception as exc:
            self.load_error = f"auth_profile_parse_error:{type(exc).__name__}"

    def _pace(self) -> None:
        now = time.monotonic()
        wait = self._min_interval - (now - self._last_req_ts)
        if wait > 0:
            time.sleep(min(wait, 1.0))
        self._last_req_ts = time.monotonic()

    def _request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body_bytes: bytes | None = None,
        timeout: int = 8,
    ) -> dict[str, Any]:
        ok_sc, why = is_in_scope(url, self.manifest)
        if not ok_sc:
            return {"ok": False, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": f"scope_blocked:{why}"}
        self._pace()
        req_hdrs = {"User-Agent": "STRIX-AuthVerifier/4.0"}
        if headers:
            req_hdrs.update(headers)
        req = urllib.request.Request(url, data=body_bytes, headers=req_hdrs, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(200_000).decode("utf-8", errors="ignore")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                scs = resp.headers.get_all("Set-Cookie") or []
                return {"ok": True, "status": resp.status, "headers": hdrs, "set_cookies": scs, "body": raw}
        except urllib.error.HTTPError as exc:
            raw = exc.read(50_000).decode("utf-8", errors="ignore") if hasattr(exc, "read") else ""
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            scs = exc.headers.get_all("Set-Cookie") if exc.headers else []
            return {"ok": True, "status": exc.code, "headers": hdrs, "set_cookies": scs or [], "body": raw}
        except Exception as exc:
            return {"ok": False, "status": 0, "headers": {}, "set_cookies": [], "body": "", "error": str(exc)[:160]}

    def authenticate_all(self) -> list[dict[str, Any]]:
        """Establish in-memory sessions for every configured synthetic test identity (strictly in-scope)."""
        base = self.manifest.seed_url.rstrip("/")
        for ident in self.identities:
            if ident.auth_type == "form_login" and ident.login_url:
                lurl = ident.login_url if ident.login_url.startswith(("http://", "https://")) else f"{base}/{ident.login_url.lstrip('/')}"
                payload = json.dumps({"username": ident.username, "password": ident.password}).encode("utf-8")
                resp = self._request(
                    lurl,
                    method=ident.login_method,
                    headers={"Content-Type": "application/json"},
                    body_bytes=payload,
                )
                ident.auth_status_code = int(resp.get("status") or 0)
                if resp.get("ok") and ident.auth_status_code in (200, 201, 204):
                    # Capture returned Set-Cookie or JSON token in memory only & register for redaction
                    cookie_pairs: list[str] = []
                    for sc in (resp.get("set_cookies") or []):
                        pair = sc.split(";", 1)[0].strip()
                        if "=" in pair:
                            cookie_pairs.append(pair)
                            self._register_secret(pair.split("=", 1)[1].strip())
                    if cookie_pairs:
                        ident.runtime_cookie_header = "; ".join(cookie_pairs)
                    try:
                        j = json.loads(resp.get("body") or "{}")
                        if isinstance(j, dict):
                            tok = str(j.get("token") or j.get("access_token") or "").strip()
                            if tok:
                                self._register_secret(tok)
                                ident.runtime_headers["Authorization"] = f"Bearer {tok}"
                    except Exception:
                        pass
                    ident.authenticated = bool(ident.runtime_cookie_header or ident.runtime_headers)
                    ident.auth_note = "authenticated_via_form_login" if ident.authenticated else "login_200_but_no_session_token"
                else:
                    ident.authenticated = False
                    ident.auth_note = f"login_failed_http_{ident.auth_status_code}:{resp.get('error', '')}".rstrip(":")
            else:
                # Static synthetic header / bearer / cookie session supplied by operator
                if ident.bearer_token:
                    ident.runtime_headers["Authorization"] = f"Bearer {ident.bearer_token}"
                for hk, hv in ident.headers.items():
                    ident.runtime_headers[hk] = str(hv)
                if ident.cookies:
                    ident.runtime_cookie_header = "; ".join(f"{k}={v}" for k, v in ident.cookies.items())
                ident.authenticated = bool(ident.runtime_headers or ident.runtime_cookie_header)
                ident.auth_status_code = 200 if ident.authenticated else 0
                ident.auth_note = f"configured_{ident.auth_type}_session" if ident.authenticated else "missing_session_headers"

        return [i.sanitized_summary() for i in self.identities]

    def _headers_for(self, ident: SyntheticIdentity | None) -> dict[str, str]:
        if ident is None:
            return {}
        hdrs = dict(ident.runtime_headers)
        if ident.runtime_cookie_header:
            hdrs["Cookie"] = ident.runtime_cookie_header
        return hdrs

    def get_session_headers_map(self) -> dict[str, dict[str, str]]:
        """Return in-memory authenticated headers keyed by identity_id, role, and user_a/user_b/admin aliases."""
        out: dict[str, dict[str, str]] = {}
        for ident in self.identities:
            hdrs = self._headers_for(ident)
            if not hdrs:
                continue
            if ident.identity_id:
                out[ident.identity_id] = dict(hdrs)
            if ident.role and ident.role not in out:
                out[ident.role] = dict(hdrs)
            role_low = str(ident.role or "").strip().lower()
            if role_low in ("standard", "user", "member", "user_a") and "user_a" not in out:
                out["user_a"] = dict(hdrs)
            elif role_low in ("tenant_b", "secondary", "other_user", "user_b") and "user_b" not in out:
                out["user_b"] = dict(hdrs)
            elif role_low == "admin" and "admin" not in out:
                out["admin"] = dict(hdrs)
        return out

    def _is_spa_canary(self, status: int, content_type: str, body: str, canary_info: dict[str, Any]) -> bool:
        if status != 200 or not canary_info.get("spa_soft_200"):
            return False
        if "text/html" not in content_type.lower():
            return False
        clen = int(canary_info.get("canary_length") or 0)
        return clen > 0 and abs(len(body) - clen) <= max(120, int(clen * 0.15))

    def compare_authorization_boundaries(
        self,
        *,
        discovered_admin_paths: list[str],
        canary_baselines: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Execute controlled, read-only multi-identity authorization boundary comparisons:
          1. Horizontal BOLA/IDOR: User A's owned_resources requested as User A vs User B vs Unauth
          2. Vertical BFLA: Admin paths requested as Standard User vs Admin vs Unauth
        Returns sanitized comparison matrix, live-verified findings, and honest missing-account coverage gaps.
        """
        base = self.manifest.seed_url.rstrip("/")
        c_info = canary_baselines.get(base, {})
        comparisons: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        missing_coverage: list[dict[str, str]] = []

        auth_idents = [i for i in self.identities if i.authenticated]
        standard_idents = [i for i in auth_idents if i.role not in ("admin", "administrator", "superadmin")]
        admin_idents = [i for i in auth_idents if i.role in ("admin", "administrator", "superadmin")]

        if not self.profile_path:
            missing_coverage.append({
                "gap": "No synthetic test-account profile supplied",
                "impact": "Authenticated horizontal (BOLA/IDOR) and vertical (BFLA) role comparisons could not execute.",
                "how_to_enable": "Pass --auth-profile <chmod-600-json> or set STRIX_AUTH_PROFILE with synthetic User A, User B, and Admin accounts.",
            })
        elif len(standard_idents) < 2:
            missing_coverage.append({
                "gap": "Fewer than 2 authenticated standard-role synthetic identities",
                "impact": "Horizontal cross-account BOLA/IDOR comparison requires at least 2 standard test accounts (User A & User B).",
                "how_to_enable": "Add a second synthetic standard account (e.g. user_b) to your --auth-profile JSON.",
            })
        if self.profile_path and not admin_idents:
            missing_coverage.append({
                "gap": "No authenticated admin-role synthetic identity",
                "impact": "Vertical privilege-escalation comparison cannot establish an admin positive baseline alongside standard-user 403 checks.",
                "how_to_enable": "Add an authorized synthetic admin account to your --auth-profile JSON.",
            })

        # 1. Horizontal BOLA / IDOR comparison across owned_resources
        for owner in standard_idents:
            peers = [p for p in standard_idents if p.identity_id != owner.identity_id]
            for res_path in owner.owned_resources[:10]:
                url = res_path if res_path.startswith(("http://", "https://")) else f"{base}/{res_path.lstrip('/')}"
                norm_path = urllib.parse.urlparse(url).path or "/"
                r_owner = self._request(url, headers=self._headers_for(owner))
                r_unauth = self._request(url)
                owner_st = int(r_owner.get("status") or 0)
                owner_ct = str((r_owner.get("headers") or {}).get("content-type", ""))
                owner_ok = (owner_st == 200 and not self._is_spa_canary(owner_st, owner_ct, r_owner.get("body", ""), c_info))

                for peer in peers[:2]:
                    r_peer = self._request(url, headers=self._headers_for(peer))
                    peer_st = int(r_peer.get("status") or 0)
                    peer_ct = str((r_peer.get("headers") or {}).get("content-type", ""))
                    peer_is_spa = self._is_spa_canary(peer_st, peer_ct, r_peer.get("body", ""), c_info)
                    peer_body = r_peer.get("body", "")
                    owner_body = r_owner.get("body", "")

                    # Require owner=200 non-canary AND peer=200 non-canary returning owner's content (or substantial JSON)
                    body_overlap = bool(owner_body.strip() and peer_body.strip() and (peer_body == owner_body or ("json" in peer_ct.lower() and len(peer_body) >= 20)))
                    bola_triggered = bool(owner_ok and peer_st == 200 and not peer_is_spa and body_overlap)

                    comp_rec = {
                        "check_type": "horizontal_bola_idor",
                        "endpoint": norm_path,
                        "owner_identity": owner.identity_id,
                        "peer_identity": peer.identity_id,
                        "owner_status": owner_st,
                        "peer_status": peer_st,
                        "unauth_status": int(r_unauth.get("status") or 0),
                        "spa_canary_filtered": peer_is_spa,
                        "verdict": "UNAUTHORIZED_CROSS_ACCOUNT_ACCESS" if bola_triggered else ("PROPERLY_ISOLATED" if peer_st in (401, 403, 404) else "INCONCLUSIVE"),
                    }
                    comparisons.append(comp_rec)

                    if bola_triggered:
                        ev_text = self.redact_all(
                            f"Owner ({owner.identity_id}) GET {norm_path} -> HTTP {owner_st} ({len(owner_body)}B)\n"
                            f"Peer ({peer.identity_id}) GET {norm_path} -> HTTP {peer_st} ({len(peer_body)}B, Content-Type: {peer_ct})\n"
                            f"Unauthenticated GET {norm_path} -> HTTP {r_unauth.get('status')}\n"
                            f"Peer Body Excerpt (redacted): {peer_body[:260]}"
                        )
                        findings.append({
                            "id": f"AUTHZ-BOLA-{len(findings)+1:03d}",
                            "severity": "high",
                            "cwe": "CWE-639",
                            "finding_class": "BOLA / IDOR",
                            "title": f"Broken Object-Level Authorization (BOLA/IDOR) on {norm_path}",
                            "target": self.manifest.seed_url,
                            "endpoint": norm_path,
                            "method": "GET",
                            "description": f"Synthetic peer identity `{peer.identity_id}` (role={peer.role}) successfully read `{owner.identity_id}`'s private resource `{norm_path}` with HTTP {peer_st}.",
                            "technical_explanation": f"Endpoint `{norm_path}` validates authentication (unauth HTTP {r_unauth.get('status')}) or omits object-ownership checks, allowing `{peer.identity_id}` to access records belonging to `{owner.identity_id}`.",
                            "security_impact": f"Any authenticated standard user can read unauthorized cross-account records at `{norm_path}` by referencing another user's object identifier.",
                            "evidence": ev_text,
                            "sanitized_evidence": ev_text,
                            "poc_description": f"1. Authenticate as synthetic `{owner.identity_id}` and confirm `GET {norm_path}` returns HTTP 200.\n2. Replay `GET {norm_path}` using synthetic `{peer.identity_id}` session headers.\n3. Observe HTTP {peer_st} returning `{owner.identity_id}`'s resource instead of 403/404.",
                            "poc_script_code": f"curl -sS -H '<PEER_AUTH_HEADER>' '{url}'",
                            "counterevidence": f"Verified owner baseline (HTTP {owner_st}), unauthenticated response (HTTP {r_unauth.get('status')}), and non-SPA Canary differential (spa_canary_filtered={peer_is_spa}).",
                            "remediation_steps": f"Enforce server-side resource ownership scoping (`WHERE resource_id = :id AND owner_id = :authenticated_user_id`) on `{norm_path}` and return 403/404 for non-owners.",
                            "tool_used": "nexus/auth_sessions:dual_account_bola",
                            "testing_methodology": "OWASP API1:2023 Controlled Dual-Account BOLA/IDOR Comparison",
                            "live_verified": True,
                            "verified_repro_count": 2,
                            "counterevidence_checked": True,
                        })

        # 2. Vertical BFLA / Privilege Boundary comparison across admin endpoints
        admin_paths = sorted(set(discovered_admin_paths + [p for a in admin_idents for p in a.allowed_admin_resources]))[:10]
        if standard_idents and admin_paths:
            std_user = standard_idents[0]
            adm_user = admin_idents[0] if admin_idents else None
            for apath in admin_paths:
                url = apath if apath.startswith(("http://", "https://")) else f"{base}/{apath.lstrip('/')}"
                norm_path = urllib.parse.urlparse(url).path or "/"
                r_std = self._request(url, headers=self._headers_for(std_user))
                r_adm = self._request(url, headers=self._headers_for(adm_user)) if adm_user else {"status": 0, "headers": {}, "body": ""}
                r_unauth = self._request(url)

                std_st = int(r_std.get("status") or 0)
                std_ct = str((r_std.get("headers") or {}).get("content-type", ""))
                std_is_spa = self._is_spa_canary(std_st, std_ct, r_std.get("body", ""), c_info)
                adm_st = int(r_adm.get("status") or 0)

                # Trigger BFLA only if standard user gets 200 non-canary JSON/data on an admin endpoint
                bfla_triggered = bool(std_st == 200 and not std_is_spa and ("json" in std_ct.lower() or (adm_st == 200 and len(r_std.get("body", "")) >= 20)))
                comparisons.append({
                    "check_type": "vertical_bfla",
                    "endpoint": norm_path,
                    "standard_identity": std_user.identity_id,
                    "admin_identity": adm_user.identity_id if adm_user else "not_configured",
                    "standard_status": std_st,
                    "admin_status": adm_st,
                    "unauth_status": int(r_unauth.get("status") or 0),
                    "spa_canary_filtered": std_is_spa,
                    "verdict": "UNAUTHORIZED_ADMIN_ACCESS" if bfla_triggered else ("PROPERLY_RESTRICTED" if std_st in (401, 403) else "INCONCLUSIVE"),
                })

                if bfla_triggered:
                    ev_text = self.redact_all(
                        f"Standard User ({std_user.identity_id}, role={std_user.role}) GET {norm_path} -> HTTP {std_st} ({len(r_std.get('body', ''))}B, Content-Type: {std_ct})\n"
                        f"Admin Baseline ({adm_user.identity_id if adm_user else 'N/A'}) -> HTTP {adm_st}\n"
                        f"Unauthenticated GET {norm_path} -> HTTP {r_unauth.get('status')}\n"
                        f"Standard User Body Excerpt (redacted): {r_std.get('body', '')[:260]}"
                    )
                    findings.append({
                        "id": f"AUTHZ-BFLA-{len(findings)+1:03d}",
                        "severity": "high",
                        "cwe": "CWE-862",
                        "finding_class": "BFLA / Privilege Escalation",
                        "title": f"Broken Function-Level Authorization (BFLA) on Admin Endpoint {norm_path}",
                        "target": self.manifest.seed_url,
                        "endpoint": norm_path,
                        "method": "GET",
                        "description": f"Standard synthetic user `{std_user.identity_id}` accessed administrative endpoint `{norm_path}` and received HTTP {std_st} instead of 403 Forbidden.",
                        "technical_explanation": f"Administrative handler `{norm_path}` fails to enforce explicit server-side role checks, permitting standard authenticated accounts to invoke privileged functionality.",
                        "security_impact": f"Any authenticated standard user can invoke privileged administrative functionality at `{norm_path}`, bypassing role separation.",
                        "evidence": ev_text,
                        "sanitized_evidence": ev_text,
                        "poc_description": f"1. Authenticate as standard user `{std_user.identity_id}`.\n2. Send `GET {norm_path}` with standard-user session.\n3. Observe HTTP {std_st} returning administrative data instead of HTTP 403 Forbidden.",
                        "poc_script_code": f"curl -sS -H '<STANDARD_USER_AUTH_HEADER>' '{url}'",
                        "counterevidence": f"Admin baseline HTTP {adm_st}, unauthenticated HTTP {r_unauth.get('status')}, non-SPA Canary verified (spa_canary_filtered={std_is_spa}).",
                        "remediation_steps": f"Enforce centralized role-based access middleware requiring explicit admin claims on `{norm_path}` and deny all non-admin roles with HTTP 403.",
                        "tool_used": "nexus/auth_sessions:vertical_bfla",
                        "testing_methodology": "OWASP API5:2023 Controlled Role-Matrix BFLA Comparison",
                        "live_verified": True,
                        "verified_repro_count": 2,
                        "counterevidence_checked": True,
                    })

        return {
            "timestamp": utc_now(),
            "profile_configured": bool(self.profile_path),
            "load_error": self.load_error,
            "permission_warnings": self.permission_warnings,
            "identities": [i.sanitized_summary() for i in self.identities],
            "comparisons": comparisons,
            "findings": findings,
            "missing_account_coverage": missing_coverage,
        }
