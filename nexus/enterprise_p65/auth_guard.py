#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.9.2 — Unified RBAC, Project-Scope & Strict Audit Chain Guard.

Centralizes Bearer authentication, `STRIX_REQUIRE_RBAC=1` enforcement, non-Bearer
rejection, cached `EnterpriseRBACManager` lookup, project-level isolation, and strict
Ed25519 + hash-chain verification across Phase 6.5, 6.6, 6.7, and 6.9 routers.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
from nexus.enterprise_p65.rbac_and_audit import EnterpriseAuditLedger, EnterpriseRBACManager

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))

_RBAC_LOCK = threading.Lock()
_RBAC_CACHE: dict[str, EnterpriseRBACManager] = {}


def default_p65_root() -> Path:
    env_p = os.environ.get("STRIX_P65_ENTERPRISE_ROOT", "").strip()
    if env_p:
        return Path(env_p)
    proj_root = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    if proj_root:
        return Path(proj_root) / "_enterprise_p65"
    return STRIX_HOME / "enterprise_p65_state"


def get_cached_rbac_manager(p65_root: Path | None = None, *, require_existing_db: bool = True) -> EnterpriseRBACManager | None:
    root = p65_root or default_p65_root()
    db_p = root / "enterprise_rbac.db"
    if require_existing_db and not db_p.is_file():
        return None
    key = str(db_p.resolve())
    with _RBAC_LOCK:
        mgr = _RBAC_CACHE.get(key)
        if mgr is None:
            if len(_RBAC_CACHE) >= 8:
                _RBAC_CACHE.pop(next(iter(_RBAC_CACHE)))
            root.mkdir(parents=True, exist_ok=True)
            km = Ed25519KeyManager(root / "keys")
            aud = EnterpriseAuditLedger(root / "enterprise_audit.db", km)
            mgr = EnterpriseRBACManager(db_p, aud)
            _RBAC_CACHE[key] = mgr
        return mgr


def enforce_rbac(
    authorization: str | None,
    permission: str,
    *,
    target_project: str = "",
    p65_root: Path | None = None,
    rbac_manager: EnterpriseRBACManager | None = None,
    invalid_token_status: int = 401,
) -> dict[str, Any] | None:
    """
    Unified RBAC enforcement across P6.5 / P6.6 / P6.7 / P6.9:
    - Missing `Authorization`:
        * If `STRIX_REQUIRE_RBAC=1`: raises 401 Unauthorized.
        * Otherwise: returns None (localhost single-operator compatibility).
    - Non-Bearer `Authorization`: raises `invalid_token_status` (NEVER silently falls through!).
    - Bearer token: validates via cached `EnterpriseRBACManager`, verifies permission + project scope,
      returns `{"user_id", "role", "allowed_projects"}`.
    """
    raw_auth = (authorization or "").strip()
    if not raw_auth:
        if os.environ.get("STRIX_REQUIRE_RBAC", "").strip() == "1":
            raise HTTPException(
                status_code=401,
                detail="RBAC Authorization Bearer token required (STRIX_REQUIRE_RBAC=1)",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return None

    parts = raw_auth.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=invalid_token_status,
            detail="Invalid Authorization header format (Bearer token required)",
            headers={"WWW-Authenticate": "Bearer"} if invalid_token_status == 401 else None,
        )

    rbac = rbac_manager or get_cached_rbac_manager(p65_root, require_existing_db=True)
    if rbac is None:
        raise HTTPException(status_code=403, detail="RBAC store not initialized")

    token = parts[1].strip()
    chk = rbac.authorize(token, permission, project_id=target_project or "")
    if not chk.get("allowed"):
        reason = str(chk.get("reason") or "forbidden")
        is_token_err = any(
            k in reason
            for k in ("unknown_session_token", "unknown_token", "invalid_token", "expired", "revoked", "empty_token")
        )
        status = invalid_token_status if is_token_err else 403
        raise HTTPException(
            status_code=status,
            detail=f"RBAC denied ({reason})",
            headers={"WWW-Authenticate": "Bearer"} if status == 401 else None,
        )

    projs = chk.get("allowed_projects")
    if projs is None:
        con = rbac._connect()
        try:
            row = con.execute(
                "SELECT allowed_projects_json FROM rbac_users WHERE user_id=?",
                (chk.get("user_id", ""),),
            ).fetchone()
            projs = json.loads(row["allowed_projects_json"]) if row else []
        finally:
            con.close()

    allowed_list = list(projs)
    if target_project and "*" not in allowed_list and target_project not in allowed_list:
        raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")

    return {
        "user_id": chk.get("user_id"),
        "role": chk.get("role"),
        "allowed_projects": allowed_list,
    }


def check_project_scope(session: dict[str, Any] | None, project_id: str) -> None:
    if not session or not project_id:
        return
    allowed = session.get("allowed_projects") or []
    if "*" not in allowed and project_id not in allowed:
        raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")


def verify_audit_chain_strict(aud: EnterpriseAuditLedger) -> dict[str, Any]:
    """
    Verify BOTH SHA-256 hash linkage AND Ed25519 cryptographic signatures.
    Never reports `valid: True` while skipping Ed25519 signature validation.
    """
    res = aud.verify_chain(verify_signatures=True)
    errs = list(res.get("errors") or [])
    sig_errs = [e for e in errs if "_sig_" in str(e)]
    hash_errs = [e for e in errs if "_sig_" not in str(e)]
    out = dict(res)
    out["hash_chain_valid"] = len(hash_errs) == 0
    out["signature_verified"] = len(sig_errs) == 0
    out["verification_mode"] = "hash_chain_and_ed25519"
    out["valid"] = bool(out["hash_chain_valid"] and out["signature_verified"])
    return out
