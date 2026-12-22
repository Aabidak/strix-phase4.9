#!/usr/bin/env python3
"""
STRIX Complete Network-Level Egress Guard (`nexus/egress_guard.py`).

Single authoritative host-side egress gateway for:
  - Isolated Linux network namespaces (`unshare -Urn`) via Unix domain socket
  - Isolated Docker `--network none` containers via bind-mounted Unix domain socket
  - Host Python HTTP helpers via TCP loopback/docker0 proxy (strict client-IP allowlist)

Enforces:
  1. Hard EMERGENCY_STOP check BEFORE forwarding AND continuous 0.2s watchdog that
     immediately shuts down every active in-flight HTTP and HTTPS CONNECT socket.
  2. Strict ScopeManifest enforcement for IPv4, IPv6, hostnames, direct IP literals,
     ports, schemes, and excluded assets/paths via `enterprise.safety.is_in_scope()`.
  3. Passive-only & Tier-3 state-changing verb blocking (`PUT`, `PATCH`, `DELETE`).
  4. Explicit, audited LLM control-plane allowlist (never confuses control-plane with targets).
  5. Complete JSONL audit trail at `<project_dir>/logs/egress_guard.jsonl`.
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import http.server
import ipaddress
import json
import os
import re
import select
import signal
import socket
import socketserver
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

from enterprise.safety import (
    PASSIVE_REFERENCE_HOSTS,
    ScopeManifest,
    _compute_manifest_lock_hash,
    canonicalize_target_origin,
    check_emergency_stop,
    is_in_scope,
    is_passive_reference_service,
    log_target_scope_mismatch,
    validate_network_request_authority,
    verify_target_consistency,
)

# Explicitly audited LLM model-provider / control-plane hosts (NEVER target assets)
DEFAULT_CONTROL_PLANE_HOSTS: frozenset[str] = frozenset({
    "openrouter.ai",
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "integrate.api.nvidia.com",
    "api.groq.com",
    "router.huggingface.co",
    "api.together.xyz",
    "api.mistral.ai",
    "api.deepseek.com",
    "bedrock-runtime.us-east-1.amazonaws.com",
})

STATE_CHANGING_METHODS: frozenset[str] = frozenset({"PUT", "PATCH", "DELETE"})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _extract_tls_clienthello_sni(data: bytes) -> str:
    """
    Parse the plaintext TLS ClientHello SNI extension (RFC 5246 / RFC 6066) from the
    initial bytes of a CONNECT tunnel without decrypting or modifying TLS traffic.
    Returns lowercase SNI hostname, or '' if not a TLS ClientHello or no SNI present.
    """
    try:
        if len(data) < 43 or data[0] != 0x16:  # TLS Handshake record
            return ""
        # Record header: 5 bytes; Handshake header: type (1B) + length (3B)
        if data[5] != 0x01:  # ClientHello
            return ""
        pos = 5 + 4  # start of ClientHello body
        if pos + 34 > len(data):
            return ""
        pos += 2 + 32  # client_version (2) + random (32)
        if pos + 1 > len(data):
            return ""
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            return ""
        cs_len = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2 + cs_len
        if pos + 1 > len(data):
            return ""
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            return ""
        ext_total_len = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
        ext_end = min(len(data), pos + ext_total_len)
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(data[pos : pos + 2], "big")
            ext_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
            pos += 4
            if pos + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:  # server_name extension
                sni_pos = pos + 2  # skip server_name_list length
                sni_end = pos + ext_len
                while sni_pos + 3 <= sni_end:
                    name_type = data[sni_pos]
                    name_len = int.from_bytes(data[sni_pos + 1 : sni_pos + 3], "big")
                    sni_pos += 3
                    if name_type == 0x00 and sni_pos + name_len <= sni_end:
                        return data[sni_pos : sni_pos + name_len].decode("ascii", errors="ignore").strip().lower().rstrip(".")
                    sni_pos += name_len
            pos += ext_len
    except Exception:
        return ""
    return ""


def _is_tls_clienthello(data: bytes) -> bool:
    """Return True if initial tunnel bytes carry a TLS 1.x Handshake ClientHello record."""
    return bool(len(data) >= 43 and data[0] == 0x16 and data[5] == 0x01)


def _is_plaintext_http_request(data: bytes) -> bool:
    """Return True if initial tunnel bytes start with a valid HTTP/1.x request line."""
    try:
        first_line = data[:512].decode("iso-8859-1", errors="ignore").split("\r\n", 1)[0]
        return bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/1\.[01]$", first_line))
    except Exception:
        return False


def get_containment_posture_summary() -> dict[str, Any]:
    """
    Phase 4.8.5 Read-Only Raw TCP/UDP & Egress Containment Posture Descriptor.
    Reports verified kernel/proxy fail-closed guarantees alongside the documented
    unprivileged Docker bridge raw-socket boundary.
    """
    from nexus.netns_sandbox import is_netns_isolation_available

    netns_ok = bool(is_netns_isolation_available())
    return {
        "netns_isolation_available": netns_ok,
        "netns_unshare_raw_tcp_fail_closed": netns_ok,
        "netns_unshare_raw_udp_fail_closed": netns_ok,
        "docker_strict_none_raw_tcp_udp_fail_closed": True,
        "docker_strict_none_drops_cap_net_raw": True,
        "egress_guard_connect_raw_tcp_fail_closed": True,
        "egress_guard_udp_relay_exposed": False,
        "documented_bridge_mode_limitation": (
            "In default non-strict interactive Docker 'bridge' mode (used for stock Caido compatibility when "
            "--auth-mode strict / STRIX_DOCKER_NETWORK_MODE=none is not set), HTTP/HTTPS proxy-honoring tools "
            "traverse egress_guard.py, whereas raw SOCK_STREAM/SOCK_DGRAM sockets inside a bridge container do "
            "not traverse HTTP_PROXY because unprivileged host execution lacks CAP_NET_ADMIN to program host "
            "docker0 iptables/nftables packet filters. Full kernel-level raw TCP/UDP fail-closed isolation is "
            "enforced when running inside unshare -Urn (netns_sandbox.py) or Docker --network none (--auth-mode strict)."
        ),
    }


def _extract_plaintext_http_host(data: bytes) -> str:
    """Extract the HTTP Host header from a plaintext HTTP request sent inside a tunnel."""
    try:
        head = data[:4096].decode("iso-8859-1", errors="ignore")
        first_line = head.split("\r\n", 1)[0]
        if not re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/", first_line):
            return ""
        for ln in head.split("\r\n")[1:]:
            if not ln:
                break
            if ":" in ln:
                k, v = ln.split(":", 1)
                if k.strip().lower() == "host":
                    return v.strip()
    except Exception:
        return ""
    return ""


def _parse_connect_host_port(target: str) -> tuple[str, int]:
    """Parse IPv4, IPv6 (`[::1]:443`), or hostname:port from CONNECT authority."""
    raw = target.strip()
    if raw.startswith("["):
        end_b = raw.find("]")
        if end_b != -1:
            host = raw[1:end_b].strip().lower()
            rest = raw[end_b + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
            return host, port
    host_p, sep, port_s = raw.rpartition(":")
    if sep and port_s.isdigit():
        return host_p.strip().lower().rstrip("."), int(port_s)
    return raw.lower().rstrip("."), 443


def _load_project_guard_state(
    project_dir: Path,
    *,
    scope_file: str = "",
) -> tuple[ScopeManifest | None, dict[str, Any]]:
    """Load run-scoped immutable ScopeManifest (preferred) or project ScopeManifest and policy."""
    manifest: ScopeManifest | None = None
    cand_scope = Path(scope_file) if scope_file else (project_dir / "scope_manifest.json")
    if not cand_scope.is_file():
        cand_scope = project_dir / "scope_manifest.json"
    if cand_scope.is_file():
        try:
            raw = json.loads(cand_scope.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw, dict):
                m_dict = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else raw
                if m_dict.get("primary_domain") or m_dict.get("seed_url"):
                    manifest = ScopeManifest.from_dict(m_dict)
        except Exception:
            manifest = None

    policy_info: dict[str, Any] = {
        "passive_only": False,
        "state_changing_approved": False,
        "prohibited_terms": [],
    }
    for cand_plan in (
        project_dir / "workspace_inject" / "methodology_plan.json",
        project_dir / "methodology_plan.json",
    ):
        if cand_plan.is_file():
            try:
                plan = json.loads(cand_plan.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(plan, dict):
                    policy_info["passive_only"] = bool(
                        plan.get("passive_only")
                        or str(plan.get("assessment_mode") or "").lower() == "passive"
                    )
                    ap = plan.get("approval_policy") or {}
                    if isinstance(ap, dict):
                        policy_info["state_changing_approved"] = bool(
                            ap.get("state_changing_disruptive")
                            or ap.get("destructive_or_state_changing")
                        )
                    break
            except Exception:
                pass
    if manifest is not None:
        policy_info["prohibited_terms"] = list(manifest.out_of_scope_categories or []) + list(
            manifest.program_restrictions or []
        )
    return manifest, policy_info


class EgressPolicyEvaluator:
    """Deterministic scope, approval, program-rule, and EMERGENCY_STOP evaluator."""

    def __init__(
        self,
        project_dir: Path,
        *,
        scope_file: str = "",
        cli_target: str = "",
        run_id: str = "",
        manifest: ScopeManifest | None = None,
        passive_only: bool | None = None,
        state_changing_approved: bool | None = None,
        control_plane_hosts: set[str] | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.scope_file = scope_file
        self.cli_target = (cli_target or "").strip()
        self.run_id = (run_id or "").strip()
        loaded_manifest, loaded_policy = _load_project_guard_state(self.project_dir, scope_file=scope_file)
        raw_manifest = manifest or loaded_manifest
        self.manifest = ScopeManifest.from_dict(raw_manifest.to_dict()) if raw_manifest is not None else None
        self.target_mismatch_reason: str = ""
        if self.cli_target and self.manifest is not None:
            ok_con, inc_con = verify_target_consistency(
                self.cli_target,
                manifest=self.manifest,
                component="egress_guard:init",
                project_dir=self.project_dir,
                run_id=self.run_id or self.manifest.run_id,
            )
            if not ok_con:
                self.target_mismatch_reason = f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason', 'manifest_mismatch')}"
        # Always bind evaluator's private immutable manifest copy to exact CLI origin whenever
        # cli_target or enforce_target_origin is set (100% of real CLI runs & build_run_scoped_manifest).
        if self.manifest is not None and not self.target_mismatch_reason:
            _pin_src = self.cli_target or self.manifest.cli_target or (self.manifest.seed_url if self.manifest.enforce_target_origin else "")
            if _pin_src.startswith(("http://", "https://")):
                _co = canonicalize_target_origin(_pin_src)
                if _co.get("scheme") in ("http", "https") and _co.get("port") is not None:
                    self.manifest.enforce_target_origin = True
                    self.manifest.strict_scheme = str(_co["scheme"])
                    self.manifest.strict_port = int(_co["port"])
                    if not self.manifest.strict_host and _co.get("host"):
                        self.manifest.strict_host = str(_co["host"])
                    if not self.manifest.cli_target and self.cli_target:
                        self.manifest.cli_target = self.cli_target
        self.passive_only = (
            bool(loaded_policy["passive_only"]) if passive_only is None else bool(passive_only)
        )
        self.state_changing_approved = (
            bool(loaded_policy["state_changing_approved"])
            if state_changing_approved is None
            else bool(state_changing_approved)
        )
        self.prohibited_terms = list(loaded_policy.get("prohibited_terms") or [])
        self.control_plane_hosts: set[str] = set(DEFAULT_CONTROL_PLANE_HOSTS)
        self.local_control_plane_endpoints: set[tuple[str, int]] = set()
        if control_plane_hosts:
            self.control_plane_hosts.update(h.lower().rstrip(".") for h in control_plane_hosts if h)
        for env_k in ("LLM_API_BASE", "OPENAI_API_BASE", "OPENAI_BASE_URL", "STRIX_LLM_PROXY_URL", "STRIX_ROUTER_URL"):
            v = os.environ.get(env_k, "").strip()
            if v:
                pu = urllib.parse.urlparse(v)
                h = (pu.hostname or "").lower().rstrip(".")
                if h in ("127.0.0.1", "localhost", "::1") and pu.port:
                    self.local_control_plane_endpoints.add((h, int(pu.port)))
                    self.local_control_plane_endpoints.add(("127.0.0.1", int(pu.port)))
                    self.local_control_plane_endpoints.add(("localhost", int(pu.port)))
                elif h:
                    self.control_plane_hosts.add(h)
        # Always permit local STRIX control-plane & native Caido bridge ports on loopback
        # (never arbitrary localhost target ports, and never via target HTTP redirects).
        for _cp_port in (9090, 9091, 9092, 9095, 9096, 48080):
            self.local_control_plane_endpoints.add(("127.0.0.1", _cp_port))
            self.local_control_plane_endpoints.add(("localhost", _cp_port))
            self.local_control_plane_endpoints.add(("::1", _cp_port))
        _caido_env_port = os.environ.get("STRIX_CAIDO_HOST_PORT", "").strip()
        if _caido_env_port.isdigit() and int(_caido_env_port) > 0:
            self.local_control_plane_endpoints.add(("127.0.0.1", int(_caido_env_port)))
            self.local_control_plane_endpoints.add(("localhost", int(_caido_env_port)))
            self.local_control_plane_endpoints.add(("::1", int(_caido_env_port)))
        self.log_path = self.project_dir / "logs" / "egress_guard.jsonl"
        self._lock = threading.Lock()
        self.blocked_count = 0
        self.allowed_count = 0
        self._scope_path = Path(scope_file) if scope_file else (self.project_dir / "scope_manifest.json")
        self._scope_mtime: float = 0.0
        self._scope_version: int = int(getattr(self.manifest, "scope_version", 1)) if self.manifest is not None else 0
        if self._scope_path.is_file():
            try:
                self._scope_mtime = self._scope_path.stat().st_mtime
            except OSError:
                self._scope_mtime = 0.0

    def _maybe_reload_scope(self) -> None:
        """Hot-reload authenticated mid-run scope updates from `scope_file` when mtime changes and SHA-256 validates."""
        if not self.scope_file or not self._scope_path.is_file():
            return
        try:
            cur_mt = self._scope_path.stat().st_mtime
        except OSError:
            return
        if cur_mt <= self._scope_mtime:
            return
        with self._lock:
            try:
                cur_mt2 = self._scope_path.stat().st_mtime
                if cur_mt2 <= self._scope_mtime:
                    return
                raw = json.loads(self._scope_path.read_text(encoding="utf-8", errors="ignore"))
                m_dict = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else raw
                if not isinstance(m_dict, dict) or not (m_dict.get("primary_domain") or m_dict.get("seed_url")):
                    return
                reloaded = ScopeManifest.from_dict(m_dict)
                # Verify integrity lock hash and run/project binding before hot-reloading
                if reloaded.manifest_sha256 and _compute_manifest_lock_hash(reloaded) != reloaded.manifest_sha256:
                    self._scope_mtime = cur_mt2
                    return
                if self.run_id and reloaded.run_id and reloaded.run_id != self.run_id:
                    self._scope_mtime = cur_mt2
                    return
                if self.manifest is not None and reloaded.project_id != self.manifest.project_id:
                    self._scope_mtime = cur_mt2
                    return
                if self.cli_target:
                    ok_c, _ = verify_target_consistency(
                        self.cli_target,
                        manifest=reloaded,
                        component="egress_guard:reload",
                        project_dir=self.project_dir,
                        run_id=self.run_id or reloaded.run_id,
                    )
                    if not ok_c:
                        self._scope_mtime = cur_mt2
                        return
                    _co = canonicalize_target_origin(self.cli_target)
                    if _co.get("scheme") in ("http", "https") and _co.get("port") is not None:
                        reloaded.enforce_target_origin = True
                        reloaded.strict_scheme = str(_co["scheme"])
                        reloaded.strict_port = int(_co["port"])
                        if not reloaded.strict_host and _co.get("host"):
                            reloaded.strict_host = str(_co["host"])
                self.manifest = reloaded
                self._scope_mtime = cur_mt2
                self._scope_version = int(getattr(reloaded, "scope_version", 1))
                try:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.log_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({
                            "ts": _utc_now(),
                            "decision": "SCOPE_RELOAD",
                            "method": "SYSTEM",
                            "target": str(self._scope_path),
                            "reason": f"authenticated_scope_reloaded:v{self._scope_version}",
                            "authorized_subdomains": list(reloaded.authorized_subdomains or []),
                            "excluded_assets": list(reloaded.excluded_assets or []),
                        }) + "\n")
                except Exception:
                    pass
            except Exception:
                return

    def _audit(self, decision: str, method: str, target: str, reason: str, transport: str = "tcp") -> None:
        rec = {
            "ts": _utc_now(),
            "decision": decision,
            "method": method,
            "target": target[:500],
            "reason": reason,
            "transport": transport,
        }
        with self._lock:
            if decision == "BLOCK":
                self.blocked_count += 1
            else:
                self.allowed_count += 1
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
            except Exception:
                pass

    @staticmethod
    def _rewrite_loopback_docker_alias(
        host: str,
        target_str: str,
        host_header: str,
        manifest: ScopeManifest | None,
    ) -> tuple[str, str, str, str]:
        """
        Normalize `host.docker.internal` -> `127.0.0.1` strictly at the container egress
        boundary ONLY when ScopeManifest authorizes loopback (`127.0.0.1`/`localhost`/`::1`).
        Returns `(eff_host, eff_target, eff_host_header, raw_alias_host)`.
        """
        clean_h = (host or "").strip("[]").lower().rstrip(".")
        if clean_h != "host.docker.internal" or manifest is None:
            return host, target_str, host_header, ""
        prim = (getattr(manifest, "primary_domain", "") or "").strip().lower().strip("[]")
        subs = {str(s).strip().lower().strip("[]").split(":", 1)[0] for s in (getattr(manifest, "authorized_subdomains", None) or [])}
        if prim not in ("127.0.0.1", "localhost", "::1") and not (subs & {"127.0.0.1", "localhost", "::1"}):
            return host, target_str, host_header, ""
        eff_target = re.sub(r"(?i)host\.docker\.internal", "127.0.0.1", target_str, count=1)
        eff_hdr = re.sub(r"(?i)host\.docker\.internal", "127.0.0.1", host_header, count=1) if host_header else ""
        return "127.0.0.1", eff_target, eff_hdr, clean_h

    def evaluate(
        self,
        method: str,
        target_url_or_host: str,
        *,
        transport: str = "tcp",
        host_header: str = "",
        sni_host: str = "",
        is_redirect: bool = False,
    ) -> tuple[bool, str]:
        """Return (allowed, reason) for an outbound HTTP or CONNECT request (IPv4 & IPv6 safe, Host & SNI enforced)."""
        meth = (method or "GET").strip().upper()
        raw = (target_url_or_host or "").strip()

        port: int | None = None
        if meth == "CONNECT":
            host, port = _parse_connect_host_port(raw)
            conn_scheme = "https"
            if port == 80 or (
                self.manifest is not None
                and self.manifest.strict_scheme == "http"
                and self.manifest.strict_port is not None
                and port == int(self.manifest.strict_port)
            ):
                conn_scheme = "http"
            # Format IPv6 bracketed URL for ScopeManifest parsing
            target_for_scope = f"{conn_scheme}://[{host}]:{port}" if ":" in host else f"{conn_scheme}://{host}:{port}"
        elif re.match(r"^https?://", raw, re.I):
            p = urllib.parse.urlparse(raw)
            host = (p.hostname or "").lower().rstrip(".")
            port = p.port or (443 if p.scheme.lower() == "https" else 80)
            target_for_scope = raw
        else:
            host, port = _parse_connect_host_port(raw)
            target_for_scope = raw

        # 0. Hot-reload authenticated mid-run scope updates (stat-only fast path)
        self._maybe_reload_scope()

        # Normalize Docker loopback alias (`host.docker.internal`) ONLY for authorized loopback targets
        host, target_for_scope, host_header, _docker_alias_host = self._rewrite_loopback_docker_alias(
            host, target_for_scope, host_header, self.manifest
        )

        # 1. Hard EMERGENCY_STOP check (blocks EVERYTHING immediately)
        if check_emergency_stop(self.project_dir):
            self._audit("BLOCK", meth, raw, "emergency_stop_active", transport=transport)
            return False, "emergency_stop_active"

        # 1b. Fail-closed TARGET_SCOPE_MISMATCH lock if CLI target != ScopeManifest!
        if self.target_mismatch_reason:
            self._audit("BLOCK", meth, raw, self.target_mismatch_reason, transport=transport)
            return False, self.target_mismatch_reason

        # 2. Explicit audited LLM control-plane allowlist (never confuses with assessment targets, never allowed on redirects)
        if not is_redirect and host in self.control_plane_hosts and (
            self.manifest is None or host != self.manifest.primary_domain.strip().lower()
        ):
            self._audit("ALLOW", meth, raw, "llm_control_plane_allowlist", transport=transport)
            return True, "llm_control_plane_allowlist"

        # 2b. Port-scoped local STRIX control-plane & native Caido allowlist (never allowed on redirects;
        # arbitrary localhost ports remain fail-closed unless explicitly in ScopeManifest!)
        if not is_redirect and port is not None and (host, int(port)) in self.local_control_plane_endpoints and (
            self.manifest is None or self.manifest.primary_domain.strip().lower() not in ("127.0.0.1", "localhost", "::1")
        ):
            self._audit("ALLOW", meth, raw, "local_llm_control_plane_allowlist", transport=transport)
            return True, "local_llm_control_plane_allowlist"

        # 3. Fail-closed if no ScopeManifest is loaded
        if self.manifest is None:
            self._audit("BLOCK", meth, raw, "missing_scope_manifest_fail_closed", transport=transport)
            return False, "missing_scope_manifest_fail_closed"

        # 3b. Explicitly separated read-only Passive Reference Services (CT logs, RDAP, DoH, Wayback)
        # Never allowed on target redirects, never allowed in offline mode, never treated as assessment targets.
        if (
            not is_redirect
            and os.environ.get("STRIX_OFFLINE", "0") != "1"
            and getattr(self.manifest, "allow_passive_reference_services", True)
            and getattr(self.manifest, "passive_discovery_allowed", True)
            and host != self.manifest.primary_domain.strip().lower()
        ):
            ok_ref, why_ref = is_passive_reference_service(target_for_scope, method=meth)
            if ok_ref:
                if host_header:
                    hdr_h = host_header.split(":", 1)[0].strip().lower().rstrip(".")
                    if hdr_h and hdr_h != host:
                        self._audit("BLOCK", meth, raw, f"passive_reference_host_header_mismatch:{hdr_h}!={host}", transport=transport)
                        return False, f"passive_reference_host_header_mismatch:{hdr_h}!={host}"
                if sni_host:
                    sni_h = sni_host.strip().lower().rstrip(".")
                    if sni_h and sni_h != host:
                        self._audit("BLOCK", meth, raw, f"passive_reference_sni_mismatch:{sni_h}!={host}", transport=transport)
                        return False, f"passive_reference_sni_mismatch:{sni_h}!={host}"
                self._audit("ALLOW_PASSIVE_REFERENCE", meth, raw, "passive_reference_service_allowlist", transport=transport)
                return True, "passive_reference_service_allowlist"

        # 4. Strict Network Request Authority check (IPv4, IPv6, scheme, host, port, Host header, TLS SNI)
        allow_vhost = os.environ.get("STRIX_ALLOW_VHOST_TEST", "0") == "1"
        ok_sc, sc_why = validate_network_request_authority(
            target_for_scope,
            self.manifest,
            host_header=host_header,
            sni_host=sni_host,
            allow_vhost_test=allow_vhost,
        )
        if not ok_sc:
            reason = sc_why if sc_why.startswith(("scope_blocked:", "host_header_", "sni_")) else f"scope_blocked:{sc_why}"
            self._audit("BLOCK", meth, raw, reason, transport=transport)
            if reason.startswith(("host_header_", "sni_")):
                log_target_scope_mismatch(
                    self.project_dir,
                    component=f"egress_guard:{meth.lower()}",
                    expected_target=self.manifest.seed_url or self.manifest.primary_domain,
                    conflicting_target=host_header or sni_host or raw,
                    reason=reason,
                    run_id=self.run_id or self.manifest.run_id,
                )
            return False, reason

        # 4b. DNS Rebinding Guard + Socket-Level IP Pinning:
        #     - Link-local / cloud IMDS (169.254.0.0/16, fe80::/10) is ALWAYS blocked for non-literal hostnames (even in lab mode)
        #     - Loopback/RFC1918/reserved/multicast resolutions blocked outside lab/explicit-local scope
        #     - Validated IP is cached on thread-local state so do_CONNECT / _handle_http pin the exact socket IP (0 TOCTOU)
        if not hasattr(self, "_pin_tls"):
            self._pin_tls = threading.local()
        self._pin_tls.host = ""
        self._pin_tls.ip = ""
        self._pin_tls.ips = []
        self._pin_tls.allow_private = False
        if host:
            _clean_h = host.strip("[]").lower()
            _is_ip = False
            try:
                _lit_ip = ipaddress.ip_address(_clean_h)
                _is_ip = True
                self._pin_tls.host = _docker_alias_host or _clean_h
                self._pin_tls.ip = str(_lit_ip)
                self._pin_tls.ips = [str(_lit_ip)]
                self._pin_tls.allow_private = True
            except ValueError:
                _is_ip = False
            if not _is_ip:
                _prim_d = str(getattr(self.manifest, "primary_domain", "") or "").strip().lower().split(":", 1)[0]
                _auth_s = {str(x).strip().lower().split(":", 1)[0] for x in (getattr(self.manifest, "authorized_subdomains", None) or [])}
                if _clean_h == "localhost" or (
                    _clean_h == "host.docker.internal"
                    and (
                        _prim_d in ("host.docker.internal", "127.0.0.1", "localhost", "::1")
                        or bool(_auth_s & {"host.docker.internal", "127.0.0.1", "localhost", "::1"})
                    )
                ):
                    self._pin_tls.host = _docker_alias_host or _clean_h
                    self._pin_tls.ip = "127.0.0.1"
                    self._pin_tls.ips = ["127.0.0.1"]
                    self._pin_tls.allow_private = True
                else:
                    _is_lab = getattr(self.manifest, "authorization_mode", "operator") == "lab"
                    _auth_subs = {str(x).strip().lower().split(":", 1)[0] for x in (getattr(self.manifest, "authorized_subdomains", None) or [])}
                    _prim_dom = str(getattr(self.manifest, "primary_domain", "") or "").strip().lower().split(":", 1)[0]
                    _allow_local_sfx = (
                        _clean_h.endswith((".local", ".localhost", ".internal", ".test", ".example", ".invalid"))
                        and ("127.0.0.1" in _auth_subs or "localhost" in _auth_subs or _prim_dom in ("127.0.0.1", "localhost"))
                    )
                    self._pin_tls.allow_private = bool(_is_lab or _allow_local_sfx)
                    try:
                        _v4_ips: list[str] = []
                        _v6_ips: list[str] = []
                        for _inf in socket.getaddrinfo(_clean_h, None, type=socket.SOCK_STREAM)[:12]:
                            _ip_s = _inf[4][0].split("%", 1)[0]
                            _raw_ip = ipaddress.ip_address(_ip_s)
                            _raddr = getattr(_raw_ip, "ipv4_mapped", None) or _raw_ip
                            if _raddr.is_link_local:
                                _reb_reason = f"dns_rebinding_private_ip_blocked:{host}->{_raddr}"
                                self._audit("BLOCK", meth, raw, _reb_reason, transport=transport)
                                return False, _reb_reason
                            if not _is_lab and not _allow_local_sfx:
                                if _raddr.is_loopback or _raddr.is_private or _raddr.is_reserved or _raddr.is_multicast:
                                    _reb_reason = f"dns_rebinding_private_ip_blocked:{host}->{_raddr}"
                                    self._audit("BLOCK", meth, raw, _reb_reason, transport=transport)
                                    return False, _reb_reason
                            if _raw_ip.version == 4:
                                if _ip_s not in _v4_ips:
                                    _v4_ips.append(_ip_s)
                            else:
                                if _ip_s not in _v6_ips:
                                    _v6_ips.append(_ip_s)
                        _ordered_ips = _v4_ips + _v6_ips
                        if _ordered_ips:
                            self._pin_tls.host = _clean_h
                            self._pin_tls.ip = _ordered_ips[0]
                            self._pin_tls.ips = _ordered_ips
                    except OSError:
                        pass

        # 5. Passive-only & Tier-3 state-changing verb enforcement
        if self.passive_only and meth not in ("GET", "HEAD", "OPTIONS", "CONNECT"):
            reason = f"approval_blocked_passive_only:{meth}"
            self._audit("BLOCK", meth, raw, reason, transport=transport)
            return False, reason

        if not self.state_changing_approved and meth in STATE_CHANGING_METHODS:
            reason = f"approval_blocked_tier3_state_changing:{meth}"
            self._audit("BLOCK", meth, raw, reason, transport=transport)
            return False, reason

        self._audit("ALLOW", meth, raw, f"in_scope:{sc_why}", transport=transport)
        return True, f"in_scope:{sc_why}"


def sanitize_passive_reference_headers(
    headers: dict[str, str] | Any,
    *,
    custom_header: str = "",
) -> dict[str, str]:
    """Strip engagement credentials and session headers before forwarding plaintext HTTP to passive reference hosts."""
    blocked_names = {
        "proxy-connection",
        "connection",
        "keep-alive",
        "cookie",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
    if custom_header and ":" in custom_header:
        ch_name = custom_header.split(":", 1)[0].strip().lower()
        if ch_name:
            blocked_names.add(ch_name)
    return {
        k: v
        for k, v in headers.items()
        if str(k).lower() not in blocked_names
    }


def _is_allowed_proxy_client(client_ip: str) -> bool:
    """Permit TCP proxy connections ONLY from loopback (127.0.0.0/8, ::1) or local Docker bridge (172.16.0.0/12)."""
    if not client_ip:
        return True  # Unix domain socket client has empty IP string
    try:
        ip_obj = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    if ip_obj.is_loopback:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("172.16.0.0/12"):
        return True
    return False


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _ThreadedUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class ScopeEnforcingEgressGuard:
    """Thread-safe local HTTP/HTTPS CONNECT proxy (TCP + Unix Socket) with live EMERGENCY_STOP teardown."""

    def __init__(
        self,
        project_dir: Path,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        unix_socket_path: str = "",
        scope_file: str = "",
        cli_target: str = "",
        run_id: str = "",
        manifest: ScopeManifest | None = None,
        passive_only: bool | None = None,
        state_changing_approved: bool | None = None,
        control_plane_hosts: set[str] | None = None,
    ) -> None:
        self.evaluator = EgressPolicyEvaluator(
            project_dir,
            scope_file=scope_file,
            cli_target=cli_target,
            run_id=run_id,
            manifest=manifest,
            passive_only=passive_only,
            state_changing_approved=state_changing_approved,
            control_plane_hosts=control_plane_hosts,
        )
        self.bind_host = host
        self.bind_port = port
        self.unix_socket_path = unix_socket_path
        self._tcp_server: _ThreadedHTTPServer | None = None
        self._unix_server: _ThreadedUnixHTTPServer | None = None
        self._tcp_thread: threading.Thread | None = None
        self._unix_thread: threading.Thread | None = None
        self._watchdog_thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._sock_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        self.port: int = 0

    def _track_socket(self, sock: socket.socket) -> None:
        with self._sock_lock:
            self._active_sockets.add(sock)

    def _untrack_socket(self, sock: socket.socket) -> None:
        with self._sock_lock:
            self._active_sockets.discard(sock)

    def interrupt_active_connections(self, reason: str = "emergency_stop_active") -> int:
        """Immediately shut down and close all active in-flight proxy & upstream sockets."""
        with self._sock_lock:
            socks = list(self._active_sockets)
            self._active_sockets.clear()
        closed = 0
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
                closed += 1
            except OSError:
                pass
        if closed > 0:
            self.evaluator._audit("BLOCK", "ACTIVE_STREAM", f"{closed}_connections", f"{reason}_interrupted", transport="watchdog")
        return closed

    def _watchdog_loop(self) -> None:
        was_stopped = False
        while not self._stop_evt.is_set():
            if check_emergency_stop(self.evaluator.project_dir):
                if not was_stopped or self._active_sockets:
                    self.interrupt_active_connections("emergency_stop_active")
                    was_stopped = True
            else:
                was_stopped = False
            self._stop_evt.wait(0.2)

    def _make_handler(self, transport_label: str):
        guard_self = self
        evaluator = self.evaluator

        class _ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def address_string(self) -> str:
                if transport_label == "unix":
                    return "unix-local"
                return super().address_string()

            def _check_client_ip(self) -> bool:
                if transport_label == "unix":
                    return True
                cip = str((self.client_address or ("", 0))[0]) if isinstance(self.client_address, tuple) else ""
                if not _is_allowed_proxy_client(cip):
                    self._send_blocked(f"untrusted_proxy_client:{cip}")
                    return False
                return True

            def _send_blocked(self, reason: str) -> None:
                payload = json.dumps({
                    "blocked": True,
                    "guard": "strix_egress_guard",
                    "reason": reason,
                    "transport": transport_label,
                }).encode("utf-8")
                self.send_response(403, "Forbidden by STRIX Egress Guard")
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Strix-Egress-Guard", f"BLOCKED:{reason}")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                self.close_connection = True

            def do_CONNECT(self) -> None:
                if not self._check_client_ip():
                    return
                target = self.path.strip()
                conn_host_hdr = self.headers.get("Host", "")
                allowed, reason = evaluator.evaluate("CONNECT", target, transport=transport_label, host_header=conn_host_hdr)
                if not allowed:
                    self._send_blocked(reason)
                    return
                host_p, port_i = _parse_connect_host_port(target)
                _pin_tls = getattr(evaluator, "_pin_tls", None)
                _dest_candidates = (
                    list(_pin_tls.ips)
                    if (_pin_tls is not None and getattr(_pin_tls, "host", "") == host_p.strip("[]").lower() and getattr(_pin_tls, "ips", None))
                    else [host_p]
                )
                _allow_priv_peer = bool(
                    reason in ("llm_control_plane_allowlist", "local_llm_control_plane_allowlist")
                    or (_pin_tls is not None and getattr(_pin_tls, "allow_private", False))
                )
                try:
                    upstream = None
                    _last_exc: OSError | None = None
                    for _cand_ip in _dest_candidates:
                        try:
                            upstream = socket.create_connection((_cand_ip, port_i), timeout=12)
                            break
                        except OSError as _ce:
                            _last_exc = _ce
                    if upstream is None:
                        raise (_last_exc or OSError("upstream_connect_failed"))
                    try:
                        _peer_tup = upstream.getpeername()
                        _peer_ip_raw = ipaddress.ip_address(str(_peer_tup[0]).split("%", 1)[0])
                        _peer_ip = getattr(_peer_ip_raw, "ipv4_mapped", None) or _peer_ip_raw
                        _is_lit = False
                        try:
                            ipaddress.ip_address(host_p.strip("[]"))
                            _is_lit = True
                        except ValueError:
                            pass
                        if not _is_lit and _peer_ip.is_link_local:
                            upstream.close()
                            self._send_blocked(f"post_connect_link_local_blocked:{host_p}->{_peer_ip}")
                            return
                        if not _is_lit and not _allow_priv_peer and (_peer_ip.is_loopback or _peer_ip.is_private or _peer_ip.is_reserved or _peer_ip.is_multicast):
                            upstream.close()
                            self._send_blocked(f"post_connect_private_peer_blocked:{host_p}->{_peer_ip}")
                            return
                    except (ValueError, IndexError):
                        pass
                except OSError as exc:
                    self.send_error(502, f"Upstream connect failed: {exc}")
                    self.close_connection = True
                    return
                guard_self._track_socket(self.connection)
                guard_self._track_socket(upstream)
                try:
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\nX-Strix-Egress-Guard: ALLOWED\r\n\r\n")
                    self.wfile.flush()
                    self.close_connection = True
                    upstream.settimeout(None)
                    self.connection.settimeout(None)
                    conns = [self.connection, upstream]
                    first_client_packet = True
                    is_ctrl_plane = reason in ("llm_control_plane_allowlist", "local_llm_control_plane_allowlist")
                    while conns:
                        if check_emergency_stop(evaluator.project_dir):
                            evaluator._audit("BLOCK", "CONNECT", target, "emergency_stop_active_tunnel_terminated", transport=transport_label)
                            return
                        rlist, _, _ = select.select(conns, [], [], 0.25)
                        if not rlist:
                            continue
                        for sock in list(rlist):
                            data = sock.recv(16384)
                            other = upstream if sock is self.connection else self.connection
                            if not data:
                                if sock in conns:
                                    conns.remove(sock)
                                try:
                                    other.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                if not conns:
                                    return
                                continue
                            if first_client_packet and sock is self.connection:
                                first_client_packet = False
                                if not is_ctrl_plane and evaluator.manifest is not None:
                                    sni_v = _extract_tls_clienthello_sni(data)
                                    is_tls_ch = bool(sni_v) or _is_tls_clienthello(data)
                                    plain_host_v = "" if is_tls_ch else _extract_plaintext_http_host(data)
                                    is_http_req = bool(plain_host_v) or (not is_tls_ch and _is_plaintext_http_request(data))
                                    allow_raw_tcp = (
                                        bool(getattr(evaluator.manifest, "allow_raw_tcp", False))
                                        or os.environ.get("STRIX_ALLOW_RAW_TCP_CONNECT", "0") == "1"
                                    )
                                    if not is_tls_ch and not is_http_req and not allow_raw_tcp:
                                        evaluator._audit(
                                            "BLOCK",
                                            "CONNECT_RAW_TCP",
                                            target,
                                            "raw_non_http_tls_tunnel_blocked",
                                            transport=transport_label,
                                        )
                                        return
                                    if sni_v or plain_host_v:
                                        ok_t, why_t = evaluator.evaluate(
                                            "CONNECT",
                                            target,
                                            transport=transport_label,
                                            host_header=plain_host_v,
                                            sni_host=sni_v,
                                        )
                                        if not ok_t:
                                            return
                            other.sendall(data)
                except OSError:
                    pass
                finally:
                    guard_self._untrack_socket(self.connection)
                    guard_self._untrack_socket(upstream)
                    try:
                        upstream.close()
                    except OSError:
                        pass

            def _handle_http(self) -> None:
                if not self._check_client_ip():
                    return
                url = self.path.strip()
                host_hdr = self.headers.get("Host", "")
                if not re.match(r"^https?://", url, re.I):
                    url = f"http://{host_hdr}{url}" if host_hdr else url
                allowed, reason = evaluator.evaluate(self.command, url, transport=transport_label, host_header=host_hdr)
                if not allowed:
                    self._send_blocked(reason)
                    return
                parsed = urllib.parse.urlparse(url)
                host = parsed.hostname or ""
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                path = parsed.path or "/"
                if parsed.query:
                    path += f"?{parsed.query}"
                content_len = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(content_len) if content_len > 0 else None
                if reason == "passive_reference_service_allowlist":
                    _ch = str(getattr(evaluator.manifest, "custom_header", "") or "") if evaluator.manifest is not None else ""
                    fwd_headers = sanitize_passive_reference_headers(self.headers, custom_header=_ch)
                else:
                    fwd_headers = {
                        k: v for k, v in self.headers.items()
                        if k.lower() not in ("proxy-connection", "connection", "keep-alive")
                    }
                _pin_tls_h = getattr(evaluator, "_pin_tls", None)
                _pinned_http_ips = (
                    list(_pin_tls_h.ips)
                    if (_pin_tls_h is not None and getattr(_pin_tls_h, "host", "") == host.strip("[]").lower() and getattr(_pin_tls_h, "ips", None))
                    else []
                )
                def _eg_connect_multi(default_host: str, dst_port: int, tout: Any) -> socket.socket:
                    cands = _pinned_http_ips or [default_host]
                    last_e: OSError | None = None
                    for cip in cands:
                        try:
                            return socket.create_connection((cip, dst_port), tout)
                        except OSError as ce:
                            last_e = ce
                    raise (last_e or OSError("upstream_http_connect_failed"))

                if parsed.scheme == "https":
                    import ssl as _eg_ssl
                    class _EgPinnedHTTPS(http.client.HTTPSConnection):
                        def connect(self_c) -> None:
                            raw_s = _eg_connect_multi(self_c.host, self_c.port, self_c.timeout)
                            ctx_s = getattr(self_c, "_context", None) or _eg_ssl.create_default_context()
                            self_c.sock = ctx_s.wrap_socket(raw_s, server_hostname=self_c.host)
                    conn: http.client.HTTPConnection = _EgPinnedHTTPS(host, port, timeout=30)
                else:
                    class _EgPinnedHTTP(http.client.HTTPConnection):
                        def connect(self_c) -> None:
                            self_c.sock = _eg_connect_multi(self_c.host, self_c.port, self_c.timeout)
                    conn = _EgPinnedHTTP(host, port, timeout=30)
                guard_self._track_socket(self.connection)
                try:
                    conn.connect()
                    if conn.sock is not None:
                        guard_self._track_socket(conn.sock)
                    conn.request(self.command, path, body=body, headers=fwd_headers)
                    resp = conn.getresponse()
                    # Block HTTP redirects pointing to unauthorized hosts, ports, schemes, or DNS-rebound private IPs!
                    if resp.status in (301, 302, 303, 307, 308) and evaluator.manifest is not None:
                        loc_hdr = resp.getheader("Location") or resp.getheader("location") or ""
                        if loc_hdr:
                            resolved_loc = urllib.parse.urljoin(url, loc_hdr.strip())
                            ok_redir, why_redir = evaluator.evaluate("GET", resolved_loc, transport=transport_label, is_redirect=True)
                            if not ok_redir:
                                redir_rsn = f"TARGET_SCOPE_MISMATCH:redirect_blocked:{why_redir}"
                                evaluator._audit("BLOCK", self.command, resolved_loc, redir_rsn, transport=transport_label)
                                log_target_scope_mismatch(
                                    evaluator.project_dir,
                                    component="egress_guard:redirect",
                                    expected_target=evaluator.manifest.seed_url or evaluator.manifest.primary_domain,
                                    conflicting_target=resolved_loc,
                                    reason=f"redirect_to_unauthorized_target:{why_redir}",
                                    run_id=evaluator.run_id or evaluator.manifest.run_id,
                                )
                                self._send_blocked(redir_rsn)
                                return
                    # Stream response in chunks while monitoring EMERGENCY_STOP so slow active HTTP responses interrupt immediately!
                    chunks: list[bytes] = []
                    is_chunked = (resp.getheader("Transfer-Encoding", "").lower() == "chunked")
                    cl_hdr = resp.getheader("Content-Length")
                    self.send_response(resp.status, resp.reason)
                    for k, v in resp.getheaders():
                        if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                            self.send_header(k, v)
                    if cl_hdr and not is_chunked:
                        self.send_header("Content-Length", cl_hdr)
                    self.send_header("X-Strix-Egress-Guard", "ALLOWED")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    while True:
                        if check_emergency_stop(evaluator.project_dir):
                            evaluator._audit("BLOCK", self.command, url, "emergency_stop_active_http_interrupted", transport=transport_label)
                            return
                        chunk = resp.read1(16384) if hasattr(resp, "read1") else resp.read(16384)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except Exception as exc:
                    if not check_emergency_stop(evaluator.project_dir):
                        try:
                            self.send_error(502, f"Upstream HTTP error: {exc}")
                        except OSError:
                            pass
                finally:
                    if conn.sock is not None:
                        guard_self._untrack_socket(conn.sock)
                    guard_self._untrack_socket(self.connection)
                    try:
                        conn.close()
                    except Exception:
                        pass

            do_GET = _handle_http
            do_POST = _handle_http
            do_PUT = _handle_http
            do_PATCH = _handle_http
            do_DELETE = _handle_http
            do_HEAD = _handle_http
            do_OPTIONS = _handle_http

        return _ProxyHandler

    def start(self) -> int:
        self._stop_evt.clear()
        self._tcp_server = _ThreadedHTTPServer((self.bind_host, self.bind_port), self._make_handler("tcp"))
        self.port = int(self._tcp_server.server_address[1])
        self._tcp_thread = threading.Thread(target=self._tcp_server.serve_forever, daemon=True)
        self._tcp_thread.start()

        if self.unix_socket_path:
            up = Path(self.unix_socket_path)
            up.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(up.parent, 0o755)
            except OSError:
                pass
            if up.exists():
                up.unlink()
            self._unix_server = _ThreadedUnixHTTPServer(str(up), self._make_handler("unix"))
            try:
                os.chmod(up, 0o666)
            except OSError:
                pass
            self._unix_thread = threading.Thread(target=self._unix_server.serve_forever, daemon=True)
            self._unix_thread.start()

        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
        self._watchdog_thread.start()
        return self.port

    def stop(self) -> None:
        self._stop_evt.set()
        self.interrupt_active_connections("egress_guard_shutdown")
        if self._tcp_server is not None:
            try:
                self._tcp_server.shutdown()
                self._tcp_server.server_close()
            except Exception:
                pass
            self._tcp_server = None
        if self._unix_server is not None:
            try:
                self._unix_server.shutdown()
                self._unix_server.server_close()
            except Exception:
                pass
            self._unix_server = None
        if self.unix_socket_path:
            try:
                Path(self.unix_socket_path).unlink(missing_ok=True)
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser(description="STRIX Complete Network-Level Egress Guard")
    ap.add_argument("--project-dir", required=True, help="STRIX project directory containing scope_manifest.json")
    ap.add_argument("--scope-file", default="", help="Run-scoped immutable scope_manifest.json path (preferred)")
    ap.add_argument("--cli-target", default="", help="Authoritative CLI -t target for fail-closed consistency check")
    ap.add_argument("--run-id", default="", help="Current assessment run_id")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--port-file", default="", help="Write bound TCP port number to this file once ready")
    ap.add_argument("--unix-socket", default="", help="Optional Unix domain socket path for netns / --network none containers")
    args = ap.parse_args()

    guard = ScopeEnforcingEgressGuard(
        Path(args.project_dir),
        host=args.host,
        port=args.port,
        unix_socket_path=args.unix_socket,
        scope_file=args.scope_file,
        cli_target=args.cli_target,
        run_id=args.run_id,
    )
    bound_port = guard.start()
    if args.port_file:
        Path(args.port_file).write_text(f"{bound_port}\n", encoding="utf-8")

    stop_evt = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    try:
        while not stop_evt.is_set():
            stop_evt.wait(0.3)
    finally:
        guard.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
