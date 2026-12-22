#!/usr/bin/env python3
"""
MCP Capability Coordinator & Security Auditor (`intelligence/mcp_coordinator.py`).

Provides:
  - Least-privilege per-specialist MCP tool allowlists covering all 56 STRIX CTF
    consolidated MCP capabilities across 33 domains
  - Separation-of-duties enforcement (e.g., educational explainers cannot invoke binary analysis
    or flag-approval tools; `CTF-00` coordinator cannot invoke `ctf_independent_verify`;
    `VER-AGT-*`, `CTF-11`, and `CTF-12` hold independent verification authority)
  - Third-party MCP server configuration security auditor (`audit_mcp_server_config`)
    checking permissions, network egress, env secret leakage (redacted!), unpinned commands,
    and enterprise isolation paths.
"""
from __future__ import annotations

import re
from typing import Any

from strix_paths import is_placeholder_secret

from intelligence.mcp_network import EXTENDED_TOOL_NAMES

_BASE_CTF_MCP_TOOLS: tuple[str, ...] = (
    "ctf_status",
    "ctf_inspect_artifact_deep",
    "ctf_crypto_math_analyze",
    "ctf_binary_analyze",
    "ctf_reverse_engineer_evidence",
    "ctf_pcap_analyze",
    "ctf_protocol_reference",
    "ctf_query_knowledge",
    "ctf_discover_tools",
    "ctf_manage_workspace",
    "ctf_correlate_evidence",
    "ctf_validate_flag",
    "ctf_independent_verify",
    "ctf_generate_report",
    "ctf_solve_challenge",
)

ALL_CTF_MCP_TOOLS: tuple[str, ...] = _BASE_CTF_MCP_TOOLS + EXTENDED_TOOL_NAMES

# Role-based least-privilege allowlists
_ALLOWLIST_EDUCATOR: tuple[str, ...] = (
    "ctf_status",
    "ctf_protocol_reference",
    "ctf_query_knowledge",
    "ctf_generate_report",
    "ctf_knowledge_stats",
    "ctf_educational_research",
    "ctf_classify_challenge",
    "ctf_lookup_skill",
    "ctf_lookup_repos",
    "ctf_graph_query",
    "ctf_graph_context",
    "ctf_ttp_lookup",
    "ctf_discover_specialists",
    "ctf_encoding_detect",
    "ctf_hash_identify",
    "ctf_pcap_filter_guide",
)

_ALLOWLIST_VERIFIER: tuple[str, ...] = (
    "ctf_status",
    "ctf_protocol_reference",
    "ctf_query_knowledge",
    "ctf_correlate_evidence",
    "ctf_validate_flag",
    "ctf_independent_verify",
    "ctf_generate_report",
    "ctf_verify_candidate_provenance",
    "ctf_contradiction_check",
    "ctf_evidence_timeline",
    "ctf_benchmark_evaluate",
    "ctf_knowledge_stats",
    "ctf_graph_query",
    "ctf_graph_context",
    "ctf_classify_challenge",
    "ctf_ttp_lookup",
    "ctf_lookup_repos",
    "ctf_discover_specialists",
    "ctf_file_identify",
    "ctf_hash_identify",
    "ctf_parse_tool_output",
)

_ALLOWLIST_COORDINATOR: tuple[str, ...] = tuple(
    t for t in ALL_CTF_MCP_TOOLS if t != "ctf_independent_verify"
)

_COMMON_READONLY_EXT: tuple[str, ...] = (
    "ctf_knowledge_stats",
    "ctf_classify_challenge",
    "ctf_lookup_skill",
    "ctf_discover_specialists",
    "ctf_lookup_repos",
    "ctf_parse_tool_output",
    "ctf_graph_query",
    "ctf_graph_context",
    "ctf_ttp_lookup",
    "ctf_contradiction_check",
    "ctf_evidence_timeline",
    "ctf_educational_research",
)

_ALLOWLIST_SPECIALIST_BY_ID: dict[str, tuple[str, ...]] = {
    "CTF-00": _ALLOWLIST_COORDINATOR,
    "CTF-01": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_protocol_reference",
        "ctf_query_knowledge", "ctf_discover_tools", "ctf_manage_workspace",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_http_evidence_inspect", "ctf_graphql_schema_inspect", "ctf_api_spec_inspect",
        "ctf_source_code_audit", "ctf_deobfuscate_script", "ctf_encoding_detect",
    ) + _COMMON_READONLY_EXT,
    "CTF-02": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_crypto_math_analyze",
        "ctf_protocol_reference", "ctf_query_knowledge", "ctf_discover_tools",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_math_reasoning", "ctf_symbolic_compute", "ctf_constraint_solve",
        "ctf_encoding_detect", "ctf_hash_identify", "ctf_cipher_analyze",
        "ctf_asn1_cert_inspect", "ctf_entropy_profile",
    ) + _COMMON_READONLY_EXT,
    "CTF-03": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_pcap_analyze",
        "ctf_reverse_engineer_evidence", "ctf_protocol_reference", "ctf_query_knowledge",
        "ctf_discover_tools", "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_file_identify", "ctf_entropy_profile", "ctf_archive_inspect",
        "ctf_document_analyze", "ctf_image_analyze", "ctf_audio_analyze",
        "ctf_metadata_extract", "ctf_memory_artifact_analyze", "ctf_filesystem_analyze",
        "ctf_sqlite_analyze", "ctf_git_history_analyze", "ctf_pcap_filter_guide",
    ) + _COMMON_READONLY_EXT,
    "CTF-04": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_reverse_engineer_evidence",
        "ctf_binary_analyze", "ctf_crypto_math_analyze", "ctf_protocol_reference",
        "ctf_query_knowledge", "ctf_discover_tools", "ctf_correlate_evidence",
        "ctf_generate_report", "ctf_solve_challenge",
        "ctf_file_identify", "ctf_entropy_profile", "ctf_binary_metadata",
        "ctf_disassembly_interpret", "ctf_debugger_evidence_interpret",
        "ctf_source_code_audit", "ctf_deobfuscate_script", "ctf_constraint_solve",
        "ctf_math_reasoning", "ctf_symbolic_compute",
    ) + _COMMON_READONLY_EXT,
    "CTF-05": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_binary_analyze",
        "ctf_reverse_engineer_evidence", "ctf_protocol_reference", "ctf_query_knowledge",
        "ctf_discover_tools", "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_file_identify", "ctf_binary_metadata", "ctf_disassembly_interpret",
        "ctf_debugger_evidence_interpret", "ctf_source_code_audit", "ctf_constraint_solve",
    ) + _COMMON_READONLY_EXT,
    "CTF-06": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_binary_analyze",
        "ctf_protocol_reference", "ctf_query_knowledge", "ctf_discover_tools",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_file_identify", "ctf_binary_metadata", "ctf_archive_inspect",
        "ctf_filesystem_analyze", "ctf_git_history_analyze", "ctf_source_code_audit",
    ) + _COMMON_READONLY_EXT,
    "CTF-07": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_pcap_analyze",
        "ctf_protocol_reference", "ctf_query_knowledge", "ctf_discover_tools",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_pcap_filter_guide", "ctf_http_evidence_inspect", "ctf_asn1_cert_inspect",
        "ctf_file_identify", "ctf_encoding_detect",
    ) + _COMMON_READONLY_EXT,
    "CTF-08": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_crypto_math_analyze",
        "ctf_protocol_reference", "ctf_query_knowledge", "ctf_discover_tools",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_file_identify", "ctf_entropy_profile", "ctf_archive_inspect",
        "ctf_image_analyze", "ctf_audio_analyze", "ctf_metadata_extract",
        "ctf_document_analyze", "ctf_encoding_detect",
    ) + _COMMON_READONLY_EXT,
    "CTF-09": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_protocol_reference",
        "ctf_query_knowledge", "ctf_correlate_evidence", "ctf_generate_report",
        "ctf_solve_challenge", "ctf_metadata_extract", "ctf_git_history_analyze",
        "ctf_http_evidence_inspect", "ctf_sqlite_analyze",
    ) + _COMMON_READONLY_EXT,
    "CTF-10": (
        "ctf_status", "ctf_inspect_artifact_deep", "ctf_crypto_math_analyze",
        "ctf_protocol_reference", "ctf_query_knowledge", "ctf_discover_tools",
        "ctf_correlate_evidence", "ctf_generate_report", "ctf_solve_challenge",
        "ctf_math_reasoning", "ctf_symbolic_compute", "ctf_constraint_solve",
        "ctf_encoding_detect", "ctf_hash_identify", "ctf_archive_inspect",
        "ctf_file_identify",
    ) + _COMMON_READONLY_EXT,
    "CTF-11": _ALLOWLIST_VERIFIER,
    "CTF-12": _ALLOWLIST_VERIFIER,
}

# Fail-closed minimal read-only allowlist for unknown roles
_ALLOWLIST_DEFAULT_MINIMAL: tuple[str, ...] = (
    "ctf_status",
    "ctf_protocol_reference",
    "ctf_query_knowledge",
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}", re.I),
)

_SECRET_ENV_KEY_RE = re.compile(r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|COOKIE)", re.I)
_FORBIDDEN_PATH_RE = re.compile(r"(?:/\.strix\b|strix-portable|strix-phase4\.9)", re.I)
_PIPE_EXEC_RE = re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|python\d?)\b", re.I)
_PINNED_NPM_RE = re.compile(r"^(?:@[^/\s]+/)?[^@\s]+@\d+\.\d+\.\d+")
_PINNED_PY_PKG_RE = re.compile(r"^[A-Za-z0-9_.\-]+(?:==|@)\d+")
_EXTERNAL_URL_RE = re.compile(r"https?://(?!(?:127\.0\.0\.1|localhost|\[::1\])(?::|/|$))[^\s]+", re.I)

_INDEPENDENT_ORC_RE = re.compile(
    r"^ORC-(?:(?:VER(?:IF\w*)?|ORACLE|JUDGE|AUDIT\w*|QA|CHECK\w*|FLAG\w*)(?:-[A-Z0-9]+)?|\d+(?:-[A-Z0-9]+)?)$"
)
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _redact_secret(val: str) -> str:
    s = str(val or "")
    if len(s) <= 8:
        return "[REDACTED]"
    return f"{s[:3]}***[REDACTED]"


def _audit_single_server(server_name: str, defn: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if not isinstance(defn, dict):
        return [{
            "server": server_name,
            "severity": "medium",
            "category": "invalid_schema",
            "message": "Server definition is not a JSON object.",
            "remediation": "Provide a valid object containing pinned command, args, env, and permission bounds.",
        }]

    command = str(defn.get("command") or "").strip()
    args = [str(a) for a in (defn.get("args") or []) if a is not None]
    env = defn.get("env") if isinstance(defn.get("env"), dict) else {}
    perms = defn.get("permissions")
    egress = defn.get("allowed_egress", defn.get("egress"))
    cmdline = " ".join([command] + args)

    # 1. Forbidden enterprise isolation paths
    combined_text = f"{cmdline} {defn.get('cwd', '')} {' '.join(f'{k}={v}' for k, v in env.items())}"
    if _FORBIDDEN_PATH_RE.search(combined_text):
        findings.append({
            "server": server_name,
            "severity": "critical",
            "category": "isolation_violation",
            "message": "Server configuration references a forbidden isolated/enterprise path.",
            "remediation": "Remove references to restricted paths; keep STRIX CTF MCP servers self-contained.",
        })

    # 2. Download-and-execute & overbroad shell commands
    if _PIPE_EXEC_RE.search(cmdline):
        findings.append({
            "server": server_name,
            "severity": "critical",
            "category": "remote_code_execution",
            "message": "Command downloads and pipes remote content directly into an interpreter.",
            "remediation": "Install verified, pinned packages locally before referencing them in MCP config.",
        })

    dangerous_tokens = ("sudo", "rm -rf", "eval ", "--privileged", "--allow-all", "--no-sandbox")
    for tok in dangerous_tokens:
        if tok in cmdline.lower():
            findings.append({
                "server": server_name,
                "severity": "high",
                "category": "overbroad_permissions",
                "message": f"Server command contains dangerous flag/token '{tok.strip()}'.",
                "remediation": "Run MCP server as unprivileged user with least-privilege flags and sandboxing enabled.",
            })
    if command.lower() in ("bash", "sh", "zsh") and "-c" in args:
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "overbroad_permissions",
            "message": "Server invokes a raw shell with '-c', expanding command-injection surface.",
            "remediation": "Invoke the pinned executable directly with explicit argument arrays.",
        })

    # 3. Permission scopes
    if perms == "*" or (isinstance(perms, list) and any(str(p).strip() == "*" for p in perms)):
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "overbroad_permissions",
            "message": "Wildcard permission '*' granted to MCP server.",
            "remediation": "Enumerate explicit minimal read/write capabilities instead of '*'.",
        })
    fs_root = str(defn.get("filesystem") or "")
    if fs_root.strip() in ("/", "/*", "*"):
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "overbroad_permissions",
            "message": f"Unrestricted filesystem root '{fs_root}' exposed to MCP server.",
            "remediation": "Restrict filesystem access to the specific challenge workspace directory.",
        })

    # 4. Unrestricted network egress
    if egress == "*" or (isinstance(egress, list) and any(str(e).strip() == "*" for e in egress)):
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "unrestricted_egress",
            "message": "Unrestricted outbound network egress ('*') configured for MCP server.",
            "remediation": "Allowlist only required origins or disable outbound egress for offline servers.",
        })
    if str(env.get("ALLOW_ALL_EGRESS", "")).strip() in ("1", "true", "TRUE"):
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "unrestricted_egress",
            "message": "Environment enables unrestricted egress via ALLOW_ALL_EGRESS.",
            "remediation": "Remove ALLOW_ALL_EGRESS and enforce explicit origin allowlists.",
        })
    for a in args:
        if _EXTERNAL_URL_RE.search(a):
            findings.append({
                "server": server_name,
                "severity": "medium",
                "category": "unrestricted_egress",
                "message": "Command arguments contain an external non-loopback HTTP(S) URL.",
                "remediation": "Confirm the destination origin is explicitly authorized and pinned.",
            })
            break

    # 5. Environment secret leakage (strictly redacted!)
    if defn.get("inherit_env") is True or defn.get("env_passthrough") == "*":
        findings.append({
            "server": server_name,
            "severity": "high",
            "category": "secret_leakage",
            "message": "Configuration forwards the entire host environment into the MCP server.",
            "remediation": "Pass only explicitly allowlisted non-secret environment variables.",
        })
    for ek, ev in env.items():
        ek_s = str(ek)
        ev_s = str(ev or "")
        if ek_s == "*" or ev_s == "*":
            findings.append({
                "server": server_name,
                "severity": "high",
                "category": "secret_leakage",
                "message": f"Wildcard environment forwarding detected for '{ek_s}'.",
                "remediation": "Remove wildcard environment inheritance.",
            })
            continue
        matched_pat = any(rx.search(ev_s) for rx in _SECRET_VALUE_PATTERNS)
        looks_like_real_env_secret = (
            bool(_SECRET_ENV_KEY_RE.search(ek_s))
            and not is_placeholder_secret(ev_s)
            and not ev_s.startswith("${")
            and len(ev_s) >= 8
        )
        if matched_pat or looks_like_real_env_secret:
            findings.append({
                "server": server_name,
                "severity": "critical" if matched_pat else "high",
                "category": "secret_leakage",
                "message": f"Hardcoded credential/secret detected in env['{ek_s}'] (value={_redact_secret(ev_s)}).",
                "remediation": "Use secret references or runtime injection rather than committing plaintext credentials.",
            })

    # 6. Unpinned commands / floating tags
    cmd_base = command.rsplit("/", 1)[-1].lower()
    if cmd_base in ("npx", "pnpx", "bunx"):
        pkg_args = [a for a in args if not a.startswith("-")]
        if not pkg_args or not _PINNED_NPM_RE.match(pkg_args[0]):
            findings.append({
                "server": server_name,
                "severity": "medium",
                "category": "unpinned_command",
                "message": f"Command '{cmd_base}' invokes an unpinned package specifier.",
                "remediation": "Pin an exact semantic version (e.g. pkg@1.2.3) or run a locally vendored binary.",
            })
    elif cmd_base in ("uvx", "pipx"):
        pkg_args = [a for a in args if not a.startswith("-") and a != "run"]
        if not pkg_args or not _PINNED_PY_PKG_RE.match(pkg_args[0]):
            findings.append({
                "server": server_name,
                "severity": "medium",
                "category": "unpinned_command",
                "message": f"Command '{cmd_base}' invokes an unpinned Python package.",
                "remediation": "Pin exact package versions (e.g. pkg==1.2.3) and verify hashes.",
            })
    elif cmd_base == "docker":
        if any(":latest" in a.lower() for a in args):
            findings.append({
                "server": server_name,
                "severity": "medium",
                "category": "unpinned_command",
                "message": "Docker MCP server uses mutable ':latest' image tag.",
                "remediation": "Pin container image by explicit version tag and SHA-256 digest.",
            })
    elif command and not command.startswith("/") and cmd_base not in ("python", "python3", "node"):
        findings.append({
            "server": server_name,
            "severity": "low",
            "category": "unpinned_command",
            "message": f"Command '{command}' uses an unqualified PATH lookup instead of an absolute path.",
            "remediation": "Use an explicit absolute executable path after installation verification.",
        })

    return findings


class MCPCoordinator:
    """Enforces per-specialist MCP tool allowlists and audits external MCP server configs."""

    def __init__(self, *, custom_allowlists: dict[str, list[str]] | None = None) -> None:
        self._custom: dict[str, tuple[str, ...]] = {
            k.strip().upper(): tuple(v) for k, v in (custom_allowlists or {}).items()
        }

    def get_allowed_mcp_tools(self, specialist_id: str) -> list[str]:
        """Return least-privilege list of allowed MCP tool names for `specialist_id`."""
        sid = str(specialist_id or "").strip().upper()
        if sid in self._custom:
            return list(self._custom[sid])
        if sid in _ALLOWLIST_SPECIALIST_BY_ID:
            return list(_ALLOWLIST_SPECIALIST_BY_ID[sid])
        if _INDEPENDENT_ORC_RE.fullmatch(sid) or sid.startswith("VER-AGT-"):
            return list(_ALLOWLIST_VERIFIER)
        if any(sid.startswith(pref) for pref in ("EDU", "EDUCATOR", "TUTOR", "LEARN", "CTF-EDU")):
            return list(_ALLOWLIST_EDUCATOR)
        if sid.startswith("WEB"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-01"])
        if sid.startswith("CRY"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-02"])
        if sid.startswith("FOR"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-03"])
        if sid.startswith("REV"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-04"])
        if sid.startswith(("PWN", "BIN")):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-05"])
        if sid.startswith("NET"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-07"])
        if sid.startswith("STE"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-08"])
        if sid.startswith("OSI"):
            return list(_ALLOWLIST_SPECIALIST_BY_ID["CTF-09"])
        # Fail-closed minimal read-only allowlist
        return list(_ALLOWLIST_DEFAULT_MINIMAL)

    def is_tool_allowed(self, specialist_id: str, tool_name: str) -> tuple[bool, str]:
        tool = str(tool_name or "").strip()
        allowed = self.get_allowed_mcp_tools(specialist_id)
        if tool in allowed:
            return True, f"Tool '{tool}' is permitted for specialist '{specialist_id}'."
        return (
            False,
            f"Access denied: specialist '{specialist_id}' is not authorized to invoke MCP tool '{tool}'.",
        )

    def audit_mcp_server_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Audit single server definition or `{\"mcpServers\": {...}}` config object."""
        if not isinstance(cfg, dict):
            return {
                "ok": False,
                "risk_level": "high",
                "server_count": 0,
                "servers_audited": [],
                "findings": [{
                    "server": "<root>",
                    "severity": "high",
                    "category": "invalid_schema",
                    "message": "MCP config must be a dictionary.",
                    "remediation": "Provide a valid JSON object.",
                }],
            }

        if isinstance(cfg.get("mcpServers"), dict):
            servers = cfg["mcpServers"]
        elif isinstance(cfg.get("servers"), dict):
            servers = cfg["servers"]
        else:
            name = str(cfg.get("name") or "default")
            servers = {name: cfg}

        all_findings: list[dict[str, str]] = []
        for sname, sdef in servers.items():
            all_findings.extend(_audit_single_server(str(sname), sdef))

        max_rank = max((_SEVERITY_RANK.get(f["severity"], 0) for f in all_findings), default=0)
        risk_by_rank = {0: "none", 1: "low", 2: "medium", 3: "high", 4: "critical"}
        return {
            "ok": max_rank < 2,
            "risk_level": risk_by_rank[max_rank],
            "server_count": len(servers),
            "servers_audited": list(servers.keys()),
            "findings": all_findings,
        }

    def validate_and_record_invocation(
        self,
        specialist_id: str,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        tool_schema: dict[str, Any] | None = None,
        ledger: Any | None = None,
        run_id: str = "",
        challenge_id: str = "",
        duration_ms: float = 0.0,
    ) -> dict[str, Any]:
        """Enforce least-privilege allowlist + shared MCP schema validation + optional telemetry."""
        allowed, auth_reason = self.is_tool_allowed(specialist_id, tool_name)
        safe_args = args if isinstance(args, dict) else {}
        val_ok = True
        val_errors: list[str] = []
        if allowed and tool_schema is not None:
            try:
                from nexus.mcp_observability import validate_tool_arguments

                val_ok, val_errors = validate_tool_arguments(tool_schema, safe_args)
            except Exception:
                val_ok, val_errors = True, []
        outcome = "ok" if (allowed and val_ok) else ("denied" if not allowed else "schema_error")
        if ledger is not None and hasattr(ledger, "record_event"):
            ledger.record_event(
                event_kind="mcp_operation",
                component=str(tool_name),
                outcome=outcome,
                run_id=run_id,
                challenge_id=challenge_id,
                specialist_id=str(specialist_id),
                error_class=("" if outcome == "ok" else outcome),
                duration_ms=duration_ms,
            )
        return {
            "allowed": allowed,
            "schema_valid": val_ok,
            "validation_errors": val_errors,
            "outcome": outcome,
            "reason": auth_reason if not allowed else ("; ".join(val_errors) if val_errors else "authorized_and_valid"),
        }
