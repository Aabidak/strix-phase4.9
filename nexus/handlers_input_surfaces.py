#!/usr/bin/env python3
"""
STRIX — Defensive Input-Surface & Parameter Hardening Auditors.

Strictly read-only architectural surface mapping and defensive control auditing
over discovered endpoints, unified parameter inventories, technology fingerprints,
and optional local SAST rules (zero destructive or offensive probes):
  1. audit_lfi_surface                 (local_file_inclusion)
  2. audit_rfi_surface                 (remote_file_inclusion)
  3. audit_command_injection_surface   (command_injection_detection)
  4. audit_template_injection_surface  (template_injection_detection)
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from nexus.handlers_network_recon import _archive, _guard, _http_get, _run_cmd


def _surface_inventory(core: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    p04 = core.store.load_dataset("p04_endpoints", {}) or {}
    p05 = core.store.load_dataset("p05_tech_infra", {}) or {}
    disc = core.store.load_dataset("nexus_discovery_inventory", {}) or {}
    return (
        list(p04.get("endpoints") or []),
        list(disc.get("parameter_inventory") or []),
        list(p05.get("technologies") or []),
    )


def _match_surface(endpoints: list[dict[str, Any]], params: list[dict[str, Any]], keywords: tuple[str, ...]) -> tuple[list[str], list[str]]:
    m_eps = sorted({
        str(e.get("path") or "")
        for e in endpoints
        if any(k in str(e.get("path") or "").lower() for k in keywords)
    })
    m_params = sorted({
        str(p.get("name") or "")
        for p in params
        if any(k in str(p.get("name") or "").lower() for k in keywords)
    })
    return m_eps[:25], m_params[:25]


def build_input_surface_handlers(core: Any, state_ctx: dict[str, Any]) -> dict[str, Any]:
    """Return all 4 defensive input-surface & parameter hardening handlers."""

    def h_local_path_surface(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps, params, _ = _surface_inventory(core)
        m_eps, m_params = _match_surface(eps, params, ("file", "path", "page", "doc", "view", "lang", "locale", "template", "include", "download"))
        res = {
            "methodology_id": "local_file_inclusion",
            "candidate_endpoints": m_eps,
            "candidate_parameters": m_params,
            "defensive_controls": [
                "Resolve file references via static allowlist IDs rather than user-controlled path strings.",
                "Enforce Path.resolve() containment checks within a dedicated read-only root directory.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-11", "P04", core.manifest.seed_url, "input_surface_path_audit", f"File-reference surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", res)
        return {"summary": f"File-reference surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", "items": len(m_eps) + len(m_params), "surface_map_only": True, "requires_native_strix_active": True, "evidence_id": ev_id}

    def h_remote_resource_surface(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps, params, _ = _surface_inventory(core)
        m_eps, m_params = _match_surface(eps, params, ("url", "uri", "src", "remote", "feed", "import", "proxy", "fetch", "webhook", "include"))
        root = _http_get(core.manifest.seed_url)
        csp = (root.get("headers") or {}).get("content-security-policy", "")
        res = {
            "methodology_id": "remote_file_inclusion",
            "candidate_endpoints": m_eps,
            "candidate_parameters": m_params,
            "csp_header_present": bool(csp),
            "defensive_controls": [
                "Disable remote URL inclusion in server-side template/runtime interpreters.",
                "Apply strict egress allowlists and block private/metadata IP ranges on outbound fetchers.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-11", "P04", core.manifest.seed_url, "input_surface_remote_audit", f"Remote-resource surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", res)
        return {"summary": f"Remote-resource surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", "items": len(m_eps) + len(m_params), "surface_map_only": True, "requires_native_strix_active": True, "evidence_id": ev_id}

    def h_os_boundary_surface(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps, params, _ = _surface_inventory(core)
        m_eps, m_params = _match_surface(eps, params, ("host", "domain", "ip", "ping", "convert", "export", "pdf", "report", "format", "run", "tool"))
        semgrep_checked = False
        local_p = Path(core.manifest.seed_url).expanduser()
        if local_p.is_dir() and shutil.which("semgrep"):
            semgrep_checked = True
        res = {
            "methodology_id": "command_injection_detection",
            "candidate_endpoints": m_eps,
            "candidate_parameters": m_params,
            "sast_available": semgrep_checked,
            "defensive_controls": [
                "Never invoke shell=True with user-derived arguments; pass tokenized argv arrays to subprocess APIs.",
                "Validate external identifiers against strict regex allowlists before passing to system utilities.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-11", "P04", core.manifest.seed_url, "input_surface_os_audit", f"OS-boundary surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", res)
        return {"summary": f"OS-boundary input surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", "items": len(m_eps) + len(m_params), "surface_map_only": True, "requires_native_strix_active": True, "evidence_id": ev_id}

    def h_template_rendering_surface(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps, params, techs = _surface_inventory(core)
        m_eps, m_params = _match_surface(eps, params, ("template", "render", "preview", "email", "message", "theme", "name", "title", "search", "q"))
        ssr_techs = [
            str(t.get("name") or "")
            for t in techs
            if any(k in str(t.get("name") or "").lower() for k in ("jinja", "flask", "django", "twig", "thymeleaf", "freemarker", "ejs", "pug", "handlebars", "rails", "laravel", "express", "spring"))
        ]
        res = {
            "methodology_id": "template_injection_detection",
            "candidate_endpoints": m_eps,
            "candidate_parameters": m_params,
            "server_rendering_technologies": sorted(set(ssr_techs)),
            "defensive_controls": [
                "Pass untrusted data exclusively as template context variables rather than concatenating into template source strings.",
                "Enable auto-escaping and logic-less sandboxed templates where user-editable layouts are required.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-11", "P04", core.manifest.seed_url, "template_surface_audit", f"Template-rendering surface audit mapped {len(m_eps)} endpoint(s), {len(m_params)} param(s), {len(ssr_techs)} SSR tech(s)", res)
        return {"summary": f"Template-rendering surface audit mapped {len(m_eps)} endpoint(s) & {len(m_params)} parameter(s)", "items": len(m_eps) + len(m_params), "surface_map_only": True, "requires_native_strix_active": True, "evidence_id": ev_id}

    return {
        "audit_lfi_surface": h_local_path_surface,
        "audit_rfi_surface": h_remote_resource_surface,
        "audit_command_injection_surface": h_os_boundary_surface,
        "audit_template_injection_surface": h_template_rendering_surface,
    }
