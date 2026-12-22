#!/usr/bin/env python3
"""
STRIX Centralized Docker & Sandbox Adapter Integration Layer (`nexus/docker_adapters.py`).

Guarantees consistent, verified CLI schemas between host-side and Docker-sandbox execution:
  1. Validates adapter name against authoritative ADAPTER_SPECS (never guesses flags).
  2. Validates argument types (URL, directory, rate limit, concurrency, timeout).
  3. Verifies output paths before execution.
  4. Executes with process-group isolation (`start_new_session=True`), captures stdout/stderr,
     enforces strict wall-clock timeouts, terminates hung process groups cleanly (`SIGKILL`),
     records exit status, and persists redacted SHA-256 execution evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from enterprise.safety import check_emergency_stop, is_in_scope, redact_sensitive, verify_target_consistency
from enterprise.state import new_id, utc_now

SANDBOX_SCRIPTS_DIR = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "sandbox")
DEFAULT_DOCKER_IMAGE = "ghcr.io/usestrix/strix-sandbox:1.4.2"

_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]+(?:/[^\s'\"<>]*)?$", re.I)
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")

# Authoritative verified schemas for all 6 STRIX sandbox accelerator adapters
DOCKER_ADAPTER_SPECS: dict[str, dict[str, Any]] = {
    "strix-recon-pipeline": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-recon-pipeline"),
        "container_path": "/usr/local/bin/strix-recon-pipeline",
        "required_target_type": "url_or_host",
        "supported_flags": ["-o", "--output", "--out-dir", "--rate-limit", "--concurrent", "--timeout", "--scope-file"],
        "default_timeout": 120,
        "outputs": ["00_INTEL_SUMMARY.md", "01_subdomains.txt", "02_dns_and_cdn.txt", "03_live_urls.txt", "04_canary_baselines.json", "05_urls.txt", "06_js_and_sourcemaps.txt", "recon_summary.json"],
    },
    "strix-js-intel": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-js-intel"),
        "container_path": "/usr/local/bin/strix-js-intel",
        "required_target_type": "url_or_dir",
        "supported_flags": ["--target", "-t", "--recon-dir", "-o", "--output", "--rate-limit", "--concurrent", "--timeout"],
        "default_timeout": 90,
        "outputs": ["07_js_intelligence.md", "07_js_intelligence.json", "07_api_endpoints.txt"],
    },
    "strix-posture-audit": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-posture-audit"),
        "container_path": "/usr/local/bin/strix-posture-audit",
        "required_target_type": "url_or_dir",
        "supported_flags": ["--diff", "--method", "-o", "--output", "--out-dir", "--rate-limit", "--concurrent", "--timeout"],
        "default_timeout": 60,
        "outputs": ["08_posture_audit.json", "08_posture_audit.md"],
    },
    "strix-api-audit": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-api-audit"),
        "container_path": "/usr/local/bin/strix-api-audit",
        "required_target_type": "any",
        "supported_flags": ["--spec", "--jwt", "--out"],
        "default_timeout": 45,
        "outputs": ["10_api_schema_audit.md"],
    },
    "strix-gap-audit": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-gap-audit"),
        "container_path": "/usr/local/bin/strix-gap-audit",
        "required_target_type": "dir",
        "supported_flags": [],
        "default_timeout": 30,
        "outputs": ["09_ZERO_GAP_AUDIT.md"],
    },
    "strix-bb-js-intel": {
        "script": str(SANDBOX_SCRIPTS_DIR / "strix-bb-js-intel"),
        "container_path": "/usr/local/bin/strix-bb-js-intel",
        "required_target_type": "dir",
        "supported_flags": ["--program", "--out"],
        "default_timeout": 45,
        "outputs": [],
    },
}


# Authoritative execution ownership preventing competing duplicate adapter implementations
ADAPTER_OWNERSHIP: dict[str, dict[str, str]] = {
    "strix-posture-audit": {
        "owner": "layer1_production_and_native",
        "layer1_caller": "nexus/agents.py::h_infra_posture (AG-10)",
        "rationale": "Deterministic CSP/CORS/cookie/SPA-canary posture audit executed in Layer 1 via run_docker_adapter() and available inside native sandbox.",
    },
    "strix-js-intel": {
        "owner": "layer1_production_and_native",
        "layer1_caller": "nexus/agents.py::h_js_intel (AG-05)",
        "rationale": "Deterministic JavaScript endpoint/sourcemap/public-key analysis executed in Layer 1 via run_docker_adapter() when JS bundles exist.",
    },
    "strix-recon-pipeline": {
        "owner": "native_strix_sandbox",
        "layer1_caller": "Optional/on-demand only (Layer 1 AG-02 owns individual host adapters: httpx-toolkit, katana, subfinder, dnsx, whatweb, dig)",
        "rationale": "Owned by native strix.real ReconMapper-Agent inside Docker to avoid duplicating AG-02 host recon probes.",
    },
    "strix-api-audit": {
        "owner": "native_strix_sandbox",
        "layer1_caller": "None (owned by native strix.real sandbox execution)",
        "rationale": "Executed by native strix.real API/AuthZ agents inside Docker sandbox; Layer 1 parses OpenAPI specs in P04 without duplicating.",
    },
    "strix-gap-audit": {
        "owner": "native_strix_sandbox",
        "layer1_caller": "None (owned by native strix.real sandbox execution)",
        "rationale": "Audits native sandbox workspace recon artifacts directly inside Docker.",
    },
    "strix-bb-js-intel": {
        "owner": "native_strix_sandbox",
        "layer1_caller": "None (owned by native strix.real bug-bounty sandbox execution)",
        "rationale": "Executed by native strix.real inside Docker sandbox; avoids competing duplicate JS runners.",
    },
}


def get_adapter_ownership_matrix() -> dict[str, dict[str, str]]:
    """Return the authoritative ownership mapping for all 6 STRIX sandbox adapters."""
    return {k: dict(v) for k, v in ADAPTER_OWNERSHIP.items()}


def inspect_adapter_help(adapter_name: str, *, in_docker: bool = False, timeout: int = 8) -> dict[str, Any]:
    """Inspect the live `--help` output of a sandbox adapter (host script or Docker binary)."""
    spec = DOCKER_ADAPTER_SPECS.get(adapter_name)
    if not spec:
        return {"ok": False, "adapter": adapter_name, "error": "unknown_adapter"}
    if in_docker:
        cmd = ["docker", "run", "--rm", "--entrypoint", spec["container_path"], DEFAULT_DOCKER_IMAGE, "--help"]
    else:
        cmd = [sys_python(), spec["script"], "--help"]
    res = _run_isolated_process(cmd, timeout=timeout)
    return {
        "ok": res["returncode"] == 0,
        "adapter": adapter_name,
        "in_docker": in_docker,
        "returncode": res["returncode"],
        "help_text": (res["stdout"] or res["stderr"])[:2000],
        "timed_out": res["timed_out"],
    }


def sys_python() -> str:
    return shutil.which("python3") or "/usr/bin/python3"


def validate_adapter_args(
    adapter_name: str,
    target: str,
    *,
    output_path: str = "",
    out_dir: str = "",
    rate_limit: int = 5,
    concurrent: int = 3,
    timeout: int = 60,
    extra_flags: dict[str, str] | None = None,
    manifest: Any | None = None,
) -> tuple[bool, str, list[str]]:
    """Validate adapter name, target, types, scope, and construct canonical argv (excluding executable)."""
    spec = DOCKER_ADAPTER_SPECS.get(adapter_name)
    if not spec:
        return False, f"unknown_adapter:{adapter_name}", []

    t = (target or "").strip()
    if not t:
        return False, "empty_target", []
    if any(bad in t for bad in ("\x00", "\n", "\r", ";", "|", "`", "$(")):
        return False, f"unsafe_characters_in_target:{adapter_name}", []

    req_t = spec["required_target_type"]
    if req_t == "url_or_host":
        if not (_URL_RE.match(t) or _HOST_RE.match(t)):
            return False, f"invalid_target_for_{adapter_name}:{t}", []
    elif req_t == "url_or_dir":
        if not (_URL_RE.match(t) or Path(t).exists() or t.startswith("/")):
            return False, f"invalid_url_or_dir_for_{adapter_name}:{t}", []
    elif req_t == "dir":
        if not t.startswith("/") and not Path(t).exists():
            return False, f"invalid_dir_for_{adapter_name}:{t}", []

    if manifest is not None and (_URL_RE.match(t) or _HOST_RE.match(t)) and not Path(t).exists():
        ok_sc, why = is_in_scope(t, manifest)
        if not ok_sc:
            return False, f"scope_blocked:{why}", []

    try:
        rl = max(1, min(20, int(rate_limit or 5)))
        conc = max(1, min(15, int(concurrent or 3)))
        to = max(5, min(600, int(timeout or spec["default_timeout"])))
    except (TypeError, ValueError):
        return False, "invalid_numeric_limit_argument", []

    for path_arg_name, path_val in (("output_path", output_path), ("out_dir", out_dir)):
        if path_val and any(bad in path_val for bad in ("\x00", "\n", "\r")):
            return False, f"unsafe_{path_arg_name}", []

    argv: list[str] = []
    if adapter_name == "strix-recon-pipeline":
        argv.append(t)
        if output_path:
            argv.extend(["--output", output_path])
        if out_dir:
            argv.extend(["--out-dir", out_dir])
        argv.extend(["--rate-limit", str(rl), "--concurrent", str(conc), "--timeout", str(to)])
    elif adapter_name == "strix-js-intel":
        if _URL_RE.match(t):
            argv.extend(["--target", t])
        else:
            argv.extend(["--recon-dir", t])
        if out_dir:
            argv.extend(["--recon-dir", out_dir])
        if output_path:
            argv.extend(["--output", output_path])
        argv.extend(["--rate-limit", str(rl), "--concurrent", str(conc), "--timeout", str(to)])
    elif adapter_name == "strix-posture-audit":
        argv.append(t)
        if output_path:
            argv.extend(["--output", output_path])
        if out_dir:
            argv.extend(["--out-dir", out_dir])
        argv.extend(["--rate-limit", str(rl), "--concurrent", str(conc), "--timeout", str(to)])
    elif adapter_name == "strix-api-audit":
        argv.extend(["--spec", t])
        if out_dir:
            argv.extend(["--out", out_dir])
        elif output_path:
            argv.extend(["--out", str(Path(output_path).parent)])
    elif adapter_name == "strix-bb-js-intel":
        argv.append(t)
        if output_path:
            argv.extend(["--out", output_path])
    else:
        argv.append(t)

    supported = set(spec.get("supported_flags") or [])
    for fk, fv in (extra_flags or {}).items():
        if fk not in supported:
            return False, f"unsupported_flag:{fk}_for_{adapter_name}", []
        fv_s = str(fv)
        if any(ch in fv_s for ch in ("\x00", "\n", "\r")):
            return False, f"invalid_control_char_in_flag:{fk}", []
        argv.append(fk)
        if fv_s != "":
            argv.append(fv_s)

    return True, "ok", argv


def _run_isolated_process(
    cmd: list[str],
    *,
    timeout: int = 60,
    env: dict[str, str] | None = None,
    docker_container_name: str = "",
) -> dict[str, Any]:
    """Run subprocess in its own process group and cleanly SIGKILL + docker rm -f on timeout."""
    t0 = time.monotonic()
    started = utc_now()
    proc: subprocess.Popen[str] | None = None
    timed_out = False
    terminated_cleanly = False
    stdout = ""
    stderr = ""
    rc = -1
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            env=env,
        )
        stdout, stderr = proc.communicate(timeout=max(2, int(timeout)))
        rc = int(proc.returncode or 0)
    except subprocess.TimeoutExpired:
        timed_out = True
        rc = 124
        if docker_container_name:
            try:
                subprocess.run(
                    ["docker", "rm", "-f", docker_container_name],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=8,
                    check=False,
                )
            except Exception:
                pass
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                time.sleep(0.3)
            except Exception:
                pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                terminated_cleanly = True
            except ProcessLookupError:
                terminated_cleanly = True
            except Exception:
                try:
                    proc.kill()
                    terminated_cleanly = True
                except Exception:
                    pass
            try:
                out_p, err_p = proc.communicate(timeout=2)
                stdout = out_p or ""
                stderr = err_p or ""
            except Exception:
                pass
    except Exception as exc:
        stderr = f"{type(exc).__name__}: {exc}"
        rc = -1
    ended = utc_now()
    return {
        "returncode": rc,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "terminated_cleanly": terminated_cleanly,
        "started_at": started,
        "ended_at": ended,
        "elapsed_sec": round(time.monotonic() - t0, 3),
    }


def run_docker_adapter(
    adapter_name: str,
    target: str,
    *,
    output_path: str = "",
    out_dir: str = "",
    rate_limit: int = 5,
    concurrent: int = 3,
    timeout: int = 60,
    extra_flags: dict[str, str] | None = None,
    in_docker: bool = False,
    docker_network_host: bool = False,
    store: Any | None = None,
    manifest: Any | None = None,
    exec_id: str = "DKR-ADAPTER",
    phase_id: str = "P02",
    run_id: str = "",
) -> dict[str, Any]:
    """Validate and execute a STRIX sandbox adapter safely with full logging and evidence archival."""
    if store is not None and hasattr(store, "project_dir") and check_emergency_stop(store.project_dir):
        return {"ok": False, "adapter": adapter_name, "error": "emergency_stop_active", "returncode": 3}

    if manifest is not None and (_URL_RE.match((target or "").strip()) or _HOST_RE.match((target or "").strip())) and not Path(target or "").exists():
        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(manifest, "cli_target", "")).strip()
        if cli_t:
            ok_con, inc_con = verify_target_consistency(
                cli_t,
                manifest=manifest,
                observed_target=target,
                component=f"docker_adapter:{adapter_name}",
                project_dir=(store.project_dir if (store is not None and hasattr(store, "project_dir")) else None),
                run_id=run_id,
            )
            if not ok_con:
                return {"ok": False, "adapter": adapter_name, "error": f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason')}", "mismatch": inc_con, "returncode": 2}

    ok_v, why, argv = validate_adapter_args(
        adapter_name,
        target,
        output_path=output_path,
        out_dir=out_dir,
        rate_limit=rate_limit,
        concurrent=concurrent,
        timeout=timeout,
        extra_flags=extra_flags,
        manifest=manifest,
    )
    if not ok_v:
        return {"ok": False, "adapter": adapter_name, "error": why, "returncode": 2}

    spec = DOCKER_ADAPTER_SPECS[adapter_name]
    if out_dir:
        Path(out_dir).mkdir(parents=True, exist_ok=True)
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    container_name = ""
    egress_unix = os.environ.get("STRIX_EGRESS_UNIX_SOCK", "").strip()
    enforced_ep_host = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "sandbox/strix-enforced-entrypoint.sh")
    if in_docker:
        container_name = f"strix-adp-{new_id('DK').lower().replace('-', '')[:12]}"
        cmd = ["docker", "run", "--rm", "--name", container_name]
        mount_dir = out_dir or (str(Path(output_path).parent) if output_path else "")
        if egress_unix and Path(egress_unix).exists() and enforced_ep_host.is_file():
            # GAP-B Hard Network Enforcement: `--network none` + drop NET_ADMIN/NET_RAW + Unix socket egress bridge!
            u_path = Path(egress_unix).resolve()
            cmd.extend([
                "--network", "none",
                "--cap-drop", "NET_ADMIN",
                "--cap-drop", "NET_RAW",
                "-v", f"{u_path.parent}:/run/strix-egress:ro",
                "-v", f"{enforced_ep_host}:/usr/local/bin/strix-enforced-entrypoint.sh:ro",
                "-e", f"STRIX_CONTAINER_EGRESS_SOCK=/run/strix-egress/{u_path.name}",
                "-e", "HTTP_PROXY=http://127.0.0.1:18080",
                "-e", "HTTPS_PROXY=http://127.0.0.1:18080",
                "-e", "http_proxy=http://127.0.0.1:18080",
                "-e", "https_proxy=http://127.0.0.1:18080",
                "-e", "STRIX_EGRESS_PROXY=http://127.0.0.1:18080",
            ])
            if mount_dir:
                cmd.extend(["-v", f"{Path(mount_dir).resolve()}:{Path(mount_dir).resolve()}"])
            cmd.extend(["--entrypoint", "/usr/local/bin/strix-enforced-entrypoint.sh", DEFAULT_DOCKER_IMAGE, spec["container_path"], *argv])
        else:
            if docker_network_host:
                cmd.extend(["--network", "host"])
            docker_proxy = (
                os.environ.get("STRIX_EGRESS_PROXY", "")
                if docker_network_host
                else (os.environ.get("STRIX_DOCKER_EGRESS_PROXY", "") or os.environ.get("STRIX_EGRESS_PROXY", ""))
            )
            if docker_proxy:
                cmd.extend([
                    "-e", f"HTTP_PROXY={docker_proxy}",
                    "-e", f"HTTPS_PROXY={docker_proxy}",
                    "-e", f"http_proxy={docker_proxy}",
                    "-e", f"https_proxy={docker_proxy}",
                ])
            if mount_dir:
                cmd.extend(["-v", f"{Path(mount_dir).resolve()}:{Path(mount_dir).resolve()}"])
            cmd.extend(["--entrypoint", spec["container_path"], DEFAULT_DOCKER_IMAGE, *argv])
    else:
        cmd = [sys_python(), spec["script"], *argv]

    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "~"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    for pk in (
        "STRIX_EGRESS_PROXY",
        "STRIX_DOCKER_EGRESS_PROXY",
        "STRIX_EGRESS_UNIX_SOCK",
        "STRIX_NETNS_ENFORCED",
        "DOCKER_HOST",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        val = os.environ.get(pk)
        if val:
            clean_env[pk] = val
    if (not in_docker) and egress_unix and Path(egress_unix).exists():
        from nexus.netns_sandbox import build_netns_wrapped_command, is_netns_isolation_available
        if is_netns_isolation_available():
            cmd, netns_env = build_netns_wrapped_command(cmd, egress_unix)
            clean_env.update(netns_env)
    res = _run_isolated_process(cmd, timeout=max(5, int(timeout) + 5), env=clean_env, docker_container_name=container_name)
    safe_out = redact_sensitive(res["stdout"])
    safe_err = redact_sensitive(res["stderr"])
    safe_cmd_str = redact_sensitive(" ".join(cmd))
    safe_cmd_list = [redact_sensitive(str(a)) for a in cmd]

    ev_id = ""
    ev_sha = ""
    log_path = ""
    if store is not None:
        pid = manifest.project_id if manifest is not None else (store.load_project() or {}).get("project_id", "PRJ")
        lp = store.project_dir / "logs" / f"{exec_id}_{adapter_name}.txt"
        lp.parent.mkdir(parents=True, exist_ok=True)
        payload = f"CMD: {safe_cmd_str}\nRC: {res['returncode']}\nTIMED_OUT: {res['timed_out']}\n---\n{safe_out}\n{safe_err}\n"
        lp.write_text(payload, encoding="utf-8")
        log_path = str(lp)
        store.record_tool_log(
            pid, exec_id, phase_id, adapter_name, safe_cmd_str,
            res["returncode"], res["started_at"], res["ended_at"], log_path,
            f"rc={res['returncode']}, elapsed={res['elapsed_sec']}s, timed_out={res['timed_out']}",
            run_id=run_id,
        )
        ev_id = new_id("EV-DKR")
        ev_path = store.project_dir / "evidence" / f"{ev_id}_{adapter_name}.txt"
        ev_path.parent.mkdir(parents=True, exist_ok=True)
        ev_body = (
            f"EVIDENCE_ID: {ev_id}\nRUN_ID: {run_id or 'N/A'}\nTOOL: {adapter_name}\n"
            f"TARGET: {target}\nTIMESTAMP: {res['ended_at']}\nEXIT_CODE: {res['returncode']}\n"
            f"---\n{payload[:16000]}\n"
        )
        ev_path.write_text(ev_body, encoding="utf-8")
        ev_sha = hashlib.sha256(ev_body.encode("utf-8")).hexdigest()
        store.record_evidence({
            "evidence_id": ev_id,
            "project_id": pid,
            "run_id": run_id,
            "finding_id": "",
            "phase_id": phase_id,
            "target": target,
            "endpoint": "/",
            "http_method": "CLI",
            "tool_used": adapter_name,
            "validation_result": f"rc={res['returncode']}, timed_out={res['timed_out']}",
            "file_path": str(ev_path),
            "sha256": ev_sha,
            "timestamp": res["ended_at"],
            "metadata": {"adapter": adapter_name, "in_docker": in_docker, "run_id": run_id},
        })

    return {
        "ok": res["returncode"] == 0 and not res["timed_out"],
        "adapter": adapter_name,
        "command": safe_cmd_list,
        "returncode": res["returncode"],
        "timed_out": res["timed_out"],
        "terminated_cleanly": res["terminated_cleanly"],
        "elapsed_sec": res["elapsed_sec"],
        "stdout": safe_out,
        "stderr": safe_err,
        "log_path": log_path,
        "evidence_id": ev_id,
        "evidence_sha256": ev_sha,
    }
