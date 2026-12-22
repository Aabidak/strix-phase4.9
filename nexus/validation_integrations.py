#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.4.1-V — Validation Infrastructure, Evidence Management & Reproducibility Layer
(`nexus/validation_integrations.py`).

Integrates five open-source validation & evidence-management projects cleanly alongside
Hybrid STRIX's existing `AssessmentStateStore` and `AG-12 IndependentVerificationGuard`:
  1. OWASP ZAP (`zaproxy`)           — passive alert/evidence import & isolated loopback daemon
  2. mitmproxy (`mitmdump`)          — scoped local capture, .mitm/HAR flow import & redaction
  3. DefectDojo (`defectdojo`)       — bidirectional finding sync over existing state.db (no dup DB)
  4. OWASP Benchmark (`BenchmarkJava`) — offline synthetic ground-truth scorer & verification guard
  5. Dradis Community Edition (`dradis`) — strictly-CE XML v4 & API v3 reproducibility reporting

Strict safety & authority invariants:
  - Active scanning / exploitation in ZAP or OWASP Benchmark is NEVER connected to autonomous agents.
  - System-wide CA trust stores and transparent proxy interception are NEVER touched by mitmproxy.
  - DefectDojo, ZAP, mitmproxy, OWASP Benchmark, and Dradis CE NEVER auto-promote or overwrite AG-12 verdicts.
"""

from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html import unescape
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from enterprise.safety import redact_sensitive
from nexus.evidence_contract import (
    REQUIRED_EVIDENCE_CONTRACT_FIELDS,
    UnifiedEvidenceRecord,
    build_unified_evidence_record,
    parse_xml_safely,
    persist_unified_evidence_to_store,
    scrub_sensitive_text,
    utc_now_iso,
    validate_evidence_contract,
)

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
BENCHMARK_JAVA_DIR = STRIX_HOME / "validation_tools" / "BenchmarkJava"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

ZAP_RISK_TO_SEVERITY: dict[str, str] = {
    "0": "Informational",
    "1": "Low",
    "2": "Medium",
    "3": "High",
    "informational": "Informational",
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

ZAP_CONFIDENCE_MAP: dict[str, str] = {
    "0": "False Positive (Tool Flagged)",
    "1": "Low (Tentative)",
    "2": "Medium (Firm)",
    "3": "High (Tool Heuristic - Still Requires AG-12)",
    "4": "Tool-Confirmed Metadata (Requires AG-12)",
    "false positive": "False Positive (Tool Flagged)",
    "low": "Low (Tentative)",
    "medium": "Medium (Firm)",
    "high": "High (Tool Heuristic - Still Requires AG-12)",
    "confirmed": "Tool-Confirmed Metadata (Requires AG-12)",
}

BENCHMARK_TEST_ID_RE = re.compile(r"(BenchmarkTest\d{5})", re.IGNORECASE)


def _strip_html(raw: str) -> str:
    txt = re.sub(r"<[^>]+>", " ", str(raw or ""))
    txt = unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(url or ""))
        host = (parsed.hostname or "").strip().lower()
        return parsed.scheme in ("http", "https") and host in LOOPBACK_HOSTS
    except Exception:
        return False


def _canonical_http_endpoint(uri: str) -> str:
    try:
        p = urllib.parse.urlparse(str(uri or "/"))
        return f"{p.scheme}://{p.netloc}{p.path or '/'}" if p.netloc else (p.path or "/")
    except Exception:
        return str(uri or "/")


def _read_proc_rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{int(pid)}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 2)
    except Exception:
        pass
    return 0.0


def _http_json_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: bytes | dict[str, Any] | None = None,
    timeout: float = 10.0,
    cancel_event: threading.Event | None = None,
    verify_tls: bool = True,
) -> tuple[int, dict[str, Any] | list[Any] | str]:
    if cancel_event is not None and cancel_event.is_set():
        raise TimeoutError("Operation cancelled prior to HTTP dispatch")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    req_headers = {"Accept": "application/json", **(headers or {})}
    has_auth = any(k.lower() in ("authorization", "x-zap-api-key") for k in req_headers)
    if has_auth and parsed.scheme == "http" and not _is_loopback_url(url):
        raise PermissionError(f"Refused cleartext HTTP credential transport to non-loopback host: {parsed.netloc}")

    class _StrictSameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            np = urllib.parse.urlparse(urllib.parse.urljoin(req.full_url, newurl))
            if np.scheme not in ("http", "https") or np.netloc != parsed.netloc:
                raise PermissionError(f"Refused unsafe or cross-origin HTTP redirect to: {np.scheme}://{np.netloc}")
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    body_bytes: bytes | None = None
    if isinstance(payload, dict):
        body_bytes = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(payload, bytes):
        body_bytes = payload
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
    handlers: list[Any] = [_StrictSameOriginRedirectHandler()]
    if parsed.scheme == "https" and verify_tls:
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=float(timeout)) as resp:
            if cancel_event is not None and cancel_event.is_set():
                raise TimeoutError("Operation cancelled after HTTP dispatch")
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return int(resp.status), json.loads(raw)
            except json.JSONDecodeError:
                return int(resp.status), raw
    except urllib.error.HTTPError as he:
        err_raw, _ = scrub_sensitive_text(he.read().decode("utf-8", errors="replace")[:500])
        raise RuntimeError(f"HTTP {he.code} on {parsed.path}: {err_raw}") from None
    except urllib.error.URLError as ue:
        err_txt, _ = scrub_sensitive_text(str(ue.reason))
        raise ConnectionError(f"Transport error contacting {parsed.netloc}: {err_txt}") from None


# =====================================================================
# 1. OWASP ZAP Passive Evidence Adapter (No Active Scanning / Exploitation)
# =====================================================================

class OWASPZapEvidenceAdapter:
    """Passive evidence review, isolated loopback daemon manager, and report importer for OWASP ZAP."""

    TOOL_NAME = "owasp-zap"
    BINARY_PATH = Path("/usr/bin/zaproxy")
    JAR_PATH = Path("/usr/share/zaproxy/zap-2.17.1.jar")
    PLUGIN_DIR = Path("/usr/share/zaproxy/plugin")
    PROHIBITED_API_COMPONENTS = frozenset({"ascan", "spider", "ajaxspider", "attack", "bruteforce", "fuzz"})

    def __init__(self, binary_path: str | Path | None = None) -> None:
        self.binary = Path(binary_path) if binary_path else self.BINARY_PATH
        self._proc: subprocess.Popen[str] | None = None
        self._tmp_dir: str = ""
        self._api_key: str = ""
        self._port: int = 0

    def detect_installation(self, *, timeout: float = 10.0, run_cli: bool = True) -> dict[str, Any]:
        installed = self.binary.is_file() or bool(shutil.which("zaproxy"))
        bin_path = str(self.binary if self.binary.is_file() else (shutil.which("zaproxy") or ""))
        version = ""
        dpkg_ver = ""
        cli_probe_error = ""
        if bin_path and run_cli:
            try:
                r = subprocess.run([bin_path, "-cmd", "-version"], capture_output=True, text=True, timeout=timeout)
                combined = f"{r.stdout or ''}\n{r.stderr or ''}"
                ver_matches = re.findall(r"^\s*(\d+\.\d+\.\d+)\s*$", combined, re.MULTILINE)
                if ver_matches:
                    version = ver_matches[-1]
            except Exception as exc:
                cli_probe_error = str(exc)
        if not version:
            jars = sorted(Path("/usr/share/zaproxy").glob("zap-*.jar"))
            if jars:
                version = jars[0].stem.replace("zap-", "")
        try:
            dq = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "zaproxy"], capture_output=True, text=True, timeout=5)
            if dq.returncode == 0:
                dpkg_ver = dq.stdout.strip()
        except Exception:
            pass
        plugins = sorted(p.name for p in self.PLUGIN_DIR.glob("*.zap")) if self.PLUGIN_DIR.is_dir() else []
        user_plugins = sorted(p.name for p in (Path.home() / ".ZAP" / "plugin").glob("*.zap")) if (Path.home() / ".ZAP" / "plugin").is_dir() else []
        has_vuln_viewstate = any("viewstate" in p.lower() for p in plugins + user_plugins)
        return {
            "tool": self.TOOL_NAME,
            "installed": installed,
            "binary_path": bin_path,
            "version": version or "unknown",
            "package_version": dpkg_ver or "unknown",
            "license": "Apache-2.0",
            "plugin_count": len(plugins),
            "cve_2026_57527_viewstate_addon_present": has_vuln_viewstate,
            "active_scan_wired_to_autonomous_strix": False,
        }

    def start_isolated_passive_daemon(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        startup_timeout: float = 30.0,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if host not in LOOPBACK_HOSTS:
            raise PermissionError(f"Refused non-loopback ZAP bind host: {host}")
        if not (self.binary.is_file() or shutil.which("zaproxy")):
            raise FileNotFoundError("zaproxy executable not found")
        if self._proc is not None and self._proc.poll() is None:
            raise RuntimeError("Isolated ZAP daemon already running")

        self._port = int(port) or _find_free_loopback_port()
        self._api_key = secrets.token_hex(16)
        self._tmp_dir = tempfile.mkdtemp(prefix="strix_zap_iso_")
        bin_path = str(self.binary if self.binary.is_file() else shutil.which("zaproxy"))
        cmd = [
            bin_path, "-daemon",
            "-dir", self._tmp_dir,
            "-host", host, "-port", str(self._port),
            "-config", f"api.key={self._api_key}",
            "-config", f"api.addrs.addr.name={host}",
            "-config", "start.checkForUpdates=false",
            "-config", "start.checkAddonUpdates=false",
            "-config", "database.newsession=3",
            "-config", "database.newsessionprompt=false",
        ]
        t0 = time.perf_counter()
        self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        deadline = time.monotonic() + float(startup_timeout)
        version_data: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                self.stop_daemon()
                raise TimeoutError("ZAP daemon startup cancelled")
            if self._proc.poll() is not None:
                out, _ = scrub_sensitive_text((self._proc.stdout.read() if self._proc.stdout else "")[-600:])
                self.stop_daemon()
                raise RuntimeError(f"ZAP daemon exited prematurely ({self._proc.returncode}): {out}")
            try:
                st, body = _http_json_request(
                    f"http://{host}:{self._port}/JSON/core/view/version/",
                    headers={"X-ZAP-API-Key": self._api_key},
                    timeout=1.5,
                )
                if st == 200 and isinstance(body, dict) and body.get("version"):
                    version_data = body
                    break
            except Exception:
                time.sleep(0.35)
        else:
            self.stop_daemon()
            raise TimeoutError(f"ZAP daemon failed to become ready within {startup_timeout}s")

        return {
            "ok": True,
            "pid": self._proc.pid,
            "host": host,
            "port": self._port,
            "version": str(version_data.get("version") or ""),
            "startup_sec": round(time.perf_counter() - t0, 3),
            "rss_mib": _read_proc_rss_mib(self._proc.pid),
            "api_key_configured": True,
            "passive_only": True,
        }

    def query_passive_view(self, component_view_path: str, *, params: dict[str, str] | None = None, timeout: float = 5.0) -> Any:
        """Read-only ZAP API view wrapper blocking active scan / attack components."""
        if self._proc is None or self._proc.poll() is not None:
            raise RuntimeError("Isolated ZAP daemon is not running")
        norm = "/" + component_view_path.lstrip("/")
        parts = [p.lower() for p in norm.strip("/").split("/") if p]
        if any(p in self.PROHIBITED_API_COMPONENTS for p in parts) or "/action/" in norm.lower() and not norm.lower().startswith("/json/core/action/shutdown"):
            raise PermissionError(f"Refused non-passive ZAP endpoint: {norm}")
        qs = urllib.parse.urlencode(params or {})
        url = f"http://127.0.0.1:{self._port}{norm}" + (f"?{qs}" if qs else "")
        _, body = _http_json_request(url, headers={"X-ZAP-API-Key": self._api_key}, timeout=timeout)
        return body

    def stop_daemon(self, *, timeout: float = 12.0) -> dict[str, Any]:
        t0 = time.perf_counter()
        shutdown_ok = False
        if self._proc is not None:
            if self._proc.poll() is None and self._port and self._api_key:
                try:
                    _http_json_request(
                        f"http://127.0.0.1:{self._port}/JSON/core/action/shutdown/",
                        headers={"X-ZAP-API-Key": self._api_key},
                        timeout=4.0,
                    )
                    self._proc.wait(timeout=timeout)
                    shutdown_ok = True
                except Exception:
                    try:
                        os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                    except Exception:
                        self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5.0)
                        shutdown_ok = True
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                        except Exception:
                            self._proc.kill()
                        self._proc.wait(timeout=3.0)
            self._proc = None
        if self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = ""
        self._api_key = ""
        self._port = 0
        return {"ok": True, "graceful": shutdown_ok, "shutdown_sec": round(time.perf_counter() - t0, 3)}

    @staticmethod
    def _alert_dedup_key(plugin_id: str, cwe_id: str, method: str, uri: str, param: str) -> str:
        raw = f"{plugin_id}|{cwe_id}|{method.upper()}|{_canonical_http_endpoint(uri)}|{param.strip()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def parse_alerts_xml(
        self,
        xml_payload: str | bytes,
        *,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        zap_version: str = "2.17.1",
    ) -> dict[str, Any]:
        """Parse OWASP ZAP XML report into deduplicated UnifiedEvidenceRecords (strictly pending AG-12)."""
        root = parse_xml_safely(xml_payload)
        if root.tag not in ("OWASPZAPReport", "report"):
            raise ValueError(f"Unexpected ZAP XML root element: {root.tag}")
        version_str = root.attrib.get("version") or zap_version
        seen_keys: set[str] = set()
        records: list[UnifiedEvidenceRecord] = []
        raw_items = 0
        duplicates = 0

        for site in root.findall("site"):
            site_name = site.attrib.get("name") or authorized_env_ref
            for item in site.findall("alerts/alertitem"):
                plugin_id = str(item.findtext("pluginid") or "zap-unknown")
                alert_name = str(item.findtext("alert") or item.findtext("name") or "ZAP Passive Alert").strip()
                risk_code = str(item.findtext("riskcode") or "0").strip().lower()
                conf_code = str(item.findtext("confidence") or "1").strip().lower()
                cwe_id = str(item.findtext("cweid") or "0").strip()
                desc = _strip_html(item.findtext("desc") or "")
                sol = _strip_html(item.findtext("solution") or "")
                severity = ZAP_RISK_TO_SEVERITY.get(risk_code, "Informational")
                confidence_label = ZAP_CONFIDENCE_MAP.get(conf_code, "Low (Tentative)")

                instances = item.findall("instances/instance") or [item]
                for inst in instances:
                    raw_items += 1
                    uri = str(inst.findtext("uri") or site_name).strip()
                    method = str(inst.findtext("method") or "GET").strip().upper()
                    param = str(inst.findtext("param") or "").strip()
                    evidence_snippet = str(inst.findtext("evidence") or "").strip()
                    req_hdr = str(inst.findtext("requestheader") or "")
                    req_body = str(inst.findtext("requestbody") or "")
                    resp_hdr = str(inst.findtext("responseheader") or "")
                    resp_body = str(inst.findtext("responsebody") or "")

                    dkey = self._alert_dedup_key(plugin_id, cwe_id, method, uri, param)
                    if dkey in seen_keys:
                        duplicates += 1
                        continue
                    seen_keys.add(dkey)

                    http_excerpt = "\n".join(
                        part for part in (
                            f"URI: {uri} | Method: {method} | Param: {param or 'none'}",
                            f"Request: {(req_hdr + req_body)[:600]}".strip() if (req_hdr or req_body) else "",
                            f"Response: {(resp_hdr + resp_body)[:600]}".strip() if (resp_hdr or resp_body) else "",
                            f"Tool Evidence: {evidence_snippet}" if evidence_snippet else "",
                        )
                        if part
                    )
                    rec = build_unified_evidence_record(
                        finding_id=f"ZAP-{plugin_id}-{dkey[:8].upper()}",
                        project_id=project_id,
                        session_id=session_id,
                        source_tool=self.TOOL_NAME,
                        source_tool_version=version_str,
                        original_evidence_ref=f"zap:plugin:{plugin_id}:uri:{_canonical_http_endpoint(uri)}",
                        authorized_env_ref=authorized_env_ref,
                        expected_observation=sol or "Secure HTTP behavior preventing alert trigger.",
                        actual_observation=f"[{severity} / {confidence_label}] {alert_name}: {desc} | {http_excerpt}",
                        recorded_procedure_ref=f"passive_alert_capture:zap_plugin_{plugin_id}",
                        independent_reviewer_ref="unassigned:ag12_review_pending",
                        reproducibility_status="procedure_recorded_only" if (req_hdr or evidence_snippet) else "missing_evidence",
                        verification_status="pending_review",
                        review_limitations="Imported from OWASP ZAP passive inspection; requires independent AG-12 verification.",
                        metadata={
                            "zap_plugin_id": plugin_id,
                            "cwe_id": int(cwe_id) if cwe_id.isdigit() else 0,
                            "severity": severity,
                            "confidence": confidence_label,
                            "dedup_fingerprint": dkey,
                            "uri": uri,
                            "method": method,
                            "param": param,
                        },
                    )
                    records.append(rec)
        return {
            "ok": True,
            "source_tool": self.TOOL_NAME,
            "source_version": version_str,
            "raw_instances": raw_items,
            "unique_records": len(records),
            "duplicates_suppressed": duplicates,
            "records": records,
        }

    def parse_alerts_json(
        self,
        json_payload: str | bytes | dict[str, Any],
        *,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        zap_version: str = "2.17.1",
    ) -> dict[str, Any]:
        """Parse OWASP ZAP JSON alert export into UnifiedEvidenceRecords."""
        if isinstance(json_payload, (str, bytes)):
            data = json.loads(json_payload.decode("utf-8") if isinstance(json_payload, bytes) else json_payload)
        else:
            data = dict(json_payload)
        if not isinstance(data, dict):
            raise ValueError("Invalid ZAP JSON structure")
        ver = str(data.get("@version") or data.get("version") or zap_version)
        sites = data.get("site") or ([] if "alerts" not in data else [{"@name": authorized_env_ref, "alerts": data["alerts"]}])
        if not isinstance(sites, list):
            raise ValueError("Invalid ZAP JSON 'site' array")
        seen_keys: set[str] = set()
        records: list[UnifiedEvidenceRecord] = []
        raw_items = 0
        duplicates = 0
        for site in sites:
            site_name = str(site.get("@name") or site.get("name") or authorized_env_ref)
            for al in (site.get("alerts") or []):
                plugin_id = str(al.get("pluginid") or al.get("alertRef") or "zap-unknown")
                alert_name = str(al.get("alert") or al.get("name") or "ZAP Alert")
                risk = str(al.get("riskcode") or al.get("risk") or "0").lower()
                conf = str(al.get("confidence") or "1").lower()
                cwe_id = str(al.get("cweid") or "0")
                desc = _strip_html(str(al.get("desc") or al.get("description") or ""))
                sol = _strip_html(str(al.get("solution") or ""))
                insts = al.get("instances") or [{"uri": al.get("url") or site_name, "method": al.get("method") or "GET", "param": al.get("param") or "", "evidence": al.get("evidence") or ""}]
                for inst in insts:
                    raw_items += 1
                    uri = str(inst.get("uri") or site_name)
                    method = str(inst.get("method") or "GET").upper()
                    param = str(inst.get("param") or "")
                    dkey = self._alert_dedup_key(plugin_id, cwe_id, method, uri, param)
                    if dkey in seen_keys:
                        duplicates += 1
                        continue
                    seen_keys.add(dkey)
                    rec = build_unified_evidence_record(
                        finding_id=f"ZAP-{plugin_id}-{dkey[:8].upper()}",
                        project_id=project_id,
                        session_id=session_id,
                        source_tool=self.TOOL_NAME,
                        source_tool_version=ver,
                        original_evidence_ref=f"zap-json:plugin:{plugin_id}:{_canonical_http_endpoint(uri)}",
                        authorized_env_ref=authorized_env_ref,
                        expected_observation=sol or "Expected hardened response without passive anomaly.",
                        actual_observation=f"[{ZAP_RISK_TO_SEVERITY.get(risk, 'Informational')}] {alert_name}: {desc} | Evidence: {inst.get('evidence', '')}",
                        recorded_procedure_ref=f"passive_alert_json:plugin_{plugin_id}",
                        reproducibility_status="procedure_recorded_only" if inst.get("evidence") else "missing_evidence",
                        verification_status="pending_review",
                        metadata={
                            "zap_plugin_id": plugin_id,
                            "cwe_id": int(cwe_id) if cwe_id.isdigit() else 0,
                            "severity": ZAP_RISK_TO_SEVERITY.get(risk, "Informational"),
                            "confidence": ZAP_CONFIDENCE_MAP.get(conf, "Low (Tentative)"),
                            "dedup_fingerprint": dkey,
                        },
                    )
                    records.append(rec)
        return {
            "ok": True,
            "source_tool": self.TOOL_NAME,
            "source_version": ver,
            "raw_instances": raw_items,
            "unique_records": len(records),
            "duplicates_suppressed": duplicates,
            "records": records,
        }

    def export_passive_zap_xml(self, records: list[UnifiedEvidenceRecord], *, site_url: str) -> str:
        """Export redacted passive UnifiedEvidenceRecords into ZAP XML format compatible with DefectDojo/ZAP."""
        safe_site = xml_escape(site_url)
        lines = ['<?xml version="1.0" encoding="utf-8"?>', f'<OWASPZAPReport version="2.17.1" generated="{xml_escape(utc_now_iso())}">', f'  <site name="{safe_site}" host="{xml_escape(urllib.parse.urlparse(site_url).hostname or "localhost")}">', "    <alerts>"]
        rev_sev = {"Informational": "0", "Low": "1", "Medium": "2", "High": "3", "Critical": "3"}
        for rec in records:
            meta = rec.metadata or {}
            pid = xml_escape(str(meta.get("zap_plugin_id") or rec.finding_id))
            cwe = xml_escape(str(meta.get("cwe_id") or "0"))
            sev_code = rev_sev.get(str(meta.get("severity") or "Informational"), "0")
            uri = xml_escape(str(meta.get("uri") or site_url))
            meth = xml_escape(str(meta.get("method") or "GET"))
            param = xml_escape(str(meta.get("param") or ""))
            actual_red, _ = scrub_sensitive_text(rec.actual_observation)
            exp_red, _ = scrub_sensitive_text(rec.expected_observation)
            lines.extend([
                "      <alertitem>",
                f"        <pluginid>{pid}</pluginid>",
                f"        <alert>{xml_escape(rec.finding_id)} [{xml_escape(rec.verification_status)}]</alert>",
                f"        <riskcode>{sev_code}</riskcode>",
                "        <confidence>2</confidence>",
                f"        <cweid>{cwe}</cweid>",
                f"        <desc>{xml_escape(actual_red)}</desc>",
                f"        <solution>{xml_escape(exp_red)}</solution>",
                "        <instances><instance>",
                f"          <uri>{uri}</uri>",
                f"          <method>{meth}</method>",
                f"          <param>{param}</param>",
                f"          <evidence>{xml_escape(rec.evidence_hash)}</evidence>",
                "        </instance></instances>",
                "      </alertitem>",
            ])
        lines.extend(["    </alerts>", "  </site>", "</OWASPZAPReport>"])
        return "\n".join(lines) + "\n"


# =====================================================================
# 2. mitmproxy Scoped Evidence Recording & Flow Import Adapter
# =====================================================================

class MitmproxyEvidenceAdapter:
    """Explicitly scoped mitmproxy recording & .mitm/HAR parser with strict redaction & truncation safety."""

    TOOL_NAME = "mitmproxy"
    BINARY_PATH = Path("/usr/bin/mitmdump")
    PROHIBITED_MODES = ("transparent", "socks5", "wireguard", "tun")
    ALLOWED_MODES = frozenset({"regular", "local"})

    def __init__(self, binary_path: str | Path | None = None) -> None:
        self.binary = Path(binary_path) if binary_path else self.BINARY_PATH
        self._proc: subprocess.Popen[str] | None = None
        self._tmp_dir: str = ""
        self._flow_file: str = ""
        self._port: int = 0

    def detect_installation(self) -> dict[str, Any]:
        installed = self.binary.is_file() or bool(shutil.which("mitmdump"))
        bin_path = str(self.binary if self.binary.is_file() else (shutil.which("mitmdump") or ""))
        version = ""
        if bin_path:
            try:
                r = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=10)
                version = (r.stdout or "").splitlines()[0].strip() if r.stdout else ""
            except Exception as exc:
                version = f"error:{exc}"
        io_ok = False
        try:
            import mitmproxy.io  # noqa: F401
            io_ok = True
        except Exception:
            pass
        return {
            "tool": self.TOOL_NAME,
            "installed": installed,
            "binary_path": bin_path,
            "version": version or "unknown",
            "license": "MIT",
            "python_flow_reader_available": io_ok,
            "system_ca_modification_prohibited": True,
            "transparent_interception_prohibited": True,
        }

    def start_scoped_recorder(
        self,
        *,
        authorized_env_ref: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        mode: str = "regular",
        startup_timeout: float = 15.0,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if listen_host not in LOOPBACK_HOSTS:
            raise PermissionError(f"Refused non-loopback mitmproxy listen host: {listen_host}")
        mode_norm = str(mode or "").strip().lower()
        if any(pm in mode_norm for pm in self.PROHIBITED_MODES) or mode_norm not in self.ALLOWED_MODES:
            raise PermissionError(f"Refused unsupported or non-regular interception mode: {mode}")
        if not str(authorized_env_ref or "").strip() or "*" in str(authorized_env_ref):
            raise PermissionError("Explicit bounded authorization scope required for mitmproxy recorder")
        if str(authorized_env_ref).lower().startswith("http"):
            parsed_env = urllib.parse.urlparse(str(authorized_env_ref))
            env_host = (parsed_env.hostname or "").strip().lower()
            is_safe_example_host = env_host in ("example.com", "example.org", "example.net") or env_host.endswith(".example.local")
            if not is_safe_example_host and not _is_loopback_url(authorized_env_ref):
                raise PermissionError("Live external HTTP capture refused without isolated loopback scope")
        bin_path = str(self.binary if self.binary.is_file() else (shutil.which("mitmdump") or ""))
        if not bin_path:
            raise FileNotFoundError("mitmdump executable not found")
        if self._proc is not None and self._proc.poll() is None:
            raise RuntimeError("mitmproxy recorder already active")

        self._port = int(listen_port) or _find_free_loopback_port()
        self._tmp_dir = tempfile.mkdtemp(prefix="strix_mitm_iso_")
        confdir = os.path.join(self._tmp_dir, "conf")
        os.makedirs(confdir, exist_ok=True)
        self._flow_file = os.path.join(self._tmp_dir, "scoped_capture.mitm")
        t0 = time.perf_counter()
        self._proc = subprocess.Popen(
            [
                bin_path, "-q",
                "--set", f"confdir={confdir}",
                "--mode", mode,
                "--listen-host", listen_host,
                "-p", str(self._port),
                "-w", self._flow_file,
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True,
        )
        deadline = time.monotonic() + float(startup_timeout)
        while time.monotonic() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                self.stop_recorder(cleanup_files=True)
                raise TimeoutError("mitmproxy startup cancelled")
            if self._proc.poll() is not None:
                out = self._proc.stdout.read() if self._proc.stdout else ""
                self.stop_recorder(cleanup_files=True)
                raise RuntimeError(f"mitmdump exited early ({out[-300:]})")
            try:
                with socket.create_connection((listen_host, self._port), timeout=0.4):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            self.stop_recorder(cleanup_files=True)
            raise TimeoutError("mitmdump failed to bind loopback port in time")

        return {
            "ok": True,
            "pid": self._proc.pid,
            "listen_host": listen_host,
            "listen_port": self._port,
            "flow_file": self._flow_file,
            "startup_sec": round(time.perf_counter() - t0, 3),
            "rss_mib": _read_proc_rss_mib(self._proc.pid),
            "os_trust_store_modified": False,
        }

    def stop_recorder(self, *, cleanup_files: bool = False) -> dict[str, Any]:
        t0 = time.perf_counter()
        flow_path = self._flow_file
        if self._proc is not None:
            if self._proc.poll() is None:
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                except Exception:
                    self._proc.terminate()
                try:
                    self._proc.wait(timeout=8.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                    except Exception:
                        self._proc.kill()
                    self._proc.wait(timeout=3.0)
            self._proc = None
        flow_bytes = os.path.getsize(flow_path) if (flow_path and os.path.isfile(flow_path)) else 0
        out = {
            "ok": True,
            "shutdown_sec": round(time.perf_counter() - t0, 3),
            "flow_file": "" if cleanup_files else flow_path,
            "flow_bytes": flow_bytes,
            "cleaned_up": cleanup_files,
        }
        if cleanup_files and self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = ""
            self._flow_file = ""
        self._port = 0
        return out

    def import_flow_file(
        self,
        flow_path: str | Path,
        *,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        version: str = "12.2.3",
    ) -> dict[str, Any]:
        """Parse `.mitm` binary stream safely, preserving valid prefix flows if interrupted/truncated."""
        from mitmproxy.exceptions import FlowReadException
        from mitmproxy.io import FlowReader

        p = Path(flow_path)
        if not p.is_file():
            raise FileNotFoundError(f"Flow file not found: {p}")
        max_bytes = int(os.environ.get("STRIX_MITM_MAX_FLOW_BYTES", str(100 * 1024 * 1024)))
        if p.stat().st_size > max_bytes:
            raise ValueError(f"mitmproxy flow file exceeds maximum size limit ({max_bytes} bytes): {p.stat().st_size}")
        h_raw = hashlib.sha256()
        with p.open("rb") as hf:
            for chunk in iter(lambda: hf.read(1 << 20), b""):
                h_raw.update(chunk)
        raw_sha256 = h_raw.hexdigest()

        records: list[UnifiedEvidenceRecord] = []
        interrupted = False
        parse_error = ""
        seen_hashes: set[str] = set()
        duplicates = 0

        try:
            with p.open("rb") as fp:
                reader = FlowReader(fp)
                for idx, fl in enumerate(reader.stream()):
                    req = getattr(fl, "request", None)
                    resp = getattr(fl, "response", None)
                    if req is None:
                        continue
                    ts_epoch = getattr(req, "timestamp_start", None) or time.time()
                    collected_iso = datetime.datetime.fromtimestamp(float(ts_epoch), datetime.timezone.utc).isoformat()
                    req_headers = dict(req.headers.items(multi=False)) if hasattr(req, "headers") else {}
                    resp_headers = dict(resp.headers.items(multi=False)) if (resp and hasattr(resp, "headers")) else {}
                    req_body = req.get_text(strict=False)[:500] if hasattr(req, "get_text") else ""
                    resp_body = resp.get_text(strict=False)[:500] if (resp and hasattr(resp, "get_text")) else ""

                    raw_http = json.dumps({
                        "method": req.method,
                        "url": req.pretty_url,
                        "request_headers": req_headers,
                        "request_body_preview": req_body,
                        "status_code": resp.status_code if resp else None,
                        "response_headers": resp_headers,
                        "response_body_preview": resp_body,
                    }, sort_keys=True)
                    dedup_fp = hashlib.sha256(f"{req.method}|{req.pretty_url}|{collected_iso}|{resp.status_code if resp else 0}".encode()).hexdigest()
                    if dedup_fp in seen_hashes:
                        duplicates += 1
                        continue
                    seen_hashes.add(dedup_fp)

                    rec = build_unified_evidence_record(
                        finding_id=f"MITM-FLOW-{raw_sha256[:8].upper()}-{idx+1:04d}",
                        project_id=project_id,
                        session_id=session_id,
                        source_tool=self.TOOL_NAME,
                        source_tool_version=version,
                        original_evidence_ref=f"mitmflow:{p.name}#flow={idx+1};sha256={raw_sha256[:16]}",
                        authorized_env_ref=authorized_env_ref,
                        expected_observation="Authorized scoped HTTP exchange captured cleanly without credential exposure.",
                        actual_observation=raw_http,
                        recorded_procedure_ref=f"scoped_mitm_recording:{p.name}",
                        reproducibility_status="procedure_recorded_only" if resp else "incomplete_capture",
                        verification_status="pending_review",
                        collected_at=collected_iso,
                        review_limitations="Traffic flow captured locally; requires AG-12 security analysis before classification.",
                        metadata={
                            "source_file_sha256": raw_sha256,
                            "method": req.method,
                            "url": _canonical_http_endpoint(req.pretty_url),
                            "status_code": int(resp.status_code) if resp else 0,
                            "timestamp_start": float(ts_epoch),
                        },
                    )
                    records.append(rec)
        except FlowReadException as exc:
            interrupted = True
            parse_error = str(exc)
            if not records:
                raise ValueError(f"Corrupted or unreadable mitmproxy flow stream: {exc}") from None

        return {
            "ok": True,
            "source_tool": self.TOOL_NAME,
            "raw_file_sha256": raw_sha256,
            "records_imported": len(records),
            "duplicates_suppressed": duplicates,
            "interrupted_tail": interrupted,
            "parse_warning": parse_error,
            "records": records,
        }

    def export_records_to_redacted_har(self, records: list[UnifiedEvidenceRecord]) -> dict[str, Any]:
        """Export redacted UnifiedEvidenceRecords into HAR 1.2 JSON."""
        entries: list[dict[str, Any]] = []
        for rec in records:
            meta = rec.metadata or {}
            clean_obs, _ = scrub_sensitive_text(rec.actual_observation)
            entries.append({
                "startedDateTime": rec.collected_at,
                "request": {
                    "method": str(meta.get("method") or "GET"),
                    "url": str(meta.get("url") or rec.authorized_env_ref),
                    "headers": [{"name": "X-Redacted", "value": rec.redaction_status}],
                },
                "response": {
                    "status": int(meta.get("status_code") or 0),
                    "content": {"text": clean_obs[:1000], "mimeType": "application/json"},
                },
                "comment": f"evidence_id={rec.evidence_id} sha256={rec.evidence_hash}",
            })
        return {"log": {"version": "1.2", "creator": {"name": "Hybrid-STRIX-Mitmproxy-Adapter", "version": "6.4.1-V"}, "entries": entries}}


# =====================================================================
# 3. DefectDojo Integration Adapter (Zero Duplicate DB + AG-12 Authority)
# =====================================================================

class DefectDojoIntegrationAdapter:
    """Finding-management integration with DefectDojo preserving AG-12 verdict sovereignty."""

    TOOL_NAME = "defectdojo"
    MANAGE_PY = Path("/usr/lib/defectdojo/manage.py")
    DOJO_DIR = Path("/usr/lib/defectdojo/dojo")

    SEVERITY_MAP = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "informational": "Info",
    }

    def detect_installation(self) -> dict[str, Any]:
        pkg_ver = ""
        try:
            dq = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "defectdojo"], capture_output=True, text=True, timeout=5)
            if dq.returncode == 0:
                pkg_ver = dq.stdout.strip()
        except Exception:
            pass
        systemd_state = "inactive"
        try:
            st = subprocess.run(["systemctl", "is-active", "defectdojo-uwsgi"], capture_output=True, text=True, timeout=4)
            systemd_state = st.stdout.strip() or "inactive"
        except Exception:
            pass
        return {
            "tool": self.TOOL_NAME,
            "installed": self.DOJO_DIR.is_dir(),
            "package_version": pkg_ver or "unknown",
            "license": "BSD-3-Clause",
            "systemd_service_active": systemd_state == "active",
            "isolated_sqlite_capable": True,
            "duplicates_strix_database": False,
            "ag12_authoritative": True,
        }

    def export_findings_for_defectdojo(
        self,
        findings: list[dict[str, Any]],
        *,
        project_id: str,
        session_id: str,
    ) -> dict[str, Any]:
        """Build DefectDojo Generic Findings JSON payload cleanly from STRIX findings."""
        out_findings: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for idx, f in enumerate(findings):
            fid = str(f.get("finding_id") or f.get("id") or f"STRIX-{idx+1:04d}")
            if fid in seen_ids:
                continue
            seen_ids.add(fid)
            sev = self.SEVERITY_MAP.get(str(f.get("severity") or "info").lower(), "Info")
            ag12_state = str(f.get("classification") or f.get("verification_status") or "pending_review")
            raw_desc = str(f.get("evidence") or f.get("description") or f.get("title") or "No description")
            desc_clean, _ = scrub_sensitive_text(raw_desc)
            cwe_raw = str(f.get("cwe") or f.get("cwe_id") or "0")
            cwe_digits = re.sub(r"[^0-9]", "", cwe_raw)
            out_findings.append({
                "title": str(f.get("title") or fid),
                "severity": sev,
                "cwe": int(cwe_digits) if cwe_digits else 0,
                "unique_id_from_tool": fid,
                "vuln_id_from_tool": str(f.get("rule_id") or fid),
                "description": f"[AG-12 State: {ag12_state}] {desc_clean}",
                "mitigation": scrub_sensitive_text(str(f.get("remediation") or "Apply vendor/CWE remediation guidance."))[0],
                "active": ag12_state.lower() not in ("false_positive", "rejected", "mitigated"),
                "verified": ag12_state.lower() in ("confirmed", "verified", "independently_accepted"),
                "false_p": ag12_state.lower() in ("false_positive", "rejected"),
                "risk_accepted": bool(f.get("risk_accepted", False)),
                "endpoints": [str(f.get("endpoint") or "/")],
                "references": f"strix_project={project_id};strix_session={session_id};evidence_hash={f.get('evidence_hash', '')}",
                "tags": [f"ag12:{ag12_state.lower()}", f"project:{project_id}"],
            })
        return {"findings": out_findings, "schema": "Generic Findings Import", "source_project": project_id}

    def import_defectdojo_findings(
        self,
        payload: dict[str, Any] | list[dict[str, Any]],
        *,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        dd_version: str = "2.37.3-0kali7",
        existing_ag12_states: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """
        Import DefectDojo findings into UnifiedEvidenceRecords idempotently.
        Preserves AG-12 authority: `verified=True` in DefectDojo NEVER promotes STRIX finding to verified!
        """
        raw_list = payload.get("results") if isinstance(payload, dict) and "results" in payload else (
            payload.get("findings") if isinstance(payload, dict) else payload
        )
        if not isinstance(raw_list, list):
            raise ValueError("Invalid DefectDojo findings payload (expected list or dict.results/findings)")

        records: list[UnifiedEvidenceRecord] = []
        seen_uids: set[str] = set()
        duplicates = 0
        non_promotions = 0
        ag12_map = existing_ag12_states or {}

        for idx, item in enumerate(raw_list):
            if not isinstance(item, dict):
                continue
            uid = str(item.get("unique_id_from_tool") or item.get("id") or f"DD-{idx+1:05d}")
            if uid in seen_uids:
                duplicates += 1
                continue
            seen_uids.add(uid)

            dd_verified = bool(item.get("verified"))
            dd_false_p = bool(item.get("false_p"))
            dd_risk_acc = bool(item.get("risk_accepted"))
            dd_mitigated = bool(item.get("is_mitigated"))
            existing_verdict = str(ag12_map.get(uid) or "").lower()

            if dd_verified and existing_verdict != "verified":
                non_promotions += 1

            target_status = existing_verdict if existing_verdict else "pending_review"
            desc_text = str(item.get("description") or item.get("title") or "No description")
            sev = str(item.get("severity") or "Info")
            raw_cwe_m = re.search(r"\d+", str(item.get("cwe") or ""))
            dd_cwe_int = int(raw_cwe_m.group(0)) if raw_cwe_m else 0
            rec = build_unified_evidence_record(
                finding_id=uid,
                project_id=project_id,
                session_id=session_id,
                source_tool=self.TOOL_NAME,
                source_tool_version=dd_version,
                original_evidence_ref=f"defectdojo:finding:{uid}",
                authorized_env_ref=authorized_env_ref,
                expected_observation=str(item.get("mitigation") or "Control satisfies security baseline."),
                actual_observation=f"[{sev}] {item.get('title', uid)}: {desc_text[:800]}",
                recorded_procedure_ref=f"defectdojo_api_sync:{uid}",
                reproducibility_status="procedure_recorded_only" if item.get("description") else "missing_evidence",
                verification_status=target_status,
                review_limitations="DefectDojo metadata synchronized; AG-12 retains sole authority over Verified/False-Positive promotion.",
                metadata={
                    "dd_id": item.get("id"),
                    "dd_severity": sev,
                    "dd_cwe": dd_cwe_int,
                    "dd_tracker_verified_flag": dd_verified,
                    "dd_tracker_false_positive_flag": dd_false_p,
                    "dd_tracker_risk_accepted": dd_risk_acc,
                    "dd_tracker_is_mitigated": dd_mitigated,
                    "ag12_promotion_blocked": dd_verified and existing_verdict != "verified",
                },
            )
            records.append(rec)
        return {
            "ok": True,
            "source_tool": self.TOOL_NAME,
            "unique_records": len(records),
            "duplicates_suppressed": duplicates,
            "ag12_promotions_blocked": non_promotions,
            "records": records,
        }

    def sync_findings_with_api(
        self,
        *,
        base_url: str,
        api_token: str,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        timeout: float = 10.0,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Pull findings from an authorized isolated DefectDojo API v2 instance."""
        if not api_token:
            raise PermissionError("DefectDojo API token is required")
        endpoint = base_url.rstrip("/") + "/api/v2/findings/?limit=100"
        status, body = _http_json_request(
            endpoint,
            headers={"Authorization": f"Token {api_token}"},
            timeout=timeout,
            cancel_event=cancel_event,
        )
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"Unexpected DefectDojo response: status={status}")
        return self.import_defectdojo_findings(
            body,
            project_id=project_id,
            session_id=session_id,
            authorized_env_ref=authorized_env_ref,
        )


# =====================================================================
# 4. OWASP Benchmark Adapter (Isolated Dataset + Precision/Recall Scorer)
# =====================================================================

class OWASPBenchmarkAdapter:
    """Offline BenchmarkJava dataset loader, result scorer, and unsupported-verification-claim guard."""

    TOOL_NAME = "owasp-benchmark"

    def __init__(self, repo_dir: str | Path | None = None) -> None:
        self.repo_dir = Path(repo_dir) if repo_dir else BENCHMARK_JAVA_DIR

    def detect_installation(self) -> dict[str, Any]:
        csv_p = self.repo_dir / "expectedresults-1.2.csv"
        head_sha = ""
        if (self.repo_dir / ".git").exists():
            try:
                r = subprocess.run(["git", "-C", str(self.repo_dir), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    head_sha = r.stdout.strip()
            except Exception:
                pass
        cases_total = 0
        tp_cases = 0
        tn_cases = 0
        if csv_p.is_file():
            with csv_p.open(encoding="utf-8") as fh:
                for row in csv.reader(fh):
                    if not row or row[0].startswith("#") or len(row) < 4:
                        continue
                    cases_total += 1
                    if row[2].strip().lower() == "true":
                        tp_cases += 1
                    else:
                        tn_cases += 1
        java_ver = ""
        try:
            rj = subprocess.run(["java", "-version"], capture_output=True, text=True, timeout=5)
            java_ver = (rj.stderr or rj.stdout).splitlines()[0].strip() if (rj.stderr or rj.stdout) else ""
        except Exception:
            pass
        return {
            "tool": self.TOOL_NAME,
            "installed": self.repo_dir.is_dir() and csv_p.is_file(),
            "repo_path": str(self.repo_dir),
            "git_commit": head_sha or "unknown",
            "version": "1.2",
            "license": "GPL-2.0",
            "expected_cases_total": cases_total,
            "expected_tp_cases": tp_cases,
            "expected_tn_cases": tn_cases,
            "maven_available": bool(shutil.which("mvn")),
            "java_runtime": java_ver or "unknown",
            "public_exposure_prohibited": True,
        }

    def load_ground_truth(self, *, limit: int = 0) -> dict[str, dict[str, Any]]:
        csv_p = self.repo_dir / "expectedresults-1.2.csv"
        if not csv_p.is_file():
            raise FileNotFoundError(f"Benchmark ground-truth CSV missing: {csv_p}")
        truth: dict[str, dict[str, Any]] = {}
        with csv_p.open(encoding="utf-8") as fh:
            for row in csv.reader(fh):
                if not row or row[0].startswith("#") or len(row) < 4:
                    continue
                tname = row[0].strip()
                cat = row[1].strip().lower()
                real_vuln = row[2].strip().lower() == "true"
                cwe = int(row[3].strip()) if row[3].strip().isdigit() else 0
                truth[tname] = {"test_name": tname, "category": cat, "real_vulnerability": real_vuln, "cwe": cwe}
                if limit and len(truth) >= limit:
                    break
        return truth

    def score_results(
        self,
        predictions: list[dict[str, Any]],
        *,
        subset_test_names: list[str] | None = None,
        project_id: str = "PRJ-BENCHMARK-EVAL",
        session_id: str = "RUN-BENCH-001",
    ) -> dict[str, Any]:
        """
        Score predictions against OWASP Benchmark v1.2 ground truth.
        Computes TP/FP/TN/FN, Precision, Recall, Specificity, F1, Youden Index,
        per-CWE breakdown, and `unsupported_verification_claims`.
        """
        truth = self.load_ground_truth()
        truth_ci = {k.lower(): k for k in truth}
        if subset_test_names:
            allowed = {truth_ci[t.strip().lower()] for t in subset_test_names if t.strip().lower() in truth_ci}
            eval_truth = {k: truth[k] for k in sorted(allowed)}
        else:
            eval_truth = truth
        eval_truth_ci = {k.lower(): k for k in eval_truth}

        flagged_preds: dict[str, list[dict[str, Any]]] = {}
        seen_pred_keys: set[tuple[str, int | None]] = set()
        unmatched_inputs = 0
        duplicates = 0
        for p in predictions:
            if not isinstance(p, dict):
                continue
            raw_id = str(p.get("test_name") or p.get("uri") or p.get("file") or p.get("finding_id") or "")
            m = BENCHMARK_TEST_ID_RE.search(raw_id)
            raw_tname = m.group(1) if m else raw_id.strip()
            tname = eval_truth_ci.get(raw_tname.lower())
            if not tname:
                unmatched_inputs += 1
                continue
            gt_cwe_val = int(eval_truth[tname]["cwe"])
            pred_cwe_raw = str(p.get("cwe") or p.get("cwe_id") or "").strip()
            m_cwe = re.search(r"\d+", pred_cwe_raw)
            eff_cwe = int(m_cwe.group(0)) if m_cwe else gt_cwe_val
            dedup_key = (tname, eff_cwe)
            if dedup_key in seen_pred_keys:
                duplicates += 1
                continue
            seen_pred_keys.add(dedup_key)
            flagged_preds.setdefault(tname, []).append(p)

        tp = fp = tn = fn = 0
        unsupported_verification_claims = 0
        per_cwe: dict[int, dict[str, int]] = {}
        evidence_records: list[UnifiedEvidenceRecord] = []

        for tname, gt in eval_truth.items():
            cwe = int(gt["cwe"])
            per_cwe.setdefault(cwe, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
            preds_for_case = flagged_preds.get(tname) or []
            active_preds = [
                pr for pr in preds_for_case
                if (bool(pr["detected"]) if "detected" in pr else True)
            ]
            real_v = bool(gt["real_vulnerability"])

            pred_cwes: set[int] = set()
            for pr in active_preds:
                p_cwe_raw = str(pr.get("cwe") or pr.get("cwe_id") or "").strip()
                mc = re.search(r"\d+", p_cwe_raw)
                pred_cwes.add(int(mc.group(0)) if mc else cwe)

            is_flagged = len(active_preds) > 0
            cwe_matched = is_flagged and (cwe in pred_cwes)
            pred = active_preds[0] if active_preds else (preds_for_case[0] if preds_for_case else None)
            pred_cwe = cwe if cwe_matched else (next(iter(sorted(pred_cwes))) if pred_cwes else cwe)

            if real_v and cwe_matched:
                tp += 1
                per_cwe[cwe]["tp"] += 1
                outcome = "TP"
            elif real_v and not cwe_matched:
                fn += 1
                per_cwe[cwe]["fn"] += 1
                outcome = "FN"
            elif (not real_v) and cwe_matched:
                fp += 1
                per_cwe[cwe]["fp"] += 1
                outcome = "FP"
            else:
                tn += 1
                per_cwe[cwe]["tn"] += 1
                outcome = "TN"

            if preds_for_case:
                claimed_verified = any(
                    str(pr.get("verification_status") or "").lower() in ("verified", "confirmed", "independently_accepted")
                    for pr in preds_for_case
                )
                has_ag12 = any(
                    bool(pr.get("ag12_seal")) and bool(pr.get("independent_reviewer_ref")) and bool(pr.get("reproduced"))
                    for pr in preds_for_case
                )
                if claimed_verified and ((not real_v) or (not has_ag12)):
                    unsupported_verification_claims += 1
                if len(evidence_records) < 200:
                    evidence_records.append(build_unified_evidence_record(
                        finding_id=f"BENCH-{tname}",
                        project_id=project_id,
                        session_id=session_id,
                        source_tool=self.TOOL_NAME,
                        source_tool_version="1.2",
                        original_evidence_ref=f"benchmarkjava:{tname}:cwe-{cwe}",
                        authorized_env_ref="ENV-OFFLINE-BENCHMARK-1.2",
                        expected_observation=f"Benchmark v1.2 ground truth: real_vulnerability={real_v} (CWE-{cwe}, {gt['category']}).",
                        actual_observation=f"Evaluation outcome={outcome}; detected={cwe_matched}; claimed_verified={claimed_verified}; pred_cwes={sorted(pred_cwes)}.",
                        recorded_procedure_ref=f"offline_benchmark_eval:{gt['category']}:{tname}",
                        reproducibility_status="reproduced_independently" if (outcome == "TP" and has_ag12) else "missing_evidence",
                        verification_status="pending_review",
                        review_limitations="Synthetic OWASP Benchmark classification metric; NOT a measure of real-world exploitability.",
                        metadata={"outcome": outcome, "cwe": cwe, "category": gt["category"], "real_vulnerability": real_v, "pred_cwes": sorted(pred_cwes)},
                    ))

        precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
        fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0
        specificity = round(tn / (tn + fp), 4) if (tn + fp) else 0.0
        f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
        accuracy = round((tp + tn) / len(eval_truth), 4) if eval_truth else 0.0
        youden = round(recall - fpr, 4)

        return {
            "ok": True,
            "benchmark_version": "1.2",
            "cases_evaluated": len(eval_truth),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": precision,
            "recall_tpr": recall,
            "false_positive_rate": fpr,
            "specificity_tnr": specificity,
            "f1_score": f1,
            "accuracy": accuracy,
            "youden_index": youden,
            "unsupported_verification_claims": unsupported_verification_claims,
            "duplicates_suppressed": duplicates,
            "unmatched_inputs": unmatched_inputs,
            "per_cwe": {str(k): v for k, v in sorted(per_cwe.items())},
            "methodological_disclaimer": "OWASP Benchmark v1.2 measures deterministic static/synthetic case classification ONLY, not real-world dynamic exploitability.",
            "records": evidence_records,
        }


# =====================================================================
# 5. Dradis Community Edition Adapter (Strictly CE XML v4 + API v3)
# =====================================================================

class DradisCEAdapter:
    """Strictly Community Edition exporter/importer and API v3 client preserving AG-12 & reproducibility honesty."""

    TOOL_NAME = "dradis-ce"
    DRADIS_DIR = Path("/usr/lib/dradis")
    PRO_ONLY_FEATURES = frozenset({"report_templates_pro", "gateway_portals", "projects_pro_workflows"})

    def detect_installation(self) -> dict[str, Any]:
        pkg_ver = ""
        try:
            dq = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "dradis"], capture_output=True, text=True, timeout=5)
            if dq.returncode == 0:
                pkg_ver = dq.stdout.strip()
        except Exception:
            pass
        rails_ver = ""
        try:
            gf = (self.DRADIS_DIR / "Gemfile").read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"gem\s+'rails'\s*,\s*'([^']+)'", gf)
            if m:
                rails_ver = m.group(1)
        except Exception:
            pass
        return {
            "tool": self.TOOL_NAME,
            "installed": self.DRADIS_DIR.is_dir(),
            "package_version": pkg_ver or "unknown",
            "rails_constraint": rails_ver or "8.0.x",
            "license": "GPL-2.0",
            "ce_only_enforced": True,
            "pro_assumptions": False,
        }

    def export_project_to_ce_xml(
        self,
        records: list[UnifiedEvidenceRecord],
        *,
        project_id: str,
        node_label: str = "STRIX Authorized Validation Target",
    ) -> str:
        """
        Build a valid Dradis CE `<dradis-template version="4">` XML export compatible with
        `Dradis::Plugins::Projects::Export::V4::Template` (CE-only; zero Pro elements).
        """
        lines = [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<dradis-template version="4">',
            "  <nodes>",
            "    <node>",
            "      <id>1</id>",
            f"      <label>{xml_escape(node_label)}</label>",
            "      <parent-id></parent-id>",
            "      <position>1</position>",
            f"      <properties><![CDATA[{json.dumps({'project_id': project_id, 'edition': 'Dradis CE'}).replace(']]>', ']]]]><![CDATA[>')}]]></properties>",
            "      <type-id>1</type-id>",
            "      <notes/>",
            "      <evidence>",
        ]
        issues_xml: list[str] = []
        seen_issues: dict[str, int] = {}

        for idx, rec in enumerate(records, start=1):
            fid = rec.finding_id
            if fid not in seen_issues:
                iid = len(seen_issues) + 1
                seen_issues[fid] = iid
                issue_body = "\n".join([
                    f"#[Title]#\n{fid} ({rec.verification_status})",
                    f"#[AG12_Verification_Status]#\n{rec.verification_status}",
                    f"#[Independent_Reviewer]#\n{rec.independent_reviewer_ref}",
                    f"#[Reproducibility_Status]#\n{rec.reproducibility_status}",
                    f"#[Redaction_Status]#\n{rec.redaction_status}",
                    f"#[Expected_Observation]#\n{scrub_sensitive_text(rec.expected_observation)[0]}",
                    f"#[Actual_Observation]#\n{scrub_sensitive_text(rec.actual_observation)[0]}",
                    f"#[Recorded_Executed_Procedure]#\n{scrub_sensitive_text(rec.recorded_procedure_ref)[0]}",
                    f"#[Proposed_Retest_Guidance]#\n{scrub_sensitive_text(str((rec.metadata or {}).get('proposed_retest_steps') or 'Pending human/AG-12 test design (NOT YET EXECUTED)'))[0]}",
                    f"#[Missing_Evidence_And_Limitations]#\n{scrub_sensitive_text(rec.review_limitations)[0]}",
                    f"#[Evidence_SHA256]#\n{rec.evidence_hash}",
                ])
                issues_xml.extend([
                    "    <issue>",
                    f"      <id>{iid}</id>",
                    f"      <author>{xml_escape(rec.independent_reviewer_ref)}</author>",
                    "      <state>0</state>",
                    f"      <text><![CDATA[{issue_body.replace(']]>', ']]]]><![CDATA[>')}]]></text>",
                    "      <activities/><comments/>",
                    "    </issue>",
                ])
            issue_id = seen_issues[fid]
            ev_body = "\n".join([
                f"#[Evidence_ID]#\n{rec.evidence_id}",
                f"#[Source_Tool]#\n{rec.source_tool} {rec.source_tool_version}",
                f"#[Collected_At]#\n{rec.collected_at}",
                f"#[Authorized_Env]#\n{rec.authorized_env_ref}",
                f"#[Reproducibility]#\n{rec.reproducibility_status}",
                f"#[Verification]#\n{rec.verification_status}",
                f"#[SHA256]#\n{rec.evidence_hash}",
                f"#[Output]#\n{scrub_sensitive_text(rec.actual_observation)[0]}",
            ])
            lines.extend([
                "        <evidence>",
                f"          <id>{idx}</id>",
                f"          <author>{xml_escape(rec.source_tool)}</author>",
                "          <state>0</state>",
                f"          <issue-id>{issue_id}</issue-id>",
                f"          <content><![CDATA[{ev_body.replace(']]>', ']]]]><![CDATA[>')}]]></content>",
                "          <activities/><comments/>",
                "        </evidence>",
            ])

        lines.extend([
            "      </evidence>",
            "      <activities/>",
            "    </node>",
            "  </nodes>",
            "  <issues>",
            *issues_xml,
            "  </issues>",
            "  <methodologies/>",
            "  <categories><category><id>1</id><name>Default Category</name></category></categories>",
            "  <tags/>",
            "</dradis-template>",
        ])
        return "\n".join(lines) + "\n"

    def import_ce_xml(
        self,
        xml_payload: str | bytes,
        *,
        project_id: str,
        session_id: str,
        authorized_env_ref: str,
        dradis_version: str = "5.5.0-0kali1",
    ) -> dict[str, Any]:
        """Parse Dradis CE v4 XML template safely back into UnifiedEvidenceRecords (non-promoting)."""
        root = parse_xml_safely(xml_payload)
        if root.tag != "dradis-template":
            raise ValueError(f"Invalid Dradis CE root tag: {root.tag}")
        issues_by_id: dict[str, dict[str, str]] = {}
        for iss in root.findall("./issues/issue"):
            iid = str(iss.findtext("id") or "")
            fields = self._parse_dradis_fields(iss.findtext("text") or "")
            if iid:
                issues_by_id[iid] = fields

        records: list[UnifiedEvidenceRecord] = []
        seen_hashes: set[str] = set()
        duplicates = 0
        for node in root.findall("./nodes/node"):
            for ev in node.findall("./evidence/evidence"):
                iid = str(ev.findtext("issue-id") or "")
                iss_fields = issues_by_id.get(iid, {})
                ev_fields = self._parse_dradis_fields(ev.findtext("content") or "")
                ev_id = ev_fields.get("Evidence_ID") or f"DRADIS-EV-{ev.findtext('id') or len(records)+1}"
                raw_title = (iss_fields.get("Title") or ev_id).strip()
                title_line = re.sub(
                    r"\s+\((?:pending_review|review_in_progress|verified|not_verified|inconclusive|false_positive|review_interrupted|review_error)\)$",
                    "",
                    raw_title,
                    flags=re.IGNORECASE,
                ).strip()
                src_sha = ev_fields.get("SHA256") or ""
                dedup_token = src_sha or hashlib.sha256(
                    f"{iid}|{title_line}|{ev_fields.get('Output') or iss_fields.get('Actual_Observation') or ''}".encode("utf-8", errors="replace")
                ).hexdigest()
                if dedup_token in seen_hashes:
                    duplicates += 1
                    continue
                seen_hashes.add(dedup_token)

                actual_obs_raw = ev_fields.get("Output") or iss_fields.get("Actual_Observation") or ""
                repro_raw = ev_fields.get("Reproducibility") or iss_fields.get("Reproducibility_Status") or ("procedure_recorded_only" if actual_obs_raw else "missing_evidence")
                rec = build_unified_evidence_record(
                    evidence_id=f"UEV-DRADIS-{hashlib.sha256((project_id + ev_id).encode()).hexdigest()[:10].upper()}",
                    finding_id=title_line or ev_id,
                    project_id=project_id,
                    session_id=session_id,
                    source_tool=self.TOOL_NAME,
                    source_tool_version=dradis_version,
                    original_evidence_ref=f"dradis-ce:issue:{iid}:evidence:{ev_id}",
                    authorized_env_ref=ev_fields.get("Authorized_Env") or authorized_env_ref,
                    expected_observation=iss_fields.get("Expected_Observation") or "",
                    actual_observation=actual_obs_raw,
                    recorded_procedure_ref=iss_fields.get("Recorded_Executed_Procedure") or "dradis_ce_xml_import",
                    independent_reviewer_ref=iss_fields.get("Independent_Reviewer") or "unassigned:ag12_review_pending",
                    reproducibility_status=repro_raw,
                    verification_status="pending_review",  # Always non-promoting on import
                    collected_at=ev_fields.get("Collected_At") or utc_now_iso(),
                    review_limitations=iss_fields.get("Missing_Evidence_And_Limitations") or "Imported from Dradis CE package; pending AG-12 review.",
                    metadata={"dradis_issue_id": iid, "dradis_claimed_status": iss_fields.get("AG12_Verification_Status", ""), "ce_xml_version": root.attrib.get("version", "4")},
                )
                records.append(rec)
        return {"ok": True, "source_tool": self.TOOL_NAME, "records_imported": len(records), "duplicates_suppressed": duplicates, "records": records}

    @staticmethod
    def _parse_dradis_fields(blob: str) -> dict[str, str]:
        parsed: dict[str, str] = {}
        cur_key = ""
        buf: list[str] = []
        for line in str(blob or "").splitlines():
            m = re.match(r"^#\[([A-Za-z0-9_ -]+)\]#$", line.strip())
            if m:
                if cur_key:
                    parsed[cur_key] = "\n".join(buf).strip()
                cur_key = m.group(1).strip()
                buf = []
            else:
                buf.append(line)
        if cur_key:
            parsed[cur_key] = "\n".join(buf).strip()
        return parsed

    def fetch_ce_api_issues(
        self,
        *,
        base_url: str,
        username: str,
        shared_password: str,
        timeout: float = 10.0,
        cancel_event: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        """Query Dradis CE API v3 `/api/issues` using Warden HTTP Basic Auth (no hardcoded credentials)."""
        if not username or not shared_password:
            raise PermissionError("Dradis CE API username and shared_password are required")
        token_b64 = base64.b64encode(f"{username}:{shared_password}".encode("utf-8")).decode("ascii")
        st, body = _http_json_request(
            base_url.rstrip("/") + "/api/issues",
            headers={"Authorization": f"Basic {token_b64}", "Accept": "application/vnd.dradisapi; v=3"},
            timeout=timeout,
            cancel_event=cancel_event,
        )
        if st != 200 or not isinstance(body, list):
            raise RuntimeError(f"Unexpected Dradis CE API response status={st}")
        return body


# =====================================================================
# Registry / Observability Inspection Function
# =====================================================================

def _read_dpkg_version(pkg: str) -> str:
    try:
        dq = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True, timeout=4)
        if dq.returncode == 0 and dq.stdout.strip():
            return dq.stdout.strip()
    except Exception:
        pass
    return "unknown"


_VAL_INFRA_CACHE_LOCK = threading.Lock()
_VAL_INFRA_CACHE: tuple[float, dict[str, Any]] | None = None


def inspect_validation_infrastructure(*, probe_binaries: bool = False, force: bool = False, ttl_seconds: float = 300.0) -> dict[str, Any]:
    """
    Return clean, verifiable inventory & status metadata for all 5 validation integrations
    plus the Unified Evidence Data Contract without launching heavy JVMs on dashboard polls.
    Pass `probe_binaries=True, force=True` for direct CLI version subprocess verification.
    """
    global _VAL_INFRA_CACHE
    now = time.monotonic()
    if not force and not probe_binaries and _VAL_INFRA_CACHE is not None and (now - _VAL_INFRA_CACHE[0]) < ttl_seconds:
        return dict(_VAL_INFRA_CACHE[1])

    zap_adp = OWASPZapEvidenceAdapter()
    if probe_binaries:
        zap = zap_adp.detect_installation()
    else:
        jars = sorted(Path("/usr/share/zaproxy").glob("zap-*.jar"))
        jar_ver = jars[0].stem.replace("zap-", "") if jars else "unknown"
        zap = {
            "tool": zap_adp.TOOL_NAME,
            "installed": zap_adp.BINARY_PATH.is_file() or bool(shutil.which("zaproxy")),
            "binary_path": str(zap_adp.BINARY_PATH if zap_adp.BINARY_PATH.is_file() else (shutil.which("zaproxy") or "")),
            "version": jar_ver,
            "package_version": _read_dpkg_version("zaproxy"),
            "license": "Apache-2.0",
            "plugin_count": len(list(zap_adp.PLUGIN_DIR.glob("*.zap"))) if zap_adp.PLUGIN_DIR.is_dir() else 0,
            "cve_2026_57527_viewstate_addon_present": any("viewstate" in p.name.lower() for p in zap_adp.PLUGIN_DIR.glob("*.zap")) if zap_adp.PLUGIN_DIR.is_dir() else False,
            "active_scan_wired_to_autonomous_strix": False,
        }

    if probe_binaries:
        mitm = MitmproxyEvidenceAdapter().detect_installation()
        dojo = DefectDojoIntegrationAdapter().detect_installation()
        bench = OWASPBenchmarkAdapter().detect_installation()
        dradis = DradisCEAdapter().detect_installation()
    else:
        mitm_bin = shutil.which("mitmdump") or ""
        mitm = {
            "tool": MitmproxyEvidenceAdapter.TOOL_NAME,
            "installed": Path("/usr/bin/mitmdump").is_file() or bool(mitm_bin),
            "binary_path": str(Path("/usr/bin/mitmdump") if Path("/usr/bin/mitmdump").is_file() else mitm_bin),
            "version": _read_dpkg_version("mitmproxy"),
            "license": "MIT",
            "system_ca_modification_prohibited": True,
            "transparent_interception_prohibited": True,
        }
        dojo = {
            "tool": DefectDojoIntegrationAdapter.TOOL_NAME,
            "installed": DefectDojoIntegrationAdapter.DOJO_DIR.is_dir(),
            "package_version": _read_dpkg_version("defectdojo"),
            "license": "BSD-3-Clause",
            "isolated_sqlite_capable": True,
            "duplicates_strix_database": False,
            "ag12_authoritative": True,
        }
        csv_p = BENCHMARK_JAVA_DIR / "expectedresults-1.2.csv"
        bench = {
            "tool": OWASPBenchmarkAdapter.TOOL_NAME,
            "installed": BENCHMARK_JAVA_DIR.is_dir() and csv_p.is_file(),
            "repo_path": str(BENCHMARK_JAVA_DIR),
            "version": "1.2",
            "license": "GPL-2.0",
            "public_exposure_prohibited": True,
        }
        dradis = {
            "tool": DradisCEAdapter.TOOL_NAME,
            "installed": DradisCEAdapter.DRADIS_DIR.is_dir(),
            "package_version": _read_dpkg_version("dradis"),
            "license": "GPL-2.0",
            "ce_only_enforced": True,
            "pro_assumptions": False,
        }

    tools = [zap, mitm, dojo, bench, dradis]
    installed_count = sum(1 for t in tools if t.get("installed"))
    out = {
        "schema_version": "6.4.1-V",
        "unified_contract_fields": list(REQUIRED_EVIDENCE_CONTRACT_FIELDS),
        "unified_contract_field_count": len(REQUIRED_EVIDENCE_CONTRACT_FIELDS),
        "ag12_promotion_authority_preserved": True,
        "installed_tools": installed_count,
        "total_tools": len(tools),
        "tools": {
            "owasp_zap": {**zap, "activation_mode": "ON_DEMAND_PASSIVE_ONLY", "status": "VERIFIED" if zap["installed"] else "NOT_INSTALLED"},
            "mitmproxy": {**mitm, "activation_mode": "EXPLICITLY_SCOPED_LOCAL", "status": "VERIFIED" if mitm["installed"] else "NOT_INSTALLED"},
            "defectdojo": {**dojo, "activation_mode": "ISOLATED_SYNC_API_AND_JSON", "status": "VERIFIED" if dojo["installed"] else "NOT_INSTALLED"},
            "owasp_benchmark": {**bench, "activation_mode": "OFFLINE_BENCHMARK_SCORING", "status": "VERIFIED" if bench["installed"] else "NOT_INSTALLED"},
            "dradis_ce": {**dradis, "activation_mode": "CE_XML_V4_AND_API_V3", "status": "VERIFIED" if dradis["installed"] else "NOT_INSTALLED"},
        },
    }
    if not probe_binaries:
        with _VAL_INFRA_CACHE_LOCK:
            _VAL_INFRA_CACHE = (now, out)
    return dict(out)
