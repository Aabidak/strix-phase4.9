#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Structured Multi-Format Output Parsers & 12-Record / 13-Entity Normalizer
(`$STRIX_CTF_HOME/nexus/cli_tool_parsers.py`).

Supports:
  - Input formats: JSON, JSONL, XML (XXE-hardened), CSV, Plain Text, SARIF, Tool-Specific Structured
  - 12 Normalized Record Types (Section 9):
      asset_records, dns_records, service_records, technology_records, endpoint_records,
      parameter_records, configuration_observations, vulnerability_candidates,
      source_code_findings, dependency_findings, evidence_records, execution_errors
  - 13 Shared Deduplicated Entity Classes (Section 10):
      domains, subdomains, ip_addresses, services, urls, api_endpoints, parameters,
      technologies, javascript_files, repository_files, dependencies,
      vulnerability_candidates, verification_records

Security & Truthfulness Guarantees:
  - Rejects XML DTD / external entity declarations (XXE prevention).
  - Never executes or evaluates commands embedded in tool output.
  - Redacts secrets/tokens/keys via enterprise.safety.redact_sensitive.
  - Never fabricates missing fields; records explicit execution_errors on malformed/partial/interrupted outputs.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from enterprise.safety import _compute_registrable_root, redact_sensitive

NORMALIZED_RECORD_TYPES: tuple[str, ...] = (
    "asset_records",
    "dns_records",
    "service_records",
    "technology_records",
    "endpoint_records",
    "parameter_records",
    "configuration_observations",
    "vulnerability_candidates",
    "source_code_findings",
    "dependency_findings",
    "evidence_records",
    "execution_errors",
)

SHARED_ENTITY_TYPES: tuple[str, ...] = (
    "domains",
    "subdomains",
    "ip_addresses",
    "services",
    "urls",
    "api_endpoints",
    "parameters",
    "technologies",
    "javascript_files",
    "repository_files",
    "dependencies",
    "vulnerability_candidates",
    "verification_records",
)

SUPPORTED_OUTPUT_FORMATS: tuple[str, ...] = (
    "json",
    "jsonl",
    "xml",
    "csv",
    "plain_text",
    "sarif",
    "tool_specific",
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_URL_LINE_RE = re.compile(r"https?://[A-Za-z0-9._:\[\]-]+(?:/[^\s'\"<>)\]]*)?", re.I)
_HOST_TOKEN_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_API_PATH_HINT_RE = re.compile(
    r"(?:^|/)(?:api|v[1-9][0-9]*|graphql|gql|rest|rpc|grpc|openapi|swagger|oauth|auth|internal)(?:/|$|\?)",
    re.I,
)
_XXE_FORBIDDEN_RE = re.compile(
    r"<!\s*ENTITY\b|<!\s*DOCTYPE\b[^>]*(?:\bSYSTEM\b|\bPUBLIC\b|\[)",
    re.I,
)
_BARE_DOCTYPE_RE = re.compile(r"<!\s*DOCTYPE\s+[A-Za-z0-9_:-]+\s*>", re.I)
_NMAP_TEXT_PORT_RE = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)(?:\s+(.*))?$", re.I)
_HTTP_STATUS_LINE_RE = re.compile(r"^HTTP/(?:1\.[01]|2|3)\s+(\d{3})(?:\s+(.*))?$", re.I)
_GOBUSTER_LINE_RE = re.compile(r"^(/?\S+)\s+\(Status:\s*(\d{3})\)(?:\s*\[Size:\s*(\d+)\])?", re.I)
_DIRSEARCH_LINE_RE = re.compile(r"^\s*(?:\[\d{2}:\d{2}:\d{2}\]\s*)?(\d{3})\s+-\s+\S+\s+-\s+(\S+)", re.I)
_WAFW00F_DET_RE = re.compile(r"is behind\s+(.+?)\s+WAF", re.I)
_SQLMAP_PARAM_RE = re.compile(r"Parameter:\s*([^\s(]+)\s*\(([^)]+)\)", re.I)


def empty_normalized_bundle() -> dict[str, list[dict[str, Any]]]:
    """Return an initialized 12-category normalized record dictionary with zero fabricated entries."""
    return {k: [] for k in NORMALIZED_RECORD_TYPES}


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _is_valid_ip(val: str) -> bool:
    s = (val or "").strip().strip("[]")
    if not s:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _is_valid_hostname(val: str) -> bool:
    s = (val or "").strip().lower().rstrip(".")
    if not s or _is_valid_ip(s):
        return False
    if s in ("localhost",):
        return True
    return bool(_HOST_TOKEN_RE.match(s))


def canonical_entity_id(entity_type: str, canonical_value: str) -> str:
    if entity_type not in SHARED_ENTITY_TYPES:
        raise ValueError(f"Unsupported entity_type: {entity_type}")
    norm_val = str(canonical_value or "").strip()
    digest = hashlib.sha256(f"{entity_type}:{norm_val}".encode("utf-8")).hexdigest()[:16].upper()
    prefix = entity_type[:4].upper().rstrip("_")
    return f"ENT-{prefix}-{digest}"


def _safe_parse_xml(xml_text: str) -> ET.Element:
    """Parse XML while strictly rejecting ENTITY declarations and external/subset DTDs (XXE prevention)."""
    if _XXE_FORBIDDEN_RE.search(xml_text):
        raise ValueError("XML DTD/ENTITY declarations are rejected by security policy (XXE guard)")
    cleaned = _BARE_DOCTYPE_RE.sub("", xml_text)
    return ET.fromstring(cleaned)


def _extract_url_components(
    raw_url: str,
    bundle: dict[str, list[dict[str, Any]]],
    *,
    source_tool: str,
    status_code: int | None = None,
    method: str = "GET",
    content_type: str = "",
    title: str = "",
) -> None:
    u = str(raw_url or "").strip()
    if not u.startswith(("http://", "https://", "ws://", "wss://")):
        return
    sanitized_u = redact_sensitive(u)
    parsed = urllib.parse.urlsplit(u)
    host = (parsed.hostname or "").strip().lower()
    path = parsed.path or "/"
    rec: dict[str, Any] = {
        "url": sanitized_u,
        "host": host,
        "path": path,
        "method": (method or "GET").upper(),
        "source_tool": source_tool,
    }
    if status_code is not None:
        rec["status_code"] = int(status_code)
    if content_type:
        rec["content_type"] = content_type
    if title:
        rec["title"] = redact_sensitive(title)[:200]
    if path.lower().endswith((".js", ".mjs", ".js.map")):
        rec["is_javascript"] = True
    if _API_PATH_HINT_RE.search(path) or "json" in (content_type or "").lower():
        rec["is_api_endpoint"] = True
    bundle["endpoint_records"].append(rec)

    if host:
        if _is_valid_ip(host):
            bundle["asset_records"].append({"asset_type": "ip_address", "value": host, "source_tool": source_tool})
        elif _is_valid_hostname(host):
            root = _compute_registrable_root(host)
            if root and root != host:
                bundle["asset_records"].append({"asset_type": "domain", "value": root, "source_tool": source_tool})
                bundle["asset_records"].append({"asset_type": "subdomain", "value": host, "root_domain": root, "source_tool": source_tool})
            else:
                bundle["asset_records"].append({"asset_type": "domain", "value": host, "source_tool": source_tool})

    if parsed.query:
        for pname, _pvals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
            clean_p = pname.strip()
            if clean_p:
                bundle["parameter_records"].append({
                    "parameter": clean_p,
                    "location": "query",
                    "endpoint": path,
                    "url": redact_sensitive(f"{parsed.scheme}://{parsed.netloc}{path}"),
                    "source_tool": source_tool,
                })


# ==============================================================================
# FORMAT-SPECIFIC PARSERS
# ==============================================================================

def _parse_sarif_obj(data: dict[str, Any], bundle: dict[str, list[dict[str, Any]]], source_tool: str) -> None:
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ValueError("Invalid SARIF document: missing 'runs' list")
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_label = str(driver.get("name") or source_tool)
        for res in (run.get("results") or []):
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "")
            level = str(res.get("level") or "warning").lower()
            msg = redact_sensitive(str((res.get("message") or {}).get("text") or ""))
            locs = res.get("locations") or []
            file_uri = ""
            start_line: int | None = None
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                file_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
                reg = phys.get("region") or {}
                if isinstance(reg.get("startLine"), int):
                    start_line = int(reg["startLine"])
            sev_map = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
            finding_rec: dict[str, Any] = {
                "rule_id": rule_id,
                "severity": sev_map.get(level, "medium"),
                "message": msg,
                "source_tool": tool_label,
            }
            if file_uri:
                finding_rec["file_path"] = file_uri
            if start_line is not None:
                finding_rec["line"] = start_line
            bundle["source_code_findings"].append(finding_rec)
            bundle["vulnerability_candidates"].append({
                "title": f"{tool_label}: {rule_id or 'SARIF Finding'}",
                "severity": sev_map.get(level, "medium"),
                "target": file_uri or source_tool,
                "description": msg,
                "verification_state": "DISCOVERED",
                "source_tool": source_tool,
            })


def _parse_nmap_xml(xml_text: str, bundle: dict[str, list[dict[str, Any]]], source_tool: str) -> None:
    root = _safe_parse_xml(xml_text)
    for host_el in root.findall(".//host"):
        addrs = [a.attrib.get("addr", "") for a in host_el.findall("address") if a.attrib.get("addr")]
        hostnames = [h.attrib.get("name", "") for h in host_el.findall(".//hostname") if h.attrib.get("name")]
        primary_ip = next((ip for ip in addrs if _is_valid_ip(ip)), "")
        for ip in addrs:
            if _is_valid_ip(ip):
                bundle["asset_records"].append({"asset_type": "ip_address", "value": ip, "source_tool": source_tool})
        for hn in hostnames:
            if _is_valid_hostname(hn):
                bundle["asset_records"].append({"asset_type": "subdomain", "value": hn.lower(), "source_tool": source_tool})
                if primary_ip:
                    bundle["dns_records"].append({"hostname": hn.lower(), "record_type": "A", "value": primary_ip, "source_tool": source_tool})
        target_host = primary_ip or (hostnames[0].lower() if hostnames else "")
        for port_el in host_el.findall(".//port"):
            port_str = port_el.attrib.get("portid", "")
            proto = port_el.attrib.get("protocol", "tcp").lower()
            state_el = port_el.find("state")
            state = state_el.attrib.get("state", "") if state_el is not None else ""
            if not port_str.isdigit():
                continue
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            svc_rec: dict[str, Any] = {
                "host": target_host,
                "port": int(port_str),
                "protocol": proto,
                "state": state,
                "service": svc_name,
                "source_tool": source_tool,
            }
            if product:
                svc_rec["product"] = product
            if version:
                svc_rec["version"] = version
            bundle["service_records"].append(svc_rec)
            if product:
                tech_rec: dict[str, Any] = {"name": product, "target": f"{target_host}:{port_str}", "source_tool": source_tool}
                if version:
                    tech_rec["version"] = version
                bundle["technology_records"].append(tech_rec)
            for scr_el in port_el.findall("script"):
                sid = scr_el.attrib.get("id", "")
                sout = redact_sensitive(scr_el.attrib.get("output", ""))
                if sid and sout:
                    bundle["configuration_observations"].append({
                        "observation_type": f"nmap_script:{sid}",
                        "target": f"{target_host}:{port_str}",
                        "detail": sout[:1000],
                        "source_tool": source_tool,
                    })


def _ingest_json_item(item: Any, bundle: dict[str, list[dict[str, Any]]], source_tool: str) -> None:
    """Normalize a single decoded JSON object across all supported CLI security tools without inventing fields."""
    if not isinstance(item, dict):
        return

    # 1. SARIF check
    if "$schema" in item and "runs" in item and isinstance(item.get("runs"), list):
        _parse_sarif_obj(item, bundle, source_tool)
        return

    # 2. Gitleaks finding object
    if "RuleID" in item and ("File" in item or "Match" in item or "Secret" in item):
        fpath = str(item.get("File") or "")
        rule = str(item.get("RuleID") or "secret-detected")
        desc = redact_sensitive(str(item.get("Description") or rule))
        line_no = item.get("StartLine")
        sc_rec: dict[str, Any] = {
            "rule_id": rule,
            "severity": "high",
            "file_path": fpath,
            "message": f"{desc} (secret value redacted)",
            "source_tool": source_tool,
        }
        if isinstance(line_no, int):
            sc_rec["line"] = line_no
        bundle["source_code_findings"].append(sc_rec)
        bundle["vulnerability_candidates"].append({
            "title": f"Potential Hardcoded Secret ({rule})",
            "severity": "high",
            "cwe": "CWE-798",
            "target": fpath,
            "description": f"{desc} at {fpath}" + (f":{line_no}" if isinstance(line_no, int) else ""),
            "verification_state": "DISCOVERED",
            "source_tool": source_tool,
        })
        return

    # 3. TruffleHog v3 JSONL object
    if "DetectorName" in item and "SourceMetadata" in item:
        det = str(item.get("DetectorName") or "SecretDetector")
        verified_flag = bool(item.get("Verified"))
        fmeta = (((item.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
        gitmeta = (((item.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {})
        fpath = str(fmeta.get("file") or gitmeta.get("file") or "")
        sc_rec = {
            "rule_id": f"trufflehog:{det}",
            "severity": "high" if verified_flag else "medium",
            "file_path": fpath,
            "message": f"TruffleHog detector '{det}' matched (redacted)",
            "source_tool": source_tool,
        }
        if isinstance(fmeta.get("line"), int):
            sc_rec["line"] = int(fmeta["line"])
        bundle["source_code_findings"].append(sc_rec)
        bundle["vulnerability_candidates"].append({
            "title": f"TruffleHog Secret Candidate ({det})",
            "severity": "high" if verified_flag else "medium",
            "cwe": "CWE-798",
            "target": fpath or source_tool,
            "verification_state": "SUSPECTED" if verified_flag else "DISCOVERED",
            "source_tool": source_tool,
        })
        return

    # 4. Semgrep JSON output
    if "results" in item and isinstance(item.get("results"), list) and ("errors" in item or "paths" in item or source_tool == "semgrep"):
        for r in item["results"]:
            if not isinstance(r, dict):
                continue
            cid = str(r.get("check_id") or "semgrep-rule")
            fpath = str(r.get("path") or "")
            extra = r.get("extra") or {}
            sev_raw = str(extra.get("severity") or "WARNING").upper()
            sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(sev_raw, "medium")
            msg = redact_sensitive(str(extra.get("message") or cid))
            line_no = (r.get("start") or {}).get("line")
            sc_rec = {"rule_id": cid, "severity": sev, "file_path": fpath, "message": msg, "source_tool": source_tool}
            if isinstance(line_no, int):
                sc_rec["line"] = line_no
            bundle["source_code_findings"].append(sc_rec)
            bundle["vulnerability_candidates"].append({
                "title": f"SAST Candidate: {cid}",
                "severity": sev,
                "target": fpath,
                "description": msg,
                "verification_state": "DISCOVERED",
                "source_tool": source_tool,
            })
        return

    # 5. Bandit JSON output
    if "results" in item and "metrics" in item and isinstance(item.get("results"), list):
        for r in item["results"]:
            if not isinstance(r, dict):
                continue
            tid = str(r.get("test_id") or "bandit")
            fpath = str(r.get("filename") or "")
            sev = str(r.get("issue_severity") or "MEDIUM").lower()
            msg = redact_sensitive(str(r.get("issue_text") or tid))
            line_no = r.get("line_number")
            cwe_id = (r.get("issue_cwe") or {}).get("id")
            sc_rec = {"rule_id": tid, "severity": sev, "file_path": fpath, "message": msg, "source_tool": source_tool}
            if isinstance(line_no, int):
                sc_rec["line"] = line_no
            if cwe_id:
                sc_rec["cwe"] = f"CWE-{cwe_id}"
            bundle["source_code_findings"].append(sc_rec)
            cand: dict[str, Any] = {
                "title": f"Bandit SAST {tid}: {msg[:90]}",
                "severity": sev,
                "target": fpath,
                "description": msg,
                "verification_state": "DISCOVERED",
                "source_tool": source_tool,
            }
            if cwe_id:
                cand["cwe"] = f"CWE-{cwe_id}"
            bundle["vulnerability_candidates"].append(cand)
        return

    # 6. Trivy JSON output
    if "Results" in item and isinstance(item.get("Results"), list):
        for res in item["Results"]:
            if not isinstance(res, dict):
                continue
            tgt = str(res.get("Target") or "")
            if tgt:
                bundle["asset_records"].append({"asset_type": "repository_file", "value": tgt, "source_tool": source_tool})
            for v in (res.get("Vulnerabilities") or []):
                if not isinstance(v, dict):
                    continue
                pkg = str(v.get("PkgName") or "")
                ver = str(v.get("InstalledVersion") or "")
                vid = str(v.get("VulnerabilityID") or "")
                sev = str(v.get("Severity") or "UNKNOWN").lower()
                dep_rec: dict[str, Any] = {
                    "package": pkg,
                    "installed_version": ver,
                    "vulnerability_id": vid,
                    "severity": sev,
                    "target": tgt,
                    "source_tool": source_tool,
                }
                if v.get("FixedVersion"):
                    dep_rec["fixed_version"] = str(v["FixedVersion"])
                bundle["dependency_findings"].append(dep_rec)
                bundle["vulnerability_candidates"].append({
                    "title": f"Dependency Vulnerability {vid} in {pkg}@{ver}",
                    "severity": sev if sev in ("critical", "high", "medium", "low") else "info",
                    "target": tgt or pkg,
                    "verification_state": "DISCOVERED",
                    "source_tool": source_tool,
                })
            for m in (res.get("Misconfigurations") or []):
                if not isinstance(m, dict):
                    continue
                mid = str(m.get("ID") or "MISCONFIG")
                sev = str(m.get("Severity") or "LOW").lower()
                title = redact_sensitive(str(m.get("Title") or mid))
                bundle["configuration_observations"].append({
                    "observation_type": f"iac_misconfig:{mid}",
                    "target": tgt,
                    "severity": sev,
                    "detail": title,
                    "source_tool": source_tool,
                })
        return

    # 7. Grype JSON output
    if "matches" in item and isinstance(item.get("matches"), list):
        for m in item["matches"]:
            if not isinstance(m, dict):
                continue
            vuln = m.get("vulnerability") or {}
            art = m.get("artifact") or {}
            pkg = str(art.get("name") or "")
            ver = str(art.get("version") or "")
            vid = str(vuln.get("id") or "")
            sev = str(vuln.get("severity") or "unknown").lower()
            if pkg:
                bundle["dependency_findings"].append({
                    "package": pkg,
                    "installed_version": ver,
                    "vulnerability_id": vid,
                    "severity": sev,
                    "source_tool": source_tool,
                })
        return

    # 8. OSV-Scanner JSON output
    if "results" in item and isinstance(item.get("results"), list) and any(
        isinstance(x, dict) and "packages" in x for x in item.get("results") or []
    ):
        for r in item["results"]:
            if not isinstance(r, dict):
                continue
            src_path = str((r.get("source") or {}).get("path") or "")
            if src_path:
                bundle["asset_records"].append({"asset_type": "repository_file", "value": src_path, "source_tool": source_tool})
            for p in (r.get("packages") or []):
                if not isinstance(p, dict):
                    continue
                pkg_info = p.get("package") or {}
                pkg = str(pkg_info.get("name") or "")
                ver = str(pkg_info.get("version") or "")
                eco = str(pkg_info.get("ecosystem") or "")
                vulns = p.get("vulnerabilities") or []
                if not vulns and pkg:
                    bundle["dependency_findings"].append({
                        "package": pkg,
                        "installed_version": ver,
                        "ecosystem": eco,
                        "target": src_path,
                        "source_tool": source_tool,
                    })
                for v in vulns:
                    if not isinstance(v, dict):
                        continue
                    vid = str(v.get("id") or "")
                    bundle["dependency_findings"].append({
                        "package": pkg,
                        "installed_version": ver,
                        "ecosystem": eco,
                        "vulnerability_id": vid,
                        "target": src_path,
                        "source_tool": source_tool,
                    })
        return

    # 9. SearchSploit JSON output
    if "RESULTS_EXPLOIT" in item and isinstance(item.get("RESULTS_EXPLOIT"), list):
        for ex in item["RESULTS_EXPLOIT"]:
            if not isinstance(ex, dict):
                continue
            bundle["configuration_observations"].append({
                "observation_type": "cve_exploit_intelligence",
                "target": str(item.get("SEARCH") or ""),
                "detail": redact_sensitive(f"{ex.get('EDB-ID', '')}: {ex.get('Title', '')}"),
                "source_tool": source_tool,
            })
        return

    # 10. FFUF JSON output
    if "results" in item and "commandline" in item and isinstance(item.get("results"), list):
        for r in item["results"]:
            if not isinstance(r, dict):
                continue
            u = str(r.get("url") or "")
            sc = r.get("status")
            ct = str(r.get("content-type") or "")
            if u:
                _extract_url_components(
                    u,
                    bundle,
                    source_tool=source_tool,
                    status_code=int(sc) if isinstance(sc, int) else None,
                    content_type=ct,
                )
        return

    # 11. Nuclei JSONL item
    if "template-id" in item and ("matched-at" in item or "host" in item):
        tid = str(item.get("template-id") or "nuclei-template")
        info = item.get("info") or {}
        name = redact_sensitive(str(info.get("name") or tid))
        sev = str(info.get("severity") or "info").lower()
        matched = redact_sensitive(str(item.get("matched-at") or item.get("host") or ""))
        if matched.startswith(("http://", "https://")):
            _extract_url_components(matched, bundle, source_tool=source_tool)
        if sev in ("info", "unknown"):
            bundle["configuration_observations"].append({
                "observation_type": f"nuclei_info:{tid}",
                "target": matched,
                "detail": name,
                "source_tool": source_tool,
            })
        else:
            bundle["vulnerability_candidates"].append({
                "title": f"Nuclei Candidate [{tid}]: {name}",
                "severity": sev,
                "target": matched,
                "template_id": tid,
                "verification_state": "DISCOVERED",
                "source_tool": source_tool,
            })
        return

    # 12. Dalfox JSON/JSONL item
    if "type" in item and "poc" in item and ("param" in item or "inject_type" in item):
        poc = redact_sensitive(str(item.get("poc") or ""))
        param = str(item.get("param") or "")
        sev = str(item.get("severity") or "medium").lower()
        if poc.startswith(("http://", "https://")):
            _extract_url_components(poc, bundle, source_tool=source_tool)
        if param:
            bundle["parameter_records"].append({
                "parameter": param,
                "location": "query",
                "url": poc,
                "source_tool": source_tool,
            })
        bundle["vulnerability_candidates"].append({
            "title": f"XSS Candidate on parameter '{param or 'unknown'}'",
            "severity": sev if sev in ("critical", "high", "medium", "low") else "medium",
            "cwe": "CWE-79",
            "target": poc,
            "parameter": param,
            "verification_state": "SUSPECTED",
            "source_tool": source_tool,
        })
        return

    # 13. Katana JSONL item
    if isinstance(item.get("request"), dict) and "endpoint" in (item.get("request") or {}):
        req = item["request"]
        resp = item.get("response") if isinstance(item.get("response"), dict) else {}
        ep_url = str(req.get("endpoint") or "")
        meth = str(req.get("method") or "GET")
        sc = resp.get("status_code")
        _extract_url_components(
            ep_url,
            bundle,
            source_tool=source_tool,
            status_code=int(sc) if isinstance(sc, int) else None,
            method=meth,
        )
        return

    # 14. ProjectDiscovery httpx JSONL item
    if "url" in item and ("status_code" in item or "status-code" in item or "webserver" in item or "tech" in item):
        u = str(item.get("url") or "")
        sc = item.get("status_code") if item.get("status_code") is not None else item.get("status-code")
        ct = str(item.get("content_type") or item.get("content-type") or "")
        title = str(item.get("title") or "")
        _extract_url_components(
            u,
            bundle,
            source_tool=source_tool,
            status_code=int(sc) if isinstance(sc, int) else None,
            content_type=ct,
            title=title,
        )
        ws = str(item.get("webserver") or "").strip()
        if ws:
            bundle["technology_records"].append({"name": ws, "target": redact_sensitive(u), "source_tool": source_tool})
        for t in (item.get("tech") or item.get("technologies") or []):
            ts = str(t or "").strip()
            if ts:
                bundle["technology_records"].append({"name": ts, "target": redact_sensitive(u), "source_tool": source_tool})
        for ip in (item.get("a") or []):
            if _is_valid_ip(str(ip)):
                bundle["asset_records"].append({"asset_type": "ip_address", "value": str(ip), "source_tool": source_tool})
                if item.get("host") and _is_valid_hostname(str(item["host"])):
                    bundle["dns_records"].append({"hostname": str(item["host"]).lower(), "record_type": "A", "value": str(ip), "source_tool": source_tool})
        return

    # 15. WhatWeb JSON item
    if "target" in item and isinstance(item.get("plugins"), dict):
        tgt = str(item.get("target") or "")
        if tgt.startswith(("http://", "https://")):
            _extract_url_components(tgt, bundle, source_tool=source_tool, status_code=item.get("http_status") if isinstance(item.get("http_status"), int) else None)
        for plug_name, plug_data in item["plugins"].items():
            if plug_name in ("IP", "Country", "Title", "HTTPServer") and plug_name == "IP":
                for ip_v in ((plug_data or {}).get("string") or []):
                    if _is_valid_ip(str(ip_v)):
                        bundle["asset_records"].append({"asset_type": "ip_address", "value": str(ip_v), "source_tool": source_tool})
                continue
            ver_list = (plug_data or {}).get("version") if isinstance(plug_data, dict) else None
            t_rec: dict[str, Any] = {"name": str(plug_name), "target": redact_sensitive(tgt), "source_tool": source_tool}
            if isinstance(ver_list, list) and ver_list:
                t_rec["version"] = str(ver_list[0])
            bundle["technology_records"].append(t_rec)
        return

    # 16. Subfinder / DNSx / Naabu JSONL item
    if "host" in item:
        h = str(item.get("host") or "").strip().lower()
        if _is_valid_hostname(h):
            root = _compute_registrable_root(h)
            bundle["asset_records"].append({"asset_type": "subdomain", "value": h, "root_domain": root, "source_tool": source_tool})
        elif _is_valid_ip(h):
            bundle["asset_records"].append({"asset_type": "ip_address", "value": h, "source_tool": source_tool})
        if isinstance(item.get("port"), int):
            bundle["service_records"].append({
                "host": h or str(item.get("ip") or ""),
                "port": int(item["port"]),
                "protocol": str(item.get("protocol") or "tcp").lower(),
                "state": "open",
                "source_tool": source_tool,
            })
        for rtype in ("a", "aaaa", "cname", "ns", "mx", "txt", "soa"):
            vals = item.get(rtype)
            if isinstance(vals, list):
                for v in vals:
                    vs = str(v or "").strip()
                    if vs:
                        bundle["dns_records"].append({
                            "hostname": h,
                            "record_type": rtype.upper(),
                            "value": vs,
                            "source_tool": source_tool,
                        })
                        if rtype in ("a", "aaaa") and _is_valid_ip(vs):
                            bundle["asset_records"].append({"asset_type": "ip_address", "value": vs, "source_tool": source_tool})
        return

    # 17. DNSRecon JSON item
    if "type" in item and ("name" in item or "domain" in item) and ("address" in item or "target" in item or "strings" in item):
        hn = str(item.get("name") or item.get("domain") or "").strip().lower()
        rtype = str(item.get("type") or "").upper()
        val = str(item.get("address") or item.get("target") or item.get("strings") or "").strip()
        if hn and rtype and val:
            bundle["dns_records"].append({"hostname": hn, "record_type": rtype, "value": val, "source_tool": source_tool})
            if _is_valid_hostname(hn):
                bundle["asset_records"].append({"asset_type": "subdomain", "value": hn, "source_tool": source_tool})
            if _is_valid_ip(val):
                bundle["asset_records"].append({"asset_type": "ip_address", "value": val, "source_tool": source_tool})
        return

    # 18. Ripgrep --json item
    if item.get("type") == "match" and isinstance(item.get("data"), dict):
        d = item["data"]
        fpath = str(((d.get("path") or {}).get("text")) or "")
        lno = d.get("line_number")
        ltxt = redact_sensitive(str(((d.get("lines") or {}).get("text")) or "").strip())
        if fpath:
            bundle["asset_records"].append({"asset_type": "repository_file", "value": fpath, "source_tool": source_tool})
            sc_rec = {"rule_id": "ripgrep_match", "severity": "info", "file_path": fpath, "message": ltxt[:400], "source_tool": source_tool}
            if isinstance(lno, int):
                sc_rec["line"] = lno
            bundle["source_code_findings"].append(sc_rec)
        return

    # 19. Arjun JSON map {url: [params]} or {"params": [...]}
    if all(isinstance(k, str) and k.startswith(("http://", "https://")) and isinstance(v, (list, dict)) for k, v in item.items()) and item:
        for u_key, p_data in item.items():
            _extract_url_components(u_key, bundle, source_tool=source_tool)
            p_list = p_data if isinstance(p_data, list) else (p_data.get("params") or [])
            parsed = urllib.parse.urlsplit(u_key)
            for p in p_list:
                ps = str(p or "").strip()
                if ps:
                    bundle["parameter_records"].append({
                        "parameter": ps,
                        "location": "query_or_body",
                        "endpoint": parsed.path or "/",
                        "url": redact_sensitive(u_key),
                        "source_tool": source_tool,
                    })
        return

    # 20. Feroxbuster JSONL response item
    if item.get("type") == "response" and "url" in item:
        _extract_url_components(
            str(item["url"]),
            bundle,
            source_tool=source_tool,
            status_code=int(item["status"]) if isinstance(item.get("status"), int) else None,
        )
        return

    # 21. Generic URL / Host / Port fallback without fabricating fields
    if isinstance(item.get("url"), str) and item["url"].startswith(("http://", "https://")):
        _extract_url_components(
            item["url"],
            bundle,
            source_tool=source_tool,
            status_code=int(item["status"]) if isinstance(item.get("status"), int) else None,
        )
    elif isinstance(item.get("ip"), str) and _is_valid_ip(item["ip"]):
        bundle["asset_records"].append({"asset_type": "ip_address", "value": item["ip"], "source_tool": source_tool})
        if isinstance(item.get("ports"), list):
            for p_obj in item["ports"]:
                if isinstance(p_obj, dict) and isinstance(p_obj.get("port"), int):
                    bundle["service_records"].append({
                        "host": item["ip"],
                        "port": int(p_obj["port"]),
                        "protocol": str(p_obj.get("proto") or "tcp").lower(),
                        "state": str(p_obj.get("status") or "open"),
                        "source_tool": source_tool,
                    })


def _parse_plain_text(
    clean_text: str,
    bundle: dict[str, list[dict[str, Any]]],
    *,
    source_tool: str,
    target: str = "",
) -> None:
    lines = [ln.rstrip("\r") for ln in clean_text.splitlines()]
    saw_http_headers = False
    http_status: int | None = None
    observed_headers: dict[str, str] = {}

    for ln in lines:
        s = ln.strip()
        if not s:
            continue

        # HTTP response headers (curl -i / httpie --headers)
        m_http = _HTTP_STATUS_LINE_RE.match(s)
        if m_http:
            saw_http_headers = True
            http_status = int(m_http.group(1))
            continue
        if saw_http_headers and ":" in s and not s.startswith(("{", "[", "<", "http://", "https://")):
            hk, hv = s.split(":", 1)
            hk_clean = hk.strip().lower()
            if re.fullmatch(r"[a-z0-9-]+", hk_clean):
                observed_headers[hk_clean] = redact_sensitive(hv.strip())

        # Nmap text port table
        m_port = _NMAP_TEXT_PORT_RE.match(s)
        if m_port:
            port_no, proto, state, svc, ver = m_port.groups()
            rec: dict[str, Any] = {
                "host": target,
                "port": int(port_no),
                "protocol": proto.lower(),
                "state": state.lower(),
                "service": svc,
                "source_tool": source_tool,
            }
            if ver:
                rec["version"] = redact_sensitive(ver.strip())
            bundle["service_records"].append(rec)
            continue

        # Gobuster / Dirsearch text lines
        m_gb = _GOBUSTER_LINE_RE.match(s)
        if m_gb:
            path_part, sc_s, _sz = m_gb.groups()
            full_u = urllib.parse.urljoin(target if target.startswith(("http://", "https://")) else f"http://{target}", path_part) if target else path_part
            if full_u.startswith(("http://", "https://")):
                _extract_url_components(full_u, bundle, source_tool=source_tool, status_code=int(sc_s))
            continue

        m_ds = _DIRSEARCH_LINE_RE.match(s)
        if m_ds:
            sc_s, u_part = m_ds.groups()
            if u_part.startswith(("http://", "https://")):
                _extract_url_components(u_part, bundle, source_tool=source_tool, status_code=int(sc_s))
            continue

        # Wafw00f WAF detection
        m_waf = _WAFW00F_DET_RE.search(s)
        if m_waf:
            waf_name = redact_sensitive(m_waf.group(1).strip())
            bundle["technology_records"].append({"name": f"WAF:{waf_name}", "target": target, "source_tool": source_tool})
            bundle["configuration_observations"].append({
                "observation_type": "waf_detected",
                "target": target,
                "detail": waf_name,
                "source_tool": source_tool,
            })
            continue

        # SQLmap parameter candidate
        m_sqli = _SQLMAP_PARAM_RE.search(s)
        if m_sqli:
            p_nm, p_loc = m_sqli.groups()
            bundle["parameter_records"].append({
                "parameter": p_nm,
                "location": p_loc.lower(),
                "url": redact_sensitive(target),
                "source_tool": source_tool,
            })
            bundle["vulnerability_candidates"].append({
                "title": f"SQL Injection Candidate on parameter '{p_nm}' ({p_loc})",
                "severity": "high",
                "cwe": "CWE-89",
                "target": redact_sensitive(target),
                "parameter": p_nm,
                "verification_state": "SUSPECTED",
                "source_tool": source_tool,
            })
            continue

        # URLs anywhere on the line
        urls_found = _URL_LINE_RE.findall(s)
        if urls_found:
            for u in urls_found:
                _extract_url_components(u, bundle, source_tool=source_tool)
            continue

        # Pure hostname or IP per line (subfinder, assetfinder, findomain, chaos, alterx, anew, etc.)
        if _is_valid_ip(s):
            bundle["asset_records"].append({"asset_type": "ip_address", "value": s.strip("[]"), "source_tool": source_tool})
        elif _is_valid_hostname(s):
            h = s.lower().rstrip(".")
            if h.startswith("*."):
                h = h[2:]
            root = _compute_registrable_root(h)
            if root and root != h:
                bundle["asset_records"].append({"asset_type": "domain", "value": root, "source_tool": source_tool})
                bundle["asset_records"].append({"asset_type": "subdomain", "value": h, "root_domain": root, "source_tool": source_tool})
            else:
                bundle["asset_records"].append({"asset_type": "domain", "value": h, "source_tool": source_tool})

    if saw_http_headers and target.startswith(("http://", "https://")):
        _extract_url_components(
            target,
            bundle,
            source_tool=source_tool,
            status_code=http_status,
            content_type=observed_headers.get("content-type", ""),
        )
        if observed_headers.get("server"):
            bundle["technology_records"].append({"name": observed_headers["server"], "target": redact_sensitive(target), "source_tool": source_tool})
        if observed_headers.get("x-powered-by"):
            bundle["technology_records"].append({"name": observed_headers["x-powered-by"], "target": redact_sensitive(target), "source_tool": source_tool})
        for sec_hdr in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "access-control-allow-origin"):
            if sec_hdr in observed_headers:
                bundle["configuration_observations"].append({
                    "observation_type": f"http_header:{sec_hdr}",
                    "target": redact_sensitive(target),
                    "detail": observed_headers[sec_hdr][:300],
                    "source_tool": source_tool,
                })


# ==============================================================================
# MASTER ENTRYPOINT: parse_and_normalize_tool_output
# ==============================================================================

def parse_and_normalize_tool_output(
    raw_stdout: str,
    *,
    source_tool: str,
    expected_format: str = "plain_text",
    target: str = "",
    raw_stderr: str = "",
    exit_code: int = 0,
    interrupted: bool = False,
    evidence_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Parse raw tool output into the 12 Section 9 normalized record classes and compute
    truthful parser status ('ok', 'empty_output', 'partial_recovered', 'parser_failure', 'interrupted').
    Never fabricates missing fields.
    """
    bundle = empty_normalized_bundle()
    clean_out = strip_ansi(raw_stdout or "").strip()
    clean_err = redact_sensitive(strip_ansi(raw_stderr or "").strip())
    fmt = (expected_format or "plain_text").strip().lower()

    if evidence_meta:
        ev_entry = {k: v for k, v in evidence_meta.items() if v not in (None, "")}
        if ev_entry:
            bundle["evidence_records"].append(ev_entry)

    if interrupted:
        bundle["execution_errors"].append({
            "error_type": "interrupted_execution",
            "source_tool": source_tool,
            "exit_code": exit_code,
            "detail": clean_err[:500] or "Execution cancelled or timed out before completion",
        })
        if not clean_out:
            return {
                "parser_status": "interrupted",
                "format_used": fmt,
                "records": bundle,
                "record_counts": {k: len(v) for k, v in bundle.items()},
            }

    if not clean_out:
        if exit_code != 0:
            bundle["execution_errors"].append({
                "error_type": "nonzero_exit_empty_stdout",
                "source_tool": source_tool,
                "exit_code": exit_code,
                "detail": clean_err[:500] or f"Process exited with code {exit_code}",
            })
        return {
            "parser_status": "empty_output",
            "format_used": fmt,
            "records": bundle,
            "record_counts": {k: len(v) for k, v in bundle.items()},
        }

    parser_status = "ok"

    try:
        if fmt in ("sarif",):
            obj = json.loads(clean_out)
            if not isinstance(obj, dict):
                raise ValueError("SARIF output root must be a JSON object")
            _parse_sarif_obj(obj, bundle, source_tool)

        elif fmt in ("json", "jq_json", "trivy_json", "grype_json", "osv_scanner_json", "semgrep_json", "bandit_json", "gitleaks_json", "ffuf_json", "whatweb_json", "searchsploit_json", "sploitscan_json", "testssl_json", "wpscan_json", "nikto_json", "s3scanner_json"):
            obj = json.loads(clean_out)
            if isinstance(obj, list):
                for elem in obj:
                    _ingest_json_item(elem, bundle, source_tool)
            elif isinstance(obj, dict):
                _ingest_json_item(obj, bundle, source_tool)
            else:
                raise ValueError(f"Unsupported JSON root type: {type(obj).__name__}")

        elif fmt in ("jsonl", "projectdiscovery_jsonl", "nuclei_jsonl", "dalfox_jsonl", "feroxbuster_jsonl", "trufflehog_jsonl", "ripgrep_jsonl"):
            valid_lines = 0
            bad_lines = 0
            for idx, ln in enumerate(clean_out.splitlines(), start=1):
                s = ln.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, list):
                        for elem in obj:
                            _ingest_json_item(elem, bundle, source_tool)
                    else:
                        _ingest_json_item(obj, bundle, source_tool)
                    valid_lines += 1
                except json.JSONDecodeError as je:
                    bad_lines += 1
                    if bad_lines <= 3:
                        bundle["execution_errors"].append({
                            "error_type": "malformed_jsonl_line",
                            "source_tool": source_tool,
                            "line_number": idx,
                            "detail": f"JSONL decode error on line {idx}: {je.msg}",
                        })
            if valid_lines == 0 and bad_lines > 0:
                parser_status = "parser_failure"
            elif bad_lines > 0:
                parser_status = "partial_recovered"

        elif fmt in ("xml", "nmap_xml"):
            if "<nmaprun" in clean_out:
                _parse_nmap_xml(clean_out, bundle, source_tool)
            else:
                root = _safe_parse_xml(clean_out)
                for elem in root.iter():
                    if elem.tag.lower() in ("host", "domain", "subdomain") and (elem.text or "").strip():
                        val = (elem.text or "").strip()
                        if _is_valid_ip(val):
                            bundle["asset_records"].append({"asset_type": "ip_address", "value": val, "source_tool": source_tool})
                        elif _is_valid_hostname(val):
                            bundle["asset_records"].append({"asset_type": "subdomain", "value": val.lower(), "source_tool": source_tool})
                    elif elem.tag.lower() in ("url", "uri") and (elem.text or "").strip():
                        _extract_url_components((elem.text or "").strip(), bundle, source_tool=source_tool)

        elif fmt == "csv":
            reader = csv.DictReader(io.StringIO(clean_out))
            if not reader.fieldnames:
                raise ValueError("CSV output missing header row")
            row_cnt = 0
            for row in reader:
                if not isinstance(row, dict):
                    continue
                if None in row:
                    raise ValueError("Malformed CSV row with extra unquoted columns")
                row_cnt += 1
                low_row = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items() if k is not None}
                u_val = low_row.get("url") or low_row.get("endpoint") or ""
                h_val = low_row.get("host") or low_row.get("hostname") or low_row.get("subdomain") or low_row.get("domain") or ""
                ip_val = low_row.get("ip") or low_row.get("address") or ""
                port_val = low_row.get("port") or ""
                if u_val.startswith(("http://", "https://")):
                    sc_raw = low_row.get("status") or low_row.get("status_code") or ""
                    _extract_url_components(u_val, bundle, source_tool=source_tool, status_code=int(sc_raw) if sc_raw.isdigit() else None)
                if h_val and _is_valid_hostname(h_val):
                    bundle["asset_records"].append({"asset_type": "subdomain", "value": h_val.lower(), "source_tool": source_tool})
                if ip_val and _is_valid_ip(ip_val):
                    bundle["asset_records"].append({"asset_type": "ip_address", "value": ip_val, "source_tool": source_tool})
                if port_val.isdigit():
                    bundle["service_records"].append({
                        "host": ip_val or h_val or target,
                        "port": int(port_val),
                        "protocol": (low_row.get("protocol") or "tcp").lower(),
                        "state": (low_row.get("state") or "open").lower(),
                        "service": low_row.get("service") or "",
                        "source_tool": source_tool,
                    })
            if row_cnt == 0:
                parser_status = "empty_output"

        else:
            # Auto-detect structured JSON/XML when tool_specific falls back or plain_text
            if fmt == "tool_specific" and clean_out.startswith(("{", "[")):
                obj = json.loads(clean_out)
                if isinstance(obj, list):
                    for elem in obj:
                        _ingest_json_item(elem, bundle, source_tool)
                elif isinstance(obj, dict):
                    _ingest_json_item(obj, bundle, source_tool)
            elif fmt == "tool_specific" and (clean_out.startswith("<?xml") or "<nmaprun" in clean_out[:300]):
                _parse_nmap_xml(clean_out, bundle, source_tool)
            else:
                _parse_plain_text(clean_out, bundle, source_tool=source_tool, target=target)

    except Exception as exc:
        parser_status = "parser_failure"
        bundle["execution_errors"].append({
            "error_type": "parser_failure",
            "source_tool": source_tool,
            "expected_format": fmt,
            "detail": redact_sensitive(str(exc))[:500],
        })

    if interrupted and parser_status == "ok":
        parser_status = "interrupted"

    if exit_code != 0 and not bundle["execution_errors"]:
        bundle["execution_errors"].append({
            "error_type": "nonzero_exit_code",
            "source_tool": source_tool,
            "exit_code": exit_code,
            "detail": clean_err[:500] or f"Tool exited with non-zero code {exit_code}",
        })

    return {
        "parser_status": parser_status,
        "format_used": fmt,
        "records": bundle,
        "record_counts": {k: len(v) for k, v in bundle.items()},
    }


# ==============================================================================
# SECTION 10: PROJECT NORMALIZED RECORDS INTO 13 DEDUPLICATED SHARED ENTITIES
# ==============================================================================

def extract_shared_entities_from_bundle(
    bundle: dict[str, list[dict[str, Any]]],
    *,
    tool_id: str,
    agent_id: str,
    execution_id: str,
    run_id: str = "",
) -> list[dict[str, Any]]:
    """
    Convert a 12-category normalized bundle into deduplicated Section 10 shared entities
    with deterministic canonical IDs and provenance metadata.
    """
    entities_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def _add(etype: str, cval: str, attrs: dict[str, Any]) -> None:
        val = redact_sensitive(str(cval or "").strip())
        if not val or etype not in SHARED_ENTITY_TYPES:
            return
        cid = canonical_entity_id(etype, val)
        key = (etype, cid)
        clean_attrs = {k: v for k, v in attrs.items() if v not in (None, "", [], {})}
        if key not in entities_by_key:
            entities_by_key[key] = {
                "canonical_id": cid,
                "entity_type": etype,
                "canonical_value": val,
                "attributes": clean_attrs,
                "provenance": {
                    "tools": [tool_id] if tool_id else [],
                    "agents": [agent_id] if agent_id else [],
                    "execution_ids": [execution_id] if execution_id else [],
                    "run_ids": [run_id] if run_id else [],
                },
            }
        else:
            existing = entities_by_key[key]
            existing["attributes"].update(clean_attrs)
            for pk, pv in (("tools", tool_id), ("agents", agent_id), ("execution_ids", execution_id), ("run_ids", run_id)):
                if pv and pv not in existing["provenance"][pk]:
                    existing["provenance"][pk].append(pv)

    for a in bundle.get("asset_records") or []:
        atype = a.get("asset_type")
        val = str(a.get("value") or "")
        if atype == "domain":
            _add("domains", val.lower(), {})
        elif atype == "subdomain":
            _add("subdomains", val.lower(), {"root_domain": a.get("root_domain", "")})
        elif atype == "ip_address":
            _add("ip_addresses", val, {})
        elif atype == "repository_file":
            _add("repository_files", val, {})

    for d in bundle.get("dns_records") or []:
        hn = str(d.get("hostname") or "").lower()
        if hn and _is_valid_hostname(hn):
            root = _compute_registrable_root(hn)
            if root and root != hn:
                _add("domains", root, {})
                _add("subdomains", hn, {"root_domain": root, "last_record_type": d.get("record_type")})
            else:
                _add("domains", hn, {"last_record_type": d.get("record_type")})
        val = str(d.get("value") or "")
        if _is_valid_ip(val):
            _add("ip_addresses", val, {"resolved_from": hn})

    for s in bundle.get("service_records") or []:
        host = str(s.get("host") or "")
        port = s.get("port")
        proto = str(s.get("protocol") or "tcp").lower()
        if host and port is not None:
            _add(
                "services",
                f"{host}:{port}/{proto}",
                {
                    "host": host,
                    "port": port,
                    "protocol": proto,
                    "state": s.get("state"),
                    "service": s.get("service"),
                    "product": s.get("product"),
                    "version": s.get("version"),
                },
            )

    for ep in bundle.get("endpoint_records") or []:
        u = str(ep.get("url") or "")
        if not u:
            continue
        _add(
            "urls",
            u,
            {
                "host": ep.get("host"),
                "path": ep.get("path"),
                "method": ep.get("method", "GET"),
                "status_code": ep.get("status_code"),
                "content_type": ep.get("content_type"),
                "title": ep.get("title"),
            },
        )
        if ep.get("is_api_endpoint"):
            _add(
                "api_endpoints",
                f"{ep.get('method', 'GET')} {u}",
                {"url": u, "path": ep.get("path"), "status_code": ep.get("status_code")},
            )
        if ep.get("is_javascript"):
            _add("javascript_files", u, {"host": ep.get("host"), "path": ep.get("path")})

    for p in bundle.get("parameter_records") or []:
        pnm = str(p.get("parameter") or "")
        ep_path = str(p.get("endpoint") or p.get("url") or "/")
        loc = str(p.get("location") or "query")
        if pnm:
            _add("parameters", f"{loc}:{ep_path}:{pnm}", {"parameter": pnm, "location": loc, "endpoint": ep_path, "url": p.get("url")})

    for t in bundle.get("technology_records") or []:
        tnm = str(t.get("name") or "")
        tver = str(t.get("version") or "")
        if tnm:
            _add("technologies", f"{tnm}@{tver}" if tver else tnm, {"name": tnm, "version": tver, "target": t.get("target")})

    for sc in bundle.get("source_code_findings") or []:
        fp = str(sc.get("file_path") or "")
        if fp:
            _add("repository_files", fp, {"last_rule_id": sc.get("rule_id")})

    for dep in bundle.get("dependency_findings") or []:
        pkg = str(dep.get("package") or "")
        ver = str(dep.get("installed_version") or "")
        if pkg:
            _add(
                "dependencies",
                f"{pkg}@{ver}" if ver else pkg,
                {
                    "package": pkg,
                    "installed_version": ver,
                    "ecosystem": dep.get("ecosystem"),
                    "vulnerability_id": dep.get("vulnerability_id"),
                    "severity": dep.get("severity"),
                    "fixed_version": dep.get("fixed_version"),
                },
            )

    for vc in bundle.get("vulnerability_candidates") or []:
        title = str(vc.get("title") or "")
        tgt = str(vc.get("target") or "")
        param = str(vc.get("parameter") or "")
        if title:
            _add(
                "vulnerability_candidates",
                f"{title}|{tgt}|{param}",
                {
                    "title": title,
                    "severity": vc.get("severity", "info"),
                    "cwe": vc.get("cwe"),
                    "target": tgt,
                    "parameter": param,
                    "verification_state": vc.get("verification_state", "DISCOVERED"),
                },
            )

    return list(entities_by_key.values())


REGISTERED_PARSER_NAMES: frozenset[str] = frozenset({
    "json",
    "jsonl",
    "xml",
    "csv",
    "plain_text",
    "sarif",
    "tool_specific",
    "nmap_xml",
    "projectdiscovery_jsonl",
    "ffuf_json",
    "feroxbuster_jsonl",
    "whatweb_json",
    "nuclei_jsonl",
    "dalfox_jsonl",
    "gitleaks_json",
    "trufflehog_jsonl",
    "semgrep_json",
    "bandit_json",
    "trivy_json",
    "grype_json",
    "osv_scanner_json",
    "searchsploit_json",
    "sploitscan_json",
    "testssl_json",
    "wpscan_json",
    "nikto_json",
    "s3scanner_json",
    "ripgrep_jsonl",
    "jq_json",
})
