#!/usr/bin/env python3
"""
STRIX — Defensive Network, Infrastructure & Reconnaissance Methodology Handlers.

Strictly defensive, read-only / non-destructive posture and configuration auditing handlers
enforcing deterministic ScopeManifest boundaries, process timeouts, structured output
parsing, and redacted SHA-256 evidence archiving:
  1. run_active_subdomain_discovery   (active_subdomain_discovery)
  2. analyze_asn_hosting_intel        (asn_hosting_intelligence)
  3. probe_virtual_hosts              (virtual_host_discovery)
  4. audit_port_configuration         (port_configuration_assessment)
  5. audit_ssh_configuration          (ssh_configuration)
  6. audit_ftp_configuration          (ftp_security_config)
  7. audit_smtp_configuration         (smtp_security_config)
  8. audit_firewall_posture           (firewall_config_assessment)
  9. audit_cloud_storage_exposure     (cloud_storage_exposure)
 10. review_network_segmentation      (network_segmentation_review)
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from enterprise.safety import check_emergency_stop, is_in_scope, redact_sensitive

_CLOUD_BUCKET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_s3", re.compile(r"https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:/[^\s'\"<>]*)?", re.I)),
    ("aws_s3_path", re.compile(r"https?://s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/[a-z0-9._-]+", re.I)),
    ("gcs_bucket", re.compile(r"https?://storage\.googleapis\.com/[a-z0-9._-]+", re.I)),
    ("azure_blob", re.compile(r"https?://[a-z0-9-]+\.blob\.core\.windows\.net(?:/[^\s'\"<>]*)?", re.I)),
    ("cloudflare_r2", re.compile(r"https?://[a-z0-9.-]+\.r2\.dev(?:/[^\s'\"<>]*)?", re.I)),
    ("do_spaces", re.compile(r"https?://[a-z0-9.-]+\.digitaloceanspaces\.com(?:/[^\s'\"<>]*)?", re.I)),
]
_PRIVATE_IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b")


def _safe_env() -> dict[str, str]:
    return {
        "PATH": f"$HOME/.local/bin:$STRIX_HOME/bin:{os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin')}",
        "HOME": os.environ.get("HOME", "$HOME"),
        "LANG": "C.UTF-8",
    }


def _run_cmd(argv: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_safe_env())
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout_after_{timeout}s"
    except FileNotFoundError:
        return 127, "", f"binary_not_found:{argv[0]}"
    except Exception as exc:
        return 1, "", f"{type(exc).__name__}:{exc}"


def _parse_host_port(seed_url: str, fallback_domain: str) -> tuple[str, int, str]:
    u = urllib.parse.urlparse(seed_url if "://" in seed_url else f"http://{seed_url or fallback_domain}")
    host = u.hostname or fallback_domain or "127.0.0.1"
    scheme = (u.scheme or "http").lower()
    port = u.port or (443 if scheme == "https" else 80)
    return host, port, scheme


def _http_get(url: str, *, headers: dict[str, str] | None = None, timeout: int = 6) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "STRIX-Defensive-Audit/2.0", **(headers or {})}, method="GET")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(65536).decode("utf-8", errors="ignore")
            return {
                "ok": True,
                "status": int(resp.status),
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "body": body,
                "body_len": len(body),
                "body_hash": hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()[:16],
            }
    except urllib.error.HTTPError as he:
        body = he.read(32768).decode("utf-8", errors="ignore") if hasattr(he, "read") else ""
        return {
            "ok": True,
            "status": int(he.code),
            "headers": {k.lower(): v for k, v in (he.headers.items() if he.headers else [])},
            "body": body,
            "body_len": len(body),
            "body_hash": hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()[:16],
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "headers": {}, "body": "", "body_len": 0, "body_hash": "", "error": str(exc)[:180]}


def _guard(core: Any, target_ref: str) -> tuple[bool, str]:
    if check_emergency_stop(core.store.project_dir):
        return False, "emergency_stop_active"
    if not getattr(core.manifest, "authorization_confirmed", False):
        return False, "authorization_not_confirmed"
    t = target_ref or core.manifest.seed_url
    if not Path(t).exists():
        ok, why = is_in_scope(t, core.manifest)
        if not ok:
            return False, f"scope_blocked:{why}"
    return True, "ok"


def _archive(core: Any, state_ctx: dict[str, Any], agent_id: str, phase: str, endpoint: str, tool: str, summary: str, payload: Any) -> str:
    body = redact_sensitive(json.dumps(payload, indent=2, default=str))
    ev_id = core._persist_agent_evidence(agent_id, phase, endpoint, tool, summary, body)
    core._record_agent_matrix_event(state_ctx, agent_id, received_task=True, tool=tool, processed=True, evidence_id=ev_id)
    return ev_id


def _emit_candidate_finding(
    core: Any,
    *,
    methodology_id: str,
    title: str,
    severity: str,
    cwe: str,
    endpoint: str,
    tool_used: str,
    evidence_id: str,
    evidence_excerpt: str,
    remediation: str,
    finding_class: str = "",
    method: str = "GET",
    requires_impact_review: bool = False,
) -> dict[str, Any]:
    """
    Append a structured CANDIDATE finding to p08_validated_findings (NEVER auto-confirmed!).
    Must pass AG-12 2x live verification and AG-15 10-pt independent review before promotion.
    """
    p08 = core.store.load_dataset("p08_validated_findings", {}) or {}
    all_f = list(p08.get("all_findings") or [])
    dedup_key = f"{methodology_id}|{endpoint}|{title.lower()}"
    for existing in all_f:
        if f"{existing.get('methodology_id','')}|{existing.get('endpoint','')}|{str(existing.get('title','')).lower()}" == dedup_key:
            return existing

    fid = f"CAND-{hashlib.sha256(dedup_key.encode('utf-8')).hexdigest()[:8].upper()}"
    cand = {
        "id": fid,
        "methodology_id": methodology_id,
        "finding_class": finding_class or methodology_id,
        "title": title,
        "severity": severity.lower(),
        "cwe": cwe,
        "target": core.manifest.seed_url,
        "endpoint": endpoint or "/",
        "method": method,
        "tool_used": tool_used,
        "classification": "Candidate",
        "lifecycle_state": "DISCOVERED",
        "verification_stage": "candidate",
        "live_verified": False,
        "requires_impact_review": bool(requires_impact_review),
        "counterevidence_required": True,
        "evidence": redact_sensitive(evidence_excerpt[:800]),
        "sanitized_evidence": redact_sensitive(evidence_excerpt[:800]),
        "evidence_ids": [evidence_id] if evidence_id else [],
        "remediation_steps": remediation,
        "remediation": remediation,
    }
    all_f.append(cand)
    p08["all_findings"] = all_f
    from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _hnr_gate
    _hnr_conf = []
    for _x in all_f:
        if _x.get("classification") == "Confirmed":
            if _hnr_gate(_x, store=core.store, manifest=getattr(core, "manifest", None))["allowed_confirmed"]:
                _hnr_conf.append(_x)
            else:
                _x["classification"] = "Awaiting_Verification"
    p08["confirmed"] = _hnr_conf
    p08["likely"] = [x for x in all_f if x.get("classification") in ("Likely", "Awaiting_Verification")]
    p08["unverified"] = [x for x in all_f if x.get("classification") in ("Candidate", "Unverified")]
    p08["false_positives"] = [x for x in all_f if x.get("classification") in ("False Positive", "Not Confirmed")]
    core.store.save_dataset("p08_validated_findings", p08)
    return cand


def build_network_recon_handlers(core: Any, state_ctx: dict[str, Any]) -> dict[str, Any]:
    """Return all 10 defensive network, infrastructure & recon methodology handlers."""

    def h_active_subdomain_discovery(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        domain = core.manifest.primary_domain
        p02 = core.store.load_dataset("p02_recon", {}) or {}
        known = {str(s.get("hostname") or "").lower() for s in (p02.get("subdomain_inventory") or []) if s.get("hostname")}
        known.add(domain.lower())

        # Check DNS resolution + wildcard detection strictly on in-scope names
        is_ip = False
        try:
            ipaddress.ip_address(domain)
            is_ip = True
        except ValueError:
            pass

        resolved: list[dict[str, Any]] = []
        wildcard_detected = False
        dig_bin = shutil.which("dig")
        if is_ip or domain in ("localhost", "127.0.0.1"):
            resolved.append({"hostname": domain, "ips": [domain if is_ip else "127.0.0.1"], "source": "local_scope"})
        else:
            if dig_bin:
                rc_w, out_w, _ = _run_cmd([dig_bin, "+short", f"strix-wildcard-canary-9421.{domain}"], timeout=8)
                wildcard_detected = bool(rc_w == 0 and out_w.strip())
            candidates = sorted(known)[:15]
            for h in candidates:
                in_sc, _ = is_in_scope(h, core.manifest)
                if not in_sc:
                    continue
                ips: list[str] = []
                if dig_bin:
                    rc, out, _ = _run_cmd([dig_bin, "+short", "A", h], timeout=6)
                    if rc == 0:
                        ips = [ln.strip() for ln in out.splitlines() if ln.strip()][:5]
                else:
                    try:
                        ips = sorted({r[4][0] for r in socket.getaddrinfo(h, None)})[:5]
                    except Exception:
                        ips = []
                resolved.append({"hostname": h, "ips": ips, "resolved": bool(ips)})

        result = {
            "methodology_id": "active_subdomain_discovery",
            "domain": domain,
            "wildcard_dns_detected": wildcard_detected,
            "resolved_count": len(resolved),
            "hosts": resolved,
        }
        ev_id = _archive(core, state_ctx, "AG-02", "P02", domain, "dig/dnsx", f"Resolved {len(resolved)} in-scope host(s); wildcard={wildcard_detected}", result)
        return {"summary": f"Active DNS resolution checked {len(resolved)} in-scope host(s) (wildcard={wildcard_detected})", "items": len(resolved), "evidence_id": ev_id}

    def h_asn_hosting_intel(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        host, _, _ = _parse_host_port(core.manifest.seed_url, core.manifest.primary_domain)
        ips: list[str] = []
        try:
            ips = sorted({r[4][0] for r in socket.getaddrinfo(host, None)})[:6]
        except Exception:
            ips = []

        ptr = ""
        provider = "unknown"
        asn = "local/private"
        whois_excerpt = ""
        if ips:
            try:
                ip_obj = ipaddress.ip_address(ips[0])
                if ip_obj.is_loopback or ip_obj.is_private:
                    provider = "Local / Private RFC1918 Network"
                    asn = "PRIVATE"
                else:
                    try:
                        ptr = socket.gethostbyaddr(ips[0])[0]
                    except Exception:
                        ptr = ""
                    wbin = shutil.which("whois")
                    if wbin:
                        rc, out, _ = _run_cmd([wbin, ips[0]], timeout=8)
                        if rc == 0 and out:
                            for ln in out.splitlines():
                                low = ln.lower()
                                if any(k in low for k in ("originas:", "orgname:", "org-name:", "netname:", "descr:")):
                                    whois_excerpt += ln.strip() + "\n"
                                    if "originas" in low:
                                        asn = ln.split(":", 1)[-1].strip()
                                    if any(p in low for p in ("cloudflare", "amazon", "aws", "google", "fastly", "akamai", "microsoft", "azure")):
                                        provider = ln.split(":", 1)[-1].strip()
            except ValueError:
                pass

        result = {
            "methodology_id": "asn_hosting_intelligence",
            "host": host,
            "resolved_ips": ips,
            "reverse_ptr": ptr,
            "asn": asn,
            "hosting_provider": provider,
            "whois_summary": whois_excerpt[:600],
        }
        ev_id = _archive(core, state_ctx, "AG-02", "P02", host, "whois/dig", f"ASN/hosting audit for {host}: ips={len(ips)}, asn={asn}, provider={provider}", result)
        return {"summary": f"ASN & hosting intelligence resolved {len(ips)} IP(s) ({asn} / {provider})", "items": len(ips), "evidence_id": ev_id}

    def h_virtual_host_discovery(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        base = _http_get(core.manifest.seed_url)
        canary = _http_get(core.manifest.seed_url, headers={"Host": f"strix-vhost-canary.{core.manifest.primary_domain}"})
        tested: list[dict[str, Any]] = []
        distinct: list[str] = []
        extra_doms = getattr(core.manifest, "allowed_domains", None) or getattr(core.manifest, "included_assets", None) or []
        candidates = [core.manifest.primary_domain] + [str(d) for d in extra_doms if str(d) != core.manifest.primary_domain][:5]
        for cand in candidates:
            r = _http_get(core.manifest.seed_url, headers={"Host": cand})
            is_distinct = r["ok"] and (r["status"] != canary["status"] or r["body_hash"] != canary["body_hash"])
            if is_distinct:
                distinct.append(cand)
            tested.append({"vhost": cand, "status": r["status"], "body_len": r["body_len"], "body_hash": r["body_hash"], "distinct_from_canary": is_distinct})

        result = {
            "methodology_id": "virtual_host_discovery",
            "baseline_status": base["status"],
            "canary_status": canary["status"],
            "tested_vhosts": tested,
            "distinct_vhosts": distinct,
        }
        ev_id = _archive(core, state_ctx, "AG-02", "P03", core.manifest.seed_url, "vhost_differential_audit", f"Checked {len(tested)} in-scope Host header(s); {len(distinct)} distinct from canary", result)
        return {"summary": f"Virtual host baseline audit checked {len(tested)} host(s) ({len(distinct)} distinct)", "items": len(tested), "evidence_id": ev_id}

    def h_port_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        host, seed_port, _ = _parse_host_port(core.manifest.seed_url, core.manifest.primary_domain)
        ports_to_check = sorted({seed_port, 22, 80, 443, 8080, 8443})
        port_results: list[dict[str, Any]] = []
        open_ports: list[int] = []
        for p in ports_to_check:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.2)
            try:
                rc = s.connect_ex((host, p))
                is_open = rc == 0
                if is_open:
                    open_ports.append(p)
                port_results.append({"port": p, "state": "open" if is_open else "closed_or_filtered"})
            except Exception as exc:
                port_results.append({"port": p, "state": "error", "detail": str(exc)[:80]})
            finally:
                s.close()

        result = {
            "methodology_id": "port_configuration_assessment",
            "host": host,
            "ports_checked": port_results,
            "open_ports": open_ports,
        }
        ev_id = _archive(core, state_ctx, "AG-03", "P05", f"{host}:{seed_port}", "tcp_port_posture", f"Bounded port posture check on {host}: {len(open_ports)}/{len(ports_to_check)} open", result)
        return {"summary": f"Port configuration audit checked {len(ports_to_check)} port(s) on {host} ({len(open_ports)} open)", "items": len(open_ports), "evidence_id": ev_id}

    def h_ssh_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        host, _, _ = _parse_host_port(core.manifest.seed_url, core.manifest.primary_domain)
        banner = ""
        ssh_open = False
        audit_summary: dict[str, Any] = {}
        try:
            with socket.create_connection((host, 22), timeout=1.5) as sock:
                ssh_open = True
                sock.settimeout(1.5)
                banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
        except Exception:
            ssh_open = False

        if ssh_open:
            sa = shutil.which("ssh-audit")
            if sa:
                rc, out, err = _run_cmd([sa, "-j", host], timeout=12)
                if rc in (0, 1, 2, 3) and out.strip().startswith("{"):
                    try:
                        parsed = json.loads(out)
                        audit_summary = {
                            "banner": parsed.get("banner", {}),
                            "cves": len(parsed.get("cves") or []),
                            "weak_kex": len([k for k in (parsed.get("kex") or []) if isinstance(k, dict) and k.get("notes", {}).get("fail")]),
                        }
                    except Exception:
                        audit_summary = {"raw_note": out[:300]}

        result = {
            "methodology_id": "ssh_configuration",
            "host": host,
            "port": 22,
            "ssh_service_reachable": ssh_open,
            "banner": banner,
            "ssh_audit": audit_summary,
            "assessment": "SSH port 22 closed/not exposed on target." if not ssh_open else f"SSH banner observed: {banner or 'unknown'}",
        }
        ev_id = _archive(core, state_ctx, "AG-03", "P05", f"{host}:22", "ssh-audit", result["assessment"], result)
        return {"summary": result["assessment"], "items": 1 if ssh_open else 0, "evidence_id": ev_id}

    def h_ftp_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        host, _, _ = _parse_host_port(core.manifest.seed_url, core.manifest.primary_domain)
        ftp_open = False
        banner = ""
        supports_tls = False
        try:
            with socket.create_connection((host, 21), timeout=1.5) as sock:
                ftp_open = True
                sock.settimeout(1.5)
                banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
                sock.sendall(b"FEAT\r\n")
                feat = sock.recv(1024).decode("utf-8", errors="ignore")
                supports_tls = "AUTH TLS" in feat.upper() or "PBSZ" in feat.upper()
                sock.sendall(b"QUIT\r\n")
        except Exception:
            ftp_open = False

        result = {
            "methodology_id": "ftp_security_config",
            "host": host,
            "port": 21,
            "ftp_service_reachable": ftp_open,
            "banner": banner,
            "starttls_supported": supports_tls,
            "assessment": "FTP port 21 not exposed on target." if not ftp_open else f"FTP exposed (STARTTLS={supports_tls})",
        }
        ev_id = _archive(core, state_ctx, "AG-03", "P05", f"{host}:21", "ftp_tls_posture", result["assessment"], result)
        cands = 0
        if ftp_open and not supports_tls:
            _emit_candidate_finding(
                core,
                methodology_id="ftp_security_config",
                title="Cleartext FTP Service Exposed Without STARTTLS",
                severity="medium",
                cwe="CWE-319",
                endpoint=f"ftp://{host}:21",
                tool_used="ftp_tls_posture",
                evidence_id=ev_id,
                evidence_excerpt=f"FTP banner={banner}; FEAT lacked AUTH TLS",
                remediation="Disable cleartext FTP or enforce FTPS/SFTP (SSH File Transfer Protocol).",
            )
            cands = 1
        return {"summary": result["assessment"], "items": 1 if ftp_open else 0, "candidates": cands, "evidence_id": ev_id}

    def h_smtp_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        host, _, _ = _parse_host_port(core.manifest.seed_url, core.manifest.primary_domain)
        domain = core.manifest.primary_domain
        dig_bin = shutil.which("dig")
        mx_recs, spf_recs, dmarc_recs = [], [], []
        if dig_bin and domain not in ("127.0.0.1", "localhost"):
            _, out_mx, _ = _run_cmd([dig_bin, "+short", "MX", domain], timeout=6)
            mx_recs = [ln.strip() for ln in out_mx.splitlines() if ln.strip()]
            _, out_txt, _ = _run_cmd([dig_bin, "+short", "TXT", domain], timeout=6)
            spf_recs = [ln.strip() for ln in out_txt.splitlines() if "v=spf1" in ln.lower()]
            _, out_dm, _ = _run_cmd([dig_bin, "+short", "TXT", f"_dmarc.{domain}"], timeout=6)
            dmarc_recs = [ln.strip() for ln in out_dm.splitlines() if "v=dmarc1" in ln.lower()]

        smtp_open = False
        starttls = False
        try:
            with socket.create_connection((host, 25), timeout=1.5) as sock:
                smtp_open = True
                sock.settimeout(1.5)
                sock.recv(256)
                sock.sendall(b"EHLO strix-audit.local\r\n")
                ehlo = sock.recv(1024).decode("utf-8", errors="ignore")
                starttls = "STARTTLS" in ehlo.upper()
                sock.sendall(b"QUIT\r\n")
        except Exception:
            smtp_open = False

        result = {
            "methodology_id": "smtp_security_config",
            "domain": domain,
            "mx_records": mx_recs,
            "spf_records": spf_recs,
            "dmarc_records": dmarc_recs,
            "smtp_port25_open": smtp_open,
            "starttls_advertised": starttls,
        }
        ev_id = _archive(core, state_ctx, "AG-03", "P05", domain, "dig/smtp_posture", f"SMTP/Mail auth posture: MX={len(mx_recs)}, SPF={len(spf_recs)}, DMARC={len(dmarc_recs)}, port25={smtp_open}", result)
        return {"summary": f"SMTP/SPF/DMARC audit complete (MX={len(mx_recs)}, SPF={len(spf_recs)}, DMARC={len(dmarc_recs)})", "items": len(mx_recs) + len(spf_recs) + len(dmarc_recs), "evidence_id": ev_id}

    def h_firewall_posture(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        resp = _http_get(core.manifest.seed_url)
        hdrs = resp.get("headers") or {}
        edge_indicators = {
            k: hdrs[k]
            for k in ("server", "via", "x-cache", "cf-ray", "x-amz-cf-id", "x-ratelimit-limit", "retry-after", "x-powered-by")
            if k in hdrs
        }
        # Invoke real verified wafw00f binary (bounded timeout) so declared tool == actual tool!
        waf_cli_detected = False
        waf_cli_summary = ""
        waf_bin = shutil.which("wafw00f")
        if waf_bin and core.manifest.seed_url.startswith(("http://", "https://")):
            rc_w, out_w, _ = _run_cmd([waf_bin, "-o", "-", "-f", "json", core.manifest.seed_url], timeout=12)
            if rc_w == 0 and out_w.strip():
                try:
                    w_parsed = json.loads(out_w)
                    if isinstance(w_parsed, list) and w_parsed:
                        waf_cli_detected = bool(w_parsed[0].get("detected"))
                        waf_cli_summary = str(w_parsed[0].get("firewall") or "None")
                except Exception:
                    waf_cli_summary = out_w.strip()[:160]
        waf_detected = waf_cli_detected or any(k in hdrs for k in ("cf-ray", "x-sucuri-id", "x-akamai-transformed", "x-cdn"))
        result = {
            "methodology_id": "firewall_config_assessment",
            "url": core.manifest.seed_url,
            "http_status": resp["status"],
            "edge_and_rate_headers": edge_indicators,
            "wafw00f_firewall": waf_cli_summary or "None",
            "waf_or_cdn_detected": waf_detected,
            "rate_limit_headers_present": any("ratelimit" in k or k == "retry-after" for k in hdrs),
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "wafw00f", f"Firewall/WAF posture audit: waf_cdn={waf_detected} ({waf_cli_summary or 'none'}), headers={len(edge_indicators)}", result)
        return {"summary": f"Firewall/edge posture inspected via wafw00f ({len(edge_indicators)} edge header(s), waf_cdn={waf_detected})", "items": len(edge_indicators), "evidence_id": ev_id}

    def h_cloud_storage_exposure(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        resp = _http_get(core.manifest.seed_url)
        p04 = core.store.load_dataset("p04_endpoints", {}) or {}
        corpus = (resp.get("body") or "") + "\n" + json.dumps(resp.get("headers") or {}) + "\n" + json.dumps(p04.get("js_assets") or [])
        refs: list[dict[str, Any]] = []
        seen: set[str] = set()
        for provider, pat in _CLOUD_BUCKET_PATTERNS:
            for match in pat.findall(corpus):
                if match not in seen:
                    seen.add(match)
                    in_sc, _ = is_in_scope(match, core.manifest)
                    refs.append({"provider": provider, "url": match, "in_scope": in_sc, "active_probe": "skipped_out_of_scope" if not in_sc else "in_scope_reference"})

        result = {
            "methodology_id": "cloud_storage_exposure",
            "references_found": len(refs),
            "cloud_storage_refs": refs,
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "cloud_storage_passive_audit", f"Passive cloud storage scan found {len(refs)} bucket/blob reference(s)", result)
        return {"summary": f"Cloud storage exposure audit identified {len(refs)} reference(s) (strict scope enforced)", "items": len(refs), "evidence_id": ev_id}

    def h_network_segmentation(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        resp = _http_get(core.manifest.seed_url)
        blob = (resp.get("body") or "") + "\n" + json.dumps(resp.get("headers") or {})
        leaked_internal_ips = sorted(set(_PRIVATE_IP_RE.findall(blob)))
        p04 = core.store.load_dataset("p04_endpoints", {}) or {}
        mgmt_paths = [
            str(e.get("path") or "")
            for e in (p04.get("endpoints") or [])
            if any(k in str(e.get("path") or "").lower() for k in ("/admin", "/metrics", "/actuator", "/internal", "/debug", "/status"))
        ]
        result = {
            "methodology_id": "network_segmentation_review",
            "leaked_internal_ips": leaked_internal_ips,
            "management_surfaces_observed": sorted(set(mgmt_paths))[:20],
        }
        ev_id = _archive(core, state_ctx, "AG-03", "P05", core.manifest.seed_url, "segmentation_posture_review", f"Segmentation review: internal_ips={len(leaked_internal_ips)}, mgmt_surfaces={len(mgmt_paths)}", result)
        return {"summary": f"Network segmentation review checked internal IP disclosure ({len(leaked_internal_ips)}) & mgmt paths ({len(mgmt_paths)})", "items": len(leaked_internal_ips) + len(mgmt_paths), "evidence_id": ev_id}

    return {
        "run_active_subdomain_discovery": h_active_subdomain_discovery,
        "analyze_asn_hosting_intel": h_asn_hosting_intel,
        "probe_virtual_hosts": h_virtual_host_discovery,
        "audit_port_configuration": h_port_configuration,
        "audit_ssh_configuration": h_ssh_configuration,
        "audit_ftp_configuration": h_ftp_configuration,
        "audit_smtp_configuration": h_smtp_configuration,
        "audit_firewall_posture": h_firewall_posture,
        "audit_cloud_storage_exposure": h_cloud_storage_exposure,
        "review_network_segmentation": h_network_segmentation,
    }
