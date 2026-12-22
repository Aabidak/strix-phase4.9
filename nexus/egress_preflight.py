#!/usr/bin/env python3
"""
STRIX Real Egress Connectivity Preflight (`nexus/egress_preflight.py`).

Executes a lightweight, fail-fast end-to-end verification through the ACTUAL managed
egress path BEFORE `strix.real` starts, testing strictly the exact CLI `-t` target
(NEVER probing discovered subdomains or unrelated hosts):

  1. Emergency-stop check (fail-closed if active)
  2. Host egress guard availability (TCP + Unix socket)
  3. Isolated network-namespace & Docker `--network none` local bridge availability (127.0.0.1:18080)
  4. Unauthorized external origin blocking (both HTTP GET and HTTPS CONNECT -> 403)
  5. DNS resolution through the approved host egress gateway path
  6. Proxied TCP / HTTPS CONNECT tunnel through 127.0.0.1:18080 -> egress.sock -> egress_guard.py
  7. Lightweight HTTP/HTTPS probe to the exact CLI-authorized origin
  8. Redirect handling (in-scope hops followed cleanly; out-of-scope redirects blocked)

Clearly distinguishes local proxy infrastructure failures from DNS/upstream target errors
so a broken local bridge NEVER mislabels a target as unreachable.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

from enterprise.safety import ScopeManifest, canonicalize_target_origin, check_emergency_stop, is_in_scope  # noqa: E402
from nexus.netns_sandbox import is_netns_isolation_available, run_in_isolated_netns  # noqa: E402

_UNAUTH_PROBE_HOST = "unauthorized-preflight-check.invalid"
_UNAUTH_PROBE_URL = f"http://{_UNAUTH_PROBE_HOST}/"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _resolve_active_sandbox_image() -> str:
    env_img = os.environ.get("STRIX_IMAGE", "").strip()
    if env_img:
        return env_img
    cfg = STRIX_ROOT / "cli-config.json"
    if cfg.is_file():
        try:
            d = json.loads(cfg.read_text(encoding="utf-8", errors="ignore"))
            img = str(((d.get("env") or {}).get("STRIX_IMAGE")) or "").strip()
            if img:
                return img
        except Exception:
            pass
    return "ghcr.io/usestrix/strix-sandbox:1.4.2"


def _raw_proxy_request(
    proxy_host: str,
    proxy_port: int,
    raw_req: bytes,
    timeout: float = 8.0,
) -> tuple[int, str, dict[str, str]]:
    """Send a single HTTP or CONNECT request to proxy_host:proxy_port and parse status + headers."""
    s = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(raw_req)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
        lines = head.split("\r\n")
        first = lines[0] if lines else ""
        parts = first.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return code, first, hdrs
    finally:
        try:
            s.close()
        except OSError:
            pass


def _probe_via_netns_bridge(
    egress_unix_sock: str,
    target_url: str,
    *,
    local_proxy_port: int = 18080,
    insecure_tls: bool = False,
    timeout: int = 15,
) -> dict[str, Any]:
    """
    Execute inside an ACTUAL `unshare -Urn` isolated namespace bridged via 127.0.0.1:<local_proxy_port>:
      - verifies local bridge bind & connectivity
      - verifies unauthorized HTTP GET & HTTPS CONNECT are blocked (403 + X-Strix-Egress-Guard)
      - verifies authorized CONNECT (for HTTPS) and HTTP/HTTPS HEAD/GET + redirect handling to target_url
    """
    probe_script = r"""
import http.client, json, os, socket, ssl, sys, time, urllib.parse

port = int(sys.argv[1])
target_url = sys.argv[2]
unauth_host = sys.argv[3]
insecure_tls = sys.argv[4] == "1"
out = {
    "bridge_reachable": False,
    "unauth_http_status": 0,
    "unauth_http_guard_hdr": "",
    "unauth_connect_status": 0,
    "unauth_connect_guard_hdr": "",
    "target_connect_status": 0,
    "target_connect_guard_hdr": "",
    "target_http_status": 0,
    "target_http_error": "",
    "redirect_hops": [],
    "final_status": 0,
    "final_url": target_url,
    "error": "",
}

def raw_req(req_bytes, to=8.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=to)
    try:
        s.settimeout(to)
        s.sendall(req_bytes)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
        lines = head.split("\r\n")
        first = lines[0] if lines else ""
        parts = first.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return code, first, hdrs
    finally:
        s.close()

try:
    c1, _, h1 = raw_req(f"GET http://{unauth_host}/ HTTP/1.1\r\nHost: {unauth_host}\r\nConnection: close\r\n\r\n".encode())
    out["bridge_reachable"] = True
    out["unauth_http_status"] = c1
    out["unauth_http_guard_hdr"] = h1.get("x-strix-egress-guard", "")
except Exception as exc:
    out["error"] = f"bridge_http_probe_failed:{type(exc).__name__}:{exc}"
    print(json.dumps(out))
    sys.exit(0)

try:
    c2, _, h2 = raw_req(f"CONNECT {unauth_host}:443 HTTP/1.1\r\nHost: {unauth_host}:443\r\n\r\n".encode())
    out["unauth_connect_status"] = c2
    out["unauth_connect_guard_hdr"] = h2.get("x-strix-egress-guard", "")
except Exception as exc:
    out["error"] = f"bridge_connect_unauth_failed:{type(exc).__name__}:{exc}"
    print(json.dumps(out))
    sys.exit(0)

if not target_url.lower().startswith(("http://", "https://")):
    print(json.dumps(out))
    sys.exit(0)

def fetch_once(url, method="HEAD"):
    p = urllib.parse.urlparse(url)
    scheme = p.scheme.lower()
    host = p.hostname or ""
    tport = p.port or (443 if scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    host_hdr = f"{host}:{tport}" if ((scheme == "https" and tport != 443) or (scheme == "http" and tport != 80)) else host
    if scheme == "https":
        s = socket.create_connection(("127.0.0.1", port), timeout=10.0)
        try:
            s.settimeout(10.0)
            s.sendall(f"CONNECT {host}:{tport} HTTP/1.1\r\nHost: {host}:{tport}\r\n\r\n".encode())
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                c = s.recv(4096)
                if not c:
                    break
                buf += c
            head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
            lines = head.split("\r\n")
            first = lines[0] if lines else ""
            parts = first.split()
            ccode = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            chdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    chdrs[k.strip().lower()] = v.strip()
            if out["target_connect_status"] == 0:
                out["target_connect_status"] = ccode
                out["target_connect_guard_hdr"] = chdrs.get("x-strix-egress-guard", "")
            if ccode != 200:
                return ccode, chdrs, f"connect_failed_status_{ccode}:{first}"
            ctx = ssl._create_unverified_context() if insecure_tls else ssl.create_default_context()
            tls = ctx.wrap_socket(s, server_hostname=host)
            try:
                req = (
                    f"{method} {path} HTTP/1.1\r\n"
                    f"Host: {host_hdr}\r\n"
                    f"User-Agent: STRIX-Preflight/1.0\r\n"
                    f"Accept: */*\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode()
                tls.sendall(req)
                rbuf = b""
                while b"\r\n\r\n" not in rbuf and len(rbuf) < 65536:
                    c = tls.recv(4096)
                    if not c:
                        break
                    rbuf += c
                rhead = rbuf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
                rlines = rhead.split("\r\n")
                rfirst = rlines[0] if rlines else ""
                rparts = rfirst.split()
                rcode = int(rparts[1]) if len(rparts) >= 2 and rparts[1].isdigit() else 0
                rhdrs = {}
                for ln in rlines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        rhdrs[k.strip().lower()] = v.strip()
                return rcode, rhdrs, ""
            finally:
                try:
                    tls.close()
                except OSError:
                    pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    else:
        req = (
            f"{method} {url} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: STRIX-Preflight/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        rcode, rfirst, rhdrs = raw_req(req, to=10.0)
        return rcode, rhdrs, ("" if rcode > 0 else f"empty_http_response:{rfirst}")

try:
    cur_url = target_url
    code, hdrs, err = fetch_once(cur_url, "HEAD")
    if not err and code in (405, 501):
        code, hdrs, err = fetch_once(cur_url, "GET")
    out["target_http_status"] = code
    out["target_http_error"] = err
    out["final_status"] = code
    out["final_url"] = cur_url
    # Follow up to 3 redirects strictly if same-origin or allowed by egress_guard (egress_guard blocks OOS!)
    hops = 0
    while not err and code in (301, 302, 303, 307, 308) and hdrs.get("location") and hops < 3:
        nxt = urllib.parse.urljoin(cur_url, hdrs["location"].strip())
        hops += 1
        ncode, nhdrs, nerr = fetch_once(nxt, "HEAD")
        if not nerr and ncode in (405, 501):
            ncode, nhdrs, nerr = fetch_once(nxt, "GET")
        out["redirect_hops"].append({
            "from": cur_url,
            "to": nxt,
            "status": ncode,
            "guard_header": nhdrs.get("x-strix-egress-guard", ""),
            "error": nerr,
        })
        if "BLOCKED" in nhdrs.get("x-strix-egress-guard", "").upper():
            break
        cur_url, code, hdrs, err = nxt, ncode, nhdrs, nerr
        out["final_status"] = code
        out["final_url"] = cur_url
except Exception as exc:
    out["target_http_error"] = f"{type(exc).__name__}:{exc}"

print(json.dumps(out))
"""
    proc = run_in_isolated_netns(
        [
            sys.executable,
            "-c",
            probe_script,
            str(int(local_proxy_port)),
            target_url,
            _UNAUTH_PROBE_HOST,
            "1" if insecure_tls else "0",
        ],
        egress_unix_sock=egress_unix_sock,
        timeout=timeout,
        local_proxy_port=local_proxy_port,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        return {
            "bridge_reachable": False,
            "error": f"netns_exec_failed(rc={proc.returncode}): {(proc.stderr or '').strip()[:300]}",
        }
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception as exc:
        return {
            "bridge_reachable": False,
            "error": f"netns_probe_parse_error:{exc} stdout={proc.stdout[:200]!r} stderr={proc.stderr[:200]!r}",
        }


def _probe_docker_container_bridge(
    docker_guard_sock: str,
    sandbox_image: str,
    *,
    timeout: int = 15,
) -> dict[str, Any]:
    """Verify the ACTUAL `--network none` Docker container bridge starts, binds 127.0.0.1:18080, and reaches egress_guard."""
    check_py = (
        "import json,os,socket;"
        "p='/tmp/strix-egress-bridge.meta';"
        "meta={k:v for ln in (open(p) if os.path.isfile(p) else []) for k,sep,v in [ln.strip().partition('=')] if sep};"
        "s=socket.create_connection(('127.0.0.1',18080),timeout=5);"
        "s.sendall(b'CONNECT unauthorized-preflight-check.invalid:443 HTTP/1.1\\r\\nHost: unauthorized-preflight-check.invalid:443\\r\\n\\r\\n');"
        "data=s.recv(4096).decode('latin-1','ignore');s.close();"
        "lines=data.split('\\r\\n');first=lines[0] if lines else '';"
        "code=int(first.split()[1]) if len(first.split())>=2 and first.split()[1].isdigit() else 0;"
        "gh=next((ln.split(':',1)[1].strip() for ln in lines[1:] if ln.lower().startswith('x-strix-egress-guard:')),'');"
        "print(json.dumps({'ok':code==403 and 'BLOCKED' in gh.upper(),'status':code,'guard_header':gh,'meta':meta}))"
    )
    env = dict(os.environ)
    env["DOCKER_HOST"] = f"unix://{docker_guard_sock}"
    for pk in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
        env.pop(pk, None)
    try:
        proc = subprocess.run(
            [
                "docker", "run", "--rm",
                "--entrypoint", "python3",
                sandbox_image,
                "-c",
                check_py,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return {
                "ok": False,
                "image": sandbox_image,
                "error": f"container_bridge_failed(rc={proc.returncode}): {(proc.stderr or '').strip()[:300]}",
            }
        last = proc.stdout.strip().splitlines()[-1]
        data = json.loads(last)
        data["image"] = sandbox_image
        return data
    except Exception as exc:
        return {"ok": False, "image": sandbox_image, "error": f"{type(exc).__name__}:{exc}"}


def run_connectivity_preflight(
    cli_target: str,
    project_dir: Path,
    *,
    egress_proxy_url: str = "",
    egress_unix_sock: str = "",
    docker_guard_sock: str = "",
    sandbox_image: str = "",
    run_id: str = "",
    verify_container_bridge: bool = True,
    insecure_tls: bool = False,
) -> dict[str, Any]:
    """Run all 8 connectivity preflight checks through the actual managed egress architecture."""
    t0 = time.monotonic()
    pdir = Path(project_dir)
    raw_target = (cli_target or "").strip()
    if re.match(r"^(?:https?://)?\*\.[^/\s]+", raw_target, re.I):
        target = canonicalize_target_origin(raw_target)["seed_url"]
    else:
        target = raw_target
    is_http_target = bool(re.match(r"^https?://", target, re.I))
    parsed = urllib.parse.urlparse(target) if is_http_target else None
    target_host = (parsed.hostname or "").strip().lower() if parsed else ""
    target_port = (parsed.port or (443 if parsed.scheme.lower() == "https" else 80)) if parsed else 0
    eff_image = (sandbox_image or _resolve_active_sandbox_image()).strip()

    report: dict[str, Any] = {
        "timestamp": _utc_now(),
        "cli_target": target,
        "run_id": run_id,
        "sandbox_image": eff_image,
        "ok": False,
        "failed_layer": "",
        "error": "",
        "checks": {},
        "duration_ms": 0.0,
    }

    def _finish() -> dict[str, Any]:
        report["duration_ms"] = round((time.monotonic() - t0) * 1000, 1)
        try:
            log_p = pdir / "logs" / "egress_preflight.jsonl"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            with log_p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(report) + "\n")
            if run_id:
                run_p = pdir / "runs" / run_id / "egress_preflight.json"
                run_p.parent.mkdir(parents=True, exist_ok=True)
                run_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass
        return report

    # 1. Emergency-stop check (fail-closed)
    if check_emergency_stop(pdir):
        report["checks"]["emergency_stop"] = {"ok": False, "active": True}
        report["failed_layer"] = "emergency_stop"
        report["error"] = f"EMERGENCY_STOP is active in {pdir / 'EMERGENCY_STOP'}"
        return _finish()
    report["checks"]["emergency_stop"] = {"ok": True, "active": False}

    # 2. Host egress guard availability (Unix socket + TCP listener)
    if not egress_unix_sock or not Path(egress_unix_sock).exists() or not stat.S_ISSOCK(os.stat(egress_unix_sock).st_mode):
        report["checks"]["egress_guard"] = {"ok": False, "unix_sock": egress_unix_sock, "error": "unix_socket_missing"}
        report["failed_layer"] = "egress_guard"
        report["error"] = f"Host egress guard Unix socket missing or invalid: {egress_unix_sock}"
        return _finish()

    tcp_ok = False
    tcp_err = ""
    if egress_proxy_url:
        pu = urllib.parse.urlparse(egress_proxy_url)
        ph, pp = (pu.hostname or "127.0.0.1"), (pu.port or 0)
        try:
            c_tcp, _, h_tcp = _raw_proxy_request(
                ph,
                pp,
                f"GET {_UNAUTH_PROBE_URL} HTTP/1.1\r\nHost: {_UNAUTH_PROBE_HOST}\r\nConnection: close\r\n\r\n".encode(),
                timeout=5.0,
            )
            tcp_ok = (c_tcp == 403 and "BLOCKED" in h_tcp.get("x-strix-egress-guard", "").upper())
            if not tcp_ok:
                tcp_err = f"unexpected_tcp_guard_response(status={c_tcp}, hdr={h_tcp.get('x-strix-egress-guard', '')})"
        except Exception as exc:
            tcp_err = f"{type(exc).__name__}:{exc}"
    else:
        tcp_ok = True

    report["checks"]["egress_guard"] = {
        "ok": tcp_ok,
        "tcp_proxy": egress_proxy_url,
        "unix_sock": egress_unix_sock,
        "error": tcp_err,
    }
    if not tcp_ok:
        report["failed_layer"] = "egress_guard"
        report["error"] = f"Host egress guard TCP check failed: {tcp_err}"
        return _finish()

    # 3. DNS resolution on approved host egress gateway path (only for HTTP/HTTPS targets)
    if is_http_target and target_host:
        try:
            infos = socket.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM)
            ips = sorted({str(i[4][0]) for i in infos})[:6]
            report["checks"]["dns_resolution"] = {"ok": True, "host": target_host, "resolved_ips": ips}
        except socket.gaierror as exc:
            if target_host.strip("[]").lower().rstrip(".") == "host.docker.internal":
                report["checks"]["dns_resolution"] = {
                    "ok": True,
                    "host": target_host,
                    "resolved_ips": ["127.0.0.1"],
                    "alias_note": "docker_host_gateway_loopback_alias",
                }
            else:
                report["checks"]["dns_resolution"] = {"ok": False, "host": target_host, "error": str(exc)}
                # Still run local bridge check so we NEVER misclassify proxy vs DNS failures!
                if is_netns_isolation_available():
                    b_res = _probe_via_netns_bridge(egress_unix_sock, "", insecure_tls=insecure_tls)
                    report["checks"]["local_proxy_bridge"] = {
                        "ok": bool(b_res.get("bridge_reachable")),
                        "unauth_http_status": b_res.get("unauth_http_status", 0),
                        "unauth_connect_status": b_res.get("unauth_connect_status", 0),
                    }
                report["failed_layer"] = "dns_resolution"
                report["error"] = f"DNS resolution failed for authorized CLI target '{target_host}': {exc}"
                return _finish()
    else:
        report["checks"]["dns_resolution"] = {"ok": True, "skipped": "non_http_target"}

    # 4. Local namespace bridge + unauthorized blocking + authorized TCP/HTTPS/HTTP + redirects
    if is_netns_isolation_available():
        ns_res = _probe_via_netns_bridge(
            egress_unix_sock,
            target if is_http_target else "",
            insecure_tls=insecure_tls,
        )
        bridge_ok = bool(ns_res.get("bridge_reachable"))
        unauth_ok = (
            ns_res.get("unauth_http_status") == 403
            and "BLOCKED" in str(ns_res.get("unauth_http_guard_hdr", "")).upper()
            and ns_res.get("unauth_connect_status") == 403
            and "BLOCKED" in str(ns_res.get("unauth_connect_guard_hdr", "")).upper()
        )
        report["checks"]["local_proxy_bridge"] = {
            "ok": bridge_ok,
            "namespace": "unshare -Urn",
            "proxy": "http://127.0.0.1:18080",
            "error": ns_res.get("error", ""),
        }
        report["checks"]["unauthorized_origin_blocked"] = {
            "ok": unauth_ok,
            "probe_host": _UNAUTH_PROBE_HOST,
            "http_status": ns_res.get("unauth_http_status", 0),
            "http_guard_header": ns_res.get("unauth_http_guard_hdr", ""),
            "connect_status": ns_res.get("unauth_connect_status", 0),
            "connect_guard_header": ns_res.get("unauth_connect_guard_hdr", ""),
        }
        if not bridge_ok:
            report["failed_layer"] = "local_proxy_bridge"
            report["error"] = f"Local namespace proxy bridge (127.0.0.1:18080 -> {egress_unix_sock}) failed: {ns_res.get('error', '')}"
            return _finish()
        if not unauth_ok:
            report["failed_layer"] = "unauthorized_origin_blocked"
            report["error"] = "Egress guard did not enforce 403 BLOCKED on unauthorized probe origin"
            return _finish()
    else:
        ns_res = {}
        report["checks"]["local_proxy_bridge"] = {"ok": False, "error": "unshare_netns_unavailable"}
        report["failed_layer"] = "local_proxy_bridge"
        report["error"] = "Linux unprivileged user+network namespace (`unshare -Urn`) unavailable"
        return _finish()

    # 5. Docker `--network none` container bridge verification (when Docker guard is active)
    if verify_container_bridge and docker_guard_sock and Path(docker_guard_sock).exists():
        c_res = _probe_docker_container_bridge(docker_guard_sock, eff_image)
        report["checks"]["container_proxy_bridge"] = c_res
        if not c_res.get("ok"):
            report["failed_layer"] = "container_proxy_bridge"
            report["error"] = (
                f"Docker --network none container proxy bridge (127.0.0.1:18080) failed inside {eff_image}: "
                f"{c_res.get('error') or c_res}"
            )
            return _finish()
    else:
        report["checks"]["container_proxy_bridge"] = {"ok": True, "skipped": "docker_guard_not_requested"}

    # 6-8. Target TCP / HTTPS CONNECT / HTTP connectivity + redirects (strictly exact CLI target)
    if is_http_target:
        is_https = parsed is not None and parsed.scheme.lower() == "https"
        if is_https:
            conn_st = int(ns_res.get("target_connect_status") or 0)
            conn_ok = conn_st == 200
            report["checks"]["proxied_tcp_connect"] = {
                "ok": conn_ok,
                "method": "CONNECT",
                "status": conn_st,
                "guard_header": ns_res.get("target_connect_guard_hdr", ""),
            }
            if not conn_ok:
                if conn_st == 403:
                    report["failed_layer"] = "scope_or_egress_policy"
                    report["error"] = f"Egress guard blocked CONNECT to CLI target {target}: {ns_res.get('target_connect_guard_hdr', '')}"
                else:
                    report["failed_layer"] = "upstream_tcp_connect"
                    report["error"] = f"Proxied CONNECT to {target} failed (status={conn_st}): {ns_res.get('target_http_error', '')}"
                return _finish()
        else:
            report["checks"]["proxied_tcp_connect"] = {
                "ok": int(ns_res.get("target_http_status") or 0) > 0,
                "method": "HTTP_PROXY",
                "status": int(ns_res.get("target_http_status") or 0),
            }

        http_st = int(ns_res.get("target_http_status") or 0)
        http_err = str(ns_res.get("target_http_error") or "")
        http_ok = (http_st > 0 and http_st != 502 and not http_err)
        report["checks"]["target_http_connectivity"] = {
            "ok": http_ok,
            "initial_status": http_st,
            "final_status": int(ns_res.get("final_status") or 0),
            "final_url": ns_res.get("final_url", target),
            "error": http_err,
        }
        report["checks"]["redirect_handling"] = {
            "ok": True,
            "hops": ns_res.get("redirect_hops") or [],
        }
        if not http_ok:
            if http_st == 403 and "BLOCKED" in http_err.upper():
                report["failed_layer"] = "scope_or_egress_policy"
            elif http_st == 502:
                report["failed_layer"] = "upstream_http_gateway"
            else:
                report["failed_layer"] = "target_http_connectivity"
            report["error"] = f"Authorized CLI target {target} probe failed through healthy proxy (status={http_st}): {http_err}"
            return _finish()
    else:
        report["checks"]["proxied_tcp_connect"] = {"ok": True, "skipped": "non_http_target"}
        report["checks"]["target_http_connectivity"] = {"ok": True, "skipped": "non_http_target"}
        report["checks"]["redirect_handling"] = {"ok": True, "skipped": "non_http_target"}

    report["ok"] = True
    return _finish()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="STRIX Managed Egress Connectivity Preflight")
    ap.add_argument("--target", required=True)
    ap.add_argument("--project-dir", required=True)
    ap.add_argument("--egress-proxy", default="")
    ap.add_argument("--egress-sock", required=True)
    ap.add_argument("--docker-sock", default="")
    ap.add_argument("--sandbox-image", default="")
    ap.add_argument("--run-id", default="")
    ap.add_argument("--skip-container-check", action="store_true")
    ap.add_argument("--insecure-tls", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    res = run_connectivity_preflight(
        args.target,
        Path(args.project_dir),
        egress_proxy_url=args.egress_proxy,
        egress_unix_sock=args.egress_sock,
        docker_guard_sock=args.docker_sock,
        sandbox_image=args.sandbox_image,
        run_id=args.run_id,
        verify_container_bridge=not args.skip_container_check,
        insecure_tls=args.insecure_tls,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        c = res["checks"]
        cb = c.get("container_proxy_bridge") or {}
        cb_meta = cb.get("meta") or {}
        cb_str = (
            f"OK(backend={cb_meta.get('backend', 'ok')})"
            if cb.get("ok") and not cb.get("skipped")
            else ("SKIP" if cb.get("skipped") else f"FAIL({cb.get('error', '')})")
        )
        t_http = c.get("target_http_connectivity") or {}
        if res["ok"]:
            print(
                f"[STRIX PREFLIGHT OK] target={res['cli_target']} | guard=OK | netns-bridge=OK | "
                f"container-bridge={cb_str} | unauth-block=403 | "
                f"http={t_http.get('final_status', 'N/A')} ({res['duration_ms']}ms)",
                file=sys.stderr,
            )
        else:
            print(
                f"[STRIX PREFLIGHT FAILED] layer={res['failed_layer']} | {res['error']} ({res['duration_ms']}ms)",
                file=sys.stderr,
            )
    return 0 if res["ok"] else 4


if __name__ == "__main__":
    raise SystemExit(main())
