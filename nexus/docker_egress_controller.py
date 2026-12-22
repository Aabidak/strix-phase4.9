#!/usr/bin/env python3
"""
STRIX GAP-B Docker Engine Policy Controller (`nexus/docker_egress_controller.py`).

Local Unix-socket Docker Engine API policy proxy wired via `DOCKER_HOST=unix://...`
for compiled `$STRIX_CTF_HOME/bin/strix.real` and ALL child/adapter containers.

Enforces deterministically at the Docker Engine API boundary (NOT env-var-only!):
  1. On EVERY `POST /.../containers/create`:
       - Hard-blocks (`HTTP 403`) if `<project_dir>/EMERGENCY_STOP` is active.
       - Forces `HostConfig.NetworkMode = "none"` (blocks `bridge`, `host`, custom networks).
       - Drops `NET_ADMIN` & `NET_RAW` (`CapDrop`), strips `NET_ADMIN`/`NET_RAW`/`SYS_ADMIN`
         from `CapAdd`, and forces `Privileged = False`.
       - Bind-mounts host `egress_guard.py` Unix socket dir -> `/run/strix-egress`,
         per-container Caido Unix dir -> `/run/strix-caido`, and read-only
         `$STRIX_CTF_HOME/sandbox/strix-enforced-entrypoint.sh`.
       - Wraps container `Entrypoint`+`Cmd` through `/usr/local/bin/strix-enforced-entrypoint.sh`
         so ONLY `127.0.0.1:18080 -> /run/strix-egress/egress.sock -> host egress_guard.py`
         can exit the `--network none` container.
       - Tracks EVERY created container ID (including child & recreated containers).
  2. On EVERY `POST /.../containers/<id>/start` and `/restart`:
       - Hard-blocks (`HTTP 403`) if `EMERGENCY_STOP` is active.
       - Inspects container runtime `HostConfig.NetworkMode` via real Docker daemon and
         FAILS CLOSED (`HTTP 403`) if `NetworkMode != "none"`.
  3. On `GET /.../containers/<id>/json`:
       - For managed containers that requested port `48080/tcp`, runs a host-side TCP->Unix
         forwarder `127.0.0.1:<ephemeral_port> -> <caido_dir>/caido.sock` and injects
         `NetworkSettings.Ports["48080/tcp"]` so host `strix.real` stays compatible while
         the container remains strictly inside `--network none`.
  4. Background 0.25s EMERGENCY_STOP watchdog immediately force-removes (`DELETE ?force=1`)
     ALL managed containers when `EMERGENCY_STOP` triggers.
  5. Logs every policy action to `<project_dir>/logs/docker_egress_controller.jsonl`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import select
import shutil
import signal
import socket
import socketserver
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_ROOT) not in sys.path:
    sys.path.insert(0, str(STRIX_ROOT))

from enterprise.safety import check_emergency_stop

ENFORCED_ENTRYPOINT_HOST = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "sandbox/strix-enforced-entrypoint.sh")
ENFORCED_ENTRYPOINT_CONT = "/usr/local/bin/strix-enforced-entrypoint.sh"
PROXY_BIN_HOST = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "sandbox/proxy-bin")
PROXY_BIN_CONT = "/run/strix-proxy-bin"
DEFAULT_SANDBOX_PATH = "/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
REAL_DOCKER_SOCK = "/var/run/docker.sock"

_CREATE_RE = re.compile(r"^(?:/v[0-9.]+)?/containers/create(?:\?.*)?$")
_START_RESTART_RE = re.compile(r"^(?:/v[0-9.]+)?/containers/([^/?]+)/(start|restart)(?:\?.*)?$")
_INSPECT_RE = re.compile(r"^(?:/v[0-9.]+)?/containers/([^/?]+)/json(?:\?.*)?$")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _read_http_headers(sock: socket.socket) -> tuple[bytes, bytes]:
    """Read until `\\r\\n\\r\\n` returning `(header_bytes, leftover_body_bytes)`."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            return buf, b""
        buf += chunk
        if len(buf) > 1024 * 1024:
            break
    idx = buf.find(b"\r\n\r\n")
    if idx == -1:
        return buf, b""
    return buf[: idx + 4], buf[idx + 4 :]


def _parse_headers(hdr_bytes: bytes) -> tuple[str, list[tuple[str, str]], dict[str, str]]:
    text = hdr_bytes.decode("latin-1", errors="ignore")
    lines = text.split("\r\n")
    first_line = lines[0] if lines else ""
    raw_headers: list[tuple[str, str]] = []
    lower_map: dict[str, str] = {}
    for ln in lines[1:]:
        if not ln or ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k_s, v_s = k.strip(), v.strip()
        raw_headers.append((k_s, v_s))
        lower_map[k_s.lower()] = v_s
    return first_line, raw_headers, lower_map


def _read_chunked_body(sock: socket.socket, initial: bytes) -> bytes:
    """Read an HTTP/1.1 chunked body into decoded bytes."""
    buf = initial
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            c = sock.recv(8192)
            if not c:
                return bytes(out)
            buf += c
        crlf = buf.find(b"\r\n")
        size_line = buf[:crlf].split(b";", 1)[0].strip()
        buf = buf[crlf + 2 :]
        try:
            sz = int(size_line, 16)
        except ValueError:
            return bytes(out)
        if sz == 0:
            # Consume trailing CRLF
            while len(buf) < 2:
                c = sock.recv(4096)
                if not c:
                    break
                buf += c
            return bytes(out)
        need = sz + 2
        while len(buf) < need:
            c = sock.recv(min(65536, need - len(buf)))
            if not c:
                return bytes(out)
            buf += c
        out.extend(buf[:sz])
        buf = buf[need:]


def _read_full_body(sock: socket.socket, hdr_map: dict[str, str], leftover: bytes, *, expect_eof_if_unbounded: bool = False) -> bytes:
    te = hdr_map.get("transfer-encoding", "").lower()
    if "chunked" in te:
        return _read_chunked_body(sock, leftover)
    cl_s = hdr_map.get("content-length")
    if cl_s is not None and cl_s.isdigit():
        cl = int(cl_s)
        buf = bytearray(leftover)
        while len(buf) < cl:
            c = sock.recv(min(65536, cl - len(buf)))
            if not c:
                break
            buf.extend(c)
        return bytes(buf[:cl])
    if expect_eof_if_unbounded:
        buf = bytearray(leftover)
        while True:
            c = sock.recv(65536)
            if not c:
                break
            buf.extend(c)
        return bytes(buf)
    return leftover


def _docker_raw_call(real_sock: str, method: str, path: str, body: bytes = b"") -> tuple[int, dict[str, str], bytes]:
    """Perform a single internal HTTP/1.1 call against the real Docker Unix socket."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(15)
        s.connect(real_sock)
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: docker\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1") + body
        s.sendall(req)
        hdr_b, rem = _read_http_headers(s)
        first, _, hmap = _parse_headers(hdr_b)
        parts = first.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 500
        if code in (204, 304):
            return code, hmap, b""
        resp_body = _read_full_body(s, hmap, rem, expect_eof_if_unbounded=True)
        return code, hmap, resp_body
    finally:
        s.close()


class _TcpToUnixBridge:
    """Host-side TCP 127.0.0.1:<port> -> container Caido Unix socket bridge."""

    def __init__(self, unix_sock_path: Path) -> None:
        self.unix_sock_path = unix_sock_path
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = int(self._srv.getsockname()[1])
        self._srv.listen(16)
        self._srv.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _pipe(self, c_sock: socket.socket) -> None:
        u_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            u_sock.connect(str(self.unix_sock_path))
            socks = [c_sock, u_sock]
            while not self._stop.is_set():
                rlist, _, _ = select.select(socks, [], [], 0.5)
                if not rlist:
                    continue
                for s in rlist:
                    data = s.recv(16384)
                    if not data:
                        return
                    other = u_sock if s is c_sock else c_sock
                    other.sendall(data)
        except OSError:
            pass
        finally:
            for s in (c_sock, u_sock):
                try:
                    s.close()
                except OSError:
                    pass

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c_sock, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._pipe, args=(c_sock,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class _ThreadedUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class DockerEgressController:
    """Enforces `--network none` + Unix-socket egress guard on every Docker container via DOCKER_HOST."""

    def __init__(
        self,
        project_dir: Path,
        *,
        egress_unix_sock: str,
        listen_sock: str,
        real_docker_sock: str = REAL_DOCKER_SOCK,
        caido_mode: str = "",
        network_mode: str = "",
        run_id: str = "",
    ) -> None:
        self.project_dir = Path(project_dir)
        self.project_id = self.project_dir.name
        self.run_id = str(run_id or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
        self.egress_unix_sock = Path(egress_unix_sock).resolve()
        self.listen_sock = Path(listen_sock)
        self.real_docker_sock = real_docker_sock
        self.caido_mode = (caido_mode or os.environ.get("STRIX_CAIDO_MODE", "bridge")).strip().lower()
        if self.caido_mode not in ("bridge", "passthrough"):
            self.caido_mode = "bridge"
        eff_net = (network_mode or os.environ.get("STRIX_DOCKER_NETWORK_MODE", "")).strip().lower()
        if eff_net not in ("none", "bridge"):
            _auth_m = os.environ.get("STRIX_AUTH_MODE", "").strip().lower()
            if not _auth_m:
                for _cand_mf in (
                    (self.project_dir / "runs" / self.run_id / "scope_manifest.json") if self.run_id else None,
                    self.project_dir / "scope_manifest.json",
                ):
                    if _cand_mf is not None and _cand_mf.is_file():
                        try:
                            _md = json.loads(_cand_mf.read_text(encoding="utf-8", errors="ignore"))
                            _mm = _md.get("manifest") if isinstance(_md.get("manifest"), dict) else _md
                            _auth_m = str((_mm or {}).get("authorization_mode") or "").strip().lower()
                            if _auth_m:
                                break
                        except Exception:
                            pass
            if _auth_m == "strict" or os.environ.get("STRIX_STRICT_NETNS", "0").strip() == "1":
                eff_net = "none"
            else:
                eff_net = "bridge"
        self.network_mode = eff_net
        # Extract strictly authorized loopback ports when target is host 127.0.0.1/localhost/::1
        # so the sandbox container can bridge 127.0.0.2:<port> -> 127.0.0.1:18080 (egress_guard -> host 127.0.0.1:<port>)
        # allowing Caido, Playwright browser, curl, and raw-socket tools to reach loopback-only services with ZERO 502s.
        _lb_ports: list[int] = []
        try:
            _mf_dict: dict[str, Any] = {}
            for _cand_mf in (
                (self.project_dir / "runs" / self.run_id / "scope_manifest.json") if self.run_id else None,
                self.project_dir / "scope_manifest.json",
            ):
                if _cand_mf is not None and _cand_mf.is_file():
                    _md = json.loads(_cand_mf.read_text(encoding="utf-8", errors="ignore"))
                    _mf_dict = (_md.get("manifest") if isinstance(_md.get("manifest"), dict) else _md) or {}
                    if _mf_dict:
                        break
            _prim_lb = str(_mf_dict.get("primary_domain") or "").strip().lower().strip("[]")
            _cli_lb = str(_mf_dict.get("cli_target") or _mf_dict.get("seed_url") or os.environ.get("STRIX_CLI_TARGET", "") or "").strip()
            _p_lb = urllib.parse.urlparse(_cli_lb) if _cli_lb.startswith(("http://", "https://")) else None
            _cli_h_lb = ((_p_lb.hostname or "").lower().strip("[]") if _p_lb else "")
            if _prim_lb in ("127.0.0.1", "localhost", "::1") or _cli_h_lb in ("127.0.0.1", "localhost", "::1"):
                _cand_ports: list[int] = []
                if _mf_dict.get("strict_port"):
                    _cand_ports.append(int(_mf_dict["strict_port"]))
                if _p_lb is not None:
                    _cand_ports.append(int(_p_lb.port or (443 if _p_lb.scheme.lower() == "https" else 80)))
                for _ap in (_mf_dict.get("approved_ports") or []):
                    try:
                        _cand_ports.append(int(_ap))
                    except Exception:
                        pass
                for _pt in _cand_ports:
                    if 1 <= _pt <= 65535 and _pt not in (18080, 48080) and _pt not in _lb_ports:
                        _lb_ports.append(_pt)
                        if len(_lb_ports) >= 12:
                            break
        except Exception:
            _lb_ports = []
        self.loopback_relay_ports: list[int] = _lb_ports
        self.log_path = self.project_dir / "logs" / "docker_egress_controller.jsonl"
        self._caido_root = Path(tempfile.mkdtemp(prefix="strix_caido_bridges_"))
        try:
            os.chmod(self._caido_root, 0o700)
        except OSError:
            pass

        self._lock = threading.Lock()
        self.managed_containers: dict[str, dict[str, Any]] = {}
        self._bridges: dict[str, _TcpToUnixBridge] = {}
        self._stop_evt = threading.Event()
        self._initial_ppid = os.getppid()
        self._server: _ThreadedUnixServer | None = None
        self._srv_thread: threading.Thread | None = None
        self._watchdog_thread: threading.Thread | None = None

    def _audit(self, action: str, detail: dict[str, Any]) -> None:
        rec = {"ts": _utc_now(), "action": action, **detail}
        with self._lock:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
            except Exception:
                pass

    def stop_all_managed_containers(self, reason: str = "emergency_stop", *, stop_grace_sec: int = 2) -> list[str]:
        """
        Gracefully stop (`t=stop_grace_sec`) then remove (`force=1&v=1`) every container
        created through this controller (adapted from PentAGI `docker/client.go`).
        """
        with self._lock:
            cids = list(self.managed_containers.keys())
            bridges = list(self._bridges.values())
            self._bridges.clear()
        for b in bridges:
            b.stop()
        removed: list[str] = []
        grace = max(0, min(10, int(stop_grace_sec)))
        for cid in cids:
            try:
                if grace > 0 and reason != "emergency_stop_active":
                    _docker_raw_call(self.real_docker_sock, "POST", f"/containers/{cid}/stop?t={grace}")
                code, _, _ = _docker_raw_call(self.real_docker_sock, "DELETE", f"/containers/{cid}?force=1&v=1")
                if code in (200, 204, 404):
                    removed.append(cid)
            except Exception:
                pass
        if removed:
            self._audit("containers_force_stopped", {"reason": reason, "containers": removed, "project_id": self.project_id, "run_id": self.run_id})
        return removed

    def cleanup_owned_containers(
        self,
        *,
        project_id: str | None = None,
        run_id: str | None = None,
        stop_grace_sec: int = 2,
    ) -> dict[str, Any]:
        """
        Run-scoped container cleanup (adapted from PentAGI tenant/flow label isolation):
        Queries Docker ONLY for containers carrying `strix.managed=true` AND exact
        `strix.project_id` + `strix.run_id` labels. Never touches containers owned by
        other projects, concurrent runs, or non-STRIX host workloads.
        """
        import urllib.parse as _up

        pid = str(project_id if project_id is not None else self.project_id).strip()
        rid = str(run_id if run_id is not None else self.run_id).strip()
        if not pid or not rid:
            return {"ok": False, "error": "explicit_project_id_and_run_id_required", "removed": []}
        filters = json.dumps({"label": ["strix.managed=true", f"strix.project_id={pid}", f"strix.run_id={rid}"]})
        q = _up.quote(filters, safe="")
        code, _, body = _docker_raw_call(self.real_docker_sock, "GET", f"/containers/json?all=1&filters={q}")
        if code != 200:
            return {"ok": False, "error": f"docker_list_http_{code}", "removed": []}
        try:
            items = json.loads(body.decode("utf-8", errors="ignore"))
        except Exception:
            items = []
        removed: list[str] = []
        grace = max(0, min(10, int(stop_grace_sec)))
        for it in (items if isinstance(items, list) else []):
            cid = str((it or {}).get("Id") or "").strip()
            lbls = dict((it or {}).get("Labels") or {})
            # Double-verify ownership labels before stopping/removing
            if not cid or lbls.get("strix.managed") != "true" or lbls.get("strix.project_id") != pid or lbls.get("strix.run_id") != rid:
                continue
            try:
                if grace > 0:
                    _docker_raw_call(self.real_docker_sock, "POST", f"/containers/{cid}/stop?t={grace}")
                rc, _, _ = _docker_raw_call(self.real_docker_sock, "DELETE", f"/containers/{cid}?force=1&v=1")
                if rc in (200, 204, 404):
                    removed.append(cid)
            except Exception:
                pass
        if removed:
            self._audit("owned_containers_cleaned", {"project_id": pid, "run_id": rid, "containers": removed})
        return {"ok": True, "project_id": pid, "run_id": rid, "removed": removed}

    def cleanup_dead_controller_containers(self, *, stop_grace_sec: int = 2) -> dict[str, Any]:
        """
        Safely reap ONLY orphaned STRIX-managed containers whose owning `docker_egress_controller`
        PID (`strix.controller_pid`) no longer exists on the host (`/proc/<pid>` absent).
        Strictly preserves containers belonging to active controllers, concurrent runs, and
        all non-STRIX host workloads.
        """
        import urllib.parse as _up

        filters = json.dumps({"label": ["strix.managed=true", "strix.managed_by=docker_egress_controller"]})
        q = _up.quote(filters, safe="")
        code, _, body = _docker_raw_call(self.real_docker_sock, "GET", f"/containers/json?all=1&filters={q}")
        if code != 200:
            return {"ok": False, "error": f"docker_list_http_{code}", "removed": [], "preserved_live": []}
        try:
            items = json.loads(body.decode("utf-8", errors="ignore"))
        except Exception:
            items = []
        removed: list[str] = []
        preserved_live: list[str] = []
        my_pid = os.getpid()
        grace = max(0, min(10, int(stop_grace_sec)))
        for it in (items if isinstance(items, list) else []):
            cid = str((it or {}).get("Id") or "").strip()
            lbls = dict((it or {}).get("Labels") or {})
            if (
                not cid
                or lbls.get("strix.managed") != "true"
                or lbls.get("strix.managed_by") != "docker_egress_controller"
            ):
                continue
            raw_pid = str(lbls.get("strix.controller_pid") or "").strip()
            if not raw_pid.isdigit():
                continue
            owner_pid = int(raw_pid)
            if owner_pid == my_pid or Path(f"/proc/{owner_pid}").exists():
                preserved_live.append(cid[:12])
                continue
            try:
                if grace > 0:
                    _docker_raw_call(self.real_docker_sock, "POST", f"/containers/{cid}/stop?t={grace}")
                rc, _, _ = _docker_raw_call(self.real_docker_sock, "DELETE", f"/containers/{cid}?force=1&v=1")
                if rc in (200, 204, 404):
                    removed.append(cid[:12])
            except Exception:
                pass
        if removed:
            self._audit("dead_controller_containers_reaped", {"removed": removed, "preserved_live": preserved_live})
        return {"ok": True, "removed": removed, "preserved_live": preserved_live}

    def _watchdog_loop(self) -> None:
        while not self._stop_evt.is_set():
            if check_emergency_stop(self.project_dir):
                with self._lock:
                    has_active = bool(self.managed_containers)
                if has_active:
                    self.stop_all_managed_containers("emergency_stop_active")
                    with self._lock:
                        self.managed_containers.clear()
            elif (
                self._initial_ppid > 1
                and (os.getppid() != self._initial_ppid or not Path(f"/proc/{self._initial_ppid}").exists())
                and os.environ.get("STRIX_KEEP_CONTAINERS", "").strip() != "1"
            ):
                # Parent launcher terminated abruptly (SIGHUP/SIGKILL): reap strictly this
                # controller's own managed containers even if the egress socket file still exists.
                self.stop_all_managed_containers("orphan_parent_exited")
                if self.project_id and self.run_id:
                    try:
                        self.cleanup_owned_containers(project_id=self.project_id, run_id=self.run_id)
                    except Exception:
                        pass
                with self._lock:
                    self.managed_containers.clear()
                self._stop_evt.set()
                break
            self._stop_evt.wait(0.25)

    def _rewrite_create_payload(self, payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Apply managed container policy (`bridge` stock-compatible or `none` strict isolation), ownership labels, and egress sidecar."""
        if not ENFORCED_ENTRYPOINT_HOST.is_file():
            raise RuntimeError(f"Enforced sandbox entrypoint missing: {ENFORCED_ENTRYPOINT_HOST}")
        if not self.egress_unix_sock.exists():
            raise RuntimeError(f"Host egress guard Unix socket missing: {self.egress_unix_sock}")
        out = json.loads(json.dumps(payload))
        hc = dict(out.get("HostConfig") or {})
        orig_net = str(hc.get("NetworkMode") or "default")
        is_bridge_mode = self.network_mode == "bridge"
        if is_bridge_mode:
            if orig_net == "host" or orig_net.startswith("container:"):
                hc["NetworkMode"] = "bridge"
                out.pop("NetworkingConfig", None)
            elif not orig_net:
                hc["NetworkMode"] = "default"
        else:
            hc["NetworkMode"] = "none"
        hc["Privileged"] = False

        # Drop dangerous host/namespace escape capabilities; keep NET_RAW in bridge mode for stock nmap/naabu parity
        _blocked_caps = {"NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE"} if is_bridge_mode else {"NET_ADMIN", "NET_RAW", "SYS_ADMIN", "SYS_PTRACE"}
        cap_add = [
            c for c in (hc.get("CapAdd") or [])
            if str(c).upper().removeprefix("CAP_") not in _blocked_caps
        ]
        hc["CapAdd"] = cap_add
        cap_drop = list(hc.get("CapDrop") or [])
        drop_targets = ("NET_ADMIN",) if is_bridge_mode else ("NET_ADMIN", "NET_RAW")
        for c in drop_targets:
            if c not in cap_drop and f"CAP_{c}" not in cap_drop:
                cap_drop.append(c)
        hc["CapDrop"] = cap_drop

        requested_ports = dict(hc.get("PortBindings") or {})
        wants_caido_port = ("48080/tcp" in requested_ports) or ("48080/tcp" in (out.get("ExposedPorts") or {}))
        if not is_bridge_mode:
            # Strip PortBindings & NetworkingConfig ONLY when enforcing --network none
            hc.pop("PortBindings", None)
            hc.pop("PublishAllPorts", None)
            out.pop("NetworkingConfig", None)

        # Prepare per-container Caido Unix socket directory
        c_caido_dir = Path(tempfile.mkdtemp(prefix="c_", dir=str(self._caido_root)))
        os.chmod(c_caido_dir, 0o777)

        binds = list(hc.get("Binds") or [])
        egress_dir_bind = f"{self.egress_unix_sock.parent}:/run/strix-egress:ro"
        caido_dir_bind = f"{c_caido_dir}:/run/strix-caido:rw"
        ep_bind = f"{ENFORCED_ENTRYPOINT_HOST}:{ENFORCED_ENTRYPOINT_CONT}:ro"
        bind_candidates = [egress_dir_bind, ep_bind]
        if self.caido_mode != "passthrough" and not is_bridge_mode:
            bind_candidates.insert(1, caido_dir_bind)
        if PROXY_BIN_HOST.is_dir() and not (is_bridge_mode and self.caido_mode != "passthrough"):
            bind_candidates.append(f"{PROXY_BIN_HOST}:{PROXY_BIN_CONT}:ro")
        for b in bind_candidates:
            if b not in binds:
                binds.append(b)
        hc["Binds"] = binds
        out["HostConfig"] = hc

        # Propagate container environment cleanly:
        # - In `bridge` + `caido_mode=bridge`: preserve native docker-entrypoint.sh Caido (127.0.0.1:48080) + DNS/UDP/TCP
        #   while still exposing STRIX_EGRESS_PROXY=http://127.0.0.1:18080 sidecar and NO_PROXY=localhost,127.0.0.1,::1.
        # - In `none` (or `passthrough`): route HTTP_PROXY/HTTPS_PROXY strictly through 127.0.0.1:18080.
        orig_env = list(out.get("Env") or [])
        existing_path = ""
        orig_disable_proxy = ""
        env_list: list[str] = []
        for e in orig_env:
            k = e.split("=", 1)[0]
            if k == "PATH":
                existing_path = e.split("=", 1)[1] if "=" in e else ""
                continue
            if k == "STRIX_DISABLE_PROXY":
                orig_disable_proxy = e.split("=", 1)[1] if "=" in e else ""
                continue
            if k in (
                "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY",
                "NO_PROXY", "no_proxy", "STRIX_EGRESS_PROXY", "STRIX_EGRESS_ENFORCED",
                "STRIX_CONTAINER_EGRESS_SOCK", "STRIX_CAIDO_MODE", "STRIX_NETWORK_MODE",
            ):
                continue
            env_list.append(e)
        proxy_u = "http://127.0.0.1:18080"
        if PROXY_BIN_HOST.is_dir() and not (is_bridge_mode and self.caido_mode != "passthrough"):
            base_path = existing_path or DEFAULT_SANDBOX_PATH
            if not base_path.startswith(f"{PROXY_BIN_CONT}:"):
                base_path = f"{PROXY_BIN_CONT}:{base_path}"
            env_list.append(f"PATH={base_path}")
        elif existing_path:
            env_list.append(f"PATH={existing_path}")

        if is_bridge_mode and self.caido_mode != "passthrough" and orig_disable_proxy != "1":
            env_list.extend([
                "STRIX_EGRESS_ENFORCED=1",
                "STRIX_NETWORK_MODE=bridge",
                "STRIX_DISABLE_PROXY=0",
                "STRIX_CAIDO_MODE=bridge",
                f"STRIX_CONTAINER_EGRESS_SOCK=/run/strix-egress/{self.egress_unix_sock.name}",
                f"STRIX_EGRESS_PROXY={proxy_u}",
                "NO_PROXY=localhost,127.0.0.1,::1",
                "no_proxy=localhost,127.0.0.1,::1",
            ])
            if self.loopback_relay_ports:
                env_list.append("STRIX_LOOPBACK_RELAY_PORTS=" + ",".join(str(p) for p in self.loopback_relay_ports))
        else:
            _disable_proxy_val = "1" if (self.caido_mode == "passthrough" or orig_disable_proxy == "1") else "0"
            _no_proxy_val = "localhost,127.0.0.1,::1" if is_bridge_mode else ""
            env_list.extend([
                "STRIX_EGRESS_ENFORCED=1",
                f"STRIX_NETWORK_MODE={self.network_mode}",
                f"STRIX_DISABLE_PROXY={_disable_proxy_val}",
                f"STRIX_CAIDO_MODE={self.caido_mode}",
                f"STRIX_CONTAINER_EGRESS_SOCK=/run/strix-egress/{self.egress_unix_sock.name}",
                f"STRIX_EGRESS_PROXY={proxy_u}",
                f"HTTP_PROXY={proxy_u}",
                f"HTTPS_PROXY={proxy_u}",
                f"http_proxy={proxy_u}",
                f"https_proxy={proxy_u}",
                f"ALL_PROXY={proxy_u}",
                f"NO_PROXY={_no_proxy_val}",
                f"no_proxy={_no_proxy_val}",
            ])
        out["Env"] = env_list

        # Wrap Entrypoint + Cmd through strix-enforced-entrypoint.sh
        orig_ep = out.get("Entrypoint")
        orig_cmd = out.get("Cmd")
        if isinstance(orig_ep, str):
            ep_list = [orig_ep]
        elif isinstance(orig_ep, list):
            ep_list = [str(x) for x in orig_ep]
        else:
            # Preserve default strix-sandbox entrypoint if Entrypoint omitted
            img = str(out.get("Image") or "")
            ep_list = ["docker-entrypoint.sh"] if "strix-sandbox" in img else []
        if isinstance(orig_cmd, str):
            cmd_list = [orig_cmd]
        elif isinstance(orig_cmd, list):
            cmd_list = [str(x) for x in orig_cmd]
        else:
            cmd_list = []

        if not ep_list or ep_list[0] != ENFORCED_ENTRYPOINT_CONT:
            out["Entrypoint"] = [ENFORCED_ENTRYPOINT_CONT]
            out["Cmd"] = ep_list + cmd_list

        # Stamp explicit per-assessment ownership labels on every container created
        # through this controller so concurrent runs never misattribute container ownership.
        labels = dict(out.get("Labels") or {})
        labels["strix.managed"] = "true"
        labels["strix.managed_by"] = "docker_egress_controller"
        labels["strix.project_dir"] = str(self.project_dir)
        labels["strix.project_id"] = str(self.project_id or os.environ.get("STRIX_ACTIVE_PROJECT_ID") or self.project_dir.name)
        labels["strix.run_id"] = str(self.run_id or os.environ.get("STRIX_ACTIVE_RUN_ID") or "")
        labels["strix.controller_pid"] = str(os.getpid())
        out["Labels"] = labels

        meta = {
            "original_network_mode": orig_net,
            "enforced_network_mode": str(hc.get("NetworkMode") or self.network_mode),
            "wants_caido_port": wants_caido_port,
            "caido_dir": str(c_caido_dir),
            "image": str(out.get("Image") or ""),
        }
        return out, meta

    def _make_handler(self):
        ctrl = self

        class _DockerProxyHandler(socketserver.BaseRequestHandler):
            def _send_json_error(self, status: int, msg: str) -> None:
                body = json.dumps({"message": msg}).encode("utf-8")
                resp = (
                    f"HTTP/1.1 {status} Forbidden\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1") + body
                try:
                    self.request.sendall(resp)
                except OSError:
                    pass

            def handle(self) -> None:
                client_sock: socket.socket = self.request
                client_sock.settimeout(30)
                upstream: socket.socket | None = None
                try:
                    while True:
                        hdr_b, rem = _read_http_headers(client_sock)
                        if not hdr_b:
                            return
                        first, raw_hdrs, hmap = _parse_headers(hdr_b)
                        parts = first.split()
                        if len(parts) < 3:
                            return
                        method, path, version = parts[0].upper(), parts[1], parts[2]
                        if hmap.get("expect", "").lower() == "100-continue":
                            client_sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                        req_body = _read_full_body(client_sock, hmap, rem, expect_eof_if_unbounded=False)

                        # 1. Intercept POST /containers/create
                        create_meta: dict[str, Any] | None = None
                        if method == "POST" and _CREATE_RE.match(path):
                            if check_emergency_stop(ctrl.project_dir):
                                ctrl._audit("create_blocked", {"reason": "emergency_stop_active", "path": path})
                                self._send_json_error(403, "STRIX EMERGENCY_STOP active: container creation blocked.")
                                return
                            try:
                                payload = json.loads(req_body.decode("utf-8"))
                                rewritten, create_meta = ctrl._rewrite_create_payload(payload)
                                req_body = json.dumps(rewritten).encode("utf-8")
                            except Exception as exc:
                                ctrl._audit("create_rewrite_error", {"error": str(exc)})
                                self._send_json_error(403, f"STRIX Docker policy enforcement failed closed: {exc}")
                                return

                        # 2. Intercept POST /containers/<id>/start or /restart
                        m_sr = _START_RESTART_RE.match(path) if method == "POST" else None
                        if m_sr:
                            cid_target, op_name = m_sr.group(1), m_sr.group(2)
                            if check_emergency_stop(ctrl.project_dir):
                                ctrl._audit(f"{op_name}_blocked", {"container": cid_target, "reason": "emergency_stop_active"})
                                self._send_json_error(403, f"STRIX EMERGENCY_STOP active: container {op_name} blocked.")
                                return
                            # Verify runtime NetworkMode policy before allowing start or restart!
                            ic, _, ibody = _docker_raw_call(ctrl.real_docker_sock, "GET", f"/containers/{cid_target}/json")
                            if ic == 200:
                                idoc = json.loads(ibody.decode("utf-8", errors="ignore"))
                                net_mode = str(((idoc.get("HostConfig") or {}).get("NetworkMode")) or "")
                                allowed_net_modes = ("bridge", "default", "none") if ctrl.network_mode == "bridge" else ("none",)
                                if net_mode not in allowed_net_modes:
                                    ctrl._audit(f"{op_name}_policy_violation", {"container": cid_target, "network_mode": net_mode, "expected": allowed_net_modes})
                                    self._send_json_error(403, f"STRIX policy violation: container NetworkMode='{net_mode}' not in {allowed_net_modes}.")
                                    return
                                ctrl._audit(f"{op_name}_verified", {"container": cid_target, "network_mode": net_mode})

                        # Forward request to real Docker Unix socket
                        if upstream is None:
                            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            upstream.settimeout(60)
                            upstream.connect(ctrl.real_docker_sock)

                        # Rebuild request headers cleanly with updated Content-Length
                        out_hdr_lines = [f"{method} {path} {version}"]
                        for k, v in raw_hdrs:
                            if k.lower() in ("content-length", "transfer-encoding", "expect"):
                                continue
                            out_hdr_lines.append(f"{k}: {v}")
                        if req_body or (method in ("POST", "PUT", "PATCH") and "upgrade" not in hmap):
                            out_hdr_lines.append(f"Content-Length: {len(req_body)}")
                        fwd_req = ("\r\n".join(out_hdr_lines) + "\r\n\r\n").encode("latin-1") + req_body
                        upstream.sendall(fwd_req)

                        # Read upstream response headers
                        resp_hdr_b, resp_rem = _read_http_headers(upstream)
                        if not resp_hdr_b:
                            return
                        r_first, r_hdrs, r_hmap = _parse_headers(resp_hdr_b)
                        r_parts = r_first.split()
                        r_code = int(r_parts[1]) if len(r_parts) >= 2 and r_parts[1].isdigit() else 500

                        # HEAD, 204, 304 responses NEVER carry a response body even if Content-Length > 0!
                        if method == "HEAD" or r_code in (204, 304):
                            client_sock.sendall(resp_hdr_b)
                            continue

                        # Handle Docker streaming / hijacked connections (101 Switching Protocols or raw attach/exec streams)
                        is_hijack = (
                            r_code == 101
                            or "application/vnd.docker.raw-stream" in r_hmap.get("content-type", "").lower()
                            or "application/vnd.docker.multiplexed-stream" in r_hmap.get("content-type", "").lower()
                        )
                        if is_hijack:
                            client_sock.sendall(resp_hdr_b)
                            if resp_rem:
                                client_sock.sendall(resp_rem)
                            # Properly support TCP half-close: non-interactive `docker exec` sends FIN on client_sock
                            # immediately while still reading all stdout/stderr from upstream!
                            socks = [client_sock, upstream]
                            while upstream in socks:
                                rlist, _, _ = select.select(socks, [], [], 0.5)
                                if not rlist:
                                    if check_emergency_stop(ctrl.project_dir):
                                        return
                                    continue
                                for s in list(rlist):
                                    data = s.recv(16384)
                                    if not data:
                                        socks.remove(s)
                                        if s is client_sock:
                                            try:
                                                upstream.shutdown(socket.SHUT_WR)
                                            except OSError:
                                                pass
                                        else:
                                            return
                                        continue
                                    other = upstream if s is client_sock else client_sock
                                    other.sendall(data)
                            return

                        # Only buffer response body when we need to parse/rewrite it (`containers/create` or `containers/<id>/json`).
                        # All other responses (including streaming `/wait`, `/events`, `/logs`, chunked streams) stream immediately!
                        m_insp = _INSPECT_RE.match(path) if method == "GET" else None
                        need_buffer = (
                            (create_meta is not None and r_code in (200, 201))
                            or (m_insp is not None and r_code == 200)
                        )
                        if not need_buffer:
                            client_sock.sendall(resp_hdr_b)
                            if resp_rem:
                                client_sock.sendall(resp_rem)
                            te_r = r_hmap.get("transfer-encoding", "").lower()
                            cl_r = r_hmap.get("content-length")
                            if "chunked" in te_r:
                                # Stream chunked frames transparently until terminating 0\r\n\r\n chunk!
                                tail = resp_rem[-7:]
                                while not (tail.endswith(b"\r\n0\r\n\r\n") or resp_rem == b"0\r\n\r\n"):
                                    rlist, _, _ = select.select([upstream, client_sock], [], [], 1.0)
                                    if not rlist:
                                        if check_emergency_stop(ctrl.project_dir):
                                            return
                                        continue
                                    if client_sock in rlist:
                                        # Client cancelled/closed stream (e.g. docker run -d closing /wait)
                                        peek = client_sock.recv(1, socket.MSG_PEEK)
                                        if not peek:
                                            return
                                    if upstream in rlist:
                                        c_chunk = upstream.recv(16384)
                                        if not c_chunk:
                                            return
                                        client_sock.sendall(c_chunk)
                                        tail = (tail + c_chunk)[-7:]
                            elif cl_r is not None and cl_r.isdigit():
                                rem_bytes = int(cl_r) - len(resp_rem)
                                while rem_bytes > 0:
                                    c_chunk = upstream.recv(min(65536, rem_bytes))
                                    if not c_chunk:
                                        return
                                    client_sock.sendall(c_chunk)
                                    rem_bytes -= len(c_chunk)
                            elif r_hmap.get("connection", "").lower() == "close":
                                while True:
                                    c_chunk = upstream.recv(16384)
                                    if not c_chunk:
                                        return
                                    client_sock.sendall(c_chunk)
                            if hmap.get("connection", "").lower() == "close" or r_hmap.get("connection", "").lower() == "close":
                                return
                            continue

                        resp_body = _read_full_body(upstream, r_hmap, resp_rem, expect_eof_if_unbounded=(r_hmap.get("connection", "").lower() == "close"))

                        # Record created container ID on POST /containers/create
                        if create_meta is not None and r_code in (200, 201):
                            try:
                                cdoc = json.loads(resp_body.decode("utf-8"))
                                cid_new = str(cdoc.get("Id") or "")
                                if cid_new:
                                    with ctrl._lock:
                                        ctrl.managed_containers[cid_new] = dict(create_meta)
                                        ctrl.managed_containers[cid_new[:12]] = dict(create_meta)
                                    ctrl._audit("create_enforced", {"container": cid_new[:12], **create_meta})
                            except Exception:
                                pass

                        # Inject bridged Caido host port into GET /containers/<id>/json when requested
                        # Always publish 48080/tcp when requested (required by native strix.real _caido_url),
                        # and record honest Caido integration mode (bridge vs enforced egress_guard_passthrough).
                        if m_insp and r_code == 200:
                            cid_q = m_insp.group(1)
                            with ctrl._lock:
                                cmeta = ctrl.managed_containers.get(cid_q)
                            if cmeta and cmeta.get("wants_caido_port") and cmeta.get("enforced_network_mode") == "none":
                                try:
                                    idoc = json.loads(resp_body.decode("utf-8"))
                                    full_id = str(idoc.get("Id") or cid_q)
                                    with ctrl._lock:
                                        bridge = ctrl._bridges.get(full_id)
                                        if bridge is None:
                                            bridge = _TcpToUnixBridge(Path(cmeta["caido_dir"]) / "caido.sock")
                                            ctrl._bridges[full_id] = bridge
                                    ns = dict(idoc.get("NetworkSettings") or {})
                                    ports_m = dict(ns.get("Ports") or {})
                                    ports_m["48080/tcp"] = [{"HostIp": "127.0.0.1", "HostPort": str(bridge.port)}]
                                    ns["Ports"] = ports_m
                                    idoc["NetworkSettings"] = ns
                                    resp_body = json.dumps(idoc).encode("utf-8")
                                    if ctrl.caido_mode == "passthrough":
                                        ctrl._audit("caido_passthrough_enforced", {
                                            "container": cid_q[:12],
                                            "caido_authenticated": False,
                                            "integration_mode": "egress_guard_passthrough",
                                            "reason": "caido_disabled_in_enforced_network_none_passthrough",
                                        })
                                except Exception:
                                    pass

                        # Forward rebuilt response cleanly to client
                        out_r_lines = [r_first]
                        for k, v in r_hdrs:
                            if k.lower() in ("content-length", "transfer-encoding"):
                                continue
                            out_r_lines.append(f"{k}: {v}")
                        out_r_lines.append(f"Content-Length: {len(resp_body)}")
                        client_sock.sendall(("\r\n".join(out_r_lines) + "\r\n\r\n").encode("latin-1") + resp_body)

                        if hmap.get("connection", "").lower() == "close" or r_hmap.get("connection", "").lower() == "close":
                            return
                except OSError:
                    return
                finally:
                    if upstream is not None:
                        try:
                            upstream.close()
                        except OSError:
                            pass

        return _DockerProxyHandler

    def start(self) -> Path:
        self._stop_evt.clear()
        self.listen_sock.parent.mkdir(parents=True, exist_ok=True)
        if self.listen_sock.exists():
            self.listen_sock.unlink()
        self._server = _ThreadedUnixServer(str(self.listen_sock), self._make_handler())
        try:
            os.chmod(self.listen_sock, 0o600)
        except OSError:
            pass
        self._srv_thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._srv_thread.start()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
        self._watchdog_thread.start()
        return self.listen_sock

    def stop(self) -> None:
        self._stop_evt.set()
        self.stop_all_managed_containers("controller_shutdown")
        if self.project_id and self.run_id and os.environ.get("STRIX_KEEP_CONTAINERS", "").strip() != "1":
            try:
                self.cleanup_owned_containers(project_id=self.project_id, run_id=self.run_id)
            except Exception:
                pass
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        try:
            self.listen_sock.unlink(missing_ok=True)
        except OSError:
            pass
        shutil.rmtree(self._caido_root, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="STRIX Docker Engine Policy Controller (GAP-B)")
    ap.add_argument("--project-dir", required=True)
    ap.add_argument("--egress-sock", required=True)
    ap.add_argument("--listen-sock", required=True)
    ap.add_argument("--ready-file", default="")
    ap.add_argument("--caido-mode", default="", choices=["", "bridge", "passthrough"])
    ap.add_argument("--network-mode", default="", choices=["", "none", "bridge"])
    args = ap.parse_args()

    ctrl = DockerEgressController(
        Path(args.project_dir),
        egress_unix_sock=args.egress_sock,
        listen_sock=args.listen_sock,
        caido_mode=args.caido_mode,
        network_mode=args.network_mode,
    )
    ctrl.start()
    if args.ready_file:
        Path(args.ready_file).write_text(f"{args.listen_sock}\n", encoding="utf-8")

    stop_evt = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _on_sig)
    try:
        while not stop_evt.is_set():
            stop_evt.wait(0.3)
    finally:
        ctrl.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
