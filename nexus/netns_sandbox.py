#!/usr/bin/env python3
"""
STRIX GAP-A Kernel-Enforced Network Namespace Sandbox (`nexus/netns_sandbox.py`).

Executes host-side STRIX assessment subprocesses & dynamically launched Kali tools
inside an unprivileged Linux user+network namespace (`unshare -Urn`) that has:
  - ONLY an isolated loopback interface (`lo`: 127.0.0.1 / ::1)
  - ZERO external interfaces (`eth0`, `docker0`, etc. do not exist)
  - ZERO IPv4 default gateway & ZERO IPv6 default gateway
  - ZERO direct UDP/TCP DNS egress
  - ZERO raw-socket / `--noproxy` reachability to ANY host or external destination

The ONLY exit from the namespace is a local TCP->Unix bridge (socat if available,
automatic pure-Python3 fallback otherwise) bound to `127.0.0.1:18080` forwarding
across the filesystem-visible Unix domain socket to host `nexus/egress_guard.py`,
which enforces ScopeManifest, Approval Tiers, Program Exclusions, and EMERGENCY_STOP.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

_NETNS_CAPABLE_CACHE: bool | None = None

_PY_BRIDGE_SNIPPET = (
    "import select,signal,socket,socketserver,sys,threading;"
    "signal.signal(signal.SIGHUP,signal.SIG_IGN);"
    "port=int(sys.argv[1]);up=sys.argv[2];"
    "class S(socketserver.ThreadingMixIn,socketserver.TCPServer):\n"
    " daemon_threads=True;allow_reuse_address=True\n"
    "class H(socketserver.BaseRequestHandler):\n"
    " def handle(self):\n"
    "  c=self.request;u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
    "  try:\n"
    "   u.settimeout(10.0);u.connect(up);u.settimeout(None);c.settimeout(None)\n"
    "   ss=[c,u]\n"
    "   while ss:\n"
    "    rl,_,_=select.select(ss,[],[],30.0)\n"
    "    if not rl: continue\n"
    "    for s in list(rl):\n"
    "     try: d=s.recv(32768)\n"
    "     except OSError: d=b''\n"
    "     o=u if s is c else c\n"
    "     if not d:\n"
    "      if s in ss: ss.remove(s)\n"
    "      try: o.shutdown(socket.SHUT_WR)\n"
    "      except OSError: pass\n"
    "      if not ss: return\n"
    "      continue\n"
    "     try: o.sendall(d)\n"
    "     except OSError: return\n"
    "  except OSError: pass\n"
    "  finally:\n"
    "   for s in (c,u):\n"
    "    try: s.close()\n"
    "    except OSError: pass\n"
    "srv=S(('127.0.0.1',port),H);"
    "signal.signal(signal.SIGTERM,lambda *a:threading.Thread(target=srv.shutdown,daemon=True).start());"
    "srv.serve_forever()"
)


def is_netns_isolation_available() -> bool:
    """Return True iff unprivileged `unshare -Urn`, `ip`, and (`socat` or `python3`) work on this host."""
    global _NETNS_CAPABLE_CACHE
    if _NETNS_CAPABLE_CACHE is not None:
        return _NETNS_CAPABLE_CACHE
    has_bridge = bool(shutil.which("socat") or shutil.which("python3"))
    if not (shutil.which("unshare") and shutil.which("ip") and has_bridge):
        _NETNS_CAPABLE_CACHE = False
        return False
    try:
        r = subprocess.run(
            ["unshare", "-Urn", "ip", "link", "set", "lo", "up"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        _NETNS_CAPABLE_CACHE = (r.returncode == 0)
    except Exception:
        _NETNS_CAPABLE_CACHE = False
    return _NETNS_CAPABLE_CACHE


def _rewrite_proxy_arg_token(tok: str, host_proxy: str, local_proxy_url: str, local_hostport: str) -> str:
    """Rewrite host-side STRIX_EGRESS_PROXY CLI args (URL, --flag=URL, or host:port) to the in-netns bridge."""
    if not host_proxy:
        return tok
    host_hp = host_proxy.removeprefix("http://").removeprefix("https://").rstrip("/")
    if tok == host_proxy:
        return local_proxy_url
    if host_proxy in tok:
        return tok.replace(host_proxy, local_proxy_url)
    if host_hp and tok == host_hp:
        return local_hostport
    if host_hp and tok.endswith(f"={host_hp}"):
        return tok[: -len(host_hp)] + local_hostport
    return tok


def get_process_netns_inode() -> str:
    """Return the kernel network namespace identity of the current process (e.g. 'net:[4026531840]')."""
    try:
        return os.readlink("/proc/self/ns/net")
    except Exception:
        return ""


def build_netns_wrapped_command(
    cmd: list[str],
    egress_unix_sock: str,
    *,
    local_proxy_port: int = 18080,
    meta_file: str = "",
) -> tuple[list[str], dict[str, str]]:
    """
    Wrap `cmd` so it runs inside `unshare -Urn` with ONLY `lo` up and a verified
    `127.0.0.1:<local_proxy_port>` -> `<egress_unix_sock>` bridge (socat or Python3 fallback).
    When `meta_file` is supplied, records the child process's real kernel `/proc/self/ns/net`
    inode and visible network interfaces (`ip -o link`) for independent enforcement verification.
    Returns `(wrapped_argv, proxy_env_overrides)`.
    """
    sock_q = shlex.quote(str(egress_unix_sock))
    p_int = int(local_proxy_port)
    proxy_url = f"http://127.0.0.1:{p_int}"
    local_hp = f"127.0.0.1:{p_int}"

    host_proxy = os.environ.get("STRIX_EGRESS_PROXY", "").strip()
    rewritten_cmd = [_rewrite_proxy_arg_token(tok, host_proxy, proxy_url, local_hp) for tok in cmd]

    meta_block = ""
    if meta_file:
        mf_q = shlex.quote(str(meta_file))
        meta_block = (
            f"_ns_ino=$(readlink /proc/self/ns/net 2>/dev/null || echo unknown)\n"
            f"_ifaces=$(ip -o link show 2>/dev/null | awk -F': ' '{{print $2}}' | paste -sd, - || echo unknown)\n"
            f"printf 'netns=%s\\nifaces=%s\\nsock=%s\\n' \"$_ns_ino\" \"$_ifaces\" {sock_q} > {mf_q} 2>/dev/null || true\n"
        )

    py_snippet_q = shlex.quote(_PY_BRIDGE_SNIPPET)
    bootstrap = (
        f"set -e\n"
        f"if [ ! -S {sock_q} ]; then\n"
        f"  echo '[STRIX-NETNS FATAL] Host egress Unix socket missing: '{sock_q} >&2\n"
        f"  exit 77\n"
        f"fi\n"
        f"ip link set lo up\n"
        f"{meta_block}"
        f"if command -v socat >/dev/null 2>&1; then\n"
        f"  socat TCP-LISTEN:{p_int},bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:{sock_q} </dev/null >/dev/null 2>&1 &\n"
        f"  _socat_pid=$!\n"
        f"else\n"
        f"  python3 -u -c {py_snippet_q} {p_int} {sock_q} </dev/null >/dev/null 2>&1 &\n"
        f"  _socat_pid=$!\n"
        f"fi\n"
        f"trap 'kill $_socat_pid 2>/dev/null || true' EXIT INT TERM\n"
        f"_bridge_ready=0\n"
        f"for _i in $(seq 1 40); do\n"
        f"  kill -0 $_socat_pid 2>/dev/null || break\n"
        f"  if (exec 3<>/dev/tcp/127.0.0.1/{p_int}) 2>/dev/null; then\n"
        f"    exec 3>&- 2>/dev/null || true\n"
        f"    _bridge_ready=1\n"
        f"    break\n"
        f"  fi\n"
        f"  sleep 0.05\n"
        f"done\n"
        f"if [ $_bridge_ready -ne 1 ]; then\n"
        f"  echo '[STRIX-NETNS FATAL] Failed to bind local egress bridge 127.0.0.1:{p_int} -> '{sock_q} >&2\n"
        f"  kill $_socat_pid 2>/dev/null || true\n"
        f"  exit 77\n"
        f"fi\n"
        f"export HTTP_PROXY={shlex.quote(proxy_url)}\n"
        f"export HTTPS_PROXY={shlex.quote(proxy_url)}\n"
        f"export http_proxy={shlex.quote(proxy_url)}\n"
        f"export https_proxy={shlex.quote(proxy_url)}\n"
        f"export ALL_PROXY={shlex.quote(proxy_url)}\n"
        f"export STRIX_EGRESS_PROXY={shlex.quote(proxy_url)}\n"
        f"export NO_PROXY=''\n"
        f"export no_proxy=''\n"
        f"set +e\n"
        f"\"$@\"\n"
        f"_rc=$?\n"
        f"kill $_socat_pid 2>/dev/null || true\n"
        f"exit $_rc\n"
    )
    wrapped = ["unshare", "-Urn", "bash", "-c", bootstrap, "strix-netns", *rewritten_cmd]
    env_over = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "ALL_PROXY": proxy_url,
        "STRIX_EGRESS_PROXY": proxy_url,
        "NO_PROXY": "",
        "no_proxy": "",
        "STRIX_NETNS_ENFORCED": "1",
    }
    return wrapped, env_over


def run_in_isolated_netns(
    cmd: list[str],
    *,
    egress_unix_sock: str,
    timeout: int = 30,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    local_proxy_port: int = 18080,
) -> subprocess.CompletedProcess[str]:
    """Execute `cmd` inside an isolated user+network namespace bridged solely to `egress_unix_sock`."""
    if not egress_unix_sock or not Path(egress_unix_sock).exists():
        raise FileNotFoundError(f"Egress Unix socket not available: {egress_unix_sock}")
    if not is_netns_isolation_available():
        raise RuntimeError("Linux unprivileged user+network namespace (`unshare -Urn`) is unavailable on this host")
    wrapped, env_over = build_netns_wrapped_command(cmd, egress_unix_sock, local_proxy_port=local_proxy_port)
    eff_env = dict(env if env is not None else os.environ)
    eff_env.update(env_over)
    return subprocess.run(
        wrapped,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=eff_env,
        start_new_session=True,
        check=False,
    )
