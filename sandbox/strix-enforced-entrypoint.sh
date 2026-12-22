#!/bin/bash
# STRIX Enforced Sandbox Container Entrypoint
# Runs inside Docker `--network none` containers enforced by `docker_egress_controller.py`.
#
# Guarantees:
#   1. Container has ZERO direct network interfaces (only `lo`), ZERO default gateway,
#      ZERO IPv4/IPv6/UDP DNS/raw-socket bypass routes.
#   2. Local TCP->Unix bridge (socat if available, automatic zero-dependency Python3 fallback
#      otherwise) bridges 127.0.0.1:18080 -> /run/strix-egress/egress.sock (host egress_guard.py).
#   3. Actively verifies 127.0.0.1:18080 is listening and alive before launching child commands
#      (fails loudly with exit 77 instead of silently starting a broken container).
#   4. Optional inbound Caido Unix bridge /run/strix-caido/caido.sock -> 127.0.0.1:48080 lets
#      host strix.real talk to Caido while Caido itself remains trapped inside `--network none`.
#   5. Forces system-wide HTTP/HTTPS proxy env vars to http://127.0.0.1:18080 so tools route
#      exclusively through host egress_guard.py (never bypassing via Caido or direct sockets).

set -e

EGRESS_SOCK="${STRIX_CONTAINER_EGRESS_SOCK:-/run/strix-egress/egress.sock}"
CAIDO_SOCK_DIR="${STRIX_CONTAINER_CAIDO_DIR:-/run/strix-caido}"
LOCAL_PROXY_PORT="${STRIX_CONTAINER_PROXY_PORT:-18080}"
PROXY_URL="http://127.0.0.1:${LOCAL_PROXY_PORT}"
BRIDGE_LOG="/tmp/strix-egress-bridge.log"
BRIDGE_META="/tmp/strix-egress-bridge.meta"

_find_python() {
    for _py in /usr/bin/python3 /app/.venv/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
        if [ -n "$_py" ] && [ -x "$_py" ]; then
            printf '%s' "$_py"
            return 0
        fi
    done
    return 1
}

_start_tcp_to_unix_bridge() {
    local listen_port="$1"
    local unix_target="$2"
    if command -v socat >/dev/null 2>&1; then
        nohup socat "TCP-LISTEN:${listen_port},bind=127.0.0.1,reuseaddr,fork" "UNIX-CONNECT:${unix_target}" </dev/null >>"$BRIDGE_LOG" 2>&1 &
        _bridge_pid=$!
        _bridge_backend="socat"
        return 0
    fi
    local py_bin
    py_bin="$(_find_python || true)"
    if [ -z "$py_bin" ]; then
        echo "[STRIX-EGRESS-BRIDGE ERROR] Neither socat nor python3 is available inside container!" >&2
        return 1
    fi
    nohup "$py_bin" -u - "$listen_port" "$unix_target" </dev/null >>"$BRIDGE_LOG" 2>&1 <<'PYBRIDGE' &
import os, select, signal, socket, socketserver, sys, threading

signal.signal(signal.SIGHUP, signal.SIG_IGN)
port = int(sys.argv[1])
unix_path = sys.argv[2]

class _ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            u.settimeout(10.0)
            u.connect(unix_path)
            u.settimeout(None)
            c.settimeout(None)
            socks = [c, u]
            while socks:
                rlist, _, _ = select.select(socks, [], [], 30.0)
                if not rlist:
                    continue
                for s in list(rlist):
                    try:
                        data = s.recv(32768)
                    except OSError:
                        data = b""
                    other = u if s is c else c
                    if not data:
                        if s in socks:
                            socks.remove(s)
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if not socks:
                            return
                        continue
                    try:
                        other.sendall(data)
                    except OSError:
                        return
        except OSError as exc:
            sys.stderr.write(f"[strix-tcp-unix-bridge] pipe error: {exc}\n")
        finally:
            for s in (c, u):
                try:
                    s.close()
                except OSError:
                    pass

srv = _ThreadedTCP(("127.0.0.1", port), _Handler)
sys.stderr.write(f"[strix-tcp-unix-bridge] listening 127.0.0.1:{port} -> {unix_path}\n")
sys.stderr.flush()
def _on_term(_sig, _frm):
    threading.Thread(target=srv.shutdown, daemon=True).start()
signal.signal(signal.SIGTERM, _on_term)
srv.serve_forever()
PYBRIDGE
    _bridge_pid=$!
    _bridge_backend="python3"
    return 0
}

_start_unix_to_tcp_bridge() {
    local unix_listen="$1"
    local tcp_port="$2"
    rm -f "$unix_listen" 2>/dev/null || true
    if command -v socat >/dev/null 2>&1; then
        nohup socat "UNIX-LISTEN:${unix_listen},reuseaddr,fork,mode=666" "TCP:127.0.0.1:${tcp_port}" </dev/null >>"$BRIDGE_LOG" 2>&1 &
        return 0
    fi
    local py_bin
    py_bin="$(_find_python || true)"
    [ -n "$py_bin" ] || return 0
    nohup "$py_bin" -u - "$unix_listen" "$tcp_port" </dev/null >>"$BRIDGE_LOG" 2>&1 <<'PYU2T' &
import os, select, signal, socket, socketserver, sys, threading

signal.signal(signal.SIGHUP, signal.SIG_IGN)
unix_listen = sys.argv[1]
tcp_port = int(sys.argv[2])
try:
    os.unlink(unix_listen)
except OSError:
    pass

class _ThreadedUnix(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            t.settimeout(5.0)
            t.connect(("127.0.0.1", tcp_port))
            t.settimeout(None)
            c.settimeout(None)
            socks = [c, t]
            while socks:
                rlist, _, _ = select.select(socks, [], [], 30.0)
                if not rlist:
                    continue
                for s in list(rlist):
                    try:
                        data = s.recv(32768)
                    except OSError:
                        data = b""
                    other = t if s is c else c
                    if not data:
                        if s in socks:
                            socks.remove(s)
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if not socks:
                            return
                        continue
                    try:
                        other.sendall(data)
                    except OSError:
                        return
        except OSError:
            pass
        finally:
            for s in (c, t):
                try:
                    s.close()
                except OSError:
                    pass

srv = _ThreadedUnix(unix_listen, _Handler)
try:
    os.chmod(unix_listen, 0o666)
except OSError:
    pass
def _on_term(_sig, _frm):
    threading.Thread(target=srv.shutdown, daemon=True).start()
signal.signal(signal.SIGTERM, _on_term)
srv.serve_forever()
PYU2T
}

# 1. Start outbound Unix-socket egress bridge (ONLY exit path from `--network none`)
_bridge_pid=""
_bridge_backend=""
if [ -S "$EGRESS_SOCK" ]; then
    _start_tcp_to_unix_bridge "$LOCAL_PROXY_PORT" "$EGRESS_SOCK" || {
        echo "[STRIX-EGRESS-BRIDGE FATAL] Failed to start local proxy bridge on 127.0.0.1:${LOCAL_PROXY_PORT}" >&2
        exit 77
    }
    _bridge_ready=0
    for _i in $(seq 1 40); do
        if ! kill -0 "$_bridge_pid" 2>/dev/null; then
            break
        fi
        if (exec 3<>"/dev/tcp/127.0.0.1/${LOCAL_PROXY_PORT}") 2>/dev/null; then
            exec 3>&- 2>/dev/null || true
            _bridge_ready=1
            break
        fi
        sleep 0.05
    done
    if [ "$_bridge_ready" -ne 1 ]; then
        echo "[STRIX-EGRESS-BRIDGE FATAL] Local egress bridge (backend=${_bridge_backend}, pid=${_bridge_pid}) failed to bind 127.0.0.1:${LOCAL_PROXY_PORT} -> ${EGRESS_SOCK}" >&2
        cat "$BRIDGE_LOG" >&2 2>/dev/null || true
        exit 77
    fi
    printf 'pid=%s\nbackend=%s\nport=%s\nsock=%s\n' "$_bridge_pid" "$_bridge_backend" "$LOCAL_PROXY_PORT" "$EGRESS_SOCK" > "$BRIDGE_META" 2>/dev/null || true
elif [ "${STRIX_EGRESS_ENFORCED:-0}" = "1" ]; then
    echo "[STRIX-EGRESS-BRIDGE FATAL] Expected host egress Unix socket missing: ${EGRESS_SOCK}" >&2
    exit 77
fi

# 2. Start inbound Caido Unix bridge ONLY when proxy mode is enabled and /run/strix-caido is mounted
if [ "${STRIX_DISABLE_PROXY:-0}" != "1" ] && [ "${STRIX_CAIDO_MODE:-bridge}" != "passthrough" ] && [ -d "$CAIDO_SOCK_DIR" ]; then
    _start_unix_to_tcp_bridge "${CAIDO_SOCK_DIR}/caido.sock" 48080 || true
fi

# 3. Export enforced egress proxy vars cleanly:
#    - In `STRIX_NETWORK_MODE=bridge` with `STRIX_CAIDO_MODE=bridge` (and `STRIX_DISABLE_PROXY!=1`):
#      keep `STRIX_EGRESS_PROXY=http://127.0.0.1:18080` live as an auxiliary scope-checked bridge
#      while preserving native `docker-entrypoint.sh` Caido startup (`127.0.0.1:48080`), DNS/UDP/TCP,
#      and `NO_PROXY=localhost,127.0.0.1,::1`.
#    - In `--network none` (or `STRIX_CAIDO_MODE=passthrough`): force system-wide HTTP/HTTPS proxy
#      to `http://127.0.0.1:18080` so all HTTP/HTTPS traffic exits via `/run/strix-egress/egress.sock`.
if [ "${STRIX_NETWORK_MODE:-none}" = "bridge" ] && [ "${STRIX_CAIDO_MODE:-bridge}" != "passthrough" ] && [ "${STRIX_DISABLE_PROXY:-0}" != "1" ]; then
    export STRIX_EGRESS_PROXY="$PROXY_URL"
    export STRIX_EGRESS_ENFORCED="1"
    export NO_PROXY="localhost,127.0.0.1,::1"
    export no_proxy="localhost,127.0.0.1,::1"
    if [ -n "${STRIX_LOOPBACK_RELAY_PORTS:-}" ] && command -v socat >/dev/null 2>&1; then
        _hosts_tmp="$(mktemp 2>/dev/null || echo /tmp/strix_hosts.tmp)"
        grep -v 'host\.docker\.internal' /etc/hosts > "$_hosts_tmp" 2>/dev/null || true
        printf '127.0.0.2 host.docker.internal\n' >> "$_hosts_tmp"
        if [ "$(id -u)" = "0" ]; then
            cat "$_hosts_tmp" > /etc/hosts 2>/dev/null || true
        else
            sudo -n sh -c "cat '$_hosts_tmp' > /etc/hosts" 2>/dev/null || true
        fi
        rm -f "$_hosts_tmp" 2>/dev/null || true
        IFS=',' read -ra _lb_ports <<< "${STRIX_LOOPBACK_RELAY_PORTS}"
        for _lb_p in "${_lb_ports[@]}"; do
            if [ -n "$_lb_p" ]; then
                nohup socat "TCP-LISTEN:${_lb_p},bind=127.0.0.2,reuseaddr,fork" "PROXY:127.0.0.1:host.docker.internal:${_lb_p},proxyport=${LOCAL_PROXY_PORT}" </dev/null >>"$BRIDGE_LOG" 2>&1 &
                for _w in $(seq 1 20); do
                    if (exec 3<>"/dev/tcp/127.0.0.2/${_lb_p}") 2>/dev/null; then
                        exec 3>&- 2>/dev/null || true
                        break
                    fi
                    sleep 0.05
                done
            fi
        done
    fi
    if [ "$#" -gt 0 ]; then
        exec "$@"
    fi
    exec /bin/bash
fi

if [ -d "/run/strix-proxy-bin" ]; then
    case ":${PATH:-}:" in
        *":/run/strix-proxy-bin:"*) ;;
        *) export PATH="/run/strix-proxy-bin:${PATH:-/usr/local/bin:/usr/bin:/bin}" ;;
    esac
fi
export HTTP_PROXY="$PROXY_URL"
export HTTPS_PROXY="$PROXY_URL"
export http_proxy="$PROXY_URL"
export https_proxy="$PROXY_URL"
export ALL_PROXY="$PROXY_URL"
export STRIX_EGRESS_PROXY="$PROXY_URL"
if [ "${STRIX_NETWORK_MODE:-none}" = "bridge" ]; then
    export NO_PROXY="localhost,127.0.0.1,::1"
    export no_proxy="localhost,127.0.0.1,::1"
else
    export NO_PROXY=""
    export no_proxy=""
fi
export STRIX_EGRESS_ENFORCED="1"

# 4. If wrapping native docker-entrypoint.sh in `--network none`, prevent it from redirecting tools away from egress_guard
#    (Caido inside --network none has zero direct egress anyway; tools must hit 127.0.0.1:18080).
if [ "$#" -gt 0 ]; then
    if [ "$(basename "$1")" = "docker-entrypoint.sh" ]; then
        export STRIX_DISABLE_PROXY="${STRIX_DISABLE_PROXY:-1}"
    fi
    exec "$@"
fi

exec /bin/bash
