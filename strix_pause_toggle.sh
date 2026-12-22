#!/usr/bin/env bash
# Strix In-Place Pause / Resume Controller (~/.strix/strix_pause_toggle.sh)
# Cleanly pauses or resumes the active Strix TUI pane inside the exact same window
# without killing the Docker sandbox, breaking HTTP streams, or losing state.
#
# Usage:
#   strix_pause_toggle.sh <state_file> <target_pane> [socket_name|-] [toggle|pause|resume]

set -euo pipefail

_SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_RUN_DIR="${STRIX_RUN_DIR:-${STRIX_CTF_HOME:-$_SELF_DIR}/run}"
mkdir -p -m 0700 "$DEFAULT_RUN_DIR"
chmod 0700 "$DEFAULT_RUN_DIR" 2>/dev/null || true

STATE_FILE="${1:-${DEFAULT_RUN_DIR}/strix-pause-default.state}"
TARGET_PANE="${2:-strix:0.1}"
SOCK_NAME="${3:--}"
ACTION="${4:-toggle}"

TMUX_CMD=(tmux -u)
if [[ -n "$SOCK_NAME" && "$SOCK_NAME" != "-" ]]; then
    TMUX_CMD+=( -L "$SOCK_NAME" )
fi

is_paused=false
if [[ -f "$STATE_FILE" && ! -L "$STATE_FILE" && -O "$STATE_FILE" ]] && grep -q "PAUSED" "$STATE_FILE" 2>/dev/null; then
    is_paused=true
fi

_find_pane_strix_pids() {
    local pane_pid=""
    pane_pid="$("${TMUX_CMD[@]}" display-message -p -t "$TARGET_PANE" '#{pane_pid}' 2>/dev/null || true)"
    [[ -z "$pane_pid" ]] && return 0
    python3 - "$pane_pid" <<'PYPIDS' 2>/dev/null || true
import os, sys
root = int(sys.argv[1])
my_uid = os.getuid()
children = {}
cmdlines = {}
for p in os.listdir("/proc"):
    if not p.isdigit():
        continue
    pid = int(p)
    try:
        if os.stat(f"/proc/{pid}").st_uid != my_uid:
            continue
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f_st:
            st = f_st.read()
        rp = st.rfind(")")
        ppid = int(st[rp + 2 :].split()[1])
        children.setdefault(ppid, []).append(pid)
        with open(f"/proc/{pid}/cmdline", "rb") as f_cm:
            cmdlines[pid] = f_cm.read().decode("utf-8", errors="ignore")
    except Exception:
        continue
found = []
stack = [root]
seen = set()
while stack:
    cur = stack.pop()
    if cur in seen:
        continue
    seen.add(cur)
    if "strix.real" in cmdlines.get(cur, ""):
        found.append(cur)
    stack.extend(children.get(cur, []))
print(" ".join(str(x) for x in sorted(found)))
PYPIDS
}

_is_owned_strix_pid() {
    local pid="$1"
    [[ "$pid" =~ ^[0-9]+$ && -r "/proc/${pid}/cmdline" && -O "/proc/${pid}" ]] || return 1
    tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -q "strix.real"
}

_is_pid_stopped() {
    local pid="$1"
    [[ -r "/proc/${pid}/stat" ]] || return 1
    local st=""
    st="$(awk -F') ' '{print $2}' "/proc/${pid}/stat" 2>/dev/null | awk '{print $1}')"
    [[ "$st" == "T" || "$st" == "t" ]]
}

if [[ "$ACTION" == "toggle" ]]; then
    if $is_paused; then
        ACTION="resume"
    else
        # Self-heal if any worker PID is already OS-stopped even when pause_file was cleared externally
        mapfile -t _chk_pids < <(_find_pane_strix_pids | tr ' ' '\n' | awk 'NF')
        for _cp in "${_chk_pids[@]}"; do
            if _is_pid_stopped "$_cp"; then
                ACTION="resume"
                break
            fi
        done
        if [[ "$ACTION" == "toggle" ]]; then
            ACTION="pause"
        fi
    fi
fi

if [[ "$ACTION" == "pause" ]]; then
    # Pause ONLY live native strix.real worker processes in this pane (NEVER touch EMERGENCY_STOP or kill processes!)
    mapfile -t _strix_pids < <(_find_pane_strix_pids | tr ' ' '\n' | awk 'NF')
    _paused_pids=()
    if (( ${#_strix_pids[@]} > 0 )); then
        "${TMUX_CMD[@]}" send-keys -t "$TARGET_PANE" Escape 2>/dev/null || true
        sleep 0.1
        for _sp in "${_strix_pids[@]}"; do
            if _is_owned_strix_pid "$_sp" && kill -STOP "$_sp" 2>/dev/null && _is_pid_stopped "$_sp"; then
                _paused_pids+=("$_sp")
            fi
        done
    fi
    if (( ${#_paused_pids[@]} > 0 )); then
        _pid_csv="$(IFS=,; echo "${_paused_pids[*]}")"
        umask 0077
        rm -f "$STATE_FILE"
        printf 'PAUSED %s %s\n' "$(date +%s)" "$_pid_csv" > "$STATE_FILE"
    else
        rm -f "$STATE_FILE"
    fi
elif [[ "$ACTION" == "resume" ]]; then
    _recorded_csv=""
    if [[ -f "$STATE_FILE" && ! -L "$STATE_FILE" && -O "$STATE_FILE" ]]; then
        _recorded_csv="$(awk '{print $3}' "$STATE_FILE" 2>/dev/null || true)"
    fi
    rm -f "$STATE_FILE"
    _resume_pids=()
    if [[ -n "$_recorded_csv" ]]; then
        IFS=',' read -r -a _rec_arr <<< "$_recorded_csv"
        _resume_pids+=("${_rec_arr[@]}")
    fi
    mapfile -t _live_arr < <(_find_pane_strix_pids | tr ' ' '\n' | awk 'NF')
    _resume_pids+=("${_live_arr[@]}")
    for _rp in "${_resume_pids[@]}"; do
        if _is_owned_strix_pid "$_rp"; then
            kill -CONT "$_rp" 2>/dev/null || true
        fi
    done
    "${TMUX_CMD[@]}" select-pane -t "$TARGET_PANE" 2>/dev/null || true
fi
