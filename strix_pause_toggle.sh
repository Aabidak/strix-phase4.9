#!/usr/bin/env bash
# Strix In-Place Pause / Resume Controller (${STRIX_HOME:-$HOME/.strix-phase49}/strix_pause_toggle.sh)
# Cleanly pauses or resumes the active Strix TUI pane inside the exact same window
# without killing the Docker sandbox, breaking HTTP streams, or losing state.
#
# Usage:
#   strix_pause_toggle.sh <state_file> <target_pane> [socket_name|-] [toggle|pause|resume]

set -euo pipefail

STATE_FILE="${1:-/tmp/strix-pause-default.state}"
TARGET_PANE="${2:-strix:0.1}"
SOCK_NAME="${3:--}"
ACTION="${4:-toggle}"

TMUX_CMD=(tmux -u)
if [[ -n "$SOCK_NAME" && "$SOCK_NAME" != "-" ]]; then
    TMUX_CMD+=( -L "$SOCK_NAME" )
fi

is_paused=false
if [[ -f "$STATE_FILE" ]] && grep -q "PAUSED" "$STATE_FILE" 2>/dev/null; then
    is_paused=true
fi

if [[ "$ACTION" == "toggle" ]]; then
    if $is_paused; then
        ACTION="resume"
    else
        ACTION="pause"
    fi
fi

_find_pane_strix_pids() {
    local pane_pid=""
    pane_pid="$("${TMUX_CMD[@]}" display-message -p -t "$TARGET_PANE" '#{pane_pid}' 2>/dev/null || true)"
    [[ -z "$pane_pid" ]] && return 0
    python3 - "$pane_pid" <<'PYPIDS' 2>/dev/null || true
import os, sys
root = int(sys.argv[1])
children = {}
cmdlines = {}
for p in os.listdir("/proc"):
    if not p.isdigit():
        continue
    pid = int(p)
    try:
        st = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore").read()
        rp = st.rfind(")")
        ppid = int(st[rp + 2 :].split()[1])
        children.setdefault(ppid, []).append(pid)
        cmdlines[pid] = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", errors="ignore")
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

_is_pid_stopped() {
    local pid="$1"
    [[ -r "/proc/${pid}/stat" ]] || return 1
    local st=""
    st="$(awk -F') ' '{print $2}' "/proc/${pid}/stat" 2>/dev/null | awk '{print $1}')"
    [[ "$st" == "T" || "$st" == "t" ]]
}

if [[ "$ACTION" == "pause" ]]; then
    # Pause ONLY live native strix.real worker processes in this pane (NEVER touch EMERGENCY_STOP or kill processes!)
    mapfile -t _strix_pids < <(_find_pane_strix_pids | tr ' ' '\n' | awk 'NF')
    _paused_pids=()
    if (( ${#_strix_pids[@]} > 0 )); then
        # Send Escape once for graceful UI checkpoint, then SIGSTOP actual strix.real execution
        "${TMUX_CMD[@]}" send-keys -t "$TARGET_PANE" Escape 2>/dev/null || true
        sleep 0.1
        for _sp in "${_strix_pids[@]}"; do
            if kill -STOP "$_sp" 2>/dev/null && _is_pid_stopped "$_sp"; then
                _paused_pids+=("$_sp")
            fi
        done
    fi
    if (( ${#_paused_pids[@]} > 0 )); then
        _pid_csv="$(IFS=,; echo "${_paused_pids[*]}")"
        printf 'PAUSED %s %s\n' "$(date +%s)" "$_pid_csv" > "$STATE_FILE"
    else
        # No live strix.real execution could be paused — never write a false stale PAUSED file!
        rm -f "$STATE_FILE"
    fi
elif [[ "$ACTION" == "resume" ]]; then
    _recorded_csv=""
    if [[ -f "$STATE_FILE" ]]; then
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
        [[ "$_rp" =~ ^[0-9]+$ ]] && kill -CONT "$_rp" 2>/dev/null || true
    done
    "${TMUX_CMD[@]}" select-pane -t "$TARGET_PANE" 2>/dev/null || true
fi
