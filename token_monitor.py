#!/usr/bin/env python3
"""
Strix Live Token Usage Monitor ($STRIX_CTF_HOME/token_monitor.py)

Real-time terminal dashboard for live LLM token consumption across all Strix
agents, providers, and models routed through the isolated CTF router (default 127.0.0.1:9192).

Usage:
  sctf tokens                  # Live interactive real-time token monitor
  sctf tokens --once           # Print a single formatted snapshot
  sctf tokens --json           # Print raw JSON metrics
  sctf tokens --reset          # Reset session token counters
  sctf tokens --save <dir>     # Save TOKEN_USAGE.json & TOKEN_USAGE.md
"""

from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import signal
import sys
import termios
import time
import tty
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
try:
    from strix_paths import (
        RESERVED_ENTERPRISE_PORTS as _RESERVED_ENT_PORTS,
        get_router_url as _get_ctf_router_url,
    )
except Exception:  # pragma: no cover
    _RESERVED_ENT_PORTS = frozenset({9092, 9095, 9096})
    _get_ctf_router_url = None


def _resolve_default_router_url() -> str:
    """Resolve the isolated STRIX CTF router base URL dynamically (never Enterprise :9092)."""
    raw = os.environ.get("STRIX_ROUTER_URL", "").strip()
    if raw:
        try:
            parsed = urllib.parse.urlparse(raw)
            if parsed.port not in _RESERVED_ENT_PORTS:
                return raw.rstrip("/")
        except Exception:
            if not any(f":{p}" in raw for p in _RESERVED_ENT_PORTS):
                return raw.rstrip("/")
    if _get_ctf_router_url is not None:
        try:
            return _get_ctf_router_url().rstrip("/")
        except Exception:
            pass
    for env_k in ("STRIX_CTF_ROUTER_PORT", "STRIX_ROUTER_PORT"):
        v = os.environ.get(env_k, "").strip()
        if v.isdigit() and int(v) not in _RESERVED_ENT_PORTS:
            return f"http://127.0.0.1:{int(v)}"
    return "http://127.0.0.1:9192"


DEFAULT_URL = _resolve_default_router_url()

# ANSI palette
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
CYAN = "\x1b[36m"
BRIGHT_CYAN = "\x1b[96m"
GREEN = "\x1b[32m"
BRIGHT_GREEN = "\x1b[92m"
YELLOW = "\x1b[33m"
BRIGHT_YELLOW = "\x1b[93m"
MAGENTA = "\x1b[35m"
BRIGHT_MAGENTA = "\x1b[95m"
RED = "\x1b[31m"
BRIGHT_RED = "\x1b[91m"
WHITE = "\x1b[97m"
GRAY = "\x1b[90m"

SPARK_CHARS = " ▁▂▃▄▅▆▇█"


def fmt_num(n: int | float) -> str:
    try:
        v = int(n)
    except Exception:
        return "0"
    return f"{v:,}"


def fmt_compact(n: int | float) -> str:
    try:
        v = float(n)
    except Exception:
        return "0"
    if v >= 1_000_000:
        return f"{v / 1_000_000:.2f}M"
    if v >= 10_000:
        return f"{v / 1_000:.1f}K"
    return f"{int(v):,}"


def fmt_dur(sec: int | float) -> str:
    s = max(0, int(sec))
    h, rem = divmod(s, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h}h {m:02d}m {s:02d}s"
    if m > 0:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def trunc(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    return s[: max(1, n - 1)] + "…"


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(url: str, method: str = "GET", timeout: float = 2.0) -> dict:
    req = urllib.request.Request(url, method=method)
    try:
        with _LOCAL_OPENER.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        e.close()
        raise


def render_sparkline(buckets: list[int], width: int = 30) -> str:
    if not buckets:
        return GRAY + ("▁" * width) + RESET
    data = buckets[-width:]
    mx = max(data) if data else 0
    if mx <= 0:
        return GRAY + ("▁" * len(data)) + RESET
    out = []
    for v in data:
        if v <= 0:
            out.append(GRAY + "▁" + RESET)
        else:
            idx = min(len(SPARK_CHARS) - 1, max(1, int((v / mx) * (len(SPARK_CHARS) - 1) + 0.5)))
            col = BRIGHT_CYAN if idx < 6 else BRIGHT_YELLOW if idx < 8 else BRIGHT_MAGENTA
            out.append(col + SPARK_CHARS[idx] + RESET)
    return "".join(out)


def render_dashboard(data: dict, paused: bool = False, flash: str = "", url: str = DEFAULT_URL) -> str:
    tsize = shutil.get_terminal_size((110, 36))
    w = max(78, min(tsize.columns, 140))
    max_rows = max(24, tsize.lines)
    sep = GRAY + ("─" * w) + RESET

    s = data.get("session") or {}
    l = data.get("lifetime") or {}
    lv = data.get("live") or {}

    live_in = int(lv.get("streaming_prompt_est") or 0)
    live_out = int(lv.get("streaming_completion_est") or 0)
    in_flight_cnt = int(lv.get("in_flight_count") or 0)

    s_in = int(s.get("prompt") or 0) + live_in
    s_out = int(s.get("completion") or 0) + live_out
    s_cached = int(s.get("cached") or 0)
    s_total = int(s.get("total") or 0) + live_in + live_out
    s_calls = int(s.get("calls") or 0)
    s_exact = int(s.get("exact_calls") or 0)
    s_est = int(s.get("est_calls") or 0)
    cache_pct = int(round((s_cached * 100.0) / s_in)) if s_in > 0 else 0

    l_total = int(l.get("total") or 0) + live_in + live_out
    l_calls = int(l.get("calls") or 0)

    active_model = data.get("active_model") or "idle"
    ready_models = int(data.get("ready_models") or 0)
    total_models = int(data.get("total_models") or 0)
    uptime_s = fmt_dur(data.get("uptime_sec") or 0)
    session_s = fmt_dur(data.get("session_sec") or 0)
    failovers = int(data.get("total_failovers") or 0)

    status_badge = (
        f"{BRIGHT_YELLOW}{BOLD}PAUSED{RESET}"
        if paused
        else (f"{BRIGHT_GREEN}{BOLD}● STREAMING ({in_flight_cnt}){RESET}" if in_flight_cnt > 0 else f"{BRIGHT_CYAN}{BOLD}● LIVE{RESET}")
    )

    lines: list[str] = []
    lines.append(
        f"{BOLD}{BRIGHT_CYAN}STRIX LIVE TOKEN USAGE{RESET}  {status_badge}  "
        f"{GRAY}Active:{RESET} {WHITE}{trunc(active_model, 36)}{RESET}  "
        f"{GRAY}Models:{RESET} {BRIGHT_GREEN}{ready_models}{RESET}/{total_models}  "
        f"{GRAY}Failovers:{RESET} {failovers}"
    )
    lines.append(
        f"{GRAY}Session:{RESET} {session_s}  "
        f"{GRAY}Router Uptime:{RESET} {uptime_s}  "
        f"{GRAY}Web UI:{RESET} {CYAN}{url}/tokens/ui{RESET}"
        + (f"   {BRIGHT_YELLOW}[{flash}]{RESET}" if flash else "")
    )
    lines.append(sep)

    # Summary KPI row
    lines.append(
        f"  {BOLD}SESSION TOTAL:{RESET} {BRIGHT_CYAN}{BOLD}{fmt_num(s_total):>12}{RESET} tok  "
        f"│  {BOLD}INPUT:{RESET} {BRIGHT_GREEN}{fmt_num(s_in):>11}{RESET}  "
        f"│  {BOLD}OUTPUT:{RESET} {BRIGHT_MAGENTA}{fmt_num(s_out):>10}{RESET}"
        + (f" {BRIGHT_YELLOW}(+{fmt_num(live_out)} live){RESET}" if live_out > 0 else "")
    )
    lines.append(
        f"  {BOLD}CACHE SAVED:  {RESET} {CYAN}{fmt_num(s_cached):>12}{RESET} ({cache_pct:2d}%) "
        f"│  {BOLD}SPEED:{RESET} {BRIGHT_YELLOW}{lv.get('tok_per_sec_10s', 0):>7} tok/s{RESET} "
        f"({fmt_compact(lv.get('tok_per_min', 0))}/min, {lv.get('req_per_min', 0)} req/m)"
    )
    lines.append(
        f"  {BOLD}CALLS:        {RESET} {WHITE}{fmt_num(s_calls):>12}{RESET}      "
        f"│  {GRAY}Exact:{RESET} {s_exact}  {GRAY}Est:{RESET} {s_est}  "
        f"│  {BOLD}LIFETIME:{RESET} {WHITE}{fmt_num(l_total)}{RESET} tok ({fmt_num(l_calls)} calls)"
    )

    spark = render_sparkline(lv.get("sparkline_2s") or [], width=min(48, max(20, w - 36)))
    lines.append(f"  {GRAY}60s Activity:{RESET}  {spark}  {GRAY}(2s buckets • out {lv.get('out_tok_per_sec_10s', 0)} tok/s){RESET}")
    lines.append(sep)

    # Live in-flight streams
    in_flight_items = lv.get("in_flight") or []
    if in_flight_items:
        lines.append(f"{BOLD}{BRIGHT_YELLOW}ACTIVE IN-FLIGHT STREAMS ({len(in_flight_items)}){RESET}")
        for item in in_flight_items[:4]:
            lines.append(
                f"  {BRIGHT_GREEN}▶{RESET} {trunc(item.get('model', ''), 38):<38} "
                f"{GRAY}in≈{RESET}{fmt_num(item.get('prompt_est', 0)):>8}  "
                f"{GRAY}out≈{RESET}{BRIGHT_MAGENTA}{fmt_num(item.get('completion_est', 0)):>6}{RESET}  "
                f"{GRAY}{item.get('elapsed_sec', 0):.1f}s{RESET}"
            )
        lines.append(sep)

    # Per-provider table
    providers = data.get("providers") or []
    lines.append(f"{BOLD}{CYAN}BY PROVIDER{RESET}")
    lines.append(
        f"  {GRAY}{'PROVIDER':<14} {'READY':>7} {'CALLS':>7} {'INPUT':>12} {'OUTPUT':>10} {'CACHED':>11} {'TOTAL':>13}{RESET}"
    )
    if providers:
        for p in providers[:6]:
            lines.append(
                f"  {WHITE}{trunc(p.get('provider', ''), 14):<14}{RESET} "
                f"{p.get('ready_models', 0):>3}/{p.get('total_models', 0):<3} "
                f"{fmt_num(p.get('session_calls', 0)):>7} "
                f"{GREEN}{fmt_num(p.get('session_prompt', 0)):>12}{RESET} "
                f"{MAGENTA}{fmt_num(p.get('session_completion', 0)):>10}{RESET} "
                f"{CYAN}{fmt_num(p.get('session_cached', 0)):>11}{RESET} "
                f"{BRIGHT_CYAN}{fmt_num(p.get('session_total', 0)):>13}{RESET}"
            )
    else:
        lines.append(f"  {GRAY}(Waiting for Strix LLM requests on {url}...){RESET}")

    lines.append(sep)

    # Active models table
    models = data.get("models") or []
    lines.append(f"{BOLD}{CYAN}TOP MODELS{RESET}")
    lines.append(
        f"  {GRAY}{'MODEL':<38} {'STATE':<10} {'CALLS':>6} {'INPUT':>10} {'OUTPUT':>9} {'TOTAL':>11} {'MS':>6}{RESET}"
    )
    if models:
        for m in models[:6]:
            star = f"{BRIGHT_YELLOW}★{RESET} " if m.get("active") else "  "
            st = m.get("state", "READY")
            st_col = BRIGHT_GREEN if st == "READY" else BRIGHT_RED
            st_txt = st if st == "READY" else f"CD {m.get('cooldown_sec', 0)}s"
            lines.append(
                f"{star}{WHITE}{trunc(m.get('id', ''), 38):<38}{RESET} "
                f"{st_col}{st_txt:<10}{RESET} "
                f"{fmt_num(m.get('calls', 0)):>6} "
                f"{GREEN}{fmt_num(m.get('prompt', 0)):>10}{RESET} "
                f"{MAGENTA}{fmt_num(m.get('completion', 0)):>9}{RESET} "
                f"{BRIGHT_CYAN}{fmt_num(m.get('total', 0)):>11}{RESET} "
                f"{GRAY}{fmt_num(m.get('last_ms', 0)):>6}{RESET}"
            )
    else:
        lines.append(f"  {GRAY}(No active model traffic yet){RESET}")

    lines.append(sep)

    # Recent LLM calls feed
    recent = data.get("recent") or []
    avail_feed = max(3, min(10, max_rows - len(lines) - 4))
    lines.append(f"{BOLD}{CYAN}RECENT LLM REQUESTS{RESET}")
    lines.append(
        f"  {GRAY}{'TIME':<8} {'MODEL':<34} {'IN':>9} {'OUT':>8} {'CACHED':>9} {'TOTAL':>10} {'MS':>6} {'OUT/S':>6} {'SRC':>4}{RESET}"
    )
    if recent:
        for r in recent[:avail_feed]:
            src = f"{GREEN}ex{RESET}" if r.get("exact") else f"{YELLOW}est{RESET}"
            lines.append(
                f"  {GRAY}{r.get('time', ''):<8}{RESET} "
                f"{WHITE}{trunc(r.get('model', ''), 34):<34}{RESET} "
                f"{GREEN}{fmt_num(r.get('prompt', 0)):>9}{RESET} "
                f"{MAGENTA}{fmt_num(r.get('completion', 0)):>8}{RESET} "
                f"{CYAN}{fmt_num(r.get('cached', 0)):>9}{RESET} "
                f"{BRIGHT_CYAN}{fmt_num(r.get('total', 0)):>10}{RESET} "
                f"{GRAY}{fmt_num(r.get('ms', 0)):>6}{RESET} "
                f"{YELLOW}{r.get('tok_per_sec', 0):>6.1f}{RESET} "
                f"{src:>4}"
            )
    else:
        lines.append(f"  {GRAY}(No completed LLM requests in this session yet){RESET}")

    lines.append(sep)
    lines.append(
        f"  {GRAY}Keys:{RESET} {BOLD}[r]{RESET} Reset session  "
        f"{BOLD}[c]{RESET} Reset cooldowns  "
        f"{BOLD}[p]{RESET} Pause/Resume  "
        f"{BOLD}[q]{RESET} Quit"
    )
    return "\n".join(lines)


def save_report(data: dict, target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "TOKEN_USAGE.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    s = data.get("session") or {}
    l = data.get("lifetime") or {}
    md = [
        "# Strix Token Usage Summary",
        "",
        f"- **Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Session Duration:** {fmt_dur(data.get('session_sec') or 0)}",
        f"- **Session Total Tokens:** {fmt_num(s.get('total', 0))} (Input: {fmt_num(s.get('prompt', 0))}, Output: {fmt_num(s.get('completion', 0))}, Cached: {fmt_num(s.get('cached', 0))})",
        f"- **Session LLM Calls:** {fmt_num(s.get('calls', 0))} ({s.get('exact_calls', 0)} exact, {s.get('est_calls', 0)} estimated)",
        f"- **Lifetime Router Total:** {fmt_num(l.get('total', 0))} tokens across {fmt_num(l.get('calls', 0))} calls",
        "",
        "## Breakdown by Provider",
        "",
        "| Provider | Calls | Input Tokens | Output Tokens | Cached Tokens | Total Tokens |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for p in data.get("providers") or []:
        md.append(
            f"| `{p.get('provider')}` | {fmt_num(p.get('session_calls', 0))} | "
            f"{fmt_num(p.get('session_prompt', 0))} | {fmt_num(p.get('session_completion', 0))} | "
            f"{fmt_num(p.get('session_cached', 0))} | **{fmt_num(p.get('session_total', 0))}** |"
        )
    if not (data.get("providers") or []):
        md.append("| *(none)* | 0 | 0 | 0 | 0 | 0 |")

    md += [
        "",
        "## Breakdown by Model",
        "",
        "| Model | Calls | Input | Output | Cached | Total | Last Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for m in data.get("models") or []:
        md.append(
            f"| `{m.get('id')}` | {fmt_num(m.get('calls', 0))} | "
            f"{fmt_num(m.get('prompt', 0))} | {fmt_num(m.get('completion', 0))} | "
            f"{fmt_num(m.get('cached', 0))} | **{fmt_num(m.get('total', 0))}** | {fmt_num(m.get('last_ms', 0))} |"
        )
    if not (data.get("models") or []):
        md.append("| *(none)* | 0 | 0 | 0 | 0 | 0 | 0 |")

    (target_dir / "TOKEN_USAGE.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def print_compact_summary(data: dict) -> None:
    s = data.get("session") or {}
    if int(s.get("calls") or 0) == 0:
        return
    print(
        f"[Strix Tokens] Session Total: {fmt_num(s.get('total', 0))} tok "
        f"(In: {fmt_num(s.get('prompt', 0))} | Out: {fmt_num(s.get('completion', 0))} | "
        f"Cached: {fmt_num(s.get('cached', 0))} | Calls: {fmt_num(s.get('calls', 0))})",
        file=sys.stderr,
    )


def run_live(url: str, interval: float) -> int:
    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    old_term = None
    paused = False
    flash = ""
    flash_until = 0.0
    last_data: dict | None = None
    stop = False

    def _sig(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    try:
        if is_tty:
            old_term = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()

        while not stop:
            now = time.time()
            if now > flash_until:
                flash = ""

            if not paused or last_data is None:
                try:
                    last_data = http_json(f"{url}/tokens", timeout=1.5)
                except Exception as e:
                    err_frame = (
                        f"{BRIGHT_RED}{BOLD}STRIX LIVE TOKEN USAGE — ROUTER UNREACHABLE{RESET}\n"
                        f"Cannot reach {url}/tokens ({e})\n"
                        f"Check service: systemctl --user status strix-router.service\n"
                        f"Press [q] to quit."
                    )
                    if is_tty:
                        sys.stdout.write("\x1b[H\x1b[2J" + err_frame + "\n")
                    else:
                        sys.stdout.write(err_frame + "\n")
                    sys.stdout.flush()
                    last_data = None

            if last_data is not None:
                frame = render_dashboard(last_data, paused=paused, flash=flash, url=url)
                if is_tty:
                    # Clear-to-EOL on every line + clear-to-EOS for zero-flicker updates
                    cleaned = "\n".join(line + "\x1b[K" for line in frame.splitlines())
                    sys.stdout.write("\x1b[H" + cleaned + "\x1b[J")
                else:
                    sys.stdout.write(frame + "\n\n")
                sys.stdout.flush()

            # Wait for interval while polling keypresses
            deadline = time.time() + max(0.15, interval)
            while not stop and time.time() < deadline:
                rem = max(0.02, deadline - time.time())
                if is_tty:
                    rlist, _, _ = select.select([sys.stdin], [], [], min(0.1, rem))
                    if rlist:
                        ch = sys.stdin.read(1).lower()
                        if ch in ("q", "\x03"):
                            stop = True
                            break
                        elif ch == "p":
                            paused = not paused
                            flash = "PAUSED" if paused else "RESUMED"
                            flash_until = time.time() + 2.0
                            break
                        elif ch == "r":
                            try:
                                http_json(f"{url}/tokens/reset", method="POST", timeout=2.0)
                                flash = "SESSION TOKENS RESET"
                            except Exception as e:
                                flash = f"RESET FAILED: {e}"
                            flash_until = time.time() + 2.5
                            paused = False
                            break
                        elif ch == "c":
                            try:
                                res = http_json(f"{url}/reset", method="POST", timeout=2.0)
                                flash = f"COOLDOWNS RESET ({res.get('ready_models', '?')} READY)"
                            except Exception as e:
                                flash = f"COOLDOWN RESET FAILED: {e}"
                            flash_until = time.time() + 2.5
                            break
                else:
                    time.sleep(rem)
    finally:
        if is_tty:
            if old_term is not None:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_term)
            sys.stdout.write("\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Strix Live Token Usage Monitor")
    ap.add_argument("--url", default=DEFAULT_URL, help=f"Strix CTF router base URL (default: {DEFAULT_URL})")
    ap.add_argument("--interval", type=float, default=0.5, help="Refresh interval in seconds (default: 0.5)")
    ap.add_argument("--once", action="store_true", help="Print one snapshot and exit")
    ap.add_argument("--json", action="store_true", help="Print raw JSON metrics and exit")
    ap.add_argument("--reset", action="store_true", help="Reset session token counters and exit")
    ap.add_argument("--summary", action="store_true", help="Print one-line stderr token summary and exit")
    ap.add_argument("--save", default="", help="Save TOKEN_USAGE.json and TOKEN_USAGE.md into directory")
    args = ap.parse_args()

    url = args.url.rstrip("/")
    if args.reset:
        try:
            res = http_json(f"{url}/tokens/reset", method="POST", timeout=2.0)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print("[Strix Tokens] Session token counters reset.")
            return 0
        except Exception as e:
            print(f"[Strix Tokens] Failed to reset ({url}): {e}", file=sys.stderr)
            return 1

    if args.once or args.json or args.summary or args.save:
        try:
            data = http_json(f"{url}/tokens", timeout=2.0)
        except Exception as e:
            if not args.summary:
                print(f"[Strix Tokens] Router unreachable at {url}/tokens: {e}", file=sys.stderr)
            return 1
        if args.save:
            save_report(data, Path(args.save).expanduser())
        if args.summary:
            print_compact_summary(data)
            return 0
        if args.json:
            print(json.dumps(data, indent=2))
            return 0
        if args.once:
            print(render_dashboard(data, url=url))
            return 0
        return 0

    return run_live(url, args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
