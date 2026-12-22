#!/usr/bin/env python3
"""
Hybrid STRIX — Lightweight Monotonic Live Session Elapsed Timer (`nexus/session_timer.py`).

Zero external dependencies (Python standard library only).
Provides:
  - Monotonic clock elapsed duration tracking (immune to wall-clock adjustments).
  - Exact HH:MM:SS formatting, automatically displaying day counts (`Xd HH:MM:SS`) at >= 24h.
  - Lifecycle status management: active, paused, completed, cancelled, interrupted, error.
  - STRIX cyan / charcoal / black ANSI rendering for the persistent 4-row terminal HUD footer.
  - Clean ANSI-free plain-text fallback for non-interactive terminals / pipes / TERM=dumb.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
import sys
import time

if False:  # pragma: no cover - typing only; avoids runtime `typing` import overhead
    from typing import Any, Callable, Mapping

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Existing STRIX terminal palette: cyan, charcoal, black, bright white
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
CYAN = "\x1b[38;5;51m"
CYAN_SOFT = "\x1b[38;5;45m"
WHITE = "\x1b[97m"
GRAY = "\x1b[38;5;244m"
CHARCOAL_FG = "\x1b[38;5;240m"
CHARCOAL_BG = "\x1b[48;5;235m"
BLACK_BG = "\x1b[48;5;232m"
GREEN = "\x1b[38;5;46m"
YELLOW = "\x1b[38;5;226m"
RED = "\x1b[38;5;196m"


class SessionStatus:
    ACTIVE = "SESSION ACTIVE"
    PAUSED = "SESSION PAUSED"
    COMPLETED = "SESSION COMPLETED"
    CANCELLED = "SESSION CANCELLED"
    INTERRUPTED = "SESSION INTERRUPTED"
    ERROR = "SESSION ERROR"

    TERMINAL = frozenset({COMPLETED, CANCELLED, INTERRUPTED, ERROR})


def vis_len(text: str) -> int:
    """Return printable column width excluding ANSI escape sequences."""
    return len(ANSI_RE.sub("", text))


def format_elapsed(seconds: float) -> str:
    """
    Format elapsed duration cleanly:
      - < 24h: HH:MM:SS (e.g., 00:00:01, 00:01:00, 01:00:00, 23:59:59)
      - >= 24h: <D>d HH:MM:SS (e.g., 1d 00:00:00 for 24h, 4d 04:00:00 for 100h)
    Negative inputs are safely clamped to 00:00:00.
    """
    total = int(max(0.0, float(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    hms = f"{hours:02d}:{minutes:02d}:{secs:02d}"
    if days > 0:
        return f"{days}d {hms}"
    return hms


def is_interactive_tty(
    stream: Any | None = None,
    env: Mapping[str, str] | None = None,
    *,
    force_plain: bool = False,
) -> bool:
    """Determine whether rich ANSI terminal rendering should be used or plain-text fallback."""
    if force_plain:
        return False
    env_map = env if env is not None else os.environ
    if env_map.get("NO_COLOR"):
        return False
    term = str(env_map.get("TERM") or "").strip().lower()
    if term in ("", "dumb", "unknown"):
        return False
    target = stream if stream is not None else sys.stdout
    isatty_fn = getattr(target, "isatty", None)
    if not callable(isatty_fn):
        return False
    try:
        return bool(isatty_fn())
    except Exception:
        return False


def _truncate_ansi(content: str, max_cols: int) -> str:
    if vis_len(content) <= max_cols:
        return content
    out: list[str] = []
    seen = 0
    i = 0
    n = len(content)
    while i < n and seen < max_cols:
        if content[i] == "\x1b":
            m = ANSI_RE.match(content, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
        out.append(content[i])
        seen += 1
        i += 1
    out.append(RESET)
    return "".join(out)


class SessionTimer:
    """
    Monotonic session timer with clean lifecycle management & context-manager support.
    Starts automatically upon instantiation; never spawns background threads or subprocesses.
    """

    def __init__(
        self,
        *,
        clock_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], _dt.datetime] | None = None,
        initial_offset_sec: float = 0.0,
        status: str = SessionStatus.ACTIVE,
    ) -> None:
        self._clock = clock_fn
        self._wall_clock = wall_clock_fn or (lambda: _dt.datetime.now().astimezone())
        self._start_mono: float = float(self._clock())
        self._end_mono: float | None = None
        self._initial_offset_sec: float = max(0.0, float(initial_offset_sec))
        self._started_at: _dt.datetime = self._wall_clock()
        self._ended_at: _dt.datetime | None = None
        self._status: str = status

    @property
    def started_at(self) -> _dt.datetime:
        return self._started_at

    @property
    def ended_at(self) -> _dt.datetime | None:
        return self._ended_at

    @property
    def status(self) -> str:
        return self._status

    @property
    def finished(self) -> bool:
        return self._end_mono is not None

    def set_paused(self, paused: bool) -> None:
        """Reflect pause/resume state without disturbing terminal status or monotonic elapsed time."""
        if self._end_mono is not None:
            return
        self._status = SessionStatus.PAUSED if paused else SessionStatus.ACTIVE

    def elapsed_seconds(self) -> float:
        """Return exact monotonic elapsed seconds (frozen once finished)."""
        ref = self._end_mono if self._end_mono is not None else float(self._clock())
        return max(0.0, (ref - self._start_mono) + self._initial_offset_sec)

    def elapsed_str(self) -> str:
        return format_elapsed(self.elapsed_seconds())

    def start_time_str(self, *, include_date: bool = False) -> str:
        fmt = "%Y-%m-%d %H:%M:%S" if include_date else "%H:%M:%S"
        return self._started_at.strftime(fmt)

    def finish(self, status: str = SessionStatus.COMPLETED) -> float:
        """Idempotently freeze final elapsed duration and mark terminal session status."""
        if self._end_mono is None:
            self._end_mono = float(self._clock())
            self._ended_at = self._wall_clock()
            self._status = status
        return self.elapsed_seconds()

    def __enter__(self) -> "SessionTimer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc_type is None:
            self.finish(SessionStatus.COMPLETED)
        elif issubclass(exc_type, KeyboardInterrupt):
            self.finish(SessionStatus.INTERRUPTED)
        else:
            asyncio_mod = sys.modules.get("asyncio")
            cancelled_cls = getattr(asyncio_mod, "CancelledError", None) if asyncio_mod is not None else None
            if cancelled_cls is not None and issubclass(exc_type, cancelled_cls):
                self.finish(SessionStatus.CANCELLED)
            else:
                self.finish(SessionStatus.ERROR)
        return False

    def format_plain_line(self, *, final: bool = False, include_date: bool = False) -> str:
        """Clean ANSI-free status line suitable for non-interactive terminals, pipes, and logs."""
        is_final = final or self.finished
        st = self._status
        if is_final and st not in SessionStatus.TERMINAL:
            st = SessionStatus.COMPLETED
        label = "TOTAL RUNTIME" if is_final else "ELAPSED"
        return f"STRIX | {st} | STARTED {self.start_time_str(include_date=include_date)} | {label}: {self.elapsed_str()}"

    def format_hud_footer_row(
        self,
        inner_w: int,
        border_col: str,
        *,
        final: bool = False,
    ) -> str:
        """
        Render the live session timer embedded cleanly into row 3 (bottom border) of the 4-row STRIX HUD
        using STRIX's cyan, charcoal, and black visual palette.
        Guarantees exact printed width == inner_w + 2 (zero line wrap or scrolling).
        """
        is_final = final or self.finished
        st = self._status
        if is_final and st not in SessionStatus.TERMINAL:
            st = SessionStatus.COMPLETED

        if st == SessionStatus.ACTIVE:
            st_col = CYAN
            dot = f"{GREEN}●{RESET}{CHARCOAL_BG}"
        elif st == SessionStatus.PAUSED:
            st_col = YELLOW
            dot = f"{YELLOW}⏸{RESET}{CHARCOAL_BG}"
        elif st == SessionStatus.COMPLETED:
            st_col = GREEN
            dot = f"{GREEN}✓{RESET}{CHARCOAL_BG}"
        elif st in (SessionStatus.INTERRUPTED, SessionStatus.CANCELLED):
            st_col = YELLOW
            dot = f"{YELLOW}■{RESET}{CHARCOAL_BG}"
        else:
            st_col = RED
            dot = f"{RED}✖{RESET}{CHARCOAL_BG}"

        elapsed = self.elapsed_str()
        started = self.start_time_str(include_date=False)
        lbl = "TOTAL RUNTIME" if is_final else "ELAPSED"
        pipe = f" {CHARCOAL_FG}│{RESET}{CHARCOAL_BG} "

        # Tier 1 (full): STRIX │ ● SESSION ACTIVE │ STARTED HH:MM:SS │ ELAPSED: HH:MM:SS
        full_pill = (
            f"{BLACK_BG}{BOLD}{CYAN} STRIX {RESET}"
            f"{CHARCOAL_BG}{CHARCOAL_FG}│{RESET}{CHARCOAL_BG} "
            f"{dot} {BOLD}{st_col}{st}{RESET}{CHARCOAL_BG}"
            f"{pipe}{GRAY}STARTED{RESET}{CHARCOAL_BG} {WHITE}{started}{RESET}{CHARCOAL_BG}"
            f"{pipe}{CYAN_SOFT}{lbl}:{RESET}{CHARCOAL_BG} {BOLD}{CYAN}{elapsed}{RESET}{CHARCOAL_BG} {RESET}"
        )
        # Tier 2 (medium): STRIX │ SESSION ACTIVE │ HH:MM:SS │ ELAPSED: HH:MM:SS
        med_pill = (
            f"{BLACK_BG}{BOLD}{CYAN} STRIX {RESET}"
            f"{CHARCOAL_BG}{CHARCOAL_FG}│{RESET}{CHARCOAL_BG} "
            f"{BOLD}{st_col}{st}{RESET}{CHARCOAL_BG}"
            f"{pipe}{WHITE}{started}{RESET}{CHARCOAL_BG}"
            f"{pipe}{CYAN_SOFT}{lbl}:{RESET}{CHARCOAL_BG} {BOLD}{CYAN}{elapsed}{RESET}{CHARCOAL_BG} {RESET}"
        )
        # Tier 3 (compact, narrow terminals >= 60 cols): STRIX │ ACTIVE │ ELAPSED: HH:MM:SS
        short_st = st.replace("SESSION ", "")
        short_lbl = "TOTAL" if is_final else "ELAPSED"
        compact_pill = (
            f"{BLACK_BG}{BOLD}{CYAN} STRIX {RESET}"
            f"{CHARCOAL_BG}{CHARCOAL_FG}│{RESET}{CHARCOAL_BG} "
            f"{BOLD}{st_col}{short_st}{RESET}{CHARCOAL_BG}"
            f"{pipe}{CYAN_SOFT}{short_lbl}:{RESET}{CHARCOAL_BG} {BOLD}{CYAN}{elapsed}{RESET}{CHARCOAL_BG} {RESET}"
        )

        # Fit cleanly inside: ╰─<pill><dashes>╯  (requires inner_w >= 1 + vis_len(pill))
        chosen = full_pill
        if vis_len(chosen) > inner_w - 2:
            chosen = med_pill
        if vis_len(chosen) > inner_w - 2:
            chosen = compact_pill
        if vis_len(chosen) > inner_w - 2:
            chosen = _truncate_ansi(chosen, max(1, inner_w - 2))

        pill_w = vis_len(chosen)
        right_dashes = max(0, inner_w - 1 - pill_w)
        return f"{border_col}╰─{RESET}{chosen}{border_col}{'─' * right_dashes}╯{RESET}"
