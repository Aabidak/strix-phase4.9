#!/usr/bin/env python3
"""
Strix Keep-Awake Guard
Automatically holds a systemd-logind `sleep:idle` block inhibitor whenever any
Strix scan (`strix.real` / `strix-tui`) is running so the laptop never suspends
mid-scan (while still allowing screen lock and display-off). Releases the
inhibitor automatically as soon as all Strix scans finish.
"""

import os
import signal
import subprocess
import sys
import time

CHECK_INTERVAL = 5.0


def strix_running() -> bool:
    my_pid = str(os.getpid())
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit() or entry == my_pid:
                continue
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as f:
                    raw = f.read()
                if not raw:
                    continue
                argv = [a.decode("utf-8", errors="ignore") for a in raw.split(b"\x00") if a]
                if not argv:
                    continue
                exe_base = os.path.basename(argv[0])
                script_base = os.path.basename(argv[1]) if (exe_base.startswith("python") and len(argv) > 1) else ""
                if exe_base in ("strix.real", "strix-tui") or script_base in ("strix.real", "strix-tui"):
                    return True
            except OSError:
                continue
    except OSError:
        pass
    return False


def main() -> None:
    proc = None
    running = True

    def _stop(*_args):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while running:
            active = strix_running()
            if active and (proc is None or proc.poll() is not None):
                proc = subprocess.Popen(
                    [
                        "systemd-inhibit",
                        "--what=sleep:idle",
                        "--mode=block",
                        "--who=Strix",
                        "--why=Active Strix security scan running",
                        "tail",
                        "-f",
                        "/dev/null",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif not active and proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            pass
                proc = None
            time.sleep(CHECK_INTERVAL)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass


if __name__ == "__main__":
    main()
