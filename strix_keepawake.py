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
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as f:
                    cmd = f.read().decode("utf-8", errors="ignore")
                if "strix.real" in cmd or "strix-tui" in cmd:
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
                proc = None
            time.sleep(CHECK_INTERVAL)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
