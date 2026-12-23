#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Compare supervisor wakeups/s over ten idle guest seconds on matching fixtures.

    python3 tools/bench/vsbench_idle.py desktop-min.console ssh linux-guest

The AzOS console must include the settled plan and compmgr-wake-sample output.
The command following the console path runs a shell in the idle systemd guest
booted with the corresponding kernel from vsbench_linux.conf. It needs perf,
tracefs, and permission to count system-wide scheduler events.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
from compmgr_up_row import idle_window


WINDOW_NS = 10_000_000_000
EVENT = "sched:sched_wakeup"
POWER = "power:cpu_idle"


def linux_counts(guest):
    # The event's pid field is the task woken. The current task is the waker.
    script = f"""set -eu
export LC_ALL=C
test "$(cat /proc/1/comm)" = systemd || {{ echo 'PID 1 must be systemd' >&2; exit 1; }}
set -- perf stat -a --timeout {WINDOW_NS // 1_000_000} --no-big-num -x ';' -e {EVENT} --filter 'pid == 1'
if counts=$("$@" -e {POWER} 2>&1); then
    printf '%s\\n' "$counts"
else
    echo '{POWER} unavailable in combined perf run; collecting PID 1 alone' >&2
    exec "$@"
fi
"""
    result = subprocess.run([*guest, "sh", "-s"], input=script, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise ValueError(f"Linux guest measurement failed ({result.returncode})\n{result.stdout.strip()}")
    counts = {}
    for line in result.stdout.splitlines():
        fields = line.strip().split(";")
        if len(fields) < 3 or fields[2].strip() not in (EVENT, POWER):
            continue
        event, value = fields[2].strip(), fields[0].strip()
        if event in counts:
            raise ValueError(f"duplicate perf count for {event}")
        counts[event] = int(value) if value.isdecimal() else None
    if counts.get(EVENT) is None:
        raise ValueError(f"expected one perf count for {EVENT}\n{result.stdout.strip()}")
    return counts[EVENT], counts.get(POWER)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("console", type=Path)
    parser.add_argument("guest", nargs=argparse.REMAINDER, help="command prefix to run sh in the Linux guest")
    args = parser.parse_args()
    if not args.guest:
        parser.error("supply the Linux guest command, for example ssh linux-guest")
    try:
        console = args.console.read_text(errors="replace").replace("\r", "").replace("\0", "")
        window = idle_window(console, WINDOW_NS)
        if window is None:
            raise ValueError("AzOS console has no complete ten-second idle window")
        elapsed, wakes = window
        linux, transitions = linux_counts(args.guest)
    except (OSError, ValueError) as error:
        sys.exit(str(error))
    print("lane\tazos-desktop-min\tlinux-systemd")
    print(f"idle wakeups/s\t{wakes * 1e9 / elapsed:.3f}\t{linux * 1e9 / WINDOW_NS:.3f}")
    power_rate = "unavailable" if transitions is None else f"{transitions * 1e9 / WINDOW_NS:.3f}"
    print(f"CPU idle transitions/s ({POWER})\t-\t{power_rate}")


if __name__ == "__main__":
    main()
