#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Judge the `idle-wakeups/s` lane: AzOS may take no more timer interrupts per second idle than Linux plus a margin.

Usage: vsbench_idle_gate.py <azos log> <linux log> | --self-test

Margin: the larger of ABS_MARGIN_X100 (1.0 wake/s) and REL_MARGIN_PCT of the Linux rate. A periodic source
counts one interrupt more or fewer per window depending on its phase at the window's edges, 1/30 per second
each in the lane's 30 s window: ten such sources move a side by a third of a wake per second, so 1.0/s stays
clear of phase noise and still catches a new 2 Hz timer. The relative part covers Linux's deferrable
housekeeping (vmstat, the soft-lockup watchdog, RCU), whose rate grows with the CPU count. A side that printed
no line, `unavailable`, a window shorter than the lane's, no interrupt at all (the sleeper's own wake is one)
or a rate that does not follow from its count fails: an absent number is not a pass.
"""

import re
import sys
from pathlib import Path

ABS_MARGIN_X100 = 100
REL_MARGIN_PCT = 10
# vdso.rs IDLE_WINDOW_NS.
WINDOW_MS = 30_000

LINE = re.compile(r"\[VSBENCH\] (azos|linux) idle-wakeups/s: (.*)")
VALUES = re.compile(r"irqs=(\d+) window_ms=(\d+) per_s_x100=(\d+)")


def reading(side, log):
    """`(per_s_x100, None)`, or `(None, reason)`."""
    found = [m.group(2).strip() for m in LINE.finditer(log.replace("\r", "")) if m.group(1) == side]
    if len(found) != 1:
        return None, f"{side}: {len(found)} idle-wakeups/s lines, want 1"
    v = VALUES.fullmatch(found[0])
    if not v:
        return None, f"{side}: {found[0]!r}"
    irqs, window_ms, rate = map(int, v.groups())
    if window_ms < WINDOW_MS:
        return None, f"{side}: window_ms={window_ms}, under the lane's {WINDOW_MS}"
    if irqs == 0:
        return None, f"{side}: irqs=0, the counter did not move"
    if rate != irqs * 100_000 // window_ms:
        return None, f"{side}: per_s_x100={rate} is not irqs*100000/window_ms"
    return rate, None


def verdict(azos_log, linux_log):
    """Reasons to fail; empty when AzOS is within the margin."""
    azos, a_err = reading("azos", azos_log)
    linux, l_err = reading("linux", linux_log)
    errs = [e for e in (a_err, l_err) if e]
    if errs:
        return errs
    limit = linux + max(ABS_MARGIN_X100, linux * REL_MARGIN_PCT // 100)
    if azos > limit:
        return [f"azos {azos / 100:.2f}/s idle wake-ups above linux {linux / 100:.2f}/s + margin (limit {limit / 100:.2f}/s)"]
    return []


def self_test():
    def log(side, irqs, window_ms=WINDOW_MS, rate=None):
        rate = irqs * 100_000 // window_ms if rate is None and window_ms else (rate or 0)
        return f"[VSBENCH] side={side} start\r\n[VSBENCH] {side} idle-wakeups/s: irqs={irqs} window_ms={window_ms} per_s_x100={rate}\r\n"

    linux = log("linux", 150)
    assert verdict(log("azos", 120), linux) == []
    assert verdict(log("azos", 180), linux) == [], "1.0/s over Linux's 5/s is inside the margin"
    assert verdict(log("azos", 181), linux), "azos above linux + 1.0/s"
    assert verdict(log("azos", 3300), log("linux", 3000)) == [], "10 % of 100/s is the margin there"
    assert verdict(log("azos", 3301), log("linux", 3000)), "azos above linux + 10 %"
    assert verdict(log("azos", 270), ""), "missing linux line"
    assert verdict("", linux), "missing azos line"
    assert verdict("[VSBENCH] azos idle-wakeups/s: unavailable\n", linux), "unavailable"
    assert verdict(log("azos", 270), "[VSBENCH] linux idle-wakeups/s: unavailable\n"), "linux unavailable"
    assert verdict(log("azos", 270, window_ms=0, rate=0), linux), "window 0"
    assert verdict(log("azos", 27, window_ms=3_000), linux), "short window"
    assert verdict(log("azos", 0), linux), "no interrupt at all"
    assert verdict(log("azos", 270, rate=1), linux), "rate inconsistent with the count"
    assert verdict(log("azos", 270) * 2, linux), "two lines"
    print("vsbench idle judge: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 3:
        reasons = verdict(*(Path(p).read_text(errors="replace") if Path(p).is_file() else "" for p in sys.argv[1:]))
        for r in reasons:
            print(f"vsbench: idle-wakeups/s: {r}", file=sys.stderr)
        sys.exit(bool(reasons))
    else:
        sys.exit(__doc__)
