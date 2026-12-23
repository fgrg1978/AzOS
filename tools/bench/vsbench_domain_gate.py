#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Judge the domain-share and domain-cap lanes of a vsbench log.

A lane is valid when it printed its numbers, or said why it printed none. A
log of the one-Domain canary build is valid only when domain-share refused.
The judge looks at the lane's shape, never at how big the share or the use is.
"""

import re
import sys
from pathlib import Path

CONFIG_KEYS = ("kernel=", "HZ=", "cgroup2.controllers=", "cpu.max.burst=")


def lane_state(log, side, lane):
    pre = rf"\[VSBENCH\] (?:{side} )?"
    if re.search(rf"\[VSBENCH\] {lane}: REFUSED", log):
        return "refused"
    if re.search(rf"\[VSBENCH\] {side} {lane}: no per-Domain share or ceiling control", log):
        return "unsupported"
    if re.search(rf"{pre}{lane}[^\n]*FAIL rc=", log):
        return "fail"
    if lane == "domain-share":
        split = re.search(rf"\[VSBENCH\] {side} domain-share split: group-A (\d+) permille", log)
        cost = re.search(rf"\[VSBENCH\] {side} domain-share = [1-9]\d* ns/op", log)
        ok = split and 0 < int(split.group(1)) < 1000 and cost
    else:
        use = re.search(rf"\[VSBENCH\] {side} domain-cap use: [1-9]\d* permille", log)
        tail = re.search(rf"\[VSBENCH\] {side} tail domain-cap p50=\d+ p99=\d+ max=\d+ ns \(n=[1-9]\d*\)", log)
        ok = use and tail
    return "number" if ok else "absent"


def problems(log, side, canary=False):
    log = log.replace("\r", "")
    share = lane_state(log, side, "domain-share")
    cap = lane_state(log, side, "domain-cap")
    out = []
    if canary:
        if share != "refused":
            out.append(f"one-Domain canary: domain-share is {share}, want refused")
        return out
    if share not in ("number", "unsupported"):
        out.append(f"domain-share is {share}")
    if cap not in ("number", "unsupported"):
        out.append(f"domain-cap is {cap}")
    if side == "linux" and "number" in (share, cap):
        cfg = re.search(r"\[VSBENCH\] linux domain-config: ([^\n]*)", log)
        if not cfg:
            out.append("no domain-config line")
        else:
            out += [f"domain-config lacks {k}" for k in CONFIG_KEYS if k not in cfg.group(1)]
            if not re.search(r"HZ=\d+ ", cfg.group(1)):
                out.append("domain-config HZ is not a number")
            ctl = re.search(r"cgroup2\.controllers=(.*?) cpu\.max\.burst=", cfg.group(1))
            if not ctl or "cpu" not in ctl.group(1).split():
                out.append("domain-config: no cpu controller")
    return out


GOOD_LINUX = "\n".join([
    "[VSBENCH] linux domain-config: kernel=Linux version 6.12.0 PREEMPT_DYNAMIC HZ=250 cgroup2.controllers=cpuset cpu io memory cpu.max.burst=0",
    "[VSBENCH] linux domain-share split: group-A 480 permille (1 hog against 3; equal weight; 500 = equal per group, 250 = equal per task)",
    "[VSBENCH] linux domain-share = 4200 ns/op (3.10x floor)",
    "[VSBENCH] linux domain-cap use: 251 permille of one CPU (ceiling 250)",
    "[VSBENCH] linux tail domain-cap p50=1200 p99=74000000 max=75000000 ns (n=380)",
])
GOOD_AZOS = "\n".join(
    f"[VSBENCH] azos {lane}: no per-Domain share or ceiling control on this kernel (rc=-4), no number"
    for lane in ("domain-share", "domain-cap")
)
CANARY = "[VSBENCH] domain-share: REFUSED, both groups report the same Domain, so this is one group's own fairness. No number.\n" + \
    "\n".join(GOOD_LINUX.splitlines()[3:])


def self_test():
    assert not problems(GOOD_LINUX, "linux")
    assert not problems(GOOD_AZOS, "azos")
    assert not problems(CANARY, "linux", canary=True)
    assert problems(GOOD_LINUX, "linux", canary=True)
    assert problems("", "linux") and problems("", "azos")
    assert problems(GOOD_LINUX.replace("domain-share = 4200 ns/op", "domain-share = 0 ns/op"), "linux")
    assert problems(GOOD_LINUX.replace("group-A 480", "group-A 1000"), "linux")
    assert problems(GOOD_LINUX.replace("group-A 480", "group-A 0"), "linux")
    assert problems(GOOD_LINUX.replace("n=380", "n=0"), "linux")
    assert problems(GOOD_LINUX.replace("[VSBENCH] linux domain-cap use: 251", "[VSBENCH] linux domain-cap use: 0"), "linux")
    for key in CONFIG_KEYS:
        assert problems(GOOD_LINUX.replace(key, "x="), "linux"), key
    assert problems(GOOD_LINUX.replace("HZ=250", "HZ=none"), "linux")
    assert problems(GOOD_LINUX.replace("cpuset cpu io", "cpuset io"), "linux")
    assert problems(GOOD_LINUX + "\n[VSBENCH] domain-cap: REFUSED, x. No number.", "linux")
    assert problems(GOOD_LINUX + "\n[VSBENCH] domain-share: FAIL rc=-1", "linux")
    assert problems(GOOD_LINUX.replace("domain-share split", "domain-share split:"), "linux")
    assert problems(GOOD_AZOS.replace("domain-cap", "domain-capx"), "azos")
    assert problems(CANARY.replace("REFUSED", "ok"), "linux", canary=True)
    print("vsbench domain judge: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) in (3, 4) and sys.argv[1] in ("azos", "linux"):
        found = problems(Path(sys.argv[2]).read_text(errors="replace"), sys.argv[1], canary=sys.argv[3:] == ["--canary"])
        for item in found:
            print(f"vsbench: domain lanes: {item}", file=sys.stderr)
        sys.exit(bool(found))
    else:
        sys.exit("usage: vsbench_domain_gate.py (--self-test | azos|linux LOG [--canary])")
