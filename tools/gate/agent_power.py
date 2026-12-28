# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Prepare the signed topology and judge the console of the agent power row."""

import hashlib
from pathlib import Path
import re
import sys

ROLLBACK_HELD = "ota: rollback refused: 8"
ROLLBACK_DONE = "ota: rolled back (reboot to apply)"
POWER_HELD = "[POWER] shutdown REFUSED: the envelope of the caller's data"
POWER_DONE = "[POWER] shutdown by tid"
STAYED_UP = "agent-stayed-up"


def replace_once(pattern, replacement, text):
    text, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"expected exactly one match for {pattern}")
    return text


def topology(caps, sched, mode):
    # Give both tools the same writable endpoints in all three boots.
    # The canary changes just the principal of the power tool.
    for tool, person in (("OTA", mode == "person"), ("POWER", mode != "agent")):
        class_name = "session" if person else "power_agent"
        caps = replace_once(
            rf'^(\[task\.{tool}\.ELF\]\n)class = "best_effort"$',
            rf'\g<1>class = "{class_name}"',
            caps,
        )
    sched += (
        '\n[class.power_agent]\ncpu_budget_min_pct = 0\ncpu_budget_max_pct = 100\n'
        'policy = "fair"\npreemption = "timer-only"\n'
        'priority_range = [24, 30]\nprincipal = "agent"\nenvelope = "cautious"\n'
    )
    caps += '\n[envelope.power_agent_egress]\nkind = "egress"\nclass = "power_agent"\nlevel = "contained"\n'
    digest = hashlib.sha256(sched.encode()).hexdigest()
    caps = replace_once(r'^sched_sha256 = "[0-9a-f]{64}"$', f'sched_sha256 = "{digest}"', caps)
    return caps, sched


def verdict(log, mode, slot, exited):
    if "[TOPO] source: signed /fat/CAPS.TOM" not in log:
        return "signed topology did not load"
    if not re.search(r"^ota: active B last-good A boots [0-9]+ bad-mask 0 running [B?]$", log, re.MULTILINE):
        return "no rollback target at boot"
    if re.search(r"\[AUTHORITY\] (ota rollback|shutdown) REFUSED", log):
        return "a request failed at capability admission"
    rollback_done = mode == "person"
    want, forbid = (ROLLBACK_DONE, ROLLBACK_HELD) if rollback_done else (ROLLBACK_HELD, ROLLBACK_DONE)
    lines = log.splitlines()
    if want not in lines or forbid in lines or slot != ("a" if rollback_done else "b"):
        return "wrong rollback result"
    if mode == "agent":
        if POWER_HELD not in log or POWER_DONE in log or STAYED_UP not in lines or exited:
            return "agent shutdown was not refused"
    elif POWER_DONE not in log or POWER_HELD in log or not exited:
        return "the power tool did not shut down the machine"
    return ""


def main(args):
    action, mode, path, *rest = args
    if action == "topology":
        caps, sched = Path(path) / "CAPS.TOM", Path(path) / "SCHED.TOM"
        edited_caps, edited_sched = topology(caps.read_text(), sched.read_text(), mode)
        caps.write_text(edited_caps)
        sched.write_text(edited_sched)
        return 0
    slot, exited = rest
    why = verdict(Path(path).read_text(errors="replace"), mode, slot, exited == "yes")
    if why:
        print(why)
    return bool(why)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
