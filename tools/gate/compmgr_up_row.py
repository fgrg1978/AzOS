#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""compmgr_up_row.py — the gate's `compmgr up:` rows: the manager starts what the plan lists.

    compmgr_up_row.py <riscv64|aarch64|x86_64> [budget-canary]   (AZOS_OUT set; CI_LOG_DIR optional)
    compmgr_up_row.py --self-test                                the judge on made-up consoles

What the owner types, in the gate's output directory: `make
defconfig-generic-sbc-<isa>-dev+qemu` (no overlay), `make build`, `make qemu`.
The console must show the manager reading its plan and starting a component, and
must not show it ending on the plan or its spawn refused for its memory budget.
`budget-canary` builds the kernel with the manager's old fixed 32-page budget
(topology feature compmgr-budget-canary): the row passes only when that boot is
red, so a judge that cannot see the refusal fails the gate.
"""
import os
import re
import signal
import subprocess
import sys
import time

BAD = (
    re.compile(r"\[compmgr\] cannot (map|read) the plan"),
    re.compile(r"\[MEM\] spawn REFUSED: COMPMGR\.ELF"),
    re.compile(r"^\[compmgr\] (spawn-refused|unstartable|give-up|escalate|safe-state|view-rejected) \S+", re.M),
)
SELECT = {"riscv64": "RISCV64_SELECT", "aarch64": "AARCH64_SELECT", "x86_64": "X86_64_SELECT"}


def judge(console):
    """Why the manager is not up, or None."""
    text = console.replace("\r", "").replace("\0", "")
    for bad in BAD:
        m = bad.search(text)
        if m:
            return "the console says `%s`" % m.group(0)
    if "[compmgr] AzOS component manager" not in text:
        return "no `[compmgr] AzOS component manager` banner"
    if not re.search(r"^\[compmgr\] start \S+ tid=[1-9]\d* code=\d+ attempt=\d+$", text, re.M):
        return "the manager started no component"
    return None


def boot(repo, env, args, log, limit):
    with open(log, "wb") as out:
        p = subprocess.Popen(["make", "-C", repo, "qemu"] + args, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    marker = os.path.join(os.environ["GATE_PGROUP_DIR"], str(p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
    if marker:
        open(marker, "w").close()
    end = time.monotonic() + limit
    try:
        while time.monotonic() < end and p.poll() is None:
            with open(log, "rb") as f:
                text = f.read().decode("utf-8", "replace")
            if judge(text) is None or any(b.search(text) for b in BAD) or "KERNEL PANIC" in text:
                time.sleep(1)
                break
            time.sleep(0.5)
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        if marker:
            os.unlink(marker)
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")


def run(isa, scenario):
    repo = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    out_root = os.environ["AZOS_OUT"]
    logs = os.environ.get("CI_LOG_DIR") or os.path.join(out_root, "build")
    os.makedirs(os.path.join(out_root, "build"), exist_ok=True)
    os.makedirs(logs, exist_ok=True)
    cfg = os.path.join(out_root, "build", "compmgr-up-%s.config" % isa)
    log = os.path.join(logs, "compmgr-up-%s-%s.log" % (isa, scenario))
    env = dict(os.environ, AZOS_OUT=out_root, KCONFIG_CONFIG=cfg)
    select = ["%s=compmgr-budget-canary" % SELECT[isa]] if scenario == "budget-canary" else []
    for goal in (["defconfig-generic-sbc-%s-dev+qemu" % isa], ["build"] + select):
        with open(log + ".make", "wb") as out:
            r = subprocess.run(["make", "-C", repo] + goal, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        if r.returncode:
            print("make %s failed; log kept: %s.make" % (goal[0], log))
            return 1
    accel = "tcg"
    if isa == "aarch64" and subprocess.run([os.path.join(repo, "tools/dev/qemu_hvf.sh")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        accel = "hvf"
    console = boot(repo, env, select + ["QEMU_ACCEL=%s" % accel], log, int(os.environ.get("COMPMGR_UP_LIMIT", "300")))
    why = judge(console)
    if (why is None) == (scenario == "budget-canary"):
        print("%s; log kept: %s" % (why or "the canary boot has the manager up", log))
        return 1
    print("ok: %s" % (why or "the manager read its plan and started a component"))
    return 0


GOOD = "[compmgr] AzOS component manager\n[compmgr] start NAMESD.ELF tid=9 code=0 attempt=0\n"


def self_test():
    fails = []
    for name, console, red in (
        ("a good boot", GOOD, False),
        ("the plan does not map", "[compmgr] AzOS component manager\n[compmgr] cannot map the plan rc=-5\n", True),
        ("the plan does not read", "[compmgr] AzOS component manager\n[compmgr] cannot read the plan: Corrupt\n", True),
        ("the spawn is refused", "[MEM] spawn REFUSED: COMPMGR.ELF needs 33 pages, its budget is 32\n", True),
        ("no manager", "[SUP] boot\n", True),
        ("no start", "[compmgr] AzOS component manager\n", True),
        ("a start line without a task", "[compmgr] AzOS component manager\n[compmgr] start NAMESD.ELF\n", True),
        ("start then the spawn is refused", GOOD + "[compmgr] spawn-refused FSD.ELF tid=0 code=-12 attempt=0\n", True),
        ("start then give-up", GOOD + "[compmgr] give-up FSD.ELF tid=9 code=1 attempt=3\n", True),
    ):
        if (judge(console) is not None) != red:
            fails.append(name)
    for f in fails:
        print("FAIL: " + f)
    print("compmgr_up_row self-test: %s" % ("FAILED" if fails else "ok"))
    return 1 if fails else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in SELECT or (len(sys.argv) == 3 and sys.argv[2] != "budget-canary"):
        print(__doc__)
        return 2
    return run(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else "pass")


if __name__ == "__main__":
    sys.exit(main())
