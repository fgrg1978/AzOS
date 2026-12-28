#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""stress_row.py — the gate's `stress:` rows: races on every CPU of a real kernel.

    stress_row.py <riscv64|aarch64|x86_64> <scenario> [SEED]   (AZOS_OUT and CI_LOG_DIR optional)
    stress_row.py --self-test                                  the judge on made-up consoles

In the gate's output directory: `make defconfig-generic-sbc-<isa>-dev+qemu+stress`, `make build`, `make qemu`. The
overlay (config/fragments/overlays/stress.frag) starts STRESS.ELF (userspace/tests/stress) on four CPUs. A run passes when
every phase it was built for says PASS, the program ends with no failure, the kernel reports nothing and no other
program the component manager started dies.

`pass` is the short run. `night` is the long one: an hour, with lockdep in every lock and the allocator's checks on, and a
seed of the day unless SEED is given. A failure prints the seed; the same seed makes the program choose the same again.
A canary puts one defect back and passes only when its own phase is red and every phase before it is green.
"""
import datetime
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import out_dir  # noqa: E402
from compmgr_up_row import FAULT, program_died  # noqa: E402
from reclaim_row import boot  # noqa: E402

PHASES = ("map", "lent", "life", "ring", "calls")
CHECKS = "CONFIG_LOCKDEP_Y=y,CONFIG_PMM_BAD_FREE_HALT=y,CONFIG_PMM_PAGE_OWNER=y,CONFIG_PMM_TYPE_ZONES=y,CONFIG_KHEAP_GUARD_Y=y"

LENT_ONLY = "CONFIG_ASID_BITS=3,CONFIG_STRESS_PHASES=2"

# name: (kernel selection, command line, the phase that must be red)
SCENARIOS = {
    "pass": ("", "", None),
    # Seven ASIDs: a round or two of the lent phase is a rollover, and the CPUs still get to one generation between two.
    # With three they hardly ever do: each shootdown is then of every ASID, and hides a CPU that runs under an old one.
    "few-asids": ("CONFIG_ASID_BITS=3", "", None),
    # A first entry to user mode loads the root word it was handed. The lent phase alone, for the whole run: a process's own
    # unmap misses such a CPU too, and the map phase before would be red.
    "handed-root-canary": (LENT_ONLY, "canary=entry-root-as-handed", "lent"),
    # Its control: the same kernel, seed and time without the canary. The two together say what makes the phase red.
    "lent-few-asids": (LENT_ONLY, "", None),
    "night": ("CONFIG_STRESS_SECONDS=3600," + CHECKS, "", None),
    # An unmap invalidates the translations of its own CPU alone.
    "map-canary": ("tlb-local-only", "", "map"),
    "lent-canary": ("", "canary=shm-revoke-skip", "lent"),
    # An exit goes on with the CPU it began on: the kernel stops in this phase.
    "life-canary": ("exit-stale-hart-canary", "", "life"),
    "ring-canary": ("", "canary=ring-child-end-silent", "ring"),
    "calls-canary": ("", "canary=ipc-no-peer-died", "calls"),
    "wake-canary": ("futex-wake-noop-canary", "", "calls"),
}

# What the console says when a canary is red for its own reason, one of these at least. A CPU left under an ASID that is
# another space's by now uses that space's pages: an access outlives the revoke, or a child finds its count changed, or ends
# in another way than it was told. A child that hangs, does not start or finds no region, books that do not add up and a
# kernel that stops have too many other causes to count alone.
SAYS = {"handed-root-canary": r"\[STRESS\] FAIL lent: (?:read after the revoke|a store after the revoke|a store was lost|"
                              r"exit got=(?!%d\b))" % (2**64 - 1)}
# QEMU's TCG drops a page under every ASID, so the defect is not there to see and a pass says nothing.
HVF_ONLY = ("few-asids", "handed-root-canary", "lent-few-asids")

STOPPED = r"\[FATAL\]|(?i:panic)|AARCH64-TRAP\] unhandled"
ENDED = re.compile(r"\[STRESS\] done failures=\d+|" + STOPPED)
KERNEL = re.compile("(?:" + STOPPED + r").*|lockdep: (?!hold |violations=0 )(?!.*\(note[,)]).*")


def judge(console):
    """(phases it was built for, those that passed or None before the program ran, why the run is no pass or None)."""
    text = console.replace("\r", "").replace("\0", "")
    start = re.search(r"\[STRESS\] start seed=(\d+) seconds=\d+ phases=(\d+) cpus=(\d+)", text)
    if not start:
        return [], None, "the program never started"
    wanted = [p for i, p in enumerate(PHASES) if int(start[2]) >> i & 1]
    passed = [p for p in wanted if re.search(r"\[STRESS\] %s PASS rounds=[1-9]" % p, text)]
    why = []
    if int(start[3]) < 4:
        why.append("%s CPUs, not 4" % start[3])
    kernel = KERNEL.search(text)
    if kernel:
        why.append("the kernel: " + kernel[0][:160])
    died = program_died(text, own=("STRESS.ELF",))
    if died:
        why.append("a program of the plan died: " + died[:160])
    why += re.findall(r"\[STRESS\] (.*\bFAIL\b.*)", text)[:4]
    if passed != wanted:
        why.append("no PASS of " + " ".join(p for p in wanted if p not in passed))
    if not re.search(r"\[STRESS\] done failures=0 ", text):
        why.append("the run did not end well")
    return wanted, passed, "seed=%s: %s" % (start[1], "; ".join(why)) if why else None


def verdict(console, red, says=""):
    """What is wrong with the row, or None."""
    wanted, passed, why = judge(console)
    if red is None or passed is None:
        return why
    if red not in wanted:
        return "the run has no phase %s" % red
    before = wanted[:wanted.index(red)]
    if passed[:len(before)] != before:
        return "the canary broke a phase before %s: %s" % (red, why)
    if red in passed:
        return "the canary left %s green" % red
    if why and not re.search(says, console):
        return "%s is red for another reason: %s" % (red, why)
    return None if why else "nothing went red"


def run(isa, scenario, seed):
    select, cmdline, red = SCENARIOS[scenario]
    if scenario == "night" and seed is None:
        seed = datetime.date.today().toordinal()
    if seed is not None:
        select = ",".join(filter(None, [select, "CONFIG_STRESS_SEED=%d" % seed]))
    repo = str(azos_tools.ROOT)
    hvf = [os.path.join(repo, "tools/dev/qemu_hvf.sh")]
    accel = "tcg"
    if isa == "aarch64" and subprocess.run(hvf, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        accel = "hvf"
    if scenario in HVF_ONLY and accel != "hvf":
        print("%s needs aarch64 on a host with HVF" % scenario)
        return 1
    # The nightly rows run without the gate's environment.
    out_root = os.environ.get("AZOS_OUT") or str(out_dir.out_root())
    logs = os.environ.get("CI_LOG_DIR") or os.path.join(out_root, "build")
    os.makedirs(os.path.join(out_root, "build"), exist_ok=True)
    os.makedirs(logs, exist_ok=True)
    log = os.path.join(logs, "stress-%s-%s.log" % (isa, scenario))
    env = dict(os.environ, AZOS_OUT=out_root, KCONFIG_CONFIG=os.path.join(out_root, "build", "stress-%s.config" % isa))
    sel = {"riscv64": "RISCV64_SELECT", "aarch64": "AARCH64_SELECT", "x86_64": "X86_64_SELECT"}[isa]
    selection = "%s=%s" % (sel, select)
    for goal in (["defconfig-generic-sbc-%s-dev+qemu+stress" % isa], ["build", selection]):
        with open(log + ".make", "wb") as out:
            r = subprocess.run(["make", "-C", repo] + goal, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        if r.returncode:
            print("make %s failed; log kept: %s.make" % (goal[0], log))
            return 1
    # Past the run itself: the boot, and one hang the program waits out before it says so.
    limit = (3600 if scenario == "night" else 60) + 300
    console, refusal = boot(repo, env, selection, cmdline, accel, log, limit, ENDED)
    why = refusal or verdict(console, red, SAYS.get(scenario, ""))
    if why:
        print("%s; log kept: %s" % (why, log))
        return 1
    print("ok" if red is None else "ok: %s went red" % red)
    return 0


def self_test():
    fails = []

    def expect(name, console, red, good, says=""):
        why = verdict(console, red, says)
        if (why is None) != good:
            fails.append("%s: %s" % (name, why))

    def console(red=(), phases=31, cpus=4, done=None, extra=""):
        on = [p for i, p in enumerate(PHASES) if phases >> i & 1]
        lines = ["[STRESS] start seed=7 seconds=40 phases=%d cpus=%d" % (phases, cpus), extra]
        lines += ["[STRESS] %s %s rounds=3 seed=7" % (p, "FAIL" if p in red else "PASS") for p in on]
        lines.append("[STRESS] done failures=%d seed=7" % (len(red) if done is None else done))
        return "\r\n".join(lines) + "\r\n"

    expect("good", console(), None, True)
    expect("some phases", console(phases=5), None, True)
    expect("one CPU", console(cpus=1), None, False)
    expect("a red phase", console(red=("ring",)), None, False)
    expect("a child's failure", console(extra="[STRESS] FAIL life: exit got=1 want=2"), None, False)
    expect("a failure count", console(done=1), None, False)
    expect("no end", console().split("[STRESS] done")[0], None, False)
    expect("no round", console().replace("map PASS rounds=3", "map PASS rounds=0"), None, False)
    expect("a lockdep report", console(extra="lockdep: cycle A -> B -> A"), None, False)
    expect("a lockdep note", console(extra="lockdep: order (note, raw) A -> B"), None, True)
    expect("a lockdep count", console(extra="# lockdep: violations=0 notes=2"), None, True)
    expect("a panic", console(extra="[FATAL] kernel page fault"), None, False)
    plan = "[compmgr] start STRESS.ELF tid=24 code=0 attempt=0\n[compmgr] start PKGD.ELF tid=39 code=0 attempt=0\n"
    expect("a system program's fault", console(extra=plan + FAULT % "PKGD.ELF"), None, False)
    expect("a fault the phases provoke", console(extra=plan + FAULT % "STRESS.ELF"), None, True)
    expect("nothing", "", None, False)
    expect("canary red", console(red=("ring",)), "ring", True)
    expect("canary stops the kernel", console().split("[STRESS] life")[0] + "[FATAL] stop\n", "life", True)
    expect("canary green", console(), "ring", False)
    expect("canary breaks an earlier phase", console(red=("map", "ring")), "ring", False)
    expect("canary, no boot", "", "map", False)
    root = SAYS["handed-root-canary"]
    late = "[STRESS] FAIL lent: a store after the revoke revoked=1 still=0"
    expect("canary's one phase", console(red=("lent",), phases=2, extra=late), "lent", True, root)
    expect("canary's one phase green", console(phases=2), "lent", False, root)
    for symptom in ("read after the revoke count=5", "a store was lost got=9 want=4", "exit got=536936448 want=0"):
        expect("canary: " + symptom, console(red=("lent",), phases=2, extra="[STRESS] FAIL lent: " + symptom), "lent", True, root)
    expect("canary's child hangs", console(red=("lent",), phases=2, extra="[STRESS] FAIL lent: exit got=%d want=0" % (2**64 - 1)), "lent", False, root)
    expect("canary: a hung child's region", console(red=("lent",), phases=2, extra="[STRESS] FAIL lent: a region died before its last holder"), "lent", False, root)
    expect("canary red for no child", console(red=("lent",), phases=2, extra="[STRESS] FAIL lent: no child rc=1"), "lent", False, root)
    expect("canary's phase left out", console(red=("ring",), phases=8), "lent", False)
    expect("canary breaks the phase before", console(red=("map", "lent"), extra=late), "lent", False, root)
    for f in fails:
        print("FAIL: " + f)
    print("stress_row self-test: %s" % ("FAILED" if fails else "ok"))
    return 1 if fails else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("riscv64", "aarch64", "x86_64") or sys.argv[2] not in SCENARIOS:
        print(__doc__)
        return 2
    return run(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) == 4 else None)


if __name__ == "__main__":
    sys.exit(main())
