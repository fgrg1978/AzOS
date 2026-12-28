#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""compmgr_up_row.py — the gate's `compmgr up:` rows: the manager starts what the plan lists.

    compmgr_up_row.py <riscv64|aarch64|x86_64> [idle|poll-canary|settled-lie-canary|budget-canary]
    compmgr_up_row.py --self-test                                the judge on made-up consoles

What the owner types, in the gate's output directory: `make
defconfig-generic-sbc-<isa>-dev+qemu` (no overlay), `make build`, `make qemu`.
The manager must report that every plan row has started or is dormant, and no
program it started may fault or be started again.
`budget-canary` builds the kernel with the manager limited to one topology page
(topology feature compmgr-budget-canary): the row passes only when that boot is
refused for its budget and OTA leaves the boot unconfirmed.
"""
import os
import re
import signal
import subprocess
import sys
import time

BAD = (
    re.compile(r"KERNEL PANIC"),
    re.compile(r"\[compmgr\] cannot (map|read) the plan"),
    re.compile(r"\[MEM\] spawn REFUSED: COMPMGR\.ELF"),
    re.compile(r"^\[compmgr\] (spawn-refused|unstartable|give-up|escalate|safe-state|view-rejected) \S+", re.M),
)
SETTLED = re.compile(
    r"^\[compmgr\] settled started=([0-9]+) dormant=([0-9]+) "
    r"blocked=([0-9]+) unstartable=([0-9]+) of=([0-9]+)(?: pending=[0-9]+)?(?: unneeded=([0-9]+))?\n", re.M
)
STARTED = re.compile(r"\[compmgr\] (?:re)?start (\S+) tid=[0-9]+")
DIED = re.compile(
    r"\[PAGE FAULT\] CPU [0-9]+ .*\btask=(\S+)\)|\[TRAP\] Killing user task '([^']+)'|"
    r"\[compmgr\] (?:restart|give-up) (\S+) tid=.*"
)
# Seconds after the summary: the last programs of the plan make their first calls then.
FIRST_CALLS_S = 5
SAMPLE = re.compile(r"\[compmgr-idle\] tid=([1-9][0-9]*) at_ns=([0-9]+) wakes=([0-9]+)")
IDLE = ("idle", "poll-canary")
CANARY = {"poll-canary": "CONFIG_COMPMGR_POLL_CANARY=y", "settled-lie-canary": "CONFIG_COMPMGR_SETTLED_LIE_CANARY=y"}
SELECT = {"riscv64": "RISCV64_SELECT", "aarch64": "AARCH64_SELECT", "x86_64": "X86_64_SELECT"}


def program_died(console, own=()):
    """The first line on which a program the manager started dies, those of `own` apart, or None."""
    started = set(STARTED.findall(console)) - set(own)
    return next((m[0] for m in DIED.finditer(console) if (m[1] or m[2] or m[3]) in started), None)


def judge(console):
    """Why the manager is not up, or None."""
    text = console.replace("\r", "").replace("\0", "")
    for bad in BAD:
        m = bad.search(text)
        if m:
            return "the console says `%s`" % m.group(0)
    banner = "[compmgr] AzOS component manager"
    if banner not in text:
        return "no `[compmgr] AzOS component manager` banner"
    if text.count(banner) != 1:
        return "the manager restarted during the boot"
    summary = SETTLED.search(text, text.index(banner) + len(banner))
    if not summary:
        return "the manager did not report a settled plan"
    started, dormant, blocked, unstartable, total, unneeded = map(int, summary.groups("0"))
    if blocked or unstartable or started + dormant + unneeded != total:
        return "incomplete plan: %s" % summary.group().strip()
    died = program_died(text)
    return "a program of the plan died: `%s`" % died if died else None


def budget_refusal(console):
    return ("[MEM] spawn REFUSED: COMPMGR.ELF needs " in console
            and "the component manager stays down" in console
            and "[OTA] Boot marked good" not in console)


def idle_window(text, ns=5_000_000_000):
    """(guest ns, Domain wake delta) for the first quiet window, None until complete."""
    summary = SETTLED.search(text)
    if not summary:
        return None
    why = judge(text)
    if why:
        raise ValueError(why)
    if "[compmgr] no event port" in text:
        raise ValueError("the manager has no event port")
    first = previous = None
    for line in text[summary.end():].splitlines(keepends=True):
        if not line.endswith("\n"):
            break
        if line.startswith("[compmgr] "):
            # A child can finish startup after the plan settles. Begin the
            # quiet interval again after any such event.
            first = None
            continue
        if not line.startswith("[compmgr-idle]"):
            continue
        sample = SAMPLE.fullmatch(line[:-1])
        if not sample:
            raise ValueError("invalid manager wake sample")
        tid, at, wakes = map(int, sample.groups())
        if previous and (tid != previous[0] or at <= previous[1] or wakes < previous[2]):
            raise ValueError("manager changed or its wake samples went backwards")
        previous = (tid, at, wakes)
        if first is None:
            first = previous
        elif at - first[1] >= ns:
            return at - first[1], wakes - first[2]
    return None


def verdict(text, scenario):
    why = judge(text)
    if scenario == "budget-canary":
        if budget_refusal(text):
            return None
        return "expected the manager's budget refusal and OTA withholding confirmation"
    if scenario == "settled-lie-canary":
        summary = SETTLED.search(text)
        if why and why.startswith("incomplete plan:") and summary and int(summary[3]) == 1:
            started, dormant, _, unstartable, total, unneeded = map(int, summary.groups("0"))
            if unstartable == 0 and started + dormant + unneeded == total:
                return None
        return why or "the judge accepted the false summary"
    if why or scenario not in IDLE:
        return why
    try:
        window = idle_window(text)
    except ValueError as e:
        return str(e)
    if window is None:
        return "missing a five-second window of manager wake samples"
    elapsed, wakes = window
    print(f"COMPMGR.ELF: {wakes} wakes in {elapsed} ns")
    if (wakes != 0) != (scenario == "poll-canary"):
        return f"unexpected idle wake count {wakes}"
    return None


def boot(repo, env, args, log, limit, idle, canary):
    with open(log, "wb") as out:
        p = subprocess.Popen(["make", "-C", repo, "qemu"] + args, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    marker = os.path.join(os.environ["GATE_PGROUP_DIR"], str(p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
    if marker:
        open(marker, "w").close()
    end = time.monotonic() + limit
    try:
        while time.monotonic() < end and p.poll() is None:
            with open(log, "rb") as f:
                text = f.read().decode("utf-8", "replace").replace("\r", "").replace("\0", "")
            if canary:
                finished = budget_refusal(text) or "[OTA] Boot marked good" in text
            else:
                try:
                    finished = idle_window(text) is not None if idle else SETTLED.search(text)
                except ValueError:
                    finished = True
            if finished or any(b.search(text) for b in BAD):
                time.sleep(1 if idle or canary else FIRST_CALLS_S)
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
        return f.read().decode("utf-8", "replace").replace("\r", "").replace("\0", "")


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
    settings = [CANARY[scenario]] if scenario in CANARY else []
    if scenario in IDLE:
        # A watch per child (at most 24) and one for lazy activation.
        settings.extend(["CONFIG_CANARY_RUNTIME=y", "CONFIG_INSPECT=y", "CONFIG_WAKE_RING_ENTRIES=32",
                         "CONFIG_DOMAIN_DEATH_NOTICE=y", "CONFIG_MAX_PORT_SOURCES=32"])
    with open(log + ".make", "wb") as out:
        def prepare(cmd):
            return subprocess.run(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=subprocess.STDOUT).returncode == 0

        if not prepare(["make", "defconfig-generic-sbc-%s-dev+qemu" % isa]):
            print("defconfig failed; log kept: %s.make" % log)
            return 1
        if settings:
            fixture = os.path.join(out_root, "build", "compmgr-%s-%s.config" % (isa, scenario))
            if not prepare([sys.executable, "tools/build/kconfig_to_cargo.py", "--select", ",".join(settings),
                            "--out", fixture, cfg]):
                print("fixture configuration failed; log kept: %s.make" % log)
                return 1
            env["KCONFIG_CONFIG"] = fixture
        if not prepare(["make", "build"] + select):
            print("build failed; log kept: %s.make" % log)
            return 1
    accel = "tcg"
    if isa == "aarch64" and subprocess.run([os.path.join(repo, "tools/dev/qemu_hvf.sh")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        accel = "hvf"
    args = select + ["QEMU_ACCEL=%s" % accel]
    if scenario in IDLE:
        args.append("QEMU_CMDLINE=canary=compmgr-wake-sample")
    console = boot(repo, env, args, log, int(os.environ.get("COMPMGR_UP_LIMIT", "300")), scenario in IDLE, scenario == "budget-canary")
    why = verdict(console, scenario)
    if why:
        print("%s; log kept: %s" % (why, log))
        return 1
    print("ok: %s" % scenario)
    return 0


BANNER = "[compmgr] AzOS component manager\n"
START = "[compmgr] start NAMESD.ELF tid=9 code=0 attempt=0\n"
GOOD = BANNER + START + "[compmgr] settled started=1 dormant=19 blocked=0 unstartable=0 of=20\n"


FAULT = "[PAGE FAULT] CPU 2 - read/exec at 0x20010008 (pc=0x20010008, tid=9, task=%s)\n"


def self_test():
    fails = []
    for name, console, red in (
        ("a good boot", GOOD, False),
        ("all dormant", BANNER + "[compmgr] settled started=0 dormant=20 blocked=0 unstartable=0 of=20\n", False),
        ("only the first start", BANNER + START, True),
        ("one of twenty", BANNER + START + "[compmgr] settled started=1 dormant=0 blocked=0 unstartable=0 of=20\n", True),
        ("blocked row", GOOD.replace("blocked=0", "blocked=1"), True),
        ("unstartable row", GOOD.replace("unstartable=0", "unstartable=1"), True),
        ("two unneeded rows", GOOD.replace("of=20", "of=22 unneeded=2"), False),
        ("two unneeded, one missing", GOOD.replace("of=20", "of=23 unneeded=2"), True),
        ("a row with nothing to do", GOOD.replace("of=20", "of=21 unneeded=1"), False),
        ("a row with nothing to do, not counted", GOOD.replace("of=20", "of=20 unneeded=1"), True),
        ("a pending row beside it", GOOD.replace("of=20", "of=22 pending=1 unneeded=1"), True),
        ("truncated summary", GOOD.rstrip("\n"), True),
        ("the plan does not map", "[compmgr] AzOS component manager\n[compmgr] cannot map the plan rc=-5\n", True),
        ("the plan does not read", "[compmgr] AzOS component manager\n[compmgr] cannot read the plan: Corrupt\n", True),
        ("the spawn is refused", "[MEM] spawn REFUSED: COMPMGR.ELF needs 33 pages, its budget is 32\n", True),
        ("no manager", "[SUP] boot\n", True),
        ("no start", "[compmgr] AzOS component manager\n", True),
        ("a start line without a task", "[compmgr] AzOS component manager\n[compmgr] start NAMESD.ELF\n", True),
        ("start then the spawn is refused", GOOD + "[compmgr] spawn-refused FSD.ELF tid=0 code=-12 attempt=0\n", True),
        ("start then give-up", GOOD + "[compmgr] give-up FSD.ELF tid=9 code=1 attempt=3\n", True),
        ("a program faults", GOOD + FAULT % "NAMESD.ELF", True),
        ("a program faults before the summary", BANNER + START + FAULT % "NAMESD.ELF" + GOOD[len(BANNER + START):], True),
        ("a program traps", GOOD + "[TRAP] Killing user task 'NAMESD.ELF' (tid 9)\n", True),
        ("a restart behind the prompt", GOOD + "azos$ [compmgr] restart NAMESD.ELF tid=12 code=1 attempt=1\n", True),
        ("a program the shell ran faults", GOOD + FAULT % "LXHELLO.ELF", False),
    ):
        if (judge(console) is not None) != red:
            fails.append(name)
    refused = "[MEM] spawn REFUSED: COMPMGR.ELF needs 55 pages, its budget is 32\n"
    withheld = "[SUP] the component manager stays down: resetting, this boot counts as failed\n"
    if not budget_refusal(refused + withheld) or any(budget_refusal(log) for log in
            ("", refused, withheld, refused + withheld + "[OTA] Boot marked good (slot=A)")):
        fails.append("a refused first start must count as a lost manager")
    start = "[compmgr-idle] tid=3 at_ns=100 wakes=7\n"
    end = "[compmgr-idle] tid=3 at_ns=5000000100 wakes=7\n"
    quiet = GOOD + start + end
    polling = GOOD + start + end.replace("wakes=7", "wakes=257")
    for name, scenario, console, red in (
        ("quiet window", "idle", quiet, False),
        ("polling manager", "idle", polling, True),
        ("polls detected", "poll-canary", polling, False),
        ("polls missing", "poll-canary", quiet, True),
        ("truncated window", "idle", GOOD + start, True),
        ("pre-settle samples", "idle", start + end + GOOD, True),
        ("manager replaced", "idle", GOOD + start + end.replace("tid=3", "tid=4"), True),
        ("child exit", "idle", GOOD + start + "[compmgr] exit A.ELF tid=9 code=0 attempt=0\n" + end, True),
        ("quiet after exit", "idle", GOOD + "[compmgr] exit A.ELF tid=9 code=0 attempt=0\n" + start + end, False),
        ("lie detected", "settled-lie-canary", GOOD.replace("blocked=0", "blocked=1"), False),
        ("lie missing", "settled-lie-canary", GOOD, True),
        ("unrelated refusal", "settled-lie-canary", BANNER + START, True),
    ):
        if (verdict(console, scenario) is not None) != red:
            fails.append(name)
    for f in fails:
        print("FAIL: " + f)
    print("compmgr_up_row self-test: %s" % ("FAILED" if fails else "ok"))
    return 1 if fails else 0


def main():
    if sys.argv[1:] == ["--check-log"]:
        why = judge(sys.stdin.read())
        if why:
            print(why)
        return int(why is not None)
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in SELECT or (len(sys.argv) == 3 and sys.argv[2] not in (*IDLE, "settled-lie-canary", "budget-canary")):
        print(__doc__)
        return 2
    return run(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else "pass")


if __name__ == "__main__":
    sys.exit(main())
