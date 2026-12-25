#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The speed alarm: instructions per operation of the vsbench lanes against a base kept in the tree.

    bench_alarm.py check  <isa> [--part] <log>...                           against tools/bench/base/<isa>.tsv
    bench_alarm.py diff   <isa> <log before> <log after>                    one run against another: a branch against its base
    bench_alarm.py record <isa> --commit SHA --reason TEXT [--part] [--all] [--drop LANE]... <log>...
    bench_alarm.py canary <isa> <log>                                       the log of a kernel with `bench-slow-canary`
    bench_alarm.py --self-test

A log is a boot of the gate kernel (`bench-minimal`) under `-smp 1 -icount shift=0,sleep=off`, as
tools/bench/vsbench_alarm.sh makes it: there an instruction is a nanosecond, whatever the host is doing.
A lane's value is its `instr/op`, else its `ns/op`. A lane that waits (WAITS) has only the first.
`switches` is the count a lane prints of its context switches, per thousand operations.

Red: a lane over its limit (`limit`), one more switch, a lane of the base the run did not measure, a lane with
no base, a `FAIL rc=` line, and a gain of over 2 per cent that nobody recorded, which would hide a later loss.
`diff` has no record to keep: there a gain, a new lane and a lane that failed in both runs are printed, not red.
`record` moves only the rows `check` calls red (`--all`: every row), so small losses add up against the old value.
`--part`: the run was filtered (`VSBENCH_LANES`), so a lane it did not run is no loss.
A lane leaves the base only by `--drop`. Exit 0 green, 1 red, 2 a log or an argument that cannot be judged.
"""
import os
import re
import sys
import tempfile

BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "base")
ISAS = ("riscv64", "aarch64", "x86_64")
BANNER = "[BENCH] bench-minimal: only idle+autorun run; all other tasks parked"
VALUE = re.compile(r"\[VSBENCH\] azos (.+?) += +(\d+) ns/op")
INSTR = re.compile(r"\[VSBENCH\] azos (.+?) +pmc =.* (\d+) instr/op")
SWITCHES = re.compile(r"\[VSBENCH\] azos (.+?) switches = (\d+) over (\d+) ")
FINISHED = re.compile(r"\[VSBENCH\] (side=azos done|azos ctxsw-loaded =|ctxsw-loaded: |switch-loaded: REFUSED)")

# Two boots of one kernel differ by at most 2 per mille on these lanes, one instruction on the short ones.
PERMILLE, LONG_PERMILLE, LONG, FEW = 10, 5, 100_000, 3
GAIN_PERMILLE, DRIFT_PERMILLE = 20, 3
# The use of a handle that is already open: two boots give the same count, and every program pays a check added here.
CLOSE = {"cap-lookup": 4, "recv-call": 4}
# Per mille. `file-read-1m` is one copy; in the rest the disk or the scheduler's choice moves the work between boots.
OWN = {"file-read-1m": 1, "file-write 4K": 50, "switch-loaded": 50, "ctxsw-loaded": 50, "hackbench -T -p": 50}
# Their time holds the wait for a device or a child, so only the retired instructions are the kernel's.
WAITS = {"spawn+wait", "file-write 4K"}
NOT_JUDGED = (
    (re.compile(r"file-wr\+fsync"), "the time of the host's disk, and no instruction count"),
    (re.compile(r"(timer|periodic|sched-wake|cyclic|domain|scale)\b"), "a lateness, not a cost"),
    (re.compile(r"(tcp-bulk|nic-egress|net-pps|nicq)"), "tools/bench/net_lane_gate.py holds it"),
)
SLOWED = ("syscall-floor", "clock [call]", "ipc-roundtrip")
NOT_SLOWED = ("clock [rdtm]", "clock [vdso]")


class Refused(Exception):
    """A log or an argument that cannot be judged."""


def limit(lane, metric, base):
    """The largest loss that is not red."""
    if metric == "switches":
        return 0
    if lane in CLOSE:
        return CLOSE[lane]
    permille = OWN.get(lane, LONG_PERMILLE if base > LONG else PERMILLE)
    return max(FEW, base * permille // 1000)


def read_log(path):
    """({(lane, metric): value}, FAIL lines) of one boot."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read().replace("\r", "")
    if BANNER not in text:
        raise Refused(f"{path}: not a boot of the gate kernel (no bench-minimal line)")
    if not FINISHED.search(text):
        raise Refused(f"{path}: the run did not reach its last lane")
    name = lambda m: " ".join(m[1].split())  # noqa: E731
    ns = {name(m): int(m[2]) for m in VALUE.finditer(text)}
    instr = {name(m): int(m[2]) for m in INSTR.finditer(text)}
    floor = "syscall-floor"
    if floor not in ns:
        raise Refused(f"{path}: no {floor}")
    if floor in instr and abs(ns[floor] - instr[floor]) > 1:
        raise Refused(f"{path}: {ns[floor]} ns and {instr[floor]} instructions for one {floor}: not a counted boot (-icount shift=0)")
    out = {}
    for lane, value in ns.items():
        if any(pat.match(lane) for pat, _ in NOT_JUDGED):
            continue
        if lane in instr or lane not in WAITS:
            out[lane, "instr"] = instr.get(lane, value)
        else:
            out[lane, "instr"] = None
    for m in SWITCHES.finditer(text):
        out[name(m), "switches"] = int(m[2]) * 1000 // int(m[3])
    fails = [line.strip() for line in text.splitlines() if "[VSBENCH]" in line and "FAIL rc=" in line]
    return out, fails


def read_logs(paths):
    seen, fails = {}, []
    for p in paths:
        s, f = read_log(p)
        seen.update(s)
        fails += f
    return seen, fails


def base_path(isa):
    return os.path.join(BASE_DIR, f"{isa}.tsv")


def read_base(isa):
    """{(lane, metric): (value, commit, reason)}; an ISA nobody recorded has none."""
    rows = {}
    if not os.path.exists(base_path(isa)):
        return rows
    with open(base_path(isa), encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) != 5 or not cols[2].isdigit() or not all(cols) or (cols[0], cols[1]) in rows:
                raise Refused(f"{base_path(isa)}:{no}: want one `lane metric value commit reason` line a lane, got {line!r}")
            rows[cols[0], cols[1]] = (int(cols[2]), cols[3], cols[4])
    return rows


def write_base(isa, rows):
    os.makedirs(BASE_DIR, exist_ok=True)
    with open(base_path(isa), "w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                f"# The vsbench lanes of the gate kernel on {isa}, written by `tools/bench/bench_alarm.py record`: instructions per\n"
                "# operation, or context switches per thousand.\n"
                "# lane\tmetric\tvalue\tcommit measured\twhy it moved\n")
        for (lane, metric), (value, commit, reason) in sorted(rows.items()):
            f.write(f"{lane}\t{metric}\t{value}\t{commit}\t{reason}\n")


def judge(base, seen, part=False):
    """[(kind, lane, metric, before, now)], the kinds of WORDS, `same`, and `unrun` for a lane of the base a filtered run left out."""
    out = []
    for key in sorted(set(base) | set(seen)):
        lane, metric = key
        before, now = base.get(key), seen.get(key)
        if key not in seen:
            kind = "unrun" if part else "lost"
        elif now is None:
            kind = "uncounted"
        elif before is None:
            kind = "new"
        elif now > before + limit(lane, metric, before):
            kind = "over"
        elif before - now > max(limit(lane, metric, before), before * GAIN_PERMILLE // 1000) or (metric == "switches" and now < before):
            kind = "gain"
        elif abs(now - before) > max(1, before * DRIFT_PERMILLE // 1000):
            kind = "drift"
        else:
            kind = "same"
        out.append((kind, lane, metric, before, now))
    return out


RED, RED_DIFF = ("over", "gain", "lost", "new"), ("over", "lost")
WORDS = {"over": "SLOWER", "gain": "faster", "lost": "NOT MEASURED", "new": "nothing to compare with",
         "uncounted": "no instruction count in this run, not compared", "drift": "moved, inside its limit"}


def report(isa, verdicts, fails, reds=RED):
    """Prints what is not `same`; 1 when anything is red."""
    count = {}
    for kind, lane, metric, before, now in verdicts:
        count[kind] = count.get(kind, 0) + 1
        if kind in ("same", "unrun"):
            continue
        moved = ""
        if before is not None and now is not None:
            moved = f" ({now - before:+d}, {(now - before) * 1000 // max(before, 1):+d} per mille, limit {limit(lane, metric, before)})"
        show = lambda v: "-" if v is None else v  # noqa: E731
        print(f"bench_alarm: {isa} {'RED ' if kind in reds else ''}{WORDS[kind]}: {lane} {metric} {show(before)} -> {show(now)}{moved}")
    for line in fails:
        print(f"bench_alarm: {isa} RED a lane failed: {line}")
    red = bool(fails) or any(count.get(k) for k in reds)
    parts = ", ".join(f"{count[k]} {k}" for k in sorted(count))
    print(f"bench_alarm: {isa} {'RED' if red else 'ok'}: {parts or 'no lane'}")
    return int(red)


def values(rows):
    return {k: v[0] for k, v in rows.items()}


def record(isa, commit, reason, part, every, drop, logs):
    seen, fails = read_logs(logs)
    for line in fails:
        print(f"bench_alarm: {isa} no number to record: {line}")
    rows = read_base(isa)
    for lane in drop:
        gone = [k for k in rows if k[0] == lane]
        if not gone or any(k in seen for k in gone):
            raise Refused(f"--drop {lane}: " + ("the run still measures it" if gone else "the base has no such lane"))
        for k in gone:
            del rows[k]
    for kind, lane, metric, _, now in judge(values(rows), seen, part):
        if kind == "lost":
            raise Refused(f"the run did not measure {lane} ({metric}): repair the lane, or give it up with --drop")
        if now is not None and (every or kind in ("over", "gain", "new")):
            rows[lane, metric] = (now, commit, reason)
            print(f"bench_alarm: {isa} recorded {lane} {metric} {now}")
    write_base(isa, rows)
    return 0


def canary(isa, log):
    """0 when the slowed kernel is red on the lanes that enter it, and only the kernel's: a lane that does not enter it stays."""
    seen, fails = read_logs([log])
    base = values(read_base(isa))
    kinds = {lane: kind for kind, lane, metric, _, _ in judge(base, seen, part=True) if metric == "instr"}
    wrong = [f"{lane}: {kinds.get(lane, 'absent')}, want over" for lane in SLOWED if kinds.get(lane) != "over"]
    wrong += [f"{lane}: {kinds.get(lane, 'absent')}, want same" for lane in NOT_SLOWED if kinds.get(lane) not in ("same", "drift")]
    for w in wrong + fails:
        print(f"bench_alarm: {isa} canary: {w}")
    print(f"bench_alarm: {isa} canary {'NOT CAUGHT' if wrong or fails else 'caught'}")
    return int(bool(wrong or fails))


def parse_record(args):
    opts, drop, logs, part, every = {}, [], [], False, False
    it = iter(args)
    for a in it:
        if a in ("--commit", "--reason", "--drop"):
            v = " ".join(next(it, "").split())
            if a == "--drop":
                drop.append(v)
            else:
                opts[a] = v
        elif a == "--all":
            every = True
        elif a == "--part":
            part = True
        elif a.startswith("-"):
            raise Refused(f"unknown option {a}")
        else:
            logs.append(a)
    if not opts.get("--commit") or not opts.get("--reason") or not logs:
        raise Refused("record needs --commit, --reason and a log: a base says what it was measured on and why it moved")
    return opts["--commit"], opts["--reason"], part, every, drop, logs


def run(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) < 3 or argv[1] not in ISAS:
        print(__doc__, file=sys.stderr)
        return 2
    mode, isa, rest = argv[0], argv[1], argv[2:]
    try:
        if mode == "check":
            seen, fails = read_logs([a for a in rest if a != "--part"])
            return report(isa, judge(values(read_base(isa)), seen, "--part" in rest), fails)
        if mode == "diff" and len(rest) == 2:
            before, old_fails = read_log(rest[0])
            seen, fails = read_log(rest[1])
            for line in fails:
                if line in old_fails:
                    print(f"bench_alarm: {isa} failed in both runs: {line}")
            known = {k: v for k, v in before.items() if v is not None}
            return report(isa, judge(known, seen), [f for f in fails if f not in old_fails], RED_DIFF)
        if mode == "record":
            return record(isa, *parse_record(rest))
        if mode == "canary" and len(rest) == 1:
            return canary(isa, rest[0])
    except (Refused, OSError) as e:
        print(f"bench_alarm: {isa}: {e}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


def self_test():
    global BASE_DIR
    bad = []
    lanes = {"syscall-floor": 460, "clock  [call]": 1009, "clock  [vdso]": 251, "clock  [rdtm]": 4, "ipc-roundtrip": 2800,
             "fork+exit": 288867, "ioring-nop  x1 ": 1745, "cap-lookup": 809}

    def log(name, change=None, pmc=True, spawn=(938840, 850220), switches=1000, extra="", banner=True, done=True, skew=0):
        path = os.path.join(BASE_DIR, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write((BANNER + "\r\n") if banner else "\r\n")
            for lane, v in {**lanes, **(change or {})}.items():
                if v is None:
                    continue
                f.write(f"[ML] noise [VSBENCH] azos {lane} = {v} ns/op (1.00x floor)\r\n")
                if pmc:
                    f.write(f"[VSBENCH] azos {lane} pmc = {v} cyc/op {v + skew} instr/op\r\n")
            f.write(f"[VSBENCH] azos spawn+wait   = {spawn[0]} ns/op (1.00x floor)\n")
            if spawn[1]:
                f.write(f"[VSBENCH] azos spawn+wait   pmc = {spawn[0]} cyc/op {spawn[1]} instr/op\n")
            f.write(f"[VSBENCH] azos ipc-roundtrip switches = {switches} over 500 round trips, 1400 ns per SWITCH\n")
            f.write("[VSBENCH] azos sched-wake p99 = 10300 ns/op (22x floor)\n[VSBENCH] azos file-wr+fsync = 9 ns/op (1x floor)\n")
            f.write(extra + ("[VSBENCH] side=azos done\n" if done else ""))
        return path

    def case(name, want, *argv):
        keep, sys.stdout, sys.stderr = (sys.stdout, sys.stderr), open(os.devnull, "w"), open(os.devnull, "w")
        try:
            got = run(list(argv))
        finally:
            sys.stdout.close()
            sys.stderr.close()
            sys.stdout, sys.stderr = keep
        print(f"  {'ok  ' if got == want else 'FAIL'} {name}")
        if got != want:
            bad.append(f"{name}: got {got}, want {want}")

    home = BASE_DIR
    with tempfile.TemporaryDirectory() as BASE_DIR:
        why = ("--commit", "abc", "--reason", "first base")
        base = log("base")
        case("a lane with no base is red", 1, "check", "riscv64", base)
        case("a base needs its reason", 2, "record", "riscv64", "--commit", "abc", base)
        case("record", 0, "record", "riscv64", *why, base)
        case("the run it came from is green", 0, "check", "riscv64", base)
        case("another ISA has its own base", 1, "check", "aarch64", base)
        case("the noise of two boots is green", 0, "check", "riscv64", log("noise", {"ipc-roundtrip": 2805, "syscall-floor": 461}))
        case("a call 5 instructions dearer is red", 1, "check", "riscv64", log("floor", {"syscall-floor": 465}))
        case("one per cent and a half on an IPC round trip is red", 1, "check", "riscv64", log("ipc", {"ipc-roundtrip": 2842}))
        case("six per mille on a long lane is red", 1, "check", "riscv64", log("fork", {"fork+exit": 290700}))
        case("the use of a handle 5 instructions dearer is red", 1, "check", "riscv64", log("handle", {"cap-lookup": 814}))
        case("one more switch is red", 1, "check", "riscv64", log("switch", switches=1001))
        case("a lane that vanished is red", 1, "check", "riscv64", log("gone", {"ipc-roundtrip": None}))
        case("a failed lane is red", 1, "check", "riscv64", log("failed", extra="[VSBENCH] getrandom-16: FAIL rc=-1\n"))
        case("a gain nobody recorded is red", 1, "check", "riscv64", log("faster", {"ipc-roundtrip": 2500}))
        case("a longer wait is not a cost", 0, "check", "riscv64", log("wait", spawn=(1438840, 850220)))
        case("a dearer spawn is red whatever it waited", 1, "check", "riscv64", log("spawn", spawn=(938840, 870220)))
        case("a spawn with no count is not compared", 0, "check", "riscv64", log("uncounted", spawn=(1438840, 0)))
        case("a CPU with no counters is judged on its time", 1, "check", "riscv64", log("nopmc", {"syscall-floor": 480}, pmc=False))
        case("a host-timed boot is refused", 2, "check", "riscv64", log("timed", skew=40))
        case("another kernel's boot is refused", 2, "check", "riscv64", log("product", banner=False))
        case("a run cut short is refused", 2, "check", "riscv64", log("cut", done=False))
        part = log("part", {"ipc-roundtrip": None})
        case("a filtered run is judged on what it ran", 0, "check", "riscv64", "--part", part)
        case("and on nothing less when it does not say so", 1, "check", "riscv64", part)
        slow = log("slow", {"syscall-floor": 560, "clock  [call]": 1109, "ipc-roundtrip": 3000})
        case("two runs: the slower is red", 1, "diff", "riscv64", base, slow)
        case("two runs: the same is green", 0, "diff", "riscv64", base, base)
        case("the slowed kernel is caught", 0, "canary", "riscv64", slow)
        case("a kernel as fast as the base is no catch", 1, "canary", "riscv64", base)
        case("a run slowed as a whole is no catch", 1, "canary", "riscv64",
             log("all", {"syscall-floor": 560, "clock  [call]": 1109, "ipc-roundtrip": 3000, "clock  [vdso]": 351}))
        case("record keeps a loss inside the limit", 0, "record", "riscv64", "--commit", "def", "--reason", "x", log("creep1", {"ipc-roundtrip": 2820}))
        case("so the loss after it is red", 1, "check", "riscv64", log("creep2", {"ipc-roundtrip": 2840}))
        case("record of a run that lost a lane is refused", 2, "record", "riscv64", *why, log("lost", {"ipc-roundtrip": None}, switches=1000))
        case("two runs: a gain is not red", 0, "diff", "riscv64", slow, base)
        failed = log("failed2", extra="[VSBENCH] x: FAIL rc=-1\n")
        case("two runs: a lane that failed in both is not the change's", 0, "diff", "riscv64", failed, failed)
        case("two runs: a lane that fails now is red", 1, "diff", "riscv64", base, failed)
        case("two runs: a lane lost is red", 1, "diff", "riscv64", base, log("lost2", {"ipc-roundtrip": None}))
        case("--drop of a lane still measured is refused", 2, "record", "riscv64", *why, "--drop", "ipc-roundtrip", base)
        case("record a wide lane", 0, "record", "riscv64", *why, log("disk1", {"file-write 4K": 489383}))
        case("a gain inside a wide lane's noise is green", 0, "check", "riscv64", log("disk2", {"file-write 4K": 475842}))
    BASE_DIR = home
    for isa in ISAS:
        try:
            read_base(isa)
        except Refused as e:
            bad.append(str(e))
    for b in bad:
        print(f"bench_alarm self-test: {b}", file=sys.stderr)
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
