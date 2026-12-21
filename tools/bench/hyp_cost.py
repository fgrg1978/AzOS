#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the EL1/EL2 split costs, read from the logs of a split and a hosted boot.

Two kinds of lane, both under TCG with `-icount shift=0,sleep=off` (one
virtual nanosecond per instruction, so ns/op is instructions per op):

* monitor lanes, printed by the kernel feature `hyp-cost-probe`
  (kernel/src/entry/aarch64/ext/hyp_cost.rs) as
  `[HYP] cost: <lane>: <ops> ops, <before> ticks before, <after> ticks after[, <n> entries]`:
  the same code path timed before the image lock and after the last lock. In a
  split image `after` carries the monitor and `n` is the EL2 entries the
  monitor served during it; a hosted image has no monitor, prints no `n`, and
  its pair is the control.
* system lanes, the ring-3 vsbench lanes of both images, same QEMU line.

A split image's monitor lanes are judged by structure, not by time: under
`-icount` a trap costs only the monitor's instructions, so a ratio proves
nothing. A lane must reach the monitor as often as its ops say; the ticks are
information, and a hosted image's pair is only checked to be flat.

`check` judges one boot, `compare` judges a pair and prints the table.
Every performance bound (the control band, the syscall-floor ratio, the per-lane
instruction ceilings) is a row of `hyp_cost_ceilings.tsv`, never a literal here:
`lint-ceilings` refuses one, and `record` writes the per-lane rows from a split
boot with the table's own margin. A lane without a recorded ceiling is reported
as SKIP, not passed.

Exit status 0: every claim held; 1: one did not; 2: a log is unusable.
"""
import ast
import os
import re
import sys

COST = re.compile(r"\[HYP\] cost: ([a-z0-9-]+): (?:no number|"
                  r"(\d+) ops, (\d+) ticks before, (\d+) ticks after(?:, (\d+) entries)?)")
DONE = "[HYP] cost: done"
MODE = re.compile(r"\[HYP\] cost: mode (split|hosted|none)")
FREQ = re.compile(r"\[HYP\] cost: timebase (\d+) Hz")
CPUON = re.compile(r"\[HYP\] cost: cpu-on-online: 1 ops, (\d+) ticks")
PIN = re.compile(r"\[BOOT\] EL2:\s+pinned \((fgt|tvm)\)")
MONITOR_UP = "[BOOT] EL2:        monitor up"
REFUSED = re.compile(r"^\[BOOT\] EL2: +refused: a lock the split image needs is not in force\b[^\n]*\n+", re.M)
VSB = re.compile(r"\[VSBENCH\] azos (\S.*?) += (\d+) ns/op")
VSB_LINUX = re.compile(r"\[VSBENCH\] linux (\S.*?) += (\d+) ns/op")

# lane: (min monitor entries per op in a split image, linux pair)
# The minimum is a structural claim: the monitor puts that many calls on one op's
# path. It is not a performance target.
MONITOR_LANES = {
    "hvc-null": (1, "none in a stock Linux image: KVM's host-to-hyp call is not reachable from ring 3 or "
                       "from a module-less initramfs; nearest measured lane: syscall-floor (EL0 to EL1). "
                       "Across builds: hosted answers the stub's HVC_PROBE, split the monitor's CALL_PROBE"),
    "psci-version": (1, "none: Linux's own PSCI calls are not timed from ring 3; the cpu online/offline "
                           "lane below is the pair (pKVM relays the host's PSCI to EL3)"),
    "pt-map-unmap": (2, "none: pKVM does not protect the host's own tables; nearest measured: mmap+munmap "
                          "and thread create+join on the system lanes (user tables are not funnelled)"),
    "pt-set": (2, "none: no pKVM call writes a host page-table word; a plain store is the hosted side"),
    "text-patch": (1, "none: pKVM does not lock the host's text; hosted writes through the text alias"),
    "ttbr0-write": (None, "ctxsw-loaded / ipc-roundtrip across address spaces on Linux nvhe vs protected "
                          "(pKVM runs the host with a stage 2 but does not trap TTBR0_EL1)"),
}
CEILINGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hyp_cost_ceilings.tsv")
LANE_KEY = "lane-after-ns:"
REQUIRED = ("control-band-min-permille", "control-band-max-permille",
            "syscall-floor-max-permille", "record-margin-permille")
BOUND_NAME = re.compile(r"MAX|MIN|CEIL|BAND|LIMIT|TOLERANCE|BUDGET|MARGIN", re.I)

SYSTEM_LANES = [
    ("syscall-floor", "same lane, Linux nvhe vs protected"),
    ("ipc-roundtrip", "pipe-pingpong (no IPC primitive of this kind in Linux)"),
    ("ctxsw-loaded", "same lane, Linux nvhe vs protected"),
    ("mmap+munmap", "same lane"),
    ("map+touch/pg", "same lane"),
    ("thread create+join", "same lane"),
    ("fork+exit+wait", "same lane"),
    ("fork+exit", "same lane"),
]
# AzOS lane name -> the Linux side's label where they differ.
LINUX_LANE = {"ipc-roundtrip": "pipe-pingpong"}


def load_ceilings(path=CEILINGS):
    """{name: int} from the table; every row is `name<TAB>value<TAB>source`."""
    rows = {}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            f = line.split("\t")
            if len(f) != 3 or not f[1].isdigit() or not f[2]:
                raise ValueError(f"{path}:{n}: want `name<TAB>integer<TAB>source`")
            if f[0] in rows:
                raise ValueError(f"{path}:{n}: {f[0]} twice")
            rows[f[0]] = int(f[1])
    missing = [k for k in REQUIRED if k not in rows]
    if missing:
        raise ValueError(f"{path}: no row for {', '.join(missing)}")
    return rows


INSTR_KEY = "lane-instr-ceiling:"
INSTR_CEILING = {k[len(INSTR_KEY):]: v for k, v in load_ceilings().items() if k.startswith(INSTR_KEY)}


def _number(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool)


def lint_ceilings(source):
    """What a ceiling written into the script's code looks like: a bound-named constant
    holding a number, or a comparison against a number other than 0 and 1."""
    bad = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and BOUND_NAME.search(t.id) for t in node.targets):
            if any(_number(c) for c in ([node.value] + (node.value.elts if isinstance(node.value, (ast.Tuple, ast.List)) else []))):
                bad.append(f"line {node.lineno}: a bound-named constant holds a number")
        if isinstance(node, ast.Compare) and not (isinstance(node.left, ast.Call) and getattr(node.left.func, "id", "") == "len"):
            for c in node.comparators + [node.left]:
                if _number(c) and c.value not in (0, 1):
                    bad.append(f"line {node.lineno}: compares against the literal {c.value}")
    return bad


class Log:
    def __init__(self, path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            self.text = fh.read().replace("\r", "")
        t = self.text
        m = MODE.search(t)
        self.mode = m.group(1) if m else None
        m = FREQ.search(t)
        self.hz = int(m.group(1)) if m else None
        lanes = {}
        for name, ops, before, after, entries in COST.findall(t):
            if ops and int(ops) == 0:
                raise ValueError(f"{name}: zero operations")
            lanes[name] = (int(ops), int(before), int(after), int(entries) if entries else None) if ops else None
        self.lanes = {name: lane for name, lane in lanes.items() if lane is not None}
        self.skipped = {name for name, lane in lanes.items() if lane is None}
        self.done = DONE in t
        m = CPUON.search(t)
        self.cpu_on = int(m.group(1)) if m else None
        m = PIN.search(t)
        self.pin = m.group(1) if m else None
        self.monitor_up = MONITOR_UP in t
        self.vsb = {k: int(v) for k, v in VSB.findall(t)}
        self.vsb_linux = {k: int(v) for k, v in VSB_LINUX.findall(t)}

    def ratio(self, lane):
        _, b, a, _ = self.lanes[lane]
        return a / b if b else float("inf")


def _fail(msgs, text):
    msgs.append(text)


def lane_after_ns(log, lane):
    ops, _, after, _ = log.lanes[lane]
    return after * 1_000_000_000 // log.hz // ops


def check(log, want, pin=None, ceilings=None, skipped=None):
    """Claims about one boot. `want` is 'split' or 'hosted'; `skipped` collects the lanes with no ceiling."""
    ceilings = load_ceilings() if ceilings is None else ceilings
    band = (ceilings["control-band-min-permille"] / 1000, ceilings["control-band-max-permille"] / 1000)
    bad = []
    if log.mode is None or log.hz is None:
        raise ValueError("no `[HYP] cost: mode` line: the image has no cost lanes or did not reach them")
    if log.mode != want:
        _fail(bad, f"the image says mode {log.mode}, the row expected {want}")
    if want == "split" and not log.monitor_up:
        _fail(bad, "no monitor-up banner: a hosted image labelled split")
    if want == "hosted" and log.monitor_up:
        _fail(bad, "a monitor-up banner in an image labelled hosted")
    for lane in MONITOR_LANES:
        if lane not in log.lanes:
            if lane == "hvc-null" and log.mode == "none":
                continue
            if lane in log.skipped and lane in ("text-patch",):
                continue
            _fail(bad, f"lane {lane} printed no number")
    for lane, ceiling in INSTR_CEILING.items():
        if lane in log.lanes and ns_per_op(log, lane, "after") > ceiling:
            _fail(bad, f"{lane}: {ns_per_op(log, lane, 'after'):.0f} instructions per op, ceiling {ceiling}")
    for lane, (per_op, _) in MONITOR_LANES.items():
        if lane not in log.lanes or lane == "ttbr0-write":
            continue
        ops, _, _, n = log.lanes[lane]
        if want == "split":
            if n is None:
                _fail(bad, f"{lane}: no entry count: the monitor's share of the lane cannot be read")
            elif lane == "hvc-null" and n != ops:
                _fail(bad, f"{lane}: {n} monitor entries for {ops} ops, expected exactly one per op")
            elif n < per_op * ops:
                _fail(bad, f"{lane}: {n} monitor entries for {ops} ops, a split image must serve "
                           f"at least {per_op} per op: the lane does not reach the monitor")
        elif n:
            _fail(bad, f"{lane}: {n} monitor entries in an image labelled hosted")
        if want == "hosted" and not band[0] <= log.ratio(lane) <= band[1]:
            _fail(bad, f"{lane}: hosted control moved {log.ratio(lane):.2f}x by itself (band {band})")
        if want == "split" and log.pin:
            cap = ceilings.get(f"{LANE_KEY}{log.pin}:{lane}")
            if cap is None:
                if skipped is not None:
                    skipped.append(f"{log.pin}:{lane}")
            elif lane_after_ns(log, lane) > cap:
                _fail(bad, f"{lane}: {lane_after_ns(log, lane)} instructions per op, the table's ceiling is {cap}")
    if "ttbr0-write" in log.lanes:
        ops, _, _, n = log.lanes["ttbr0-write"]
        if want == "split" and n is None:
            _fail(bad, "ttbr0-write: no entry count: the trap cannot be read")
        elif want == "split" and log.pin == "tvm" and n < ops:
            _fail(bad, f"ttbr0-write: {n} monitor entries for {ops} writes with the pin in TVM mode: the trap is not visible")
        elif want == "split" and log.pin == "fgt" and n != 0:
            _fail(bad, f"ttbr0-write: {n} monitor entries for {ops} writes with FGT: the write must not trap")
        elif want == "hosted" and n:
            _fail(bad, f"ttbr0-write: {n} monitor entries in an image labelled hosted")
        elif want == "hosted" and not band[0] <= log.ratio("ttbr0-write") <= band[1]:
            _fail(bad, f"ttbr0-write: hosted control moved {log.ratio('ttbr0-write'):.2f}x by itself")
    if want == "split" and log.pin is None:
        _fail(bad, "no `pinned (fgt|tvm)` line: the TTBR0 lane cannot be read")
    elif want == "split" and pin and log.pin != pin:
        _fail(bad, f"the boot reports pin {log.pin}, the row expected {pin}")
    return bad


def check_ttbr0_canary(log):
    """The pin-off monitor is measured, then the boot is refused for the pool lock it could not take."""
    if "KERNEL PANIC" in log.text or "AARCH64-TRAP] unhandled" in log.text:
        return ["TTBR0 canary encountered a fatal kernel error"]
    if log.mode != "split" or not log.monitor_up or log.pin != "tvm" or not log.done:
        return ["TTBR0 canary did not complete a split TVM measurement"]
    lane = log.lanes.get("ttbr0-write")
    if lane is None or lane[3] is None:
        return ["TTBR0 canary printed no numeric entry count"]
    ops, _, _, entries = lane
    if entries != 0:
        return [f"TTBR0 canary: {entries} monitor entries for {ops} writes with the TVM pin disabled, expected zero"]
    refused = REFUSED.search(log.text)
    done = log.text.index(DONE)
    if "[HYP] cost:" in log.text[done + len(DONE):]:
        return ["TTBR0 canary printed measurement output after cost: done"]
    if refused is None or refused.start() < done or refused.end() != len(log.text):
        return ["TTBR0 canary: the boot was not refused for a missing lock after the measurement"]
    if "[BOOT] EL2:        invariant kernel-tables NOT in force" not in log.text[done:refused.start()]:
        return ["TTBR0 canary: the refusal did not identify the missing kernel table lock"]
    return []


def check_system(split, hosted, ceilings=None):
    ceilings = load_ceilings() if ceilings is None else ceilings
    bad = []
    for name, log in (("split", split), ("hosted", hosted)):
        if "syscall-floor" not in log.vsb:
            _fail(bad, f"the {name} boot printed no syscall-floor")
    if bad:
        return bad
    if split.pin == "fgt":
        r = split.vsb["syscall-floor"] / hosted.vsb["syscall-floor"]
        if r * 1000 > ceilings["syscall-floor-max-permille"]:
            _fail(bad, f"syscall-floor split/hosted {r:.3f}x with FGT: a syscall must not reach the monitor")
    return bad


def ns_per_op(log, lane, which):
    ops, b, a, _ = log.lanes[lane]
    ticks = b if which == "before" else a
    return ticks * 1e9 / log.hz / ops


def table(split, hosted, nvhe=None, protected=None):
    rows = []
    a = rows.append
    a(f"pin mode (split): {split.pin}; clock {split.hz} Hz. Under -icount shift=0 ns/op is instructions/op.")
    a("What pKVM and KVM do, in the Linux pair column, is from memory and not re-checked on this image.")
    a("Split timings are instrumented and include the EL2 entry counter overhead.")
    a("")
    a(f"{'monitor lane':<14}{'hosted':>10}{'split before':>14}{'split after':>13}{'after/before':>14}{'entries/op':>12}   Linux pair")
    for lane, (_, pair) in MONITOR_LANES.items():
        if lane in split.lanes:
            sb, sa = ns_per_op(split, lane, "before"), ns_per_op(split, lane, "after")
            h = ns_per_op(hosted, lane, "after") if lane in hosted.lanes else None
            hs = f"{h:.0f}" if h is not None else "-"
            ops, _, _, n = split.lanes[lane]
            e = f"{n / ops:.2f}" if n is not None else "-"
            a(f"{lane:<14}{hs:>10}{sb:>14.0f}{sa:>13.0f}{split.ratio(lane):>13.2f}x{e:>12}   {pair}")
        else:
            a(f"{lane:<14}{'-':>10}{'-':>14}{'-':>13}{'no number':>14}{'-':>12}   {pair}")
    if split.cpu_on is not None:
        h = f"{hosted.cpu_on * 1e9 / hosted.hz:.0f}" if hosted.cpu_on is not None else "-"
        a(f"{'cpu-on-online':<14}{h:>10}{split.cpu_on * 1e9 / split.hz:>14.0f}{'':>13}{'':>14}{'':>12}   "
          "Linux: write 1 to /sys/devices/system/cpu/cpuN/online under kvm-arm.mode=nvhe vs protected "
          "(lane not built; this one is the boot-time CPU_ON)")
    a("")
    a(f"{'system lane':<22}{'hosted ns/op':>14}{'split ns/op':>13}{'split/hosted':>14}{'Linux nvhe':>12}{'Linux prot.':>12}   Linux pair")
    for lane, pair in SYSTEM_LANES:
        h, s = hosted.vsb.get(lane), split.vsb.get(lane)
        ln = nvhe.vsb_linux.get(LINUX_LANE.get(lane, lane), "-") if nvhe else "-"
        lp = protected.vsb_linux.get(LINUX_LANE.get(lane, lane), "-") if protected else "-"
        ratio = f"{s / h:>13.3f}x" if h and s else f"{'no number':>14}"
        a(f"{lane:<22}{h or '-':>14}{s or '-':>13}{ratio}{ln:>12}{lp:>12}   {pair}")
    return "\n".join(rows)


def record(log, path=CEILINGS):
    """Rewrite the per-lane ceiling rows of `path` from a split boot: the measured value plus the table's margin."""
    if log.mode != "split" or log.pin is None or not log.monitor_up:
        raise ValueError("record wants a split boot that printed its pin")
    margin = load_ceilings(path)["record-margin-permille"]
    with open(path, encoding="utf-8") as fh:
        kept = [l for l in fh.read().splitlines() if not l.startswith(f"{LANE_KEY}{log.pin}:")]
    for lane in MONITOR_LANES:
        if lane in log.lanes:
            kept.append(f"{LANE_KEY}{log.pin}:{lane}\t{lane_after_ns(log, lane) * (1000 + margin) // 1000}\tmeasured")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(kept) + "\n")


def _load(path):
    try:
        return Log(path)
    except OSError as e:
        print(f"hyp_cost: {e}", file=sys.stderr)
        sys.exit(2)


def main(argv):
    try:
        if len(argv) in (4, 5) and argv[1] == "check":
            want, path = argv[2], argv[3]
            pin = argv[4] if len(argv) == 5 else None
            skipped = []
            bad = check(_load(path), want, pin, skipped=skipped)
            for lane in skipped:
                print(f"hyp_cost: SKIP {lane}: no ceiling recorded")
        elif len(argv) == 3 and argv[1] == "record":
            record(_load(argv[2]))
            bad = []
        elif len(argv) == 2 and argv[1] == "lint-ceilings":
            with open(__file__, encoding="utf-8") as fh:
                bad = lint_ceilings(fh.read())
        elif len(argv) == 3 and argv[1] == "check-ttbr0-canary":
            bad = check_ttbr0_canary(_load(argv[2]))
        elif len(argv) in (4, 6) and argv[1] == "compare":
            split, hosted = _load(argv[2]), _load(argv[3])
            nvhe, protected = (_load(argv[4]), _load(argv[5])) if len(argv) == 6 else (None, None)
            bad = check(split, "split") + check(hosted, "hosted") + check_system(split, hosted)
            print(table(split, hosted, nvhe, protected))
        else:
            print("usage: hyp_cost.py check <split|hosted> LOG [fgt|tvm] | check-ttbr0-canary LOG | record SPLIT_LOG | lint-ceilings | "
                  "compare SPLIT_LOG HOSTED_LOG [LINUX_NVHE_LOG LINUX_PROTECTED_LOG]", file=sys.stderr)
            return 2
    except (ValueError, OSError) as e:
        print(f"hyp_cost: {e}", file=sys.stderr)
        return 2
    for b in bad:
        print(f"hyp_cost: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
