#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""hyp_cost.py on made-up logs shaped like the kernel's. Each claim the tool
makes has a case that turns it red: a hosted log passed off as split, a split
log passed off as hosted, a lane that does not separate, a trap that is not
visible, a missing lane, a syscall that reaches the monitor. A split lane is judged
by the monitor entries it printed, never by its ticks. Prints one line a
case; exits 1 when a case goes the wrong way."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import hyp_cost  # noqa: E402

OPS = 256
LANES = ("hvc-null", "psci-version", "pt-map-unmap", "pt-set", "text-patch", "ttbr0-write")


REPO = Path(azos_tools.ROOT)
ROWS = REPO / "tools/gate/rows/arch-aarch64.sh"
REFUSAL = "[BOOT] EL2:        refused: a lock the split image needs is not in force (HYP_ALLOW_DEGRADED=y boots it anyway)\n"
HARNESS = """set -u
ok() { echo ROW-OK; }; bad() { echo ROW-BAD; }; skip_row() { :; }; par_ready() { :; }
hyp_mon_blob() { return 0; }; a64_kbuild() { A64_IMG="$FAKE_IMG"; return 0; }
grep() {
    [ -s "$STUB_ARGS" ] || return 1
    command grep "$@" && return 0
    touch "$STUB_ARGS.polled"
    return 1
}
. "$ROW_FN"
HYP_MON_ROWS=1 hyp_cost_row "row" "hyp-pin-off-canary,hyp-cost-probe" hyp-pin-off-canary split ttbr0-canary tvm
"""
STUB = """#!/bin/sh
cat "$STUB_FIRST"
printf '%s\\n' "$@" > "$STUB_ARGS"
while [ ! -f "$STUB_ARGS.polled" ]; do sleep 0.05; done
cat "$STUB_LATER"
exit "$STUB_STATUS"
"""


def run_row(d, row_fn, first, later, status=0):
    """Release the stub's second write once the row has polled the first and decided to keep waiting."""
    d = Path(tempfile.mkdtemp(dir=d))
    (d / "row_fn.sh").write_text(row_fn)
    (d / "harness.sh").write_text(HARNESS)
    (d / "qemu").write_text(STUB)
    (d / "qemu").chmod(0o755)
    (d / "first").write_text(first)
    (d / "later").write_text(later)
    (d / "img").write_text("")
    (d / "row").mkdir(exist_ok=True)
    env = {**os.environ, "ROW_FN": str(d / "row_fn.sh"), "FAKE_IMG": str(d / "img"), "ROW_DIR": str(d / "row"),
           "REPO_ROOT": str(REPO), "QEMU_A64": str(d / "qemu"), "STUB_ARGS": str(d / "args"),
           "STUB_FIRST": str(d / "first"), "STUB_LATER": str(d / "later"), "STUB_STATUS": str(status)}
    run = subprocess.run(["bash", str(d / "harness.sh")], capture_output=True, text=True, env=env, timeout=90, check=True)
    return run.stdout, (d / "args").read_text()


def row_function(text):
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("hyp_cost_row() {"))
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1]) + "\n"


def log(d, name, mode, ratios, pin="fgt", up=None, drop=(), floor=300, entries=None):
    """A boot: `ratios` maps a lane to after/before (before is 1000 ticks), `entries` a lane to the monitor
    entries per op it printed (a lane left out prints none)."""
    up = (mode == "split") if up is None else up
    lines = []
    if up:
        lines.append("[BOOT] EL2:        monitor up")
    if mode == "split":
        lines.append(f"[BOOT] EL2:        pinned ({pin}), 1 PE")
    lines += [f"[HYP] cost: mode {mode}", "[HYP] cost: timebase 62500000 Hz"]
    for lane in LANES:
        if lane in drop:
            lines.append(f"[HYP] cost: {lane}: no number")
            continue
        r = ratios.get(lane, 1.0)
        n = (entries or {}).get(lane)
        tail = "" if n is None else f", {int(OPS * n)} entries"
        lines.append(f"[HYP] cost: {lane}: {OPS} ops, 1000 ticks before, {int(1000 * r)} ticks after{tail}")
    lines += ["[HYP] cost: done", f"[VSBENCH] azos syscall-floor = {floor} ns/op (1.00x floor)"]
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write("\r\n".join(lines) + "\r\n")
    return path


SPLIT = {"pt-map-unmap": 1.6, "pt-set": 9.0, "text-patch": 1.5, "ttbr0-write": 1.0}
ENT = {"hvc-null": 1, "psci-version": 1, "pt-map-unmap": 2, "pt-set": 2, "text-patch": 1, "ttbr0-write": 0}


def table_text(rows):
    return "".join(f"{k}\t{v}\tchosen\n" for k, v in rows.items())


def verdict(path, want, pin=None):
    return hyp_cost.check(hyp_cost.Log(path), want, pin)


def main():
    if not os.environ.get("AZOS_OUT"):
        print("hyp_cost_selftest: AZOS_OUT is not set", file=sys.stderr)
        return 2
    cases = []
    with tempfile.TemporaryDirectory(dir=os.environ["AZOS_OUT"]) as d:
        split_fgt = log(d, "split_fgt", "split", SPLIT, entries=ENT)
        split_tvm = log(d, "split_tvm", "split", {**SPLIT, "ttbr0-write": 3.0}, pin="tvm", entries={**ENT, "ttbr0-write": 1})
        hosted = log(d, "hosted", "hosted", {})
        cases.append(("split FGT image passes as split", not verdict(split_fgt, "split")))
        cases.append(("split TVM image passes as split", not verdict(split_tvm, "split")))
        cases.append(("hosted image passes as hosted (the control)", not verdict(hosted, "hosted")))
        # The canaries: the lane has to tell the two apart both ways.
        cases.append(("CANARY hosted log judged as split goes red", bool(verdict(hosted, "split"))))
        cases.append(("CANARY split log judged as hosted goes red", bool(verdict(split_fgt, "hosted"))))
        mislabelled = log(d, "mislabelled", "split", {}, up=False, entries=ENT)
        cases.append(("CANARY split mode without the monitor banner goes red", verdict(mislabelled, "split") == ["no monitor-up banner: a hosted image labelled split"]))
        # Under -icount a trap costs nothing worth a ratio: structure decides, ticks do not.
        icount = log(d, "icount", "split", {}, entries=ENT)
        cases.append(("split image whose ticks do not move passes on its entries", not verdict(icount, "split")))
        short = log(d, "short", "split", SPLIT, entries={**ENT, "pt-set": 1})
        cases.append(("CANARY pt-set with fewer than two entries per op goes red", bool(verdict(short, "split"))))
        unreached = log(d, "unreached", "split", SPLIT, entries={**ENT, "hvc-null": 0.5})
        cases.append(("CANARY a lane that mostly misses the monitor goes red", bool(verdict(unreached, "split"))))
        uncounted = log(d, "uncounted", "split", SPLIT, entries={k: v for k, v in ENT.items() if k != "text-patch"})
        cases.append(("CANARY a split lane with no entry count goes red", bool(verdict(uncounted, "split"))))
        pin_off = log(d, "pin_off", "split", SPLIT, pin="tvm", entries=ENT)
        cases.append(("CANARY TVM with the trap removed (ttbr0 flat) goes red", bool(verdict(pin_off, "split"))))
        isolated = Path(d, "isolated")
        isolated.write_text("".join(line for line in Path(pin_off).read_text().splitlines(keepends=True)
                                    if line.startswith("[BOOT]") or any(line.startswith("[HYP] cost: " + x) for x in
                                        ("mode", "timebase", "ttbr0-write", "done"))) +
                            "[BOOT] EL2:        invariant kernel-tables NOT in force (a lock was refused)\n" + REFUSAL)
        canary = hyp_cost.Log(isolated)
        cases.append(("the TVM canary completes with zero entries", not hyp_cost.check_ttbr0_canary(canary)))
        for old, new, expected in (
            ("pinned (tvm)", "pinned (fgt)", "did not complete"),
            (", 0 entries", ", entries unavailable", "no numeric entry count"),
            (", 0 entries", ", 1 entries", "monitor entries for"),
            ("[HYP] cost: done", "", "did not complete"),
            ("[HYP] cost: ttbr0-write:", "[HYP] cost: done\n[HYP] cost: ttbr0-write:", "after cost: done"),
            ("[HYP] cost: done", "[HYP] cost: done\n!!! KERNEL PANIC !!!", "fatal kernel error"),
            ("[HYP] cost: done", "[HYP] cost: done\n[AARCH64-TRAP] unhandled", "fatal kernel error"),
            ("kernel-tables NOT in force", "ro-data NOT in force", "missing kernel table lock"),
            (REFUSAL, REFUSAL.rstrip("\n"), "not refused"),
            (REFUSAL, REFUSAL + "[BOOT] Console: ready\n", "not refused"),
        ):
            bad_log = Path(d, "bad_canary")
            bad_log.write_text(isolated.read_text().replace(old, new))
            cases.append((f"CANARY invalid TVM evidence goes red ({old.rstrip()})",
                          any(expected in b for b in hyp_cost.check_ttbr0_canary(hyp_cost.Log(bad_log)))))
        unrefused = Path(d, "unrefused")
        unrefused.write_text(isolated.read_text().replace(REFUSAL, ""))
        cases.append(("CANARY a pin-off boot that was not refused afterwards goes red",
                      any("not refused" in b for b in hyp_cost.check_ttbr0_canary(hyp_cost.Log(unrefused)))))
        early = Path(d, "early")
        early.write_text(REFUSAL + isolated.read_text().replace(REFUSAL, ""))
        cases.append(("CANARY a refusal before the measurement goes red",
                      any("not refused" in b for b in hyp_cost.check_ttbr0_canary(hyp_cost.Log(early)))))
        row = row_function(ROWS.read_text())
        measured = isolated.read_text().replace(REFUSAL, "")
        prefix, reason = REFUSAL.split("refused: ")
        verdict_row, args = run_row(d, row, measured + prefix + "refused: ", reason.replace("\n", "\n\r"))
        cases.append(("the pin-off row waits for the refusal that follows the measurement", "ROW-OK" in verdict_row))
        cases.append(("the pin-off row boots without the degraded canary",
                      "allow-degraded" not in args and "-append" not in args and "-kernel" in args))
        verdict_row, _ = run_row(d, row, measured, "")
        cases.append(("CANARY a pin-off run that stops at cost: done goes red", "ROW-BAD" in verdict_row))
        verdict_row, _ = run_row(d, row, measured + REFUSAL, "!!! KERNEL PANIC !!!\n")
        cases.append(("CANARY a pin-off run that panics after the refusal goes red", "ROW-BAD" in verdict_row))
        verdict_row, _ = run_row(d, row, measured, REFUSAL, status=1)
        cases.append(("CANARY QEMU failure after a valid refusal goes red", "ROW-BAD" in verdict_row))
        stops_early = row.replace('[ "$want" = ttbr0-canary ] || until=', 'until=')
        verdict_row, _ = run_row(d, stops_early, measured, REFUSAL)
        cases.append(("CANARY a row that stops at the first cost: done goes red",
                      stops_early != row and "ROW-BAD" in verdict_row))
        flagged = row.replace('-kernel "$img"', '-kernel "$img" -append canary=hyp-fake-allow-degraded')
        _, args = run_row(d, flagged, measured, REFUSAL)
        cases.append(("CANARY a row that boots the degraded kernel is seen in the arguments",
                      flagged != row and "allow-degraded" in args))
        trapping_fgt = log(d, "trapping_fgt", "split", {**SPLIT, "ttbr0-write": 3.0}, entries={**ENT, "ttbr0-write": 1 / OPS})
        cases.append(("CANARY FGT where ttbr0 traps goes red", bool(verdict(trapping_fgt, "split"))))
        wrong_pin = log(d, "wrong_pin", "split", SPLIT, entries={**ENT, "ttbr0-write": 1})
        cases.append(("CANARY the expected pin must match the boot banner",
                      "the boot reports pin fgt, the row expected tvm" in verdict(wrong_pin, "split", "tvm")))
        map_short = log(d, "map_short", "split", SPLIT, entries={**ENT, "pt-map-unmap": 1})
        cases.append(("CANARY only one entry per map and unmap pair goes red", bool(verdict(map_short, "split"))))
        warmups = log(d, "warmups", "split", SPLIT, entries={**ENT, "hvc-null": (OPS + 9) / OPS})
        cases.append(("CANARY null-call setup and warm-ups must be excluded", bool(verdict(warmups, "split"))))
        duplicate = Path(d, "duplicate")
        duplicate.write_text(Path(split_fgt).read_text() +
                             "[HYP] cost: pt-set: 256 ops, 999 ticks before, 999 ticks after, entries unavailable\n")
        cases.append(("CANARY the later lane replaces its count as well as its ticks",
                      any("pt-set: no entry count" in b for b in verdict(duplicate, "split"))))
        duplicate.write_text(Path(split_fgt).read_text() + "[HYP] cost: pt-set: no number\n")
        cases.append(("CANARY the later unavailable lane replaces the number",
                      "lane pt-set printed no number" in verdict(duplicate, "split")))
        zero = Path(d, "zero")
        zero.write_text(Path(split_fgt).read_text().replace("pt-set: 256 ops", "pt-set: 0 ops"))
        for name, args in (("check", ["check", "split", zero]), ("compare", ["compare", zero, hosted])):
            run = subprocess.run([sys.executable, "-BI", hyp_cost.__file__, *args], capture_output=True)
            cases.append((f"CANARY {name} rejects zero ops as unusable", run.returncode == 2))
        cases.append(("every monitor lane has an instruction ceiling",
                      set(hyp_cost.INSTR_CEILING) == set(hyp_cost.MONITOR_LANES)))
        for lane in hyp_cost.INSTR_CEILING:
            fat = log(d, "fat", "split", {**SPLIT, lane: 1000.0}, entries=ENT)
            cases.append((f"CANARY {lane} over its instruction ceiling goes red",
                          any("instructions per op" in b for b in verdict(fat, "split"))))
        noisy = log(d, "noisy", "hosted", {"pt-set": 2.0})
        cases.append(("CANARY hosted control that moves by itself goes red", bool(verdict(noisy, "hosted"))))
        entered = log(d, "entered", "hosted", {}, entries=ENT)
        cases.append(("CANARY hosted image that served monitor entries goes red", bool(verdict(entered, "hosted"))))
        gone = log(d, "gone", "split", SPLIT, drop=("pt-set",), entries=ENT)
        cases.append(("CANARY a lane with no number goes red", bool(verdict(gone, "split"))))
        silent = os.path.join(d, "silent")
        open(silent, "w").write("[BOOT] EL2:        monitor up\n")
        try:
            verdict(silent, "split")
            cases.append(("CANARY a log with no lanes is unusable", False))
        except ValueError:
            cases.append(("CANARY a log with no lanes is unusable", True))
        # System lanes: a syscall must not reach the monitor with FGT.
        h = hyp_cost.Log(log(d, "h2", "hosted", {}, floor=300))
        s_ok = hyp_cost.Log(log(d, "s_ok", "split", SPLIT, floor=300, entries=ENT))
        s_bad = hyp_cost.Log(log(d, "s_bad", "split", SPLIT, floor=420, entries=ENT))
        cases.append(("syscall-floor equal passes", not hyp_cost.check_system(s_ok, h)))
        cases.append(("CANARY syscall-floor +40% with FGT goes red", bool(hyp_cost.check_system(s_bad, h))))
        table_rows = hyp_cost.load_ceilings()
        cases.append(("CANARY the syscall-floor bound comes from the table",
                      bool(hyp_cost.check_system(s_ok, h, {**table_rows, "syscall-floor-max-permille": 900}))))
        cases.append(("CANARY the control band comes from the table",
                      bool(hyp_cost.check(hyp_cost.Log(hosted), "hosted", ceilings={**table_rows, "control-band-min-permille": 1100}))))
        source = Path(hyp_cost.__file__).read_text()
        cases.append(("the script holds no literal ceiling", not hyp_cost.lint_ceilings(source)))
        cases.append(("CANARY a bound-named constant with a number goes red",
                      bool(hyp_cost.lint_ceilings(source + "\nSYSCALL_FLOOR_MAX = 1.05\n"))))
        cases.append(("CANARY a comparison against a literal ceiling goes red",
                      bool(hyp_cost.lint_ceilings(source + "\nOVER = r > 1.05\n"))))
        no_row = Path(d, "no_row.tsv")
        no_row.write_text("control-band-min-permille\t700\tchosen\n")
        for name, text in (("a table missing a required row", no_row.read_text()),
                           ("a malformed table row", table_text(table_rows) + "lane-after-ns:fgt:pt-set\tmany\tmeasured\n")):
            no_row.write_text(text)
            try:
                hyp_cost.load_ceilings(no_row)
                cases.append((f"CANARY {name} is refused", False))
            except ValueError:
                cases.append((f"CANARY {name} is refused", True))
        recorded = Path(d, "recorded.tsv")
        recorded.write_text(table_text(table_rows))
        hyp_cost.record(hyp_cost.Log(split_fgt), recorded)
        rows = hyp_cost.load_ceilings(recorded)
        key = "lane-after-ns:fgt:pt-set"
        cases.append(("record writes each lane's measured value plus the table's margin",
                      rows[key] == hyp_cost.lane_after_ns(hyp_cost.Log(split_fgt), "pt-set") * 11 // 10 and rows[key] > 0))
        skipped = []
        hyp_cost.check(hyp_cost.Log(split_fgt), "split", ceilings=table_rows, skipped=skipped)
        cases.append(("a lane with no recorded ceiling is reported as skipped, not passed", "fgt:pt-set" in skipped))
        cases.append(("a recorded boot passes its own ceilings", not hyp_cost.check(hyp_cost.Log(split_fgt), "split", ceilings=rows)))
        dearer = log(d, "dearer", "split", {**SPLIT, "pt-set": 90.0}, entries=ENT)
        cases.append(("CANARY a lane over its recorded ceiling goes red",
                      any("ceiling" in b for b in hyp_cost.check(hyp_cost.Log(dearer), "split", ceilings=rows))))
        table = hyp_cost.table(s_ok, h)
        cases.append(("the table names a Linux pair for every monitor lane", all(l in table for l in hyp_cost.MONITOR_LANES)))
        cases.append(("the table shows the entries per op", "entries/op" in table and "2.00" in table))
        cases.append(("the table labels split timings as instrumented", "Split timings are instrumented" in table))
    bad = 0
    for name, ok in cases:
        print(("ok   " if ok else "FAIL ") + name)
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
