#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""kconfig_tiers.py -- a desktop or server never gets the SBC's capacity numbers.

TIERS_FILE lists the capacity limits (not the bounds a worst case is reasoned over) whose
default follows HWCLASS.  For each ISA, the config expanded with HWCLASS_SBC, HWCLASS_DESKTOP
and HWCLASS_SERVER must give the desktop more than the SBC and the server at least what the
desktop gets (a zero is "no bound" where the table says so), and the desktop's and the server's
kernel heap must fit their RAM_SIZE.  A row may also give a floor for the desktop and the server and the
source of that number (a reference value, e.g. a Linux default): a tier below its floor is an error.
MARKS_FILE holds the peaks the vsbench occupancy lane measured (symbol, tier, peak, workload and
host): a tier or a floor below a measured peak is an error, and a peak of 0 means the lane never ran.

  lint         (called by kconfig_lint.py) the breaches, one error per symbol and ISA
  --self-test  the canary: seeded breaches are reported, a good table is clean
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

TIERS_FILE = "tools/lint/kconfig_tiers.tsv"
MARKS_FILE = "tools/bench/occupancy_marks.tsv"
TIERS = ("SBC", "DESKTOP", "SERVER")
ISAS = ("RISCV64", "AARCH64", "X86_64")


def read_table(root):
    with open(os.path.join(root, TIERS_FILE), encoding="utf-8") as fh:
        rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
    for r in rows:
        assert len(r) == 5, f"{TIERS_FILE}: {r[0]} needs 5 columns"
    return ({r[0]: r[1] == "y" for r in rows},
            {r[0]: {"DESKTOP": int(r[2]), "SERVER": int(r[3]), "source": r[4]} for r in rows if r[2] != "-"})


def read_marks(root, notes=None):
    path = os.path.join(root, MARKS_FILE)
    if not os.path.exists(path):
        if notes is not None:
            notes.append(f"tiers: {MARKS_FILE} is absent: the measured-peak check did not run")
        return []
    with open(path, encoding="utf-8") as fh:
        rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
    for r in rows:
        assert len(r) == 4 and r[1].upper() in ("DESKTOP", "SERVER") and r[2].isdigit(), f"{MARKS_FILE}: bad row {r}"
    return [(r[0], r[1].upper(), int(r[2]), r[3]) for r in rows]


def mark_errors(values, floors, marks, isa):
    errors = []
    for sym, tier, peak, source in marks:
        if peak == 0:
            errors.append(f"tiers: the occupancy mark of {sym} for the {tier.lower()} is 0 ({source}): the lane did not run")
            continue
        got = values.get(sym, {}).get(tier)
        if got is None:
            errors.append(f"tiers: {MARKS_FILE} marks {sym}, which {TIERS_FILE} does not list or {isa} does not expand")
        elif got < peak:
            errors.append(f"tiers: {sym} on {isa} is {got} for the {tier.lower()}, below the measured peak {peak} ({source})")
        floor = (floors or {}).get(sym, {}).get(tier)
        if floor is None:
            errors.append(f"tiers: {sym} has a measured peak for the {tier.lower()} but no floor in {TIERS_FILE}")
        elif floor < peak:
            errors.append(f"tiers: the {tier.lower()} floor of {sym} ({floor}) is below the measured peak {peak} ({source})")
    return errors


def tier_errors(values, table, isa, floors=None, marks=()):
    """values: {symbol: {tier: int}}; table: {symbol: zero_is_unbounded}; floors: {symbol: {tier: int, source}}."""
    errors = mark_errors(values, floors, marks, isa)
    for sym, floor in sorted((floors or {}).items()):
        for tier in ("DESKTOP", "SERVER"):
            got = values.get(sym, {}).get(tier)
            if got is not None and got < floor[tier]:
                errors.append(f"tiers: {sym} on {isa} is {got} for the {tier.lower()}, below the floor {floor[tier]} "
                              f"({floor['source']})")
    for sym, zero in sorted(table.items()):
        if sym not in values:
            errors.append(f"tiers: {TIERS_FILE} lists {sym}, which has no value in the {isa} expansion")
            continue
        got = values[sym]

        def rank(v):
            return float("inf") if zero and v == 0 else v

        sbc, desk, serv = (rank(got[t]) for t in TIERS)
        if desk <= sbc:
            errors.append(f"tiers: {sym} on {isa} is {got['DESKTOP']} for the desktop and {got['SBC']} for the "
                          "SBC: a desktop gets its own capacity tier")
        if serv < desk:
            errors.append(f"tiers: {sym} on {isa} is {got['SERVER']} for the server, below the desktop's "
                          f"{got['DESKTOP']}")
    return errors


def expand(kconf, path, isa, tier):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"CONFIG_ARCH_{isa}=y\nCONFIG_HWCLASS_{tier}=y\n")
    kconf.load_config(path)


def lint(root, notes=None):
    from kconfiglib import Kconfig

    if not os.path.exists(os.path.join(root, TIERS_FILE)):
        return []
    table, floors = read_table(root)
    marks = read_marks(root, notes)
    here, saved = os.getcwd(), os.environ.pop("KCONFIG_CONFIG", None)
    os.chdir(root)
    try:
        kconf = Kconfig("Kconfig", warn=False)
    finally:
        os.chdir(here)
        if saved is not None:
            os.environ["KCONFIG_CONFIG"] = saved
    errors = []
    with tempfile.TemporaryDirectory() as td:
        cfg = os.path.join(td, "tier.config")
        for isa in ISAS:
            values = {sym: {} for sym in table}
            fit = {}
            for tier in TIERS:
                expand(kconf, cfg, isa, tier)
                if kconf.syms[f"HWCLASS_{tier}"].str_value != "y":
                    errors.append(f"tiers: HWCLASS_{tier} did not stay on for {isa}")
                for sym in table:
                    if sym in kconf.syms:
                        values[sym][tier] = int(kconf.syms[sym].str_value)
                if tier != "SBC":
                    fit[tier] = tuple(int(kconf.syms[s].str_value) for s in ("RAM_SIZE", "KERNEL_HEAP_SIZE"))
            errors += tier_errors({s: v for s, v in values.items() if len(v) == len(TIERS)}, table, isa, floors, marks)
            for tier, (ram, heap) in fit.items():
                if heap // 1024 >= ram:
                    errors.append(f"tiers: the {tier.lower()} kernel heap ({heap} KiB) does not fit RAM_SIZE ({ram} MiB) on {isa}")
    return errors


def self_test():
    table = {"A": False, "B": True, "C": False}
    good = {"A": {"SBC": 8, "DESKTOP": 64, "SERVER": 64}, "B": {"SBC": 4, "DESKTOP": 16, "SERVER": 0},
            "C": {"SBC": 1, "DESKTOP": 2, "SERVER": 3}}
    assert not tier_errors(good, table, "x"), tier_errors(good, table, "x")
    bad = dict(good, A={"SBC": 8, "DESKTOP": 8, "SERVER": 8}, B={"SBC": 4, "DESKTOP": 0, "SERVER": 16},
               C={"SBC": 1, "DESKTOP": 3, "SERVER": 2})
    errors = tier_errors(bad, table, "x")
    want = ["A on x is 8 for the desktop", "B on x is 16 for the server", "C on x is 2 for the server"]
    miss = [w for w in want if not any(w in e for e in errors)]
    extra = [e for e in errors if " B on x is 0 for the desktop" in e]
    if miss or extra or len(errors) != 3:
        print("kconfig_tiers self-test FAILED:", miss, errors)
        return 1
    floor = {"A": {"DESKTOP": 64, "SERVER": 128, "source": "ref"}}
    low = tier_errors(good, table, "x", floor)
    if len(low) != 1 or "A on x is 64 for the server, below the floor 128 (ref)" not in low[0]:
        print("kconfig_tiers self-test FAILED: a tier under its floor", low)
        return 1
    if not tier_errors({}, {"D": False}, "x"):
        print("kconfig_tiers self-test FAILED: a listed symbol with no value passed")
        return 1
    marks = [("A", "DESKTOP", 64, "w"), ("A", "SERVER", 60, "w")]
    ok_floor = {"A": {"DESKTOP": 64, "SERVER": 64, "source": "ref"}}
    if tier_errors(good, table, "x", ok_floor, marks):
        print("kconfig_tiers self-test FAILED: a covered peak was refused")
        return 1
    cases = [([("A", "DESKTOP", 65, "w")], ok_floor, "below the measured peak 65"),
             ([("A", "DESKTOP", 64, "w")], {"A": {"DESKTOP": 32, "SERVER": 64, "source": "r"}}, "floor of A (32) is below"),
             ([("A", "DESKTOP", 8, "w")], {}, "no floor"),
             ([("A", "DESKTOP", 0, "w")], ok_floor, "the lane did not run"),
             ([("Z", "SERVER", 1, "w")], ok_floor, "does not list")]
    for seeded, fl, text in cases:
        errs = tier_errors(good, table, "x", fl, seeded)
        if not any(text in e for e in errs):
            print("kconfig_tiers self-test FAILED: a seeded mark was not reported:", text, errs)
            return 1
    with tempfile.TemporaryDirectory() as td:
        absent = []
        if read_marks(td, absent) or len(absent) != 1 or MARKS_FILE not in absent[0]:
            print("kconfig_tiers self-test FAILED: an absent marks file was not named", absent)
            return 1
    print("kconfig_tiers self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    notes = []
    errs = lint(azos_tools.ROOT, notes)
    print("\n".join(notes + errs) or "kconfig_tiers: ok")
    sys.exit(1 if errs else 0)
