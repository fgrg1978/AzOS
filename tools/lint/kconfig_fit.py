#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""kconfig_fit.py -- an aggregate ceiling must fit the memory it is taken from.

FIT_FILE rows give `terms <= bound * num/den`: the sum of the named Kconfig symbols may not pass
a fraction of another symbol (tmpfs data in the kernel heap: TMPFS_TOTAL_KB + TMPFS_MAX_KB <= 3/4 of
KERNEL_HEAP_SIZE). For each ISA the config expanded with each hardware class must satisfy every
row on the defaults; the build (crates/core/limits/build.rs) refuses a hand-set value that breaks
the same rule.

  lint         (called by kconfig_lint.py) one error per row, class and ISA
  --self-test  the canary: a seeded breach, an unknown symbol and a bad row are reported, a good table is clean
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

FIT_FILE = "tools/lint/kconfig_fit.tsv"
CLASSES = ("EMBEDDED", "SBC", "DESKTOP", "SERVER")
ISAS = ("RISCV64", "AARCH64", "X86_64")


def read_table(root):
    """[(terms, bound, num, den, source)]; a malformed row is an error string instead."""
    rows, errors = [], []
    with open(os.path.join(root, FIT_FILE), encoding="utf-8") as fh:
        for no, ln in enumerate(fh, 1):
            if not ln.strip() or ln.startswith("#"):
                continue
            r = ln.rstrip("\n").split("\t")
            frac = r[2].split("/") if len(r) == 5 else []
            if len(frac) != 2 or not all(f.isdigit() and int(f) > 0 for f in frac) or not r[0] or not r[1]:
                errors.append(f"fit: {FIT_FILE}:{no} needs `terms<TAB>bound<TAB>num/den<TAB>source<TAB>why`, got {r}")
                continue
            rows.append((r[0].split("+"), r[1], int(frac[0]), int(frac[1]), r[3]))
    return rows, errors


def fit_errors(values, rows, where):
    """values: {symbol: int} of one expansion; where: 'class on isa'."""
    errors = []
    for terms, bound, num, den, source in rows:
        missing = [s for s in terms + [bound] if s not in values]
        if missing:
            errors.append(f"fit: {FIT_FILE} names {', '.join(missing)}, which has no value for the {where}")
            continue
        used = sum(values[s] for s in terms)
        if used * den > values[bound] * num:
            parts = " + ".join(f"{s} {values[s]}" for s in terms)
            errors.append(f"fit: for the {where}, {parts} = {used} passes {num}/{den} of {bound} "
                          f"({values[bound]} x {num}/{den} = {values[bound] * num // den}); {source}")
    return errors


def expand(kconf, path, *lines):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(f"{line}\n" for line in lines))
    kconf.load_config(path)


def values_of(kconf, names):
    return {s: int(kconf.syms[s].str_value) for s in names if s in kconf.syms}


def presets(kconf):
    return [s.name for s in kconf.syms["PRESET_GENERIC"].nodes[0].parent.item.syms]


def tree_errors(kconf, rows, defdir):
    errors = []
    names = sorted({s for terms, bound, *_ in rows for s in terms + [bound]})
    bounds = {r[1] for r in rows}
    with tempfile.TemporaryDirectory() as td:
        cfg = os.path.join(td, "fit.config")
        seen = {b: set() for b in bounds}
        for isa in ISAS:
            for cls in CLASSES:
                expand(kconf, cfg, f"CONFIG_ARCH_{isa}=y", f"CONFIG_HWCLASS_{cls}=y")
                if kconf.syms[f"HWCLASS_{cls}"].str_value != "y":
                    errors.append(f"fit: HWCLASS_{cls} did not stay on for {isa}")
                    continue
                values = values_of(kconf, names)
                for b in bounds & values.keys():
                    seen[b].add(values[b])
                errors += fit_errors(values, rows, f"{cls.lower()} on {isa}")
        for isa in ISAS:
            for preset in presets(kconf):
                expand(kconf, cfg, f"CONFIG_{preset}=y", f"CONFIG_ARCH_{isa}=y")
                errors += fit_errors(values_of(kconf, names), rows, f"{preset} on {isa}")
            for cls in CLASSES:
                for bound, sizes in sorted(seen.items()):
                    for size in sorted(sizes):
                        expand(kconf, cfg, f"CONFIG_ARCH_{isa}=y", f"CONFIG_HWCLASS_{cls}=y", f"CONFIG_{bound}={size}")
                        errors += fit_errors(values_of(kconf, names), rows,
                                             f"{cls.lower()} on {isa} with {bound} {size}")
        for fname in sorted(os.listdir(defdir)) if os.path.isdir(defdir) else []:
            kconf.load_config(os.path.join(defdir, fname))
            errors += fit_errors(values_of(kconf, names), rows, f"defconfig {fname}")
    return errors


def lint(root):
    from kconfiglib import Kconfig

    if not os.path.exists(os.path.join(root, FIT_FILE)):
        return []
    rows, errors = read_table(root)
    here, saved = os.getcwd(), os.environ.pop("KCONFIG_CONFIG", None)
    os.chdir(root)
    try:
        kconf = Kconfig("Kconfig", warn=False)
    finally:
        os.chdir(here)
        if saved is not None:
            os.environ["KCONFIG_CONFIG"] = saved
    return errors + tree_errors(kconf, rows, os.path.join(root, "config", "defconfigs"))


SYNTHETIC_KCONFIG = """
choice
    prompt "preset"
    default PRESET_GENERIC
config PRESET_GENERIC
    bool "generic"
config PRESET_BIG
    bool "big"
endchoice
choice
    prompt "class"
    default HWCLASS_DESKTOP if PRESET_BIG
    default HWCLASS_SBC
config HWCLASS_EMBEDDED
    bool "embedded"
config HWCLASS_SBC
    bool "sbc"
config HWCLASS_DESKTOP
    bool "desktop"
config HWCLASS_SERVER
    bool "server"
endchoice
config ARCH_RISCV64
    bool "riscv64"
config ARCH_AARCH64
    bool "aarch64"
config ARCH_X86_64
    bool "x86_64"
config H
    int "heap"
    default 400 if HWCLASS_SERVER
    default 200 if HWCLASS_DESKTOP
    default 40
config B
    int "b"
    default 5
config A
    int "a"
    default %s
"""
FOLLOWS_HEAP = "100 if H >= 400\n    default 50 if H >= 200\n    default 10"
FOLLOWS_CLASS = "100 if HWCLASS_SERVER\n    default 50 if HWCLASS_DESKTOP\n    default 10"


def synthetic_errors(default_a):
    from kconfiglib import Kconfig

    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "Kconfig")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(SYNTHETIC_KCONFIG % default_a)
        return tree_errors(Kconfig(path, warn=False), [(["A", "B"], "H", 3, 4, "why")], os.path.join(td, "none"))


def self_test():
    rows = [(["A", "B"], "H", 3, 4, "why")]
    good = {"A": 40, "B": 20, "H": 80}
    if fit_errors(good, rows, "x"):
        print("kconfig_fit self-test FAILED: a table at its bound was refused", fit_errors(good, rows, "x"))
        return 1
    over = fit_errors(dict(good, B=21), rows, "x")
    if len(over) != 1 or "A 40 + B 21 = 61 passes 3/4 of H" not in over[0]:
        print("kconfig_fit self-test FAILED: a table one unit over its bound", over)
        return 1
    if not fit_errors({"A": 1, "H": 80}, rows, "x"):
        print("kconfig_fit self-test FAILED: a symbol with no value passed")
        return 1
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "tools/lint"))
        with open(os.path.join(td, FIT_FILE), "w", encoding="utf-8") as fh:
            fh.write("# c\nA+B\tH\t3/4\tsrc\twhy\nA\tH\t3/0\tsrc\twhy\nA\tH\t3/4\tsrc\n")
        got, bad = read_table(td)
        if got != [(["A", "B"], "H", 3, 4, "src")] or len(bad) != 2:
            print("kconfig_fit self-test FAILED: table parsing", got, bad)
            return 1
    if synthetic_errors(FOLLOWS_HEAP):
        print("kconfig_fit self-test FAILED: defaults that follow the bound were refused", synthetic_errors(FOLLOWS_HEAP))
        return 1
    stale = synthetic_errors(FOLLOWS_CLASS)
    if not any("with H 40" in e for e in stale) or not any("sbc on" in e or "desktop on" in e for e in stale):
        print("kconfig_fit self-test FAILED: defaults that follow the class, not the bound, passed", stale)
        return 1
    print("kconfig_fit self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    errs = lint(azos_tools.ROOT)
    print("\n".join(errs) or "kconfig_fit: ok")
    sys.exit(1 if errs else 0)
