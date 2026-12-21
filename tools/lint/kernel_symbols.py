#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Kernel symbols after LTO: every symbol tools/lint/kernel_symbols.tsv lists for an ISA
(boot and trap entries, context switch) is defined in that ISA's release kernel ELF.

  kernel_symbols.py ISA=ELF ...   check (the size-check make targets run it)
  kernel_symbols.py --self-test   the tool's own canaries
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import size_budget  # noqa: E402

TABLE = "tools/lint/kernel_symbols.tsv"
TEXT = "TtWw"


def read_table(path):
    want = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                isa, sym = line.split("\t")
                want.setdefault(isa, []).append(sym)
    return want


def defined(nm_text):
    """`llvm-nm` lines -> the set of defined text symbols."""
    out = set()
    for line in nm_text.splitlines():
        f = line.split()
        if len(f) == 3 and f[1] in TEXT:
            out.add(f[2])
    return out


def missing(want, isa, have):
    if isa not in want:
        return [f"{isa}: no symbols listed in {TABLE}"]
    return [f"{isa}: {s} is not defined in the kernel ELF" for s in want[isa] if s not in have]


def check(want, args, nm=None, say=print):
    nm = nm or (lambda elf: subprocess.run([size_budget.llvm_tool("llvm-nm"), "--defined-only", elf],
                                           capture_output=True, text=True, check=True).stdout)
    bad = []
    for a in args:
        isa, _, elf = a.partition("=")
        bad += missing(want, isa, defined(nm(elf)))
    for b in bad:
        say(f"FAIL kernel_symbols: {b}")
    if not args:
        say("FAIL kernel_symbols: no ISA=ELF given")
    return 1 if bad or not args else 0


def self_test():
    want = {"x": ["context_switch", "_start"]}
    ok = "0 T context_switch\n1 T _start\n2 t helper\n"
    def run(args, text):
        return check(want, args, lambda e: text, lambda m: None)

    table = read_table(os.path.join(azos_tools.ROOT, TABLE))
    cases = [
        ("both present", run(["x=a"], ok), 0),
        ("dropped symbol", run(["x=a"], ok.replace("0 T context_switch\n", "")), 1),
        ("renamed symbol", run(["x=a"], ok.replace("_start", "_start2")), 1),
        ("data symbol is not code", run(["x=a"], ok.replace("0 T", "0 D")), 1),
        ("undefined", run(["x=a"], ok.replace("1 T _start", "U _start")), 1),
        ("ISA without a list", run(["y=a"], ok), 1),
        ("nothing to check", run([], ok), 1),
        ("table covers the three ISAs",
         int(not all("context_switch" in table.get(i, []) for i in ("riscv64", "aarch64", "x86_64"))), 0),
    ]
    bad = [n for n, got, exp in cases if got != exp]
    for n in bad:
        print(f"FAIL kernel_symbols self-test: {n}")
    return 1 if bad else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    return check(read_table(os.path.join(azos_tools.ROOT, TABLE)), sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
