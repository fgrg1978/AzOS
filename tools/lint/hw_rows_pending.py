#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The hardware rows pending (tools/lint/hw_rows_pending.tsv) are honest.

A per-ISA hardware path that no machine the gate has can run is written from
its vendor document and tested against a host model; it waits in the TSV for
a machine. Each row must hold up:

  * seven tab-separated fields, a unique id, an ISA of riscv64, aarch64,
    x86_64 or all;
  * the Kconfig symbol exists (`config SYM`, or a choice `SYM_NEVER`);
  * the source file exists and names the symbol;
  * the host test is a test function in tests/host or a ktest in kernel/src;
  * the document exists and names the symbol (where the feature is absent is
    stated there, not only here);
  * the reason names what machine it needs.

    python3 tools/lint/hw_rows_pending.py              lint the table (exit 1 on a finding)
    python3 tools/lint/hw_rows_pending.py --self-test  a bad row must turn it red
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
TABLE = "tools/lint/hw_rows_pending.tsv"
ISAS = {"riscv64", "aarch64", "x86_64", "all"}
TEST_DIRS = ("tests/host", "kernel/src")


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def kconfig_symbols(root):
    syms = set()
    for d, _, files in os.walk(os.path.join(root, "config")):
        for n in files:
            if n.startswith("Kconfig"):
                text = read(root, os.path.relpath(os.path.join(d, n), root)) or ""
                syms.update(re.findall(r"^\s*config\s+([A-Z0-9_]+)", text, re.M))
    return syms


def test_functions(root):
    names = set()
    for top in TEST_DIRS:
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in ("target", "shims")]
            for n in files:
                if n.endswith(".rs"):
                    text = read(root, os.path.relpath(os.path.join(d, n), root)) or ""
                    names.update(re.findall(r"\bfn\s+([a-z0-9_]+)\s*\(", text))
    return names


def lint(root):
    text = read(root, TABLE)
    if text is None:
        return [f"{TABLE}: missing"]
    syms, tests = kconfig_symbols(root), test_functions(root)
    errs, seen = [], set()
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        where = f"{TABLE}:{no}"
        if len(f) != 7:
            errs.append(f"{where}: {len(f)} fields, want 7")
            continue
        rid, isa, sym, src, test, doc, needs = f
        if rid in seen:
            errs.append(f"{where}: duplicate id {rid}")
        seen.add(rid)
        if isa not in ISAS:
            errs.append(f"{where}: isa {isa!r} is not one of {sorted(ISAS)}")
        if sym not in syms and f"{sym}_NEVER" not in syms:
            errs.append(f"{where}: Kconfig {sym} does not exist")
        body = read(root, src)
        if body is None:
            errs.append(f"{where}: source {src} does not exist")
        elif sym not in body:
            errs.append(f"{where}: {src} does not name {sym}")
        if test not in tests:
            errs.append(f"{where}: no test function {test} in {' or '.join(TEST_DIRS)}")
        d = read(root, doc)
        if d is None:
            errs.append(f"{where}: document {doc} does not exist")
        elif sym not in d:
            errs.append(f"{where}: {doc} does not name {sym} (say where it is absent)")
        if len(needs.split()) < 3:
            errs.append(f"{where}: say what machine it needs")
    return errs


def self_test():
    with tempfile.TemporaryDirectory() as t:
        def put(rel, body):
            p = os.path.join(t, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(body)
        put("config/Kconfig.x", "choice\n    config FOO_NEVER\n        bool\nendchoice\nconfig BAR\n    bool\n")
        put("arch/x/qos.rs", "// Kconfig FOO\n")
        put("tests/host/x/src/lib.rs", "#[test]\nfn foo_is_refused() {}\n")
        put("Documentation/x.md", "FOO is absent on riscv64.\n")
        good = "a\tx86_64\tFOO\tarch/x/qos.rs\tfoo_is_refused\tDocumentation/x.md\ta machine with foo\n"
        put(TABLE, good)
        assert lint(t) == [], lint(t)
        for bad, why in [
            (good.replace("FOO\t", "BAZ\t"), "does not exist"),
            (good.replace("foo_is_refused", "nothing_here"), "no test function"),
            (good.replace("x86_64", "mips"), "isa"),
            (good + good, "duplicate"),
            (good.replace("Documentation/x.md", "Documentation/y.md"), "document"),
            (good.replace("\ta machine with foo", ""), "fields"),
        ]:
            put(TABLE, bad)
            errs = lint(t)
            assert any(why in e for e in errs), (why, errs)
        put(TABLE, good)
        put("Documentation/x.md", "nothing\n")
        assert any("does not name FOO" in e for e in lint(t))
    print("hw_rows_pending self-test: ok")


def main():
    if "--self-test" in sys.argv[1:]:
        self_test()
        return 0
    errs = lint(ROOT)
    for e in errs:
        print(e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
