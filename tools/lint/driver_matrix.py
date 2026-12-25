#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every device interface the kernel hosts names a driver the gate runs, or says why it has none.

The interfaces are the rows of `IFACES` (crates/core/devif/src/lib.rs); the answers are
tools/lint/areas/devhost/driver_matrix.tsv; the table in Documentation/drivers.md is written from both.

    python3 tools/lint/driver_matrix.py              check the tree (exit 1 on a finding)
    python3 tools/lint/driver_matrix.py --write      write the table of Documentation/drivers.md
    python3 tools/lint/driver_matrix.py --self-test  the canaries: each broken input must be found
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

DEVIF = "crates/core/devif/src/lib.rs"
TABLE = "tools/lint/areas/devhost/driver_matrix.tsv"
DOC = "Documentation/drivers.md"
BEGIN, END = "<!-- driver-matrix:begin -->\n", "<!-- driver-matrix:end -->\n"


class Tree:
    """What the lint reads of a checkout. The self-test replaces the texts."""

    def __init__(self, root=azos_tools.ROOT):
        self.root = root
        devif = self.read(DEVIF)
        table = re.search(r"pub const IFACES: &\[Iface\] = &\[(.*?)\n\];", devif, re.S)
        self.hosted = re.findall(r'Iface \{ name: "([a-z0-9]+)"', table.group(1)) if table else []
        self.modules = set(re.findall(r"^pub mod ([a-z0-9_]+);", devif, re.M))
        self.rows = [l.rstrip("\n").split("\t") for l in self.read(TABLE).splitlines() if l.strip() and not l.startswith("#")]
        code = "\n".join(self.read(p) for p in azos_tools.gate_sources(root))
        self.gate = "\n".join(l for l in code.splitlines() if not l.lstrip().startswith("#") and "canary" not in l)

    def read(self, path):
        try:
            with open(os.path.join(self.root, path), encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""


def evidence(tree, driver, proof):
    """What is wrong with the claim that the gate runs `driver`, or None."""
    kind, _, what = proof.partition(":")
    if kind == "row":
        return None if f'"{what}"' in tree.gate else f"no gate row is called {what!r}"
    if kind == "test":
        suite = what.split("/")[2] if what.startswith("tests/host/") else ""
        if not suite or not re.search(rf"(?<![\w-]){re.escape(suite)}(?![\w-])", tree.gate):
            return f"the gate runs no suite of {what}"
        stem = os.path.splitext(os.path.basename(driver))[0]
        return None if stem in tree.read(what) else f"{what} does not name {stem}"
    return f"{proof!r} is neither row:LABEL nor test:FILE"


def lint(tree):
    if not tree.hosted:
        return [f"{DEVIF}: no IFACES table found"]
    out, seen = [], set()
    for row in tree.rows:
        if len(row) != 3 or not all(row):
            out.append(f"{TABLE}: {row}: three filled columns")
            continue
        name, driver, proof = row
        if name in seen:
            out.append(f"{TABLE}: {name} is listed twice")
        seen.add(name)
        if name not in tree.hosted and name not in tree.modules:
            out.append(f"{TABLE}: {name} is no interface of azos_devif")
        if driver in ("service", "none"):
            continue
        if not tree.read(driver):
            out.append(f"{TABLE}: {name}: {driver} does not exist")
        why = evidence(tree, driver, proof)
        if why:
            out.append(f"{TABLE}: {name}: {why}")
    out += [f"{TABLE}: {n} has no row: name its driver and the gate row that runs it, or why it has none" for n in tree.hosted if n not in seen]
    return out


def table(tree):
    lines = ["| Interface | Reference driver | What runs it |", "|---|---|---|"]
    for name, driver, proof in tree.rows:
        kind, _, what = proof.partition(":")
        if driver == "service":
            lines.append(f"| `{name}` | no device: {proof} | |")
        elif driver == "none":
            lines.append(f"| `{name}` | none: {proof} | |")
        else:
            lines.append(f"| `{name}` | `{driver}` | {'gate row' if kind == 'row' else 'host test'} `{what}` |")
    return "\n".join(lines) + "\n"


def doc_parts(text):
    a, b = text.find(BEGIN), text.find(END)
    return None if a < 0 or b < a else (text[:a + len(BEGIN)], text[a + len(BEGIN):b], text[b:])


def doc_findings(tree, text):
    parts = doc_parts(text)
    if parts is None:
        return [f"{DOC}: the driver-matrix markers are missing"]
    return [] if parts[1] == table(tree) else [f"{DOC}: the driver matrix is stale; run tools/lint/driver_matrix.py --write"]


def self_test():
    cases = []

    def case(what, edit):
        tree = Tree()
        edit(tree)
        cases.append((what, lint(tree)))

    def set_row(name, driver, proof):
        def edit(tree):
            tree.rows = [[name, driver, proof] if r[0] == name else r for r in tree.rows]
        return edit

    entropy = next(r for r in Tree().rows if r[0] == "entropy")
    label = entropy[2].partition(":")[2]
    case("an interface without a row", lambda t: t.hosted.append("newclass"))
    case("the gate row is gone", lambda t: setattr(t, "gate", t.gate.replace(f'"{label}"', '"another row"')))
    case("the driver is gone", set_row("entropy", "userspace/drivers/no_drv/src/main.rs", entropy[2]))
    case("a test of another driver", set_row("i2c", entropy[1], "test:tests/host/drivers-tests/src/i2c_k1_tests.rs"))
    case("an unknown interface", lambda t: t.rows.append(["nothing", "service", "x"]))
    case("a row twice", lambda t: t.rows.append(entropy))
    missed = [what for what, found in cases if len(found) != 1]
    tree = Tree()
    if doc_findings(tree, BEGIN + table(tree) + END) or not doc_findings(tree, BEGIN + "old\n" + END):
        missed.append("a stale table")
    for what in missed:
        print(f"driver_matrix: self-test: {what}: not found, or not alone", file=sys.stderr)
    return 1 if missed else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    tree = Tree()
    text = tree.read(DOC)
    if argv == ["--write"]:
        parts = doc_parts(text)
        if parts is None:
            print(f"driver_matrix: {DOC}: the markers are missing", file=sys.stderr)
            return 1
        with open(os.path.join(tree.root, DOC), "w", encoding="utf-8") as f:
            f.write(parts[0] + table(tree) + parts[2])
        return 0
    found = lint(tree)
    found += [] if found else doc_findings(tree, text)
    for line in found:
        print(f"driver_matrix: {line}")
    if not found:
        print(f"driver_matrix: {len(tree.hosted)} hosted interfaces, {len(tree.rows)} rows")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
