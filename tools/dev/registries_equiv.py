#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Prove that the per-area lint registries lose nothing against the shared files they replaced.

  registries_equiv.py --base DIR [--root DIR]
  registries_equiv.py --self-test

BASE is an unchanged checkout, ROOT the migrated one (default: this checkout). Compared:
  * lint_paths.tsv, lint_select.tsv, hooks.tsv: the data rows of the old file are the data rows of
    the per-area files as a multiset;
  * lint_paths.tsv: the globs of every lint and of the `*` row, and the lints each tracked path
    selects (tools/lint/lint_select.py select());
  * tools_layout: ROLES, INCOMING and NO_CALLER of the old tools_layout.py are what the rows of
    tools_layout.tsv load to.
The last line printed is the verdict; the exit status is 0 only for EQUIVALENT.
"""

import argparse
from collections import Counter
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(TOOLS, "..", "lint")]
import area_tables
import lint_select
import tools_layout

LINT = Path("tools/lint")
REGISTRIES = ("lint_paths.tsv", "lint_select.tsv", "hooks.tsv")


def data(lines):
    return Counter(l for l in lines if l.strip() and not l.startswith("#"))


def diff_rows(name, old, new):
    return ([f"{name}: row lost: {r.rstrip()[:90]}" for r in old - new]
            + [f"{name}: row added: {r.rstrip()[:90]}" for r in new - old])


def table(root):
    return lint_select.load_table(lint_select.read_table(root / LINT / "lint_paths.tsv"))


def old_layout(path):
    spec = importlib.util.spec_from_file_location("old_tools_layout", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ROLES, module.INCOMING, module.NO_CALLER


def compare(base, root, gate, paths):
    problems = []
    for name in REGISTRIES:
        flat = base / LINT / name
        problems += diff_rows(name, data(flat.read_text(encoding="utf-8").splitlines(keepends=True)),
                              data(area_tables.lines(root / LINT / name)))
    (rows_b, every_b, err_b), (rows_r, every_r, err_r) = table(base), table(root)
    problems += [f"lint_paths.tsv: {e}" for e in err_b + err_r]
    problems += [f"lint_paths.tsv: globs of {k!r} differ" for k in sorted(set(rows_b) | set(rows_r))
                 if rows_b.get(k) != rows_r.get(k)]
    if Counter(every_b) != Counter(every_r):
        problems.append("lint_paths.tsv: the `*` row differs")
    for path in paths:
        old = lint_select.select([path], rows_b, every_b, gate)
        if old != lint_select.select([path], rows_r, every_r, gate):
            problems.append(f"lint selection of {path} differs")
    roles_b, incoming_b, manual_b = old_layout(base / LINT / "tools_layout.py")
    roles_r, incoming_r, manual_r = tools_layout.load_layout(root)
    for role in sorted(set(roles_b) | set(roles_r)):
        old, new = Counter(roles_b.get(role, [])), Counter(roles_r.get(role, []))
        problems += [f"ROLES[{role}]: entry lost: {n}" for n in old - new]
        problems += [f"ROLES[{role}]: entry added: {n}" for n in new - old]
    for role in sorted(set(incoming_b) | set(incoming_r)):
        if Counter(incoming_b.get(role, [])) != Counter(incoming_r.get(role, [])):
            problems.append(f"INCOMING[{role}] differs")
    problems += [f"NO_CALLER[{k}] differs" for k in sorted(set(manual_b) | set(manual_r))
                 if manual_b.get(k) != manual_r.get(k)]
    return problems


def verdict(problems, rows):
    for p in problems:
        print(p)
    print(f"registries_equiv: {rows} rows compared: " + ("EQUIVALENT" if not problems else f"DIFFERENT ({len(problems)})"))
    return 1 if problems else 0


def check(base, root):
    gate = lint_select.gate_lints((root / "tools/gate/gate_tier.sh").read_text(encoding="utf-8"))
    tracked = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout.split("\n")
    paths = [p for p in tracked if p]
    rows = sum(len(data(area_tables.lines(root / LINT / n))) for n in REGISTRIES)
    return verdict(compare(base, root, gate, paths), rows)


def self_test():
    failures = []

    def put(root, rel, text):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def verdict_of(base_files, root_files):
        with tempfile.TemporaryDirectory() as tmp:
            for side, files in (("base", base_files), ("root", root_files)):
                for rel, text in files.items():
                    put(Path(tmp) / side, rel, text)
            gate = {"a": ["tools/lint/a.py"], "b": ["tools/lint/b.py"]}
            return compare(Path(tmp) / "base", Path(tmp) / "root", gate, ["x.rs", "tools/lint/b.py", "y.md"])

    layout = "ROLES = {'lint': ['a.py', 'b/']}\nINCOMING = {}\nNO_CALLER = {'b/': 'by hand'}\n"
    old = {"tools/lint/lint_paths.tsv": "@s\t*.rs\na\t@s\nb\ty.md\n", "tools/lint/lint_select.tsv": "x\ta\n",
           "tools/lint/hooks.tsv": "f\tn\t-\tconst\tw\n", "tools/lint/tools_layout.py": layout}
    new = {"tools/lint/areas/build-gate/lint_paths.tsv": "@s\t*.rs\na\t@s\n", "tools/lint/areas/z/lint_paths.tsv": "b\ty.md\n",
           "tools/lint/areas/z/lint_select.tsv": "x\ta\n", "tools/lint/areas/z/hooks.tsv": "f\tn\t-\tconst\tw\n",
           "tools/lint/areas/z/tools_layout.tsv": "lint\ta.py\tplaced\t-\nlint\tb/\tmanual\tby hand\n"}

    def expect(what, problems, ok):
        print("  %-62s %s" % (what, "ok" if ok(problems) else "FAIL"))
        if not ok(problems):
            failures.append(what)

    expect("rows split over files, a set defined in another file: equivalent", verdict_of(old, new), lambda p: p == [])
    expect("canary: a lost lint_paths row", verdict_of(old, {**new, "tools/lint/areas/z/lint_paths.tsv": ""}),
           lambda p: any("row lost" in x for x in p))
    expect("canary: a changed glob changes the selection",
           verdict_of(old, {**new, "tools/lint/areas/z/lint_paths.tsv": "b\tx.rs\n"}),
           lambda p: "lint selection of y.md differs" in p and any("globs of 'b'" in x for x in p))
    expect("canary: a row added to hooks", verdict_of(old, {**new, "tools/lint/areas/z/hooks.tsv": "f\tn\t-\tconst\tw\nf\tm\t-\tconst\tw\n"}),
           lambda p: any("row added" in x for x in p))
    expect("canary: an entry lost from the layout", verdict_of(old, {**new, "tools/lint/areas/z/tools_layout.tsv": "lint\ta.py\tplaced\t-\n"}),
           lambda p: "ROLES[lint]: entry lost: b/" in p and "NO_CALLER[b/] differs" in p)
    print("registries_equiv self-test: %s" % ("FAIL: " + ", ".join(failures) if failures else "ok"))
    return 1 if failures else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base")
    parser.add_argument("--root", default=os.path.join(TOOLS, "../.."))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.base:
        parser.error("--base is required")
    return check(Path(args.base).resolve(), Path(args.root).resolve())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
