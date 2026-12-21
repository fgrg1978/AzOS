#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test that the topology crate's nested source modules reach every consumer the
Make rules do not (tools/lint/check_topology_deps.sh checks TOPO_EMIT_DEPS and board_elfs.list):

  1. check_neverallow.limits_read_by_topology sees the Kconfig symbols that only a nested
     module reads (the checker's configuration key);
  2. every gate row that depends on topology/src/builder.rs also depends on
     topology/src/builder/**;
  3. an edit of builder/shell.rs or builder/tools.rs, capped as rows_for_diff.py caps
     `make check1`, still runs the n1 rows that build a feature the module reads (found
     from the module's source and the rows' features, not from the manifest), and the
     named canaries of the tools.rs switches.

Canary: TOPO_SPLIT_DEPS_CANARY=1 undoes each of the three (a flat-only scan, no builder/**
glob, no exact module path in the rows), so each check fails.

    python3 tools/lint/test_topology_split_deps.py      (exit 0 = all pass)
"""
import contextlib
import io
import os
import re
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import check_neverallow  # noqa: E402
import gate_rows  # noqa: E402
import rows_for_diff  # noqa: E402

ROOT = azos_tools.ROOT
CANARY = os.environ.get("TOPO_SPLIT_DEPS_CANARY") == "1"
SRC = "crates/core/topology/src"
NESTED = SRC + "/builder/**"
FLAT = SRC + "/builder.rs"
LIMIT = re.compile(r"azos_limits::([A-Z][A-Z0-9_]*)")
fails = []


def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fails.append(name)


def rs_files(top, recurse):
    out = []
    for d, dirs, fs in os.walk(top):
        # Make excludes iCloud conflict copies, including entire module directories.
        dirs[:] = [name for name in dirs if not re.search(r" [0-9]", name)]
        out += [os.path.join(d, f) for f in fs if f.endswith(".rs") and not re.search(r" [0-9]", f)]
        if not recurse:
            break
    return out


def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


top = os.path.join(ROOT, SRC)
nested = [os.path.relpath(p, ROOT) for p in rs_files(top, True) if os.path.dirname(p) != top]

flat_names = set()
for p in rs_files(top, False):
    flat_names.update(LIMIT.findall(read(p)))
nested_names = set()
for p in nested:
    nested_names.update(LIMIT.findall(read(os.path.join(ROOT, p))))
only_nested = nested_names - flat_names
names = flat_names if CANARY else set(check_neverallow.limits_read_by_topology())
with tempfile.TemporaryDirectory() as tmp, patch.object(check_neverallow, "TOPOLOGY_SRC", tmp):
    for path in ("builder 2/tools.rs", "builder/tools 2.rs"):
        copy = Path(tmp, path)
        copy.parent.mkdir()
        copy.write_text("const N: u32 = azos_limits::CONFLICT_COPY;", encoding="utf-8")
    conflict_ignored = "CONFLICT_COPY" not in check_neverallow.limits_read_by_topology()
check("neverallow configuration scan reads nested modules and skips conflict copies",
      bool(only_nested) and only_nested <= names and conflict_ignored)

bad = []
for part, key, _, paths in gate_rows.manifest_entries():
    toks = set(paths.split())
    if CANARY:
        toks.discard(NESTED)
    if FLAT in toks and not gate_rows.glob_covered(NESTED, toks):
        bad.append(f"{part}: {key}")
check("gate rows that list builder.rs cover builder/**", not bad)
if bad:
    print("  e.g. " + ", ".join(bad[:3]))


FEATURE = re.compile(r'feature\s*=\s*"([a-z0-9_-]+)"')
NAMED = {
    "tools.rs": {"coreutils: the utilities' image holds only files canary", "sh: launch of opt-in images canary"},
}
kernel_features = gate_rows.cargo_features(gate_rows.CARGO_TOML)


def topology_features(row):
    """The row's features and the azos_topology features its kernel features turn on."""
    out, todo = set(), sorted(gate_rows.row_features(row))
    while todo:
        f = todo.pop()
        if f in out:
            continue
        out.add(f)
        for e in kernel_features.get(f, ()):
            name, _, sub = e.partition("/")
            if sub and name.rstrip("?") == "azos_topology":
                out.add(sub)
            elif not sub and not e.startswith("dep:"):
                todo.append(e)
    return out


manifest = gate_rows.read_manifest()
all_rows = gate_rows.rows()
cap = 16
smokes = set(rows_for_diff.SMOKES)
for module in ("shell.rs", "tools.rs"):
    path = f"{SRC}/builder/{module}"
    reads = set(FEATURE.findall(read(os.path.join(ROOT, path))))
    builders = {r["key"] for r in all_rows
                if gate_rows.tier_of(r) == "n1" and topology_features(r) & reads} - smokes
    named = NAMED.get(module, set())
    rows = manifest
    if CANARY:
        rows = {key: (tier, " ".join(p for p in paths.split() if p != path)) for key, (tier, paths) in manifest.items()}
    output = io.StringIO()
    with patch.object(gate_rows, "read_manifest", return_value=rows), patch.dict(os.environ, GATE_N1_MAX_ROWS=str(cap)):
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            rows_for_diff.pick_rows([path], set(), False)
    picked = set(output.getvalue().splitlines())
    if len(builders) <= cap - len(smokes):
        full, wrong = True, builders - picked
    else:
        full, wrong = len(picked) == cap, picked - smokes - builders
    wrong |= named - picked
    check(f"a builder/{module} edit runs the n1 rows that build a feature it reads",
          bool(reads) and bool(builders) and named <= builders and full and not wrong)
    if wrong:
        print("  e.g. " + ", ".join(sorted(wrong)[:4]))

sys.exit(1 if fails else 0)
