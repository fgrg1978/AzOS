#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Split the shared lint registries into one file per owning area.

  migrate_area_registries.py [--root DIR] [--old-layout tools_layout.py]

lint_paths.tsv, lint_select.tsv and hooks.tsv go to tools/lint/areas/<area>/ by the owner of what
each row is about (tools/lint/area_tables.py); the ROLES, INCOMING and NO_CALLER literals of an
old tools_layout.py (--old-layout) become the rows of tools_layout.tsv. A registry already split is
checked and left alone. tools/dev/registries_equiv.py proves the result equals the old files.
"""

import argparse
from collections import defaultdict
import importlib.util
import os
from pathlib import Path
import sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(TOOLS, "..", "lint")]
import area_tables
import lint_select
import tools_layout

LINT = Path("tools/lint")
SPDX = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
        "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n")
HEADERS = {
    "lint_paths.tsv": "# Paths of the lints of this area (tools/lint/lint_select.py): label, TAB, globs.\n",
    "lint_select.tsv": "# Files a lint of this area reads that its gate_tier.sh block does not name: path, TAB, lint.\n",
    "hooks.tsv": "# Runtime hooks defined in files of this area (tools/lint/hooks_lint.py).\n",
    "tools_layout.tsv": "# Tools of this area: role, TAB, entry, TAB, state, TAB, why (tools/lint/tools_layout.py).\n",
}


def data(text):
    return [l for l in text.splitlines(keepends=True) if l.strip() and not l.startswith("#")]


def split(root, name, subject):
    flat = root / LINT / name
    if not flat.is_file():
        list(area_tables.lines(flat))
        return
    rows = data(flat.read_text(encoding="utf-8"))
    areas = area_tables.place(root, [r.rstrip("\n").split("\t") for r in rows], subject)
    parts = defaultdict(list)
    for area, row in zip(areas, rows):
        parts[area].append(row)
    area_tables.write_shards(root, name, SPDX + HEADERS[name], parts)
    flat.unlink()
    print(f"{name}: {len(rows)} rows in {len(parts)} areas")


def old_layout(path):
    spec = importlib.util.spec_from_file_location("old_tools_layout", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def layout_rows(old):
    for role, names in old.ROLES.items():
        for name in names:
            manual = name in old.NO_CALLER
            yield [role, name, "manual" if manual else "placed", old.NO_CALLER[name] if manual else "-"]
    for role, names in old.INCOMING.items():
        for name in names:
            yield [role, name, "incoming", "-"]


def split_layout(root, old):
    name = "tools_layout.tsv"
    if old is None:
        list(area_tables.lines(root / LINT / name))
        return
    rows = list(layout_rows(old))
    areas = area_tables.place(root, rows, tools_layout.row_subject)
    parts = defaultdict(list)
    for area, row in zip(areas, rows):
        parts[area].append("\t".join(row) + "\n")
    area_tables.write_shards(root, name, SPDX + HEADERS[name], parts)
    print(f"{name}: {len(rows)} rows in {len(parts)} areas")


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=os.path.join(TOOLS, "../.."))
    parser.add_argument("--old-layout")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    gate = lint_select.gate_lints((root / "tools/gate/gate_tier.sh").read_text(encoding="utf-8"))
    split(root, "lint_paths.tsv", lint_select.lint_subject(root, gate))
    split(root, "lint_select.tsv", lambda fields: fields[:1])
    split(root, "hooks.tsv", lambda fields: fields[:1])
    split_layout(root, old_layout(args.old_layout) if args.old_layout else None)
    path = root / "MAINTAINERS.tsv"
    text = path.read_text(encoding="utf-8")
    for area in sorted(p.name for p in (root / area_tables.AREAS).iterdir() if p.is_dir()):
        row = f"tools/lint/areas/{area}/**\t{area}\n"
        if row not in text:
            text += row
    path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
