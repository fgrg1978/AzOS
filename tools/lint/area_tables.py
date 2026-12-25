# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Paths and row I/O for the subsystem-owned lint baselines."""

import os
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import maintainers_lint

AREAS = Path("tools/lint/areas")
TABLES = {
    "unsafe_budget.tsv": 0,
    "unsafe_core.tsv": 0,
    "unsafe_debt.tsv": 0,
    "unsafe_rule.tsv": 0,
    "unsafe_address.tsv": 0,
    "unsafe_address_ok.tsv": (0, 1),
    "compile_time_hooks.tsv": 0,
    "test_names.tsv": 0,
    "file_size.tsv": 0,
    "mmio_accessors.tsv": 1,
    "duplication.tsv": (1, 2),
    "REASONS.tsv": None,
    "lint_paths.tsv": 0,
    "lint_select.tsv": (0, 1),
    "hooks.tsv": (0, 1),
    "tools_layout.tsv": (0, 1),
}


GENERATED = {"file_size.tsv"}


def flat_text(path):
    """The flat copy of a sharded table for tools that read one file: the shard rows, sorted."""
    parts = shards(path)
    header = "".join(l for l in parts[0].read_text(encoding="utf-8").splitlines(keepends=True) if l.startswith("#"))
    rows = sorted(line for _, _, line in numbered(path) if line.strip() and not line.startswith("#"))
    return header + f"# Generated from {AREAS}/*/{Path(path).name}: do not edit.\n" + "".join(rows)


def flat_errors(root, path):
    path = Path(root) / path
    if path.name not in GENERATED or not shards(path):
        return []
    have = path.read_text(encoding="utf-8") if path.is_file() else None
    if have == flat_text(path):
        return []
    return [f"{path.relative_to(root)} is not the table generated from {AREAS}/*/{path.name}: "
            "run the lint with --update"]


def shards(path):
    path = Path(path)
    directory = path.parent.parent if path.parent.name == "api" else path.parent
    return sorted((directory / "areas").glob(f"*/{path.name}"))


def exists(path):
    return bool(shards(path)) or Path(path).is_file()


def numbered(path):
    """(file, line number, line) of the whole baseline, rejecting duplicate keys across areas."""
    seen = set()
    for part in shards(path) or [Path(path)]:
        columns = TABLES.get(part.name)
        columns = (columns,) if isinstance(columns, int) else columns
        with part.open(encoding="utf-8") as source:
            for number, line in enumerate(source, 1):
                if columns and line.strip() and not line.startswith("#"):
                    fields = line.rstrip("\n").split("\t")
                    if len(fields) > max(columns):
                        key = "\t".join(fields[c] for c in columns)
                        if key in seen:
                            raise ValueError(f"{part}:{number}: duplicate row {key}")
                        seen.add(key)
                yield part, number, line


def lines(path):
    for _, _, line in numbered(path):
        yield line


def rows(path):
    """(file, line number, fields) of every data row."""
    for part, number, line in numbered(path):
        if line.strip() and not line.startswith("#"):
            yield part, number, line.rstrip("\n").split("\t")


def misplaced(root, path, subject):
    """Rows of a per-area file whose area owns none of the files subject(fields) names.

    subject returns the files a row is about; none means the table's own area, build-gate."""
    found = []
    parts = [(p, n, f, subject(f)) for p, n, f in rows(Path(root) / path) if p.parent.parent.name == "areas"]
    owner = owners(root, {s for *_, subs in parts for s in subs}) if parts else {}
    for part, number, fields, subs in parts:
        area = part.parent.name
        accepted = [owner[s] for s in subs] or ["build-gate"]
        if area not in accepted:
            found.append(f"{Path(part).relative_to(root)}:{number}: row of {area}, belongs to {accepted[0]}: "
                         + " ".join(fields[:2])[:80])
    return found


def place(root, fields_list, subject):
    """The area of each row: the owner of the first file subject(fields) names, build-gate when none."""
    subs = [subject(f)[:1] for f in fields_list]
    owner = owners(root, {s for sub in subs for s in sub}) if any(subs) else {}
    return [owner[sub[0]] if sub else "build-gate" for sub in subs]


def owners(root, paths):
    rules = maintainers_lint.read_table(Path(root) / maintainers_lint.TABLE)
    missing, ambiguous, result, _ = maintainers_lint.judge(sorted(set(paths)), rules)
    if missing or ambiguous:
        raise ValueError(f"baseline ownership: unowned {missing}, ambiguous {ambiguous}")
    return result


def write(path, header, rows):
    path = Path(path)
    root = path.parents[2]
    if path.name in GENERATED and shards(path):
        write_shards(root, path.name, header, partition(root, path.name, rows))
        path.write_text(flat_text(path), encoding="utf-8")
        return
    if path.exists() or not (root / AREAS).is_dir():
        path.write_text(header + "".join(rows), encoding="utf-8")
        return
    write_shards(root, path.name, header, partition(root, path.name, rows))


def partition(root, name, rows, hooks=None, crates=None):
    rows = list(rows)
    columns = [row.rstrip("\n").split("\t") for row in rows]
    if name == "unsafe_core.tsv":
        areas = [f[1] for f in columns]
    elif name == "unsafe_rule.tsv":
        areas = [f[0] for f in columns]
    elif name == "compile_time_hooks.tsv":
        areas = [hooks[f[0]] for f in columns]
    else:
        paths = []
        for f in columns:
            if name == "REASONS.tsv":
                paths.append(f"{crates[f[0]]}/src/lib.rs")
            elif name == "unsafe_budget.tsv":
                paths.append("Cargo.toml" if f[0].startswith("@") else
                             (Path(f[0]) / "Cargo.toml").as_posix())
            else:
                column = TABLES[name]
                paths.append(f[column if isinstance(column, int) else column[0]])
        by_path = owners(root, paths)
        areas = [by_path[p] for p in paths]
    parts = defaultdict(list)
    for area, row in zip(areas, rows):
        parts[area].append(row)
    return parts


def write_shards(root, name, header, parts):
    directory = Path(root) / AREAS
    parts = parts or {"build-gate": []}
    written = set()
    for area, rows in sorted(parts.items()):
        if not area or not all(c.isascii() and (c.isalnum() or c in "-_") for c in area):
            raise ValueError(f"invalid area {area!r}")
        path = directory / area / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(header + "".join(rows), encoding="utf-8")
        written.add(path)
    for old in directory.glob(f"*/{name}"):
        if old not in written:
            old.unlink()
