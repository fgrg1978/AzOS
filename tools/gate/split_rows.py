#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Split the current gate in place. Run python3 tools/gate/split_rows.py [--root DIR].

For a fresh landing, run this script from the implementation checkout with
--root TARGET --base ORIGINAL_CHECKOUT. It merges the reader changes using
the original branch point, then runs the migration with TARGET's own reader.
Use --prove to compare the live dry-run before and after and run the guards;
with --base it also runs tools/gate/split_equiv.py against that checkout.
"""
import os
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import gate_rows
import row_layout as layout


# Only the adapters travel from the implementation checkout. Always split the
# destination's own shell, dependency records and ownership rules.
ADAPTERS = (
    ".gitattributes", "CONTRIBUTING.md", "Documentation/building.md", "Documentation/structure.md",
    "tools/build/defconfig_menu.py", "tools/dev/merge_generated.py", "tools/dev/merge_gate_rows.py",
    "tools/dev/install_merge_drivers.sh",
    "tools/dev/rr_row.sh", "tools/dev/test_merge_tools.py", "tools/gate/console_judge.py",
    "tools/gate/gate_rows.py", "tools/gate/rows_for_diff.py", "tools/lib/azos_tools.py",
    "tools/lint/tools_layout.py", "tools/test/main_baseline.sh",
)
NEW_FILES = ("tools/gate/row_layout.py", "tools/gate/split_rows.py",
             "tests/host/gate-tools-tests/test_split_rows.py")


def install(root, base):
    """Three-way apply the reader changes, preserving concurrent engine-tool edits."""
    source = Path(gate_rows.ROOT)
    changes = {}
    for rel in (*ADAPTERS, *NEW_FILES):
        target, updated = root / rel, source / rel
        if target.is_file() and target.read_bytes() == updated.read_bytes():
            continue
        if rel in NEW_FILES:
            if target.exists():
                raise ValueError(f"{target} already exists with different contents")
            data = updated.read_bytes()
        else:
            merged = subprocess.run(["diff3", "-m", "-E", target, base / rel, updated], capture_output=True)
            if merged.returncode:
                raise ValueError(f"could not merge adapter {rel}: {merged.stderr.decode().strip() or 'overlapping edits'}")
            data = merged.stdout
        if not target.is_file() or data != target.read_bytes():
            changes[target] = (data, updated.stat().st_mode)
    for path, (data, mode) in changes.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            out.write(data)
        tmp = Path(out.name)
        tmp.chmod(path.stat().st_mode if path.exists() else mode)
        tmp.replace(path)


def split_shell(root, text, rows, areas):
    lines = text.splitlines(keepends=True)
    by_fn = defaultdict(Counter)
    spans = {}
    for row in rows:
        i = row["line"] - 1
        area = areas[i + 1]
        by_fn[row["fn"]][area] += 1
        if i not in spans:
            spans[i] = (layout.call_end(lines, i), area, row["template"] or row["key"])

    for i, end, area, label, fn in layout.direct_sites(root, text, rows):
        spans[i] = end, area, label
        if fn:
            by_fn[fn][area] += 1

    # A runner used across areas lives with its most frequent caller. The
    # generic dispatch and build helpers belong to the engine.
    shared = gate_rows.GENERIC | {"build", "build_board", "test_host", "test_host_features"}
    for i, line in enumerate(lines):
        match = gate_rows.FN_RE.match(line)
        if not match:
            continue
        indent, name = match.groups()
        callers = by_fn.get(name)
        if not callers or name in shared or (len(callers) > 1 and sum(callers.values()) >= gate_rows.SHARED_FN_ROWS):
            continue
        if line.rstrip().endswith("}"):
            end = i + 1
        else:
            end = next((j + 1 for j in range(i + 1, len(lines))
                        if lines[j].rstrip() == indent + "}"), None)
        if end is None:
            raise ValueError(f"cannot delimit {name} at line {i + 1}")
        if not any(j in spans for j in range(i, end)):
            spans[i] = (end, callers.most_common(1)[0][0], name)

    blocks = []
    for i, (end, area, label) in sorted(spans.items()):
        start = i
        floor = blocks[-1][1] if blocks else 0
        if i < floor:
            raise ValueError(f"overlapping row at line {i + 1}")
        indent = re.match(r"[ \t]*", lines[i])[0]
        while start > floor and (lines[start - 1].startswith(indent + "# ") or
                                 lines[start - 1] == indent + "#\n"):
            start -= 1
        if blocks and blocks[-1][2] == area and not any(l.strip() for l in lines[floor:start]):
            blocks[-1][1] = end
        else:
            blocks.append([start, end, area, label])

    parts, engine, used = defaultdict(list), [], set()
    last = 0
    for start, end, area, label in blocks:
        stem = "gate_rows_" + re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")
        name, n = stem, 1
        while name in used:
            n += 1
            name = f"{stem}_{n}"
        used.add(name)
        parts[area].extend([f"{name}() {{\n", *lines[start:end], layout.END, "\n"])
        engine.extend(lines[last:start])
        indent = re.match(r"[ \t]*", lines[start])[0]
        engine.append(f'{indent}{name} "$@"\n')
        last = end
    engine.extend(lines[last:])

    # Load definitions in the parent shell, before any conditional row phase.
    anchor = next((i for i, line in enumerate(engine) if line.startswith("REPO_ROOT=")), None)
    if anchor is None:
        raise ValueError("cannot locate gate initialization (REPO_ROOT)")
    engine[anchor + 1:anchor + 1] = [layout.source(area) for area in sorted(parts, key=lambda a: a + ".sh")]
    license_lines = "".join(line for line in lines[:4] if line.startswith("# SPDX-"))
    return "".join(engine), {a: license_lines + "\n" + "".join(body) for a, body in parts.items()}


def split(root):
    main = root / layout.MAIN
    legacy = main.with_name("gate_rows.tsv")
    directory = root / layout.ROWS
    if not legacy.exists():
        if not directory.is_dir():
            raise ValueError(f"missing input {legacy}")
        rc = gate_rows.check_areas(root)
        if not rc:
            print("split_rows: layout verified; no files changed")
        return rc
    original = main.read_text()
    if any(line.startswith('. "$CI_GATE_SRC/rows/') for line in original.splitlines()):
        # Retry after the engine was installed but before the TSV was retired.
        original = gate_rows.azos_tools.gate_text(root)
    original = original.replace("a64_elf_boot_hits tools/gate/ci_check.sh Makefile",
                                "a64_elf_boot_hits tools/gate/ci_check.sh tools/gate/rows/*.sh Makefile")
    original = original.replace("tools/gate/gate_rows.tsv", "tools/gate/rows/*.tsv")
    records = legacy.read_text().splitlines(keepends=True)
    header = "".join(l for l in records if l.startswith("#"))
    manifest = {}
    for line in records:
        if not line.strip() or line.startswith("#"):
            continue
        key, tier, deps = line.rstrip("\n").split("\t")
        if key in manifest:
            raise ValueError(f"duplicate manifest key {key}")
        manifest[key] = (tier, deps)

    rows = gate_rows.rows(original)
    if set(manifest) != {r["key"] for r in rows}:
        raise ValueError("the unsplit manifest and shell inventory disagree")
    areas = layout.row_areas(root, rows, manifest)
    by_key = {r["key"]: areas[r["line"]] for r in rows}
    if any(by_key[r["key"]] != areas[r["line"]] for r in rows):
        raise ValueError("one key has registrations owned by different areas")
    engine, parts = split_shell(root, original, rows, areas)
    tables = defaultdict(list)
    for key, (tier, deps) in manifest.items():
        tables[by_key[key]].append(f"{key}\t{tier}\t{deps}\n")

    # Stage and verify the reconstruction before replacing either source.
    with tempfile.TemporaryDirectory(dir=root / "tools/gate") as tmp:
        stage = Path(tmp)
        stage_rows = stage / layout.ROWS
        stage_rows.mkdir(parents=True)
        (stage / layout.MAIN).write_text(engine)
        sources = [layout.MAIN]
        for area in sorted(parts):
            path = stage_rows / (area + ".sh")
            path.write_text(parts[area])
            sources.append(str(path.relative_to(stage)))
            (stage_rows / (area + ".tsv")).write_text(header + "".join(tables[area]))
        for rel in sources:
            subprocess.run(["bash", "-n", stage / rel], check=True)
        rebuilt = "".join(line for _, _, lines in layout.sections(stage, sources) for line in lines)
        if rebuilt != original:
            raise ValueError("split shell does not reconstruct the input byte for byte")
        table = root / "MAINTAINERS.tsv"
        owners = table.read_text()
        additions = [f"{layout.ROWS}/{area}.{{sh,tsv}}\t{area}\n" for area in sorted(parts)
                     if f"{layout.ROWS}/{area}.{{sh,tsv}}\t{area}\n" not in owners]
        staged_table = stage / table.name
        staged_table.write_text(owners.rstrip("\n") + "\n" + "".join(additions))
        if directory.is_dir() and any(directory.iterdir()):
            expected = {p.name: p.read_bytes() for p in stage_rows.iterdir()}
            if {p.name: p.read_bytes() for p in directory.iterdir()} != expected:
                raise ValueError(f"existing {directory} differs from this migration")
        else:
            stage_rows.replace(directory)
        if additions:
            shutil.copymode(table, staged_table)
            staged_table.replace(table)
        staged_main = stage / layout.MAIN
        shutil.copymode(main, staged_main)
        staged_main.replace(main)
        legacy.unlink()
    print(f"split_rows: {len(manifest)} keys in {len(parts)} areas; ordered shell reconstruction verified")
    return 0


def output_state(root):
    paths = [root / layout.MAIN, root / "MAINTAINERS.tsv", *(root / layout.ROWS).iterdir()]
    return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in paths}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(gate_rows.ROOT))
    parser.add_argument("--base", type=Path, help="unchanged checkout of the implementation branch point")
    parser.add_argument("--prove", action="store_true", help="compare dry runs, verify placement, dependencies and syntax")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        reader = [sys.executable, str(root / "tools/gate/gate_rows.py")]
        if root != Path(gate_rows.ROOT):
            before_install = subprocess.check_output(reader + ["--dry-run"], cwd=root) if args.prove else None
            if args.base:
                install(root, args.base.resolve())
            script = root / "tools/gate/split_rows.py"
            if not script.is_file():
                raise ValueError("use --base ORIGINAL_CHECKOUT to install the adapters in a fresh target")
            subprocess.run([sys.executable, script] + (["--prove"] if args.prove else []), cwd=root, check=True)
            if args.prove and before_install != subprocess.check_output(reader + ["--dry-run"], cwd=root):
                raise ValueError("dry-run differs from the original reader")
            if args.prove and args.base:
                subprocess.run([sys.executable, root / "tools/gate/split_equiv.py", "--base", args.base, "--root", root],
                               check=True)
            sys.exit(0)
        if args.prove:
            before = subprocess.check_output(reader + ["--dry-run"], cwd=root)
        rc = split(root)
        if args.prove and not rc:
            import hashlib
            after = subprocess.check_output(reader + ["--dry-run"], cwd=root)
            if before != after:
                raise ValueError("gate_rows.py --dry-run changed")
            print("dry-run identical: sha256 " + hashlib.sha256(after).hexdigest(), flush=True)
            for flag in ("--check", "--check-deps"):
                subprocess.run(reader + [flag], cwd=root, check=True)
                print(f"gate_rows.py {flag}: ok", flush=True)
            for path in gate_rows.azos_tools.gate_sources(root):
                subprocess.run(["bash", "-n", root / path], check=True)
            print("bash -n: all gate sources passed", flush=True)
            subprocess.run([sys.executable, root / "tests/host/gate-tools-tests/test_split_rows.py"],
                           cwd=root, check=True)
            previous = output_state(root)
            rc = split(root)
            if output_state(root) != previous:
                raise ValueError("second pass changed gate outputs")
            print("second pass: identical bytes and modification times", flush=True)
        sys.exit(rc)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"split_rows: {error}")
