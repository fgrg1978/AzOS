#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a crate depends on its own layer or a lower one, never on a higher one.

tools/lint/layers.tsv gives every crate of the workspace a rank (0 is the
bottom: the wire formats; 8 is user space). An edge is a dependency in a
`[dependencies]`, `[build-dependencies]` or `[target.*.dependencies]` table,
optional ones included; `[dev-dependencies]` are exempt (a test may reach up
for its harness). An edge from a lower rank to a higher one is an inversion.

Ratchet. tools/lint/dep_direction.baseline lists today's inversions, one
`from<TAB>to` a line. An inversion not listed fails. A listed one that is gone
passes and is reported; `--update-baseline` removes such lines and never adds
one. A crate with no rank fails: layers.tsv must name every crate, or cover it
with a `path:<prefix>` row (user space, tests and tools take rank 8 that way).

  python3 tools/lint/dep_direction_lint.py               check (the gate row)
  python3 tools/lint/dep_direction_lint.py --strict      a baseline line whose edge is gone fails too
  python3 tools/lint/dep_direction_lint.py --list        every inversion
  python3 tools/lint/dep_direction_lint.py --self-test   the lint's own canaries
"""
import os
import sys
import re
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from host_cfg_features import manifest_entries  # noqa: E402

ROOT = azos_tools.ROOT
LAYERS = "tools/lint/layers.tsv"
BASELINE = "tools/lint/dep_direction.baseline"
SKIP_DIRS = {"target", "build", ".git", "third_party", "rfcs", "node_modules"}
DEP_TABLES = ("dependencies", "build-dependencies")


def manifests(root):
    """[(dir relative to root, package name or None, [(table, key, value)])] per manifest."""
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("target "))
        if "Cargo.toml" not in fns:
            continue
        entries = manifest_entries(os.path.join(dp, "Cargo.toml"))
        name = None
        for table, key, value in entries:
            if table == "package" and key == "name":
                name = value.strip('"\'')
        out.append((os.path.relpath(dp, root), name, entries))
    return out


def dep_table(table):
    """The dependency table a header names, as (is edge table, dependency name of a `[dependencies.x]` header)."""
    parts = table.replace("'", "").split(".")
    if parts[0] == "target":
        for i, p in enumerate(parts):
            if p in DEP_TABLES:
                parts = parts[i:]
                break
        else:
            return False, None
    if parts[0] in DEP_TABLES:
        return True, (parts[1] if len(parts) > 1 else None)
    return False, None


def package_of(key, value):
    """The package a dependency entry names: a `package = "x"` rename, else the key."""
    m = re.search(r'\bpackage\s*=\s*"([^"]+)"', value)
    return m.group(1) if m else key


def graph(root):
    """({crate: dir}, {(from, to)}) over the packages found under root."""
    mans = manifests(root)
    ws = {}
    for _, _, entries in mans:
        for table, key, value in entries:
            if table == "workspace.dependencies":
                ws[key] = package_of(key, value)
    pkgs = {name: d for d, name, _ in mans if name}
    edges = set()
    for d, me, entries in mans:
        if not me:
            continue
        dotted = {}
        for table, key, value in entries:
            edge, dep = dep_table(table)
            if not edge:
                continue
            if dep:
                dotted.setdefault(dep, []).append(key + " = " + value)
            else:
                dotted[key] = [value]
        for key, parts in dotted.items():
            value = " ".join(parts)
            to = ws.get(key, key) if re.search(r"\bworkspace\s*=\s*true", value) else package_of(key, value)
            if to in pkgs and to != me:
                edges.add((me, to))
    return pkgs, edges


def read_layers(path):
    """({crate: rank}, [(path prefix, rank)]) from layers.tsv: `rank<TAB>crate`
    or `rank<TAB>path:<prefix>`; text after a second tab is a note."""
    names, prefixes = {}, []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0].isdigit():
                raise ValueError(f"{path}:{ln}: malformed line {line!r} (want RANK<TAB>CRATE)")
            rank, who = int(parts[0]), parts[1]
            if who.startswith("path:"):
                prefixes.append((who[5:], rank))
            elif who in names:
                raise ValueError(f"{path}:{ln}: {who} ranked twice")
            else:
                names[who] = rank
    return names, prefixes


def rank_of(crate, dir_, names, prefixes):
    if crate in names:
        return names[crate]
    for prefix, rank in prefixes:
        if dir_.startswith(prefix):
            return rank
    return None


def inversions(pkgs, edges, names, prefixes):
    """(unranked crates, [(from, to)] edges that go to a higher rank)."""
    ranks = {c: rank_of(c, d, names, prefixes) for c, d in pkgs.items()}
    unranked = sorted(c for c, r in ranks.items() if r is None)
    bad = sorted((a, b) for a, b in edges
                 if ranks.get(a) is not None and ranks.get(b) is not None and ranks[a] < ranks[b])
    return unranked, bad


def read_baseline(path):
    """{(from, to): why}; the why is the optional third column."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) not in (2, 3):
                raise ValueError(f"{path}:{ln}: malformed line {line!r} (want FROM<TAB>TO<TAB>WHY)")
            out[(parts[0], parts[1])] = parts[2] if len(parts) == 3 else ""
    return out


def write_baseline(path, edges):
    """edges: {(from, to): why}"""
    with open(path, "w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n")
        f.write("# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n")
        f.write("# tools/lint/dep_direction_lint.py ratchet: dependencies from a lower rank to a higher one.\n")
        f.write("# Lines may only be removed. Drop fixed ones with --update-baseline.\n")
        for (a, b), why in sorted(edges.items()):
            f.write(f"{a}\t{b}\t{why}\n")


def judge(unranked, bad, base, strict=False):
    """(errors, fixed): inversions outside the baseline, and baseline lines now gone
    (an error when strict: a stale line is room for the edge to come back)."""
    errors = [f"{c}: no rank in {LAYERS}" for c in unranked]
    errors += [f"{a} -> {b}: upward dependency (not in the baseline)" for a, b in bad if (a, b) not in base]
    fixed = sorted(set(base) - set(bad))
    if strict:
        errors += [f"{a} -> {b}: baseline line for a gone edge (strict: run --update-baseline)" for a, b in fixed]
    return errors, fixed


def check(root, layers, baseline, strict=False):
    pkgs, edges = graph(root)
    names, prefixes = read_layers(layers)
    unranked, bad = inversions(pkgs, edges, names, prefixes)
    return judge(unranked, bad, read_baseline(baseline), strict), bad, names, prefixes


def self_test():
    fails = 0

    def report(name, ok):
        nonlocal fails
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")

    def put(root, rel, text):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as h:
            h.write(text)

    def crate(root, rel, name, deps=""):
        put(root, rel + "/Cargo.toml", f'[package]\nname = "{name}"\nversion = "0.1.0"\n{deps}')

    with tempfile.TemporaryDirectory() as td:
        layers, bl = os.path.join(td, "layers.tsv"), os.path.join(td, "baseline")
        put(td, "Cargo.toml", '[workspace]\nmembers = []\n[workspace.dependencies]\nrenamed = { package = "low", path = "x" }\n')
        crate(td, "crates/low", "low")
        crate(td, "crates/mid", "mid", '[dependencies]\nlow = { path = "../low" }\n')
        crate(td, "crates/high", "high", '[dependencies]\nmid = { path = "../mid" }\n')
        crate(td, "userspace/app", "app", '[dependencies]\nhigh = { path = "../../crates/high" }\n')
        put(td, "layers.tsv", "# comment\n0\tlow\n1\tmid\n2\thigh\n8\tpath:userspace/\n")
        open(bl, "w").close()
        (errs, fixed), bad, names, prefixes = check(td, layers, bl)
        report("downward edges and a path-ranked crate pass", not errs and not bad)

        crate(td, "crates/low", "low", '[dependencies]\nhigh = { path = "../high" }\n')
        (errs, _), bad, *_ = check(td, layers, bl)
        report("an injected upward edge goes red", errs == ["low -> high: upward dependency (not in the baseline)"])

        crate(td, "crates/low", "low", '[target.\'cfg(unix)\'.dependencies]\nhigh = { path = "../high" }\n')
        (errs, _), *_ = check(td, layers, bl)
        report("a target-specific edge counts", len(errs) == 1)

        crate(td, "crates/low", "low", '[dev-dependencies]\nhigh = { path = "../high" }\n')
        (errs, _), *_ = check(td, layers, bl)
        report("a dev-dependency is exempt", not errs)

        crate(td, "crates/low", "low", '[dependencies]\nhigh = { path = "../high", optional = true }\n')
        (errs, _), *_ = check(td, layers, bl)
        report("an optional edge counts", len(errs) == 1)

        crate(td, "crates/low", "low")
        crate(td, "crates/mid", "mid", '[dependencies]\nalias = { package = "high", path = "../high" }\n')
        (errs, _), *_ = check(td, layers, bl)
        report("a renamed package is resolved", len(errs) == 1)

        crate(td, "crates/mid", "mid", '[dependencies.alias]\npackage = "high"\npath = "../high"\n')
        (errs, _), *_ = check(td, layers, bl)
        report("a [dependencies.x] table counts", len(errs) == 1)

        crate(td, "crates/mid", "mid", '[dependencies]\nrenamed = { workspace = true }\n')
        (errs, _), bad, *_ = check(td, layers, bl)
        report("a workspace entry is resolved to its package", not errs and not bad)

        crate(td, "crates/mid", "mid", '[dependencies]\nhigh = { path = "../high" }\n')
        write_baseline(bl, {("mid", "high"): "test"})
        (errs, fixed), *_ = check(td, layers, bl)
        report("a baselined inversion passes", not errs and not fixed)

        crate(td, "crates/mid", "mid")
        (errs, fixed), *_ = check(td, layers, bl)
        report("a fixed inversion passes and is reported", not errs and fixed == [("mid", "high")])
        (errs, _), *_ = check(td, layers, bl, strict=True)
        report("strict: a baseline line for a gone edge goes red",
               errs == ["mid -> high: baseline line for a gone edge (strict: run --update-baseline)"])

        crate(td, "crates/extra", "extra")
        (errs, _), *_ = check(td, layers, bl)
        report("a crate with no rank goes red", errs == [f"extra: no rank in {LAYERS}"])
        put(td, "layers.tsv", "0\tlow\n0\tlow\n")
        try:
            read_layers(layers)
            report("a crate ranked twice is an error", False)
        except ValueError:
            report("a crate ranked twice is an error", True)
        put(td, "layers.tsv", "x\tlow\n")
        try:
            read_layers(layers)
            report("a malformed rank line is an error", False)
        except ValueError:
            report("a malformed rank line is an error", True)
    return fails


def main(argv):
    if "--self-test" in argv:
        n = self_test()
        print("self-test:", "FAIL" if n else "ok")
        return 1 if n else 0
    layers, baseline = os.path.join(ROOT, LAYERS), os.path.join(ROOT, BASELINE)
    try:
        (errors, fixed), bad, names, prefixes = check(ROOT, layers, baseline, "--strict" in argv)
    except (ValueError, OSError) as e:
        print(f"dep_direction_lint: {e}")
        return 2
    if "--list" in argv:
        for a, b in bad:
            print(f"{a} -> {b}")
        print(f"{len(bad)} upward dependencies")
        return 0
    if "--update-baseline" in argv:
        keep = {e: w for e, w in read_baseline(baseline).items() if e in set(bad)}
        write_baseline(baseline, keep)
        print(f"baseline written: {len(keep)} upward dependencies")
        return 0
    if errors:
        for e in errors:
            print(e)
        print("a crate depends on its own rank or lower; see tools/lint/layers.tsv "
              "(an unavoidable edge is a baseline line with its reason in the plan)")
        return 1
    print(f"dep_direction_lint: {len(names)} ranked crates, {len(bad)} upward dependencies (all baselined)"
          + (f"; {len(fixed)} baseline lines are gone, run --update-baseline" if fixed else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
