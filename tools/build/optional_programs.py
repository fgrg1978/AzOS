#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The check units of every ring-3 program, generated from make's rules and the program metadata.

    python3 tools/build/optional_programs.py units < ISA-LINES
    make -pqn | python3 tools/build/optional_programs.py c-targets

`units` reads `<isa>\\t<cargo line>` (the cargo lines `make -n -B` prints for one ISA's rules under a
configuration that turns every program on) and prints `<label>\\t<command>`, one type-check each:

  * every cargo line, with `build` turned into `check`;
  * each feature of `check_variants` in the crate's `[package.metadata.azos]`, alone on that line
    (`--no-default-features --features F`): a build the Kconfig selects instead of the default one
    (ina_drv `az` for DRV_INA219_PLACEMENT_MODULE, vsbench `linux`);
  * each feature of `check_addons`, added to that line (vsbench `fork-bomb`).

`c-targets` reads make's rule database and prints `<program dir>\\t<target>` for each file rule with a
C source of a C program directory as a prerequisite (lxthreads, lxhello, lxmod).

Red (exit 1, one line each on stderr, after the units): a Cargo program directory no rule builds on
any ISA, a C program directory with no rule and no `check_skip` reason in its azos.toml, a feature
that is off by default and is neither a canary nor named in `check_variants` / `check_addons`, and
a named feature the crate does not have. So a new program or a new build variant is checked, or red.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import gen_userspace_kconfig as guk  # noqa: E402
from userspace_elfs import TARGET  # noqa: E402

ROOT = azos_tools.ROOT
FEATURES_ARG = re.compile(r"\s--features(?:\s+|=)(?:\"[^\"]*\"|'[^']*'|\S+)|\s--no-default-features\b")


def features(cargo_toml):
    """{feature: [the feature names it enables]} of a Cargo.toml's [features] table."""
    with open(cargo_toml, encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"^\[features\][^\n]*\n(.*?)(?=^\[|\Z)", text, re.S | re.M)
    body = re.sub(r"(?m)^\s*#.*$|(?<=\])\s*#.*$", "", m.group(1)) if m else ""
    out = {}
    for name, rhs in re.findall(r"^([A-Za-z0-9_-]+)\s*=\s*\[(.*?)\]", body, re.S | re.M):
        out[name] = [v for v in re.findall(r'"([^"]+)"', rhs) if "/" not in v and not v.startswith("dep:")]
    return out


def default_on(feats):
    on, todo = set(), list(feats.get("default", []))
    while todo:
        f = todo.pop()
        if f not in on:
            on.add(f)
            todo.extend(feats.get(f, []))
    return on


def programs(root):
    """{"userspace/<class>/<dir>": (kind, meta, features or None)}."""
    out = {}
    for cls, d, _images, meta, _ in guk.scan(root):
        rel = f"userspace/{cls}/{d}"
        cargo = os.path.join(root, rel, "Cargo.toml")
        if os.path.isfile(cargo):
            out[rel] = ("cargo", meta, features(cargo))
        else:
            out[rel] = ("c", meta, None)
    return out


def dir_of(line):
    m = re.match(r"cd (\S+) && ", line) or re.search(r"--manifest-path (\S+)/Cargo\.toml", line)
    return m.group(1).rstrip("/") if m else None


def as_check(line):
    lead = " " if line.startswith("cd ") else " -- "
    return re.sub(re.escape(lead) + r"build --release(?=\s|$)", lead + "check --release", line, count=1)


def feature_errors(rel, meta, feats):
    errs = []
    variants, addons = meta.get("check_variants", []), meta.get("check_addons", [])
    for key, names in (("check_variants", variants), ("check_addons", addons)):
        if not isinstance(names, list):
            errs.append(f"{rel}: {key} must be a list of feature names")
            continue
        errs += [f"{rel}: {key} names {n!r}, which its Cargo.toml has no feature for" for n in names if n not in feats]
    named = set(variants if isinstance(variants, list) else []) | set(addons if isinstance(addons, list) else [])
    on = default_on(feats)
    for f in sorted(feats):
        if f == "default" or f in on or "canary" in f or f in named:
            continue
        errs.append(f"{rel}: feature {f!r} is off by default and unchecked: name it in "
                    "[package.metadata.azos] check_variants (built alone) or check_addons (added)")
    return errs


def units(isa_lines, progs):
    out, errs, built = [], [], set()
    for isa, line in isa_lines:
        rel = dir_of(line)
        if rel is None:
            errs.append(f"{isa}: a cargo line names no program directory: {line[:120]}")
            continue
        built.add(rel)
        check = as_check(line)
        out.append((f"{isa} {rel}", check))
        kind, meta, _ = progs.get(rel, ("other", {}, None))
        if kind != "cargo":
            continue
        bare = FEATURES_ARG.sub("", check)
        out += [(f"{isa} {rel} [{v}]", f"{bare} --no-default-features --features {v}") for v in meta.get("check_variants", [])]
        out += [(f"{isa} {rel} [+{a}]", f"{check} --features {a}") for a in meta.get("check_addons", [])]
    for rel, (kind, meta, feats) in sorted(progs.items()):
        if kind == "cargo":
            if rel not in built:
                errs.append(f"{rel}: no make rule builds it on any ISA (mk/userspace.mk)")
            errs += feature_errors(rel, meta, feats)
    return out, errs


def c_targets(db, progs):
    cdirs = sorted(rel for rel, (kind, _, _) in progs.items() if kind == "c")
    found = []
    for line in db:
        m = TARGET.match(line)
        if not m:
            continue
        prereqs = line[m.end():].split("|", 1)[0].split()
        for rel in cdirs:
            if any(p.startswith(rel + "/") and p.endswith(".c") for p in prereqs):
                found.append((rel, m.group(1)))
    return found


def c_errors(found, progs):
    have = {rel for rel, _ in found}
    errs = []
    for rel, (kind, meta, _) in sorted(progs.items()):
        if kind != "c" or rel in have:
            continue
        reason = meta.get("check_skip")
        if not (isinstance(reason, str) and reason.strip()):
            errs.append(f"{rel}: no make rule compiles its C, and its azos.toml gives no check_skip reason")
    return errs


def main(argv):
    if len(argv) != 2 or argv[1] not in ("units", "c-targets"):
        sys.stderr.write(__doc__)
        return 2
    root = os.environ.get("OPTIONAL_PROGRAMS_ROOT", ROOT)
    try:
        progs = programs(root)
    except (guk.GenError, OSError) as e:
        sys.stderr.write(f"optional programs: {e}\n")
        return 2
    if argv[1] == "c-targets":
        found = c_targets(sys.stdin, progs)
        for rel, target in found:
            print(f"{rel}\t{target}")
        errs = c_errors(found, progs)
    else:
        pairs = [tuple(ln.rstrip("\n").split("\t", 1)) for ln in sys.stdin if "\t" in ln]
        result, errs = units(pairs, progs)
        for label, cmd in result:
            print(f"{label}\t{cmd}")
    for e in errs:
        sys.stderr.write(f"optional programs: {e}\n")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
