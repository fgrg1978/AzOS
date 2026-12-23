#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: every tracked file has exactly one owning subsystem.

MAINTAINERS.d/<subsystem>.tsv (at the checkout root; a lone MAINTAINERS.tsv
still reads as one table) maps a glob to a subsystem, `GLOB<TAB>SUBSYSTEM`;
each shard holds only the rows of its own subsystem, so two areas never edit
one file. Beside the shards MAINTAINERS.tsv is their generated flat copy for
tools that read one file; the lint fails when it differs. The files a maintainer agent is handed are the ones its
globs match, so the table must cover the whole tree and never hand a file to
two owners. Every tracked file of every type is judged: sources, build files,
Kconfig, docs, fixtures, vendored code.

Globs: `*` is a run of characters inside one path segment, `**` any number of
segments (a trailing `/**` is everything below), `?` one character, and
`{a,b}` alternatives. A file may match several globs; the most specific one
decides, the one with the most literal characters. A file whose best matches
are tied between two subsystems has a double owner, and a file with no match
is an orphan: both fail. Two globs of the same subsystem never conflict.

A glob that matches no tracked file is reported, not failed: a crate that was
removed leaves its row behind until the next edit of the table.

  python3 tools/lint/maintainers_lint.py               check (the gate row)
  python3 tools/lint/maintainers_lint.py --strict      a glob that matches nothing fails too
  python3 tools/lint/maintainers_lint.py --owner PATH  the subsystem of one file
  python3 tools/lint/maintainers_lint.py --list        files per subsystem
  python3 tools/lint/maintainers_lint.py --write-flat  regenerate MAINTAINERS.tsv from MAINTAINERS.d/
  python3 tools/lint/maintainers_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
TABLE = "MAINTAINERS.tsv"
SHARDS = "MAINTAINERS.d"


def expand_braces(glob):
    m = re.search(r"\{([^{}]*)\}", glob)
    if not m:
        return [glob]
    out = []
    for alt in m.group(1).split(","):
        out += expand_braces(glob[:m.start()] + alt + glob[m.end():])
    return out


def to_regex(glob):
    out, i = "", 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif glob.startswith("/**", i) and i + 3 == len(glob):
            out += "/.*"
            i += 3
        elif glob.startswith("**", i):
            out += ".*"
            i += 2
        elif glob[i] == "*":
            out += "[^/]*"
            i += 1
        elif glob[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(glob[i])
            i += 1
    return re.compile(out + r"\Z")


def table_files(path):
    """The shards beside path when MAINTAINERS.d exists, else path itself."""
    path = os.fspath(path)
    shards = sorted(glob.glob(os.path.join(os.path.dirname(path), SHARDS, "*.tsv")))
    return shards or [path]


FLAT_HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    f"# Generated from {SHARDS}/ by tools/lint/maintainers_lint.py --write-flat: do not edit.\n"
    "# Each row gives a path and the area of the system it belongs to.\n"
    "# An area is a part of the system, not a person or an account.\n"
)


def flat_text(root):
    """The flat table that tools reading one file expect: every shard row, shard by shard."""
    rows = []
    for name in table_files(os.path.join(root, TABLE)):
        with open(name, encoding="utf-8") as f:
            rows += [l for l in f if l.strip() and not l.startswith("#")]
    return FLAT_HEADER + "".join(rows)


def flat_errors(root):
    path = os.path.join(root, TABLE)
    if table_files(path) == [path]:
        return []
    try:
        with open(path, encoding="utf-8") as f:
            have = f.read()
    except OSError:
        have = None
    if have == flat_text(root):
        return []
    return [f"{TABLE} is not the table generated from {SHARDS}/: run maintainers_lint.py --write-flat"]


def read_table(path):
    """[(glob as written, subsystem, [(regex, specificity)])]."""
    rules = []
    files = table_files(path)
    sharded = files != [os.fspath(path)]
    for name in files:
        owner = os.path.basename(name)[:-4]
        with open(name, encoding="utf-8") as f:
            for ln, line in enumerate(f, 1):
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) != 2 or not parts[0] or not parts[1]:
                    raise ValueError(f"{name}:{ln}: malformed line {line!r} (want GLOB<TAB>SUBSYSTEM)")
                if sharded and parts[1] != owner:
                    raise ValueError(f"{name}:{ln}: row of {parts[1]} in the shard of {owner}")
                alts = [(to_regex(g), len(re.sub(r"[*?]", "", g))) for g in expand_braces(parts[0])]
                rules.append((parts[0], parts[1], alts))
    return rules


def judge(files, rules):
    """(orphans, doubles {file: [subsystems]}, owner {file: subsystem}, unused globs)."""
    orphans, doubles, owner = [], {}, {}
    used = set()
    for fn in files:
        best, who = -1, set()
        for idx, (_, sub, alts) in enumerate(rules):
            for rx, spec in alts:
                if rx.match(fn):
                    used.add(idx)
                    if spec > best:
                        best, who = spec, {sub}
                    elif spec == best:
                        who.add(sub)
        if not who:
            orphans.append(fn)
        elif len(who) > 1:
            doubles[fn] = sorted(who)
        else:
            owner[fn] = next(iter(who))
    unused = [rules[i][0] for i in range(len(rules)) if i not in used]
    return orphans, doubles, owner, unused


def stale_errors(unused):
    return [f"{g}: matches no tracked file (strict: drop it from {SHARDS}/)" for g in unused]


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    return sorted(p for p in out.decode("utf-8", "replace").split("\0") if p)


def self_test():
    fails = 0

    def report(name, ok):
        nonlocal fails
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")

    def table(text):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as t:
            t.write(text)
        try:
            return read_table(t.name)
        finally:
            os.unlink(t.name)

    files = ["a/x.rs", "a/sub/y.S", "b/z.py", "Makefile", "docs/readme.md"]
    rules = table("# c\na/**\talpha\nb/*.py\tbeta\nMakefile\tbuild\ndocs/**\tdocs\n")
    o, d, own, _ = judge(files, rules)
    report("every file owned once", not o and not d and own["a/sub/y.S"] == "alpha")

    o, d, _, _ = judge(files + ["c/orphan.txt"], rules)
    report("an orphan file goes red", o == ["c/orphan.txt"] and not d)

    o, d, _, _ = judge(files, table("a/**\talpha\na/**\tgamma\nb/**\tbeta\nMakefile\tb\ndocs/**\td\n"))
    report("a double owner goes red", sorted(d) == ["a/sub/y.S", "a/x.rs"] and d["a/x.rs"] == ["alpha", "gamma"])

    o, d, own, _ = judge(files, table("a/**\talpha\na/sub/y.S\tgamma\nb/**\tb\nMakefile\tb\ndocs/**\td\n"))
    report("the more specific glob decides", not o and not d and own["a/sub/y.S"] == "gamma" and own["a/x.rs"] == "alpha")

    o, d, _, _ = judge(files, table("a/**\talpha\na/**/y.S\talpha\nb/**\tb\nMakefile\tb\ndocs/**\td\n"))
    report("two globs of one subsystem do not conflict", not o and not d)

    o, d, own, _ = judge(files, table("{a,b}/**\tab\nMakefile\tb\ndocs/**\td\n"))
    report("braces expand to alternatives", not o and not d and own["b/z.py"] == "ab")

    o, d, own, _ = judge(["x/a.rs", "x/deep/er/b.rs"], table("x/**\tx\n"))
    report("a trailing /** owns every depth", not o and own["x/deep/er/b.rs"] == "x")

    o, d, own, _ = judge(["x/a.rs", "x/deep/b.rs"], table("x/*.rs\tx\n"))
    report("a single * stays in its segment", o == ["x/deep/b.rs"])

    o, d, own, _ = judge(["Kconfig", "config/Kconfig.mm", "third_party/vendor/a/b.c"],
                         table("Kconfig*\tk\nconfig/**\tc\nthird_party/**\tt\n"))
    report("any file type is judged", not o and not d)

    o, d, _, unused = judge(files, table("a/**\talpha\nb/*.py\tb\nMakefile\tb\ndocs/**\td\ngone/**\tg\n"))
    report("a glob matching nothing is reported, not failed", unused == ["gone/**"] and not o and not d)

    report("strict: a glob matching nothing is an error",
           stale_errors(unused) == ["gone/**: matches no tracked file (strict: drop it from MAINTAINERS.d/)"])

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, SHARDS))
        with open(os.path.join(d, SHARDS, "a.tsv"), "w") as f:
            f.write("# c\na/**\ta\n")
        report("a missing flat copy is an error", len(flat_errors(d)) == 1)
        with open(os.path.join(d, TABLE), "w") as f:
            f.write(flat_text(d))
        report("the generated flat copy passes", flat_errors(d) == [])
        with open(os.path.join(d, SHARDS, "a.tsv"), "a") as f:
            f.write("b/**\ta\n")
        report("a flat copy behind its shards is an error", len(flat_errors(d)) == 1)

    for bad in ("a/**\n", "a/**\tx\textra\n", "\tx\n"):
        try:
            table(bad)
            report(f"a malformed line {bad!r} is an error", False)
        except ValueError:
            report(f"a malformed line {bad!r} is an error", True)
    return fails


def main(argv):
    if "--self-test" in argv:
        n = self_test()
        print("self-test:", "FAIL" if n else "ok")
        return 1 if n else 0
    if "--write-flat" in argv:
        with open(os.path.join(ROOT, TABLE), "w", encoding="utf-8") as f:
            f.write(flat_text(ROOT))
        return 0
    try:
        rules = read_table(os.path.join(ROOT, TABLE))
        files = tracked(ROOT)
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"maintainers_lint: {e}")
        return 2
    stale_flat = flat_errors(ROOT)
    if stale_flat and "--owner" not in argv and "--list" not in argv:
        print("\n".join(stale_flat))
        return 1
    orphans, doubles, owner, unused = judge(files, rules)
    if "--owner" in argv:
        path = argv[argv.index("--owner") + 1]
        print(owner.get(path) or ("double: " + ", ".join(doubles[path]) if path in doubles else "orphan"))
        return 0
    if "--list" in argv:
        per = {}
        for fn, sub in owner.items():
            per.setdefault(sub, []).append(fn)
        for sub in sorted(per):
            print(f"{sub}\t{len(per[sub])}")
        return 0
    stale = stale_errors(unused) if "--strict" in argv else []
    if stale:
        print("\n".join(stale[:30]))
        if not (orphans or doubles):
            return 1
    if orphans or doubles:
        for fn in orphans[:30]:
            print(f"{fn}: no owner in {TABLE}")
        for fn, subs in sorted(doubles.items())[:30]:
            print(f"{fn}: owned by {' and '.join(subs)}")
        extra = len(orphans) + len(doubles) - 60
        if extra > 0:
            print(f"... {extra} more")
        print(f"every tracked file has exactly one owner: add a glob to {TABLE}, "
              "or make the glob of the intended owner more specific")
        return 1
    print(f"maintainers_lint: {len(files)} files, {len(set(owner.values()))} subsystems, one owner each"
          + (f"; {len(unused)} globs match nothing: {', '.join(unused[:5])}" if unused else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
