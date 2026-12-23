#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""File size ratchet: no source file grows past LIMIT code lines.

A code line is a non-blank line left after comments are removed (tools/lib/codestrip.py:
comment lines are recognised by shape, so a `#` line inside a Python docstring or a shell
heredoc is dropped too). Tracked .rs, .S, .sh and .py files count, third_party/ excluded.
tools/lint/areas/<area>/file_size.tsv lists every file of that area already above LIMIT with its
count (`path<TAB>lines`, sorted). Any difference between the tree and the list fails, as in unsafe_budget.py:

  a listed file above its baseline, or an unlisted file above LIMIT   FAIL, design review
  a listed file below its baseline, gone, or back under LIMIT         FAIL until --update lowers it

A file that grows past the limit is a design problem for the guardian of its area
(MAINTAINERS.d/, via maintainers_lint.py): every failure names the area.

  file_size_lint.py              check the tree against the baseline (the gate row)
  file_size_lint.py --report     the oversized files grouped by area
  file_size_lint.py --update --reason "<design cause>"
                                 rewrite the baseline, keeping its header; a reason naming why a file
                                 grew (at least MIN_REASON words) is required when a line rises or a file joins
  file_size_lint.py --update --area NAME [--area NAME2 ...] [--reason "..."]
                                 rewrite only the rows of the named areas (MAINTAINERS.d/ names); the other
                                 areas keep their baseline rows, the check still reports their drift
  file_size_lint.py --self-test  the tool's own canaries, on fixtures
"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401  (puts the tool directories on sys.path)
import area_tables  # noqa: E402
import codestrip  # noqa: E402
import maintainers_lint  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/file_size.tsv"  # logical name: rows live in tools/lint/areas/*/file_size.tsv
LIMIT = 2000
EXTS = (".rs", ".S", ".sh", ".py")
MIN_REASON = 4


def code_lines(path, src):
    return sum(1 for l in codestrip.strip(path, src).split("\n") if l.strip())


def tracked(root):
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.split("\0") if f.endswith(EXTS) and not f.startswith("third_party/"))


def scan(root, files):
    counts = {}
    for f in files:
        p = os.path.join(root, f)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            n = code_lines(f, src) if src.count("\n") >= LIMIT else 0
            if n > LIMIT:
                counts[f] = n
    return counts


def load_baseline(root):
    return {fields[0]: int(fields[1]) for _, _, fields in area_tables.rows(Path(root) / BASELINE)}


def owners(root, files):
    rules = maintainers_lint.read_table(os.path.join(root, maintainers_lint.TABLE))
    orphans, doubles, owner, _ = maintainers_lint.judge(files, rules)
    return dict((f, owner.get(f) or ("double: " + "/".join(doubles[f]) if f in doubles else "orphan")) for f in files)


def growth(counts, base):
    """The files whose line rose above the baseline or that are not in it."""
    return sorted(f for f, n in counts.items() if n > base.get(f, 0))


def compare(counts, base, area):
    """The failures of the files above LIMIT against the baseline; area maps a file to its owner."""
    fails = []
    why = " Design review needed (guardian of %s): why did it grow, split by responsibility."
    for f, n in sorted(counts.items()):
        if f not in base:
            fails.append("%s: %d code lines, above the limit of %d and not in the baseline." % (f, n, LIMIT) + why % area[f])
        elif n > base[f]:
            fails.append("%s: %d code lines, grew from the baseline %d." % (f, n, base[f]) + why % area[f])
        elif n < base[f]:
            fails.append("%s: shrank from %d to %d; python3 tools/lint/file_size_lint.py --update lowers its ceiling." % (f, base[f], n))
    for f in sorted(set(base) - set(counts)):
        fails.append("%s: no longer above the limit or gone; python3 tools/lint/file_size_lint.py --update drops it." % f)
    return fails


def write_baseline(root, counts):
    path = Path(root) / BASELINE
    first = (area_tables.shards(path) or [path])[0]
    header = "".join(l for l in first.read_text(encoding="utf-8").splitlines(keepends=True) if l.startswith("#"))
    area_tables.write(path, header, ["%s\t%d\n" % (f, n) for f, n in sorted(counts.items())])


def area_args(argv, known):
    """(the --area names, a usage error or None)."""
    names = set()
    for i, a in enumerate(argv):
        if a == "--area":
            if i + 1 == len(argv):
                return names, "--area needs an area name"
            names.add(argv[i + 1])
    if names and "--update" not in argv:
        return names, "--area only goes with --update"
    unknown = sorted(names - set(known))
    return names, "unknown area %s (MAINTAINERS.d/ names)" % ", ".join(unknown) if unknown else None


def selected(counts, base, area, names):
    """The new baseline: counts for the files of the named areas, the old rows of every other area."""
    if not names:
        return counts
    new = {f: n for f, n in base.items() if area[f] not in names}
    new.update((f, n) for f, n in counts.items() if area[f] in names)
    return new


def update(root, counts, base, area, names, reason):
    new = selected(counts, base, area, names)
    grew = growth(new, base)
    if grew and not reason_ok(reason):
        print("--update: %s rose or joined; give --reason \"<design cause: why it grew>\" (at least %d words)" % (", ".join(grew), MIN_REASON))
        return 1
    write_baseline(root, new)
    print("baseline: %d files above %d code lines%s" % (len(new), LIMIT, " (areas %s)" % ", ".join(sorted(names)) if names else ""))
    for f in grew:
        print("commit message: %s [%s] %d (was %d): %s" % (f, area[f], new[f], base.get(f, LIMIT), reason))
    return 0


def report(counts, area):
    per = {}
    for f, n in counts.items():
        per.setdefault(area[f], []).append((n, f))
    for a in sorted(per, key=lambda k: -sum(n for n, _ in per[k])):
        print("%s: %d files, %d code lines" % (a, len(per[a]), sum(n for n, _ in per[a])))
        for n, f in sorted(per[a], reverse=True):
            print("  %6d  %s" % (n, f))


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    eq("rs", code_lines("a.rs", 'fn a() { // c\n}\n\n/* x\ny */\nlet s = "// no";\n'), 3)
    eq("rs string continuation", code_lines("a.rs", 'let s = "a \\\n b"; // c\n'), 2)
    eq("sh", code_lines("a.sh", "#!/bin/sh\n# c\necho '#x' # y\n\n"), 2)
    eq("S riscv", code_lines("arch/riscv/b.S", "#include <x.h>\n# n\n li a0, 1 # w\n"), 2)
    eq("S aarch64", code_lines("arch/aarch64/b.S", "mov x0, #1 // w\n# n\n"), 1)
    eq("py", code_lines("a.py", "# c\nx = 1  # y\n"), 1)
    area = {"a.rs": "mm", "b.rs": "ipc", "over.rs": "fs", "at.rs": "fs"}
    fails = compare({"a.rs": 2101}, {"a.rs": 2100}, area)
    eq("grew", len(fails) == 1 and "guardian of mm" in fails[0] and "design review needed" in fails[0].lower(), True)
    fails = compare({"b.rs": 2001}, {}, area)
    eq("new file", len(fails) == 1 and "guardian of ipc" in fails[0], True)
    eq("same", compare({"a.rs": 2100}, {"a.rs": 2100}, area), [])
    fails = compare({"a.rs": 2050}, {"a.rs": 2100, "gone.rs": 2200}, area)
    eq("shrunk and gone fail", [f.split(":")[0] for f in fails], ["a.rs", "gone.rs"])
    eq("growth", growth({"a.rs": 2100, "b.rs": 2001, "c.rs": 2300}, {"a.rs": 2100, "c.rs": 2200}), ["b.rs", "c.rs"])
    eq("shrink is no growth", growth({"a.rs": 2050}, {"a.rs": 2100}), [])
    eq("reason short", reason_ok("too short"), False)
    eq("reason ok", reason_ok("rows share one script until the gate split"), True)
    with tempfile.TemporaryDirectory() as d:
        for name, lines in (("over.rs", LIMIT + 1), ("at.rs", LIMIT), ("third_party/x.rs", LIMIT + 5)):
            os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
            with open(os.path.join(d, name), "w") as fh:
                fh.write("let x = 1;\n" * lines)
        counts = scan(d, ["over.rs", "at.rs"])
        eq("canary over", counts, {"over.rs": LIMIT + 1})
        eq("canary fails", compare(counts, {}, area) != [], True)
        eq("canary at limit passes", compare(scan(d, ["at.rs"]), {}, area), [])
        os.makedirs(os.path.join(d, os.path.dirname(BASELINE)))
        with open(os.path.join(d, BASELINE), "w") as fh:
            fh.write("# SPDX\n# rule\n")
        write_baseline(d, counts)
        eq("baseline round trip", load_baseline(d), counts)
        with open(os.path.join(d, BASELINE)) as fh:
            eq("header kept", fh.read().startswith("# SPDX\n# rule\n"), True)
    known = {"aa", "bb"}
    eq("area without update", area_args(["--area", "aa"], known)[1] is not None, True)
    eq("unknown area", area_args(["--update", "--area", "aa", "--area", "zz"], known)[1] is not None, True)
    eq("area needs a name", area_args(["--update", "--area"], known)[1] is not None, True)
    eq("area name is no flag", area_args(["--area", "--update"], known)[1] is not None, True)
    eq("area ok", area_args(["--update", "--area", "aa", "--area", "bb"], known), ({"aa", "bb"}, None))
    eq("no area", area_args(["--update"], known), (set(), None))
    with contextlib.redirect_stdout(io.StringIO()):
        eq("main refuses area without update", main(["--area", "build-gate"]), 2)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "MAINTAINERS.d").mkdir()
        for a in known:
            (root / "MAINTAINERS.d" / (a + ".tsv")).write_text("%s/**\t%s\n" % (a, a))
            (root / area_tables.AREAS / a).mkdir(parents=True)
            (root / area_tables.AREAS / a / "file_size.tsv").write_text("# h\n")
        base = {"aa/x.rs": 2100, "aa/gone.rs": 2400, "bb/y.rs": 2200}
        write_baseline(d, base)
        shard = {a: root / area_tables.AREAS / a / "file_size.tsv" for a in known}
        before = shard["bb"].read_bytes()
        counts = {"aa/x.rs": 2050, "bb/y.rs": 2300}
        area = {"aa/x.rs": "aa", "aa/gone.rs": "aa", "bb/y.rs": "bb"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = update(d, counts, base, area, {"aa"}, "")
        eq("area update ignores other growth", rc, 0)
        eq("other area shard byte for byte", shard["bb"].read_bytes(), before)
        eq("named area rewritten", load_baseline(d), {"aa/x.rs": 2050, "bb/y.rs": 2200})
        eq("flat regenerated", area_tables.flat_errors(d, BASELINE), [])
        eq("other area not reported", "bb/y.rs" in out.getvalue(), False)
        eq("check still reports other area", [f.split(":")[0] for f in compare(counts, load_baseline(d), area)], ["bb/y.rs"])
        with contextlib.redirect_stdout(io.StringIO()):
            eq("reason binds the named area", update(d, counts, base, area, {"bb"}, ""), 1)
    for b in bad:
        print("self-test FAIL: " + b)
    if not bad:
        print("self-test ok")
    return 1 if bad else 0


def reason_ok(reason):
    return len(reason.split()) >= MIN_REASON


def main(argv):
    if "--self-test" in argv:
        return self_test()
    rules = maintainers_lint.read_table(os.path.join(ROOT, maintainers_lint.TABLE))
    names, err = area_args(argv, {sub for _, sub, _ in rules})
    if err:
        print("usage: " + err)
        return 2
    counts = scan(ROOT, tracked(ROOT))
    area = owners(ROOT, sorted(counts))
    if "--report" in argv:
        report(counts, area)
        return 0
    try:
        base = load_baseline(ROOT)
    except ValueError as e:
        print("FAIL: %s" % e)
        return 1
    if "--update" in argv:
        reason = argv[argv.index("--reason") + 1] if "--reason" in argv and argv.index("--reason") + 1 < len(argv) else ""
        if names:
            area.update(owners(ROOT, sorted(set(base) - set(area))))
        return update(ROOT, counts, base, area, names, reason)
    fails = (compare(counts, base, area) + area_tables.misplaced(ROOT, BASELINE, lambda fields: fields[:1])
             + area_tables.flat_errors(ROOT, BASELINE))
    for f in fails:
        print("FAIL: " + f)
    if fails:
        print("A source file may not pass %d code lines, nor its ceiling; --update (with --reason when a line rises) rewrites the baseline." % LIMIT)
    else:
        print("file size ok: %d files above %d, none grew" % (len(counts), LIMIT))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
