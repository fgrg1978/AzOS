#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Git merge driver for the row-keyed tables: tools/gate/rows/*.tsv and
tools/lint/areas/*/compile_time_hooks.tsv.

Both are a header plus one line per row, the row's key in the first
tab-separated column. Two branches that add different rows touch the same
place, so git's line merge stops on a conflict that is no conflict at all. This
driver merges by key:

  * a row added or changed on one side only is taken;
  * a row added or changed the same way on both sides is taken once;
  * a row dropped on one side and untouched on the other is dropped;
  * a row changed differently on both sides, or changed on one side and
    dropped on the other, is a real conflict (with --deps-union on a gate manifest:
    two sides that kept the same tier and changed only the deps, which are
    globs, merge as a set: both sides' additions, minus what either side
    dropped; only a tier changed to two different values conflicts): the file is left with git's own
    conflict markers (git merge-file) and the driver exits 1.

The order is ours, with each row only theirs has inserted after the row that
precedes it on their side. Comment and blank lines count as rows keyed by their
text, so a header line edited on both sides keeps both versions (never a
conflict, never lost).

A union driver (`merge=union`) would bring a dropped row back; this one does
not, and a duplicate key still fails `gate_rows.py --check`.

For a gate manifest the order is the gate's, which the driver cannot know: it runs
while git is still merging, before tools/gate/ci_check.sh of the result is in the
tree. Run `merge_gate_rows.py --regen` after the merge (it is `gate_rows.py --write`).

  merge_gate_rows.py [--deps-union] %O %A %B %P
                                    the driver (tools/dev/install_merge_drivers.sh)
  merge_gate_rows.py --regen        gate_rows.py --write in this checkout
  merge_gate_rows.py --selftest
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))


def items(text):
    """[(key, line)] of a table; a non-row line is keyed by its text and its occurrence number."""
    out, seen = [], {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            n = seen[line] = seen.get(line, 0) + 1
            out.append((("#", line, n), line))
        else:
            out.append((line.split("\t")[0], line))
    return out


def union_deps(bv, ov, tv):
    """The merged row line when the sides differ only in tier and deps, or None.
    A tier changed on one side wins; changed to two values it is a conflict."""
    bf, of, tf = (v.split("\t") for v in (bv, ov, tv))
    if len(of) != 3 or len(tf) != 3 or len(bf) != 3:
        return None
    if of[1] == tf[1] or tf[1] == bf[1]:
        tier = of[1]
    elif of[1] == bf[1]:
        tier = tf[1]
    else:
        return None
    bd, od, td = bf[2].split(), of[2].split(), tf[2].split()
    gone = (set(bd) - set(od)) | (set(bd) - set(td))
    deps = [d for d in od + [d for d in td if d not in od] if d not in gone]
    return "\t".join([of[0], tier, " ".join(deps)])


def merge(base, ours, theirs, deps_union=False):
    """(merged text, [conflicting keys]) of a three-way merge by row key."""
    b, o, t = dict(items(base)), dict(items(ours)), dict(items(theirs))
    ol, tl = items(ours), items(theirs)
    conflicts, drop, take = [], set(), {}
    for k in list(o) + [k for k in t if k not in o]:
        ov, tv, bv = o.get(k), t.get(k), b.get(k)
        if ov == tv:
            continue
        if ov is None or tv is None:
            kept = tv if ov is None else ov
            if bv is None:
                if ov is None:
                    take[k] = kept
            elif kept == bv:
                drop.add(k)
            else:
                conflicts.append(k)
        elif tv == bv:
            continue
        elif ov == bv:
            take[k] = tv
        else:
            u = union_deps(bv, ov, tv) if deps_union and bv is not None else None
            if u is None:
                conflicts.append(k)
            else:
                take[k] = u
    out = [(k, take.get(k, v)) for k, v in ol if k not in drop]
    pos = {k: i for i, (k, _) in enumerate(out)}
    prev = None
    for k, v in tl:
        if k in o:
            prev = k
        elif k in take and k not in pos:
            at = pos[prev] + 1 if prev in pos else 0
            out.insert(at, (k, v))
            pos = {kk: i for i, (kk, _) in enumerate(out)}
            prev = k
    return "".join(v + "\n" for _, v in out), conflicts


def driver(o_path, a_path, b_path, deps_union=False):
    rd = lambda p: open(p, encoding="utf-8").read()
    text, conflicts = merge(rd(o_path), rd(a_path), rd(b_path), deps_union)
    if not conflicts:
        with open(a_path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return 0
    subprocess.run(["git", "merge-file", "-L", "ours", "-L", "base", "-L", "theirs", a_path, o_path, b_path])
    sys.stderr.write("merge_gate_rows: %d row(s) changed on both sides: %s\n" % (
        len(conflicts), "; ".join(str(k)[:60] for k in conflicts[:4])))
    return 1


def regen():
    return subprocess.run([sys.executable, os.path.join(ROOT, "tools/gate/gate_rows.py"), "--write"], cwd=ROOT).returncode


def selftest():
    hdr = "# header\n# more\n"
    base = hdr + "a\tn1\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\n"
    # two branches add different rows
    ours = hdr + "a\tn1\tx/**\nb\tn2\ty/**\nours\tn1\to/**\nc\tn1\tz/**\n"
    theirs = hdr + "a\tn1\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\ntheirs\tn2\tt/**\n"
    got, bad = merge(base, ours, theirs)
    assert not bad and got == hdr + "a\tn1\tx/**\nb\tn2\ty/**\nours\tn1\to/**\nc\tn1\tz/**\ntheirs\tn2\tt/**\n", (got, bad)
    # both add after the same row
    ours = hdr + "a\tn1\tx/**\nA1\tn1\t-\nb\tn2\ty/**\nc\tn1\tz/**\n"
    theirs = hdr + "a\tn1\tx/**\nA2\tn1\t-\nb\tn2\ty/**\nc\tn1\tz/**\n"
    got, bad = merge(base, ours, theirs)
    assert not bad and "A1\t" in got and "A2\t" in got and got.count("\n") == 7, (got, bad)
    # same row changed the same way on both sides
    ch = hdr + "a\tn1\tx/** w/**\nb\tn2\ty/**\nc\tn1\tz/**\n"
    got, bad = merge(base, ch, ch)
    assert not bad and got == ch
    # same row changed differently: conflict
    got, bad = merge(base, ch, hdr + "a\tn2\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\n")
    assert bad == ["a"], bad
    # one side drops a row the other leaves alone: dropped (union would bring it back)
    got, bad = merge(base, hdr + "a\tn1\tx/**\nc\tn1\tz/**\n", base)
    assert not bad and "b\t" not in got
    # dropped on one side, changed on the other: conflict
    got, bad = merge(base, hdr + "a\tn1\tx/**\nc\tn1\tz/**\n", ch.replace("a\tn1\tx/** w/**", "a\tn1\tx/**").replace("b\tn2\ty/**", "b\tn1\ty/**"))
    assert bad == ["b"], bad
    # deps-only change on both sides: a set merge with --deps-union, a conflict without
    a, b = hdr + "a\tn1\tx/** p/**\nb\tn2\ty/**\nc\tn1\tz/**\n", hdr + "a\tn1\tq/**\nb\tn2\ty/**\nc\tn1\tz/**\n"
    assert merge(base, a, b)[1] == ["a"]
    got, bad = merge(base, a, b, True)
    assert not bad and got == hdr + "a\tn1\tp/** q/**\nb\tn2\ty/**\nc\tn1\tz/**\n", (got, bad)
    # ours re-tiered, theirs only added a dep: both kept
    got, bad = merge(base, hdr + "a\tn2\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\n", b, True)
    assert not bad and "a\tn2\tq/**" in got, (got, bad)
    # a tier changed to two values still conflicts with --deps-union
    assert merge(base, hdr + "a\tn0\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\n", hdr + "a\tn2\tx/**\nb\tn2\ty/**\nc\tn1\tz/**\n", True)[1] == ["a"]
    # a row only theirs has goes in after its predecessor
    got, bad = merge(base, base, hdr + "a\tn1\tx/**\nnew\tn1\t-\nb\tn2\ty/**\nc\tn1\tz/**\n")
    assert not bad and got.splitlines()[3] == "new\tn1\t-", got
    print("merge_gate_rows: self-test ok")
    return 0


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if argv == ["--regen"]:
        return regen()
    deps_union = argv[:1] == ["--deps-union"]
    argv = argv[1:] if deps_union else argv
    if len(argv) >= 3 and not argv[0].startswith("-"):
        return driver(*argv[:3], deps_union=deps_union)
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
