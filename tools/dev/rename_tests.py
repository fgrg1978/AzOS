#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Shorten long test names: propose a name per test, then rename it everywhere.

  rename_tests.py --propose PATH...   a TSV (file, line, old, new) for every test
                                      under PATH over the limit of tools/lint/test_names.py
  rename_tests.py --apply TSV         rename each `old` to `new`: its definition and every
                                      whole-word mention in a tracked text file (the gate's
                                      filters, tools/test/mutants.tsv, docs, comments)
  rename_tests.py --apply TSV --area AREA
                                      rewrite only the files MAINTAINERS.tsv gives to AREA; every
                                      other file the rename would touch is listed as
                                      `path: old -> new` and left alone, for its owner
  rename_tests.py --self-test         canaries on a fixture tree

A proposal keeps the first words that carry meaning (articles, auxiliaries and
other filler dropped) and always the negation with the word after it, so a
name never flips its verdict; it is a draft to edit before --apply.

Both modes refuse a name that collides in its crate (the directory of the
nearest Cargo.toml): an identifier already in the file, or a substring
relation with another test of the crate in either direction, because the
gate selects a test by a cargo test filter, which is a substring match. --apply
also refuses an old name that some non-test `fn` shares, and one mapped to two
new names.
"""

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import test_names  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lint"))
import maintainers_lint  # noqa: E402

ROOT = azos_tools.ROOT
STOP = set("""a an the of to is are be been being its it that this these those and by for on in at as with
while when from into onto so than then there which who whose does do did doing has have had having was were
will would can could should must may gets get got still also just even their them they his her our
what how where whom one ones itself""".split())
# A modifier keeps the word after it; a pronoun stands alone.
NEG_MOD = {"no", "not", "never", "cannot", "without", "unless", "neither", "nor"}
NEG_WORD = {"nothing", "none", "nobody"}
NEG = NEG_MOD | NEG_WORD
IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")
SKIP_TEXT = ("third_party/",)
SELF = "tools/dev/rename_tests.py"   # its fixtures name real tests as examples


def propose(old, skip=0):
    """A short name for `old`; `skip` drops that many leading words (another candidate)."""
    words = [w for w in old.split("_") if w]
    content = ([w for w in words if w not in STOP] or words)[skip:]
    lim = test_names.MAX_WORDS
    pick = content[:lim]
    negs = [i for i, w in enumerate(content) if w in NEG]
    if negs:
        j = negs[0]
        unit = content[j:j + 2] if content[j] in NEG_MOD else content[j:j + 1]
        if j + len(unit) > lim:
            pick = content[:lim - len(unit)] + unit
    while len("_".join(pick)) > test_names.MAX_CHARS and len(pick) > 2:
        cand = [i for i in range(1, len(pick)) if pick[i] not in NEG and pick[i - 1] not in NEG_MOD]
        if not cand:
            break
        pick.pop(max(cand, key=lambda i: len(pick[i])))
    return "_".join(pick)


def candidates(old):
    """The proposals in order: the leading words, then later windows, then numbered."""
    seen = []
    n = len([w for w in old.split("_") if w and w not in STOP])
    for k in range(max(1, n - 1)):
        c = propose(old, k)
        if c and c not in seen:
            seen.append(c)
    return seen + ["%s_%d" % (seen[0], i) for i in range(2, 10)]


def crate_of(root, rel):
    d = os.path.dirname(rel)
    while d and not os.path.isfile(os.path.join(root, d, "Cargo.toml")):
        d = os.path.dirname(d)
    return d


def collides(new, old, idents, crate_tests):
    """Why `new` cannot replace `old`, or None."""
    if not IDENT.match(new):
        return "not an identifier"
    if new in idents:
        return "already an identifier in the file"
    for t in crate_tests:
        if t != old and (new in t or t in new):
            return "a substring relation with test %s of the crate (cargo test filters match substrings)" % t
    return None


def idents_of(text):
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text))


def read_text(path):
    try:
        with open(path, "rb") as f:
            b = f.read()
    except OSError:
        return None
    if b"\0" in b[:8192]:
        return None
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return None


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8", "replace").split("\0") if p and p != SELF and not p.startswith(SKIP_TEXT)]


def do_propose(root, paths, out=sys.stdout):
    tests = test_names.scan(root)
    by_crate = {}
    for f, ts in tests.items():
        by_crate.setdefault(crate_of(root, f), set()).update(n for _, n in ts)
    rows, bad = [], 0
    for f in sorted(test_names.scan(root, paths)):
        text = read_text(os.path.join(root, f)) or ""
        idents = idents_of(text)
        crate = by_crate[crate_of(root, f)]
        for line, old in tests[f]:
            if not test_names.too_long(old):
                continue
            new = next((c for c in candidates(old) if not collides(c, old, idents, crate)), None)
            if not new:
                print("rename_tests: %s:%d %s: no free name" % (f, line, old), file=sys.stderr)
                bad = 1
            if new:
                crate.discard(old)
                crate.add(new)
                idents.add(new)
                rows.append((f, line, old, new))
    out.write("# file\tline\told\tnew\n")
    for r in rows:
        out.write("%s\t%d\t%s\t%s\n" % r)
    return bad


def read_rows(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            if ln.strip() and not ln.startswith("#"):
                p = ln.rstrip("\n").split("\t")
                rows.append((p[0], int(p[1]), p[2], p[3]))
    return rows


def area_files(root, area):
    rules = maintainers_lint.read_table(os.path.join(root, maintainers_lint.TABLE))
    owner = maintainers_lint.judge(maintainers_lint.tracked(root), rules)[2]
    return {p for p, a in owner.items() if a == area}


def do_apply(root, tsv, area=None):
    rows = read_rows(tsv)
    tests = test_names.scan(root)
    errs, mapping, defs = [], {}, {}
    for f, line, old, new in rows:
        if old in mapping and mapping[old] != new:
            errs.append("%s: mapped to both %s and %s" % (old, mapping[old], new))
        mapping[old] = new
        defs.setdefault(old, set()).add(f)
        if old not in [n for _, n in tests.get(f, [])]:
            errs.append("%s:%d: no test named %s" % (f, line, old))
    # The crates' test names after every rename, for the substring rule.
    by_crate = {}
    for f, ts in tests.items():
        by_crate.setdefault(crate_of(root, f), set()).update(mapping.get(n, n) for _, n in ts)
    for f, line, old, new in rows:
        text = read_text(os.path.join(root, f)) or ""
        why = collides(new, new, idents_of(text) - {old}, by_crate[crate_of(root, f)])
        if why:
            errs.append("%s:%d: %s -> %s: %s" % (f, line, old, new, why))
        if test_names.too_long(new):
            errs.append("%s:%d: %s is still over the limit" % (f, line, new))
    files = tracked(root)
    texts = {}
    for p in files:
        t = read_text(os.path.join(root, p))
        if t is not None:
            texts[p] = t
    fn_def = re.compile(r"\bfn\s+(" + "|".join(re.escape(o) for o in mapping) + r")\b") if mapping else None
    for p, t in texts.items():
        if fn_def and p.endswith(".rs"):
            for m in fn_def.finditer(t):
                o = m.group(1)
                if p not in defs[o]:
                    errs.append("%s: a fn %s outside the renamed tests" % (p, o))
    if errs:
        for e in errs:
            print("rename_tests: " + e)
        return 1
    rx = re.compile(r"\b(" + "|".join(re.escape(o) for o in sorted(mapping, key=len, reverse=True)) + r")\b")
    changed = 0
    mine = area_files(root, area) if area else None
    for p, t in texts.items():
        n = rx.sub(lambda m: mapping[m.group(1)], t)
        if n != t and mine is not None and p not in mine:
            for o in sorted({m.group(1) for m in rx.finditer(t)}):
                print("rename_tests: %s: %s -> %s" % (p, o, mapping[o]))
        elif n != t:
            with open(os.path.join(root, p), "w", encoding="utf-8") as f:
                f.write(n)
            changed += 1
    print("rename_tests: %d tests renamed, %d files changed" % (len(mapping), changed))
    return 0


def self_test():
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        bad = _self_test()
    for b in bad:
        print("rename_tests self-test: FAIL " + b)
    if not bad:
        print("rename_tests self-test: ok")
    return 1 if bad else 0


def _self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)
    expect("propose drops filler", propose("a_blocked_atomic_write_stores_nothing_while_it_waits_for_room")
           == "blocked_atomic_write_stores_nothing")
    p = propose("a_writer_killed_inside_the_lock_does_not_stall_the_others")
    expect("canary: the negation is lost (%s)" % p, "not_stall" in p and len(p.split("_")) <= 5)
    expect("short stays", propose("eof_when_the_last_writer_closes") == "eof_last_writer_closes")
    expect("chars", len(propose("supercalifragilistic_expialidocious_abcdefghijk_lmnopqrstu_vwxyzab_cdef")) <= 40)
    expect("canary: a substring collision passes", collides("pipe_eof", "x", set(), {"pipe_eof_twice"}) is not None)
    expect("canary: a superstring collision passes", collides("pipe_eof_twice", "x", set(), {"pipe_eof"}) is not None)
    expect("canary: an existing identifier passes", collides("helper", "x", {"helper"}, set()) is not None)
    expect("a free name refused", collides("free_name", "x", {"other"}, {"x", "y"}) is None)
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            q = os.path.join(d, rel)
            os.makedirs(os.path.dirname(q), exist_ok=True)
            with open(q, "w") as f:
                f.write(text)
        long1 = "the_reader_sees_the_bytes_the_dying_writer_left_behind"
        put("t/Cargo.toml", "[package]\n")
        put("t/src/lib.rs", "#[test]\nfn %s() {}\n#[test]\nfn reader_sees() {}\n#[test]\nfn writer_gone() {}\n" % long1)
        put("g.sh", "row t %s\nrow t %sx\n" % (long1, long1))
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        tsv = os.path.join(d, "r.tsv")
        with open(tsv, "w") as f:
            do_propose(d, ["t"], out=f)
        rows = read_rows(tsv)
        expect("proposal %r" % rows, len(rows) == 1 and rows[0][2] == long1
               and rows[0][3] == "sees_bytes_dying_writer_left")
        with open(tsv, "w") as f:
            f.write("t/src/lib.rs\t2\t%s\tbytes_of_a_dying_writer\n" % long1)
        expect("apply", do_apply(d, tsv) == 0)
        with open(os.path.join(d, "g.sh")) as f:
            g = f.read()
        expect("references %r" % g, g == "row t bytes_of_a_dying_writer\nrow t %sx\n" % long1)
        with open(os.path.join(d, "t/src/lib.rs")) as f:
            expect("definition", "fn bytes_of_a_dying_writer()" in f.read())
        put("MAINTAINERS.tsv", "t/**\tmine\n*\tother\n")
        put("g.sh", "row t %s\n" % long1)
        put("t/src/lib.rs", "#[test]\nfn %s() {}\n" % long1)
        with open(tsv, "w") as f:
            f.write("t/src/lib.rs\t2\t%s\tbytes_of_a_dying_writer\n" % long1)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        expect("area apply", do_apply(d, tsv, "mine") == 0)
        with open(os.path.join(d, "t/src/lib.rs")) as f:
            expect("canary: an own file is not rewritten", "fn bytes_of_a_dying_writer()" in f.read())
        with open(os.path.join(d, "g.sh")) as f:
            expect("canary: another area's file is rewritten", f.read() == "row t %s\n" % long1)
        put("t/src/lib.rs", "#[test]\nfn %s() {}\n#[test]\nfn writer_gone() {}\n" % long1)
        with open(tsv, "w") as f:
            f.write("t/src/lib.rs\t2\t%s\twriter_gone\n" % long1)
        expect("canary: a rename onto an existing test applies", do_apply(d, tsv) == 1)
        put("t/src/lib.rs", "#[test]\nfn %s() {}\n" % long1)
        put("u/Cargo.toml", "[package]\n")
        put("u/src/lib.rs", "fn %s() {}\n" % long1)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        with open(tsv, "w") as f:
            f.write("t/src/lib.rs\t2\t%s\tdying_writer_bytes\n" % long1)
        expect("canary: a non-test fn of the same name is renamed", do_apply(d, tsv) == 1)
    return bad


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) >= 2 and argv[0] == "--propose":
        return do_propose(ROOT, argv[1:])
    if len(argv) == 2 and argv[0] == "--apply":
        return do_apply(ROOT, argv[1])
    if len(argv) == 4 and argv[0] == "--apply" and argv[2] == "--area":
        return do_apply(ROOT, argv[1], argv[3])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
