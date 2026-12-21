#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Duplicated code ratchet: a token-window clone detector, one baseline row per cluster.

Source is tokenised after its comments are removed (tools/lib/codestrip.py), so formatting and
comments do not hide a copy and a copy of comments is not one. A clone is a run of at least
MIN_TOKENS identical tokens in two places (the same file may hold both). A cluster is the pair of
files that share clones, `a.rs<TAB>b.rs` with a <= b (the same file twice for a clone inside it),
and its size is the number of tokens of the first file that lie inside a clone shared with the
second. Where three files hold one clone, each pair is a cluster.

tools/lint/areas/<area>/duplication.tsv holds every cluster of today (`size<TAB>a<TAB>b`, sorted), in the
area that owns `a`. The check fails for a cluster above its baseline size and for a new cluster of at
least MIN_CLUSTER tokens. A cluster below its baseline, or gone, fails until --update lowers the line,
so the list only goes down. A clone moved inside its two files, or a file renamed, is the same debt:
--update in the same commit, with the sizes no higher.

On a branch (a merge base with main that is not HEAD, or --base REV, or $GATE_BASE) the lines the working
tree adds against the base are also judged: a clone of at least MIN_TOKENS tokens that has MIN_NEW or more
tokens in added lines fails with its file:line unless its pair is in the baseline and has not grown, so
a small new copy, below the cluster threshold, is caught too.

Scope: tracked .rs files under crates/, kernel/, arch/, userspace/ and micro/, `tests/` and
`third_party/` trees excluded. Exact tokens only: a copy with renamed identifiers is not found,
and a long table of similar rows is not a clone unless the rows are equal.

  duplication_lint.py [--base REV] check the tree against the baseline and, on a branch, its added lines (the gate row)
  duplication_lint.py --report     the clusters, biggest first, and the total
  duplication_lint.py --update     rewrite the baseline from the tree
  duplication_lint.py --self-test  the tool's own canaries, on fixtures
"""
import bisect
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402
import codestrip  # noqa: E402
import test_names  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/duplication.tsv"
SCOPE = ("crates/", "kernel/", "arch/", "userspace/", "micro/")
MIN_TOKENS = 100
MIN_CLUSTER = 150
MIN_NEW = 50
MAX_COPIES = 6
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d[\w.]*|\"(?:\\.|[^\"\\])*\"|'(?:\\.[^']*|[^'\\\n])'|=>|->|::|\S", re.S)


def tracked(root):
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.rs"], cwd=root, capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.split("\0")
                  if f.startswith(SCOPE) and "/tests/" not in f and "third_party/" not in f and os.path.isfile(os.path.join(root, f)))


def tokenise(root, files, added=None):
    """(ids, owner, starts, lineno, edited): every file's token ids in one array, a unique negative id between
    files so no window crosses one, the file index of every token, the positions that start a source line with
    their line numbers, and 1 for each token on a line of `added` ({file: line numbers})."""
    names, ids, owner, starts, lineno, edited = {}, [], [], [], [], []
    for fi, f in enumerate(files):
        with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
            lines = codestrip.strip(f, fh.read()).split("\n")
        new = (added or {}).get(f, ())
        for n, line in enumerate(lines, 1):
            toks = TOKEN.findall(line)
            if toks:
                starts.append(len(ids))
                lineno.append(n)
                ids.extend(names.setdefault(t, len(names)) for t in toks)
                edited.extend([n in new] * len(toks))
        owner.extend([fi] * (len(ids) - len(owner)))
        ids.append(-1 - fi)
        owner.append(fi)
        edited.append(False)
    return ids, owner, starts, lineno, edited


def clusters(root, files, window=MIN_TOKENS, added=None):
    """({(a, b): tokens of a inside clones shared with b}, fresh), a <= b by name, of at least MIN_CLUSTER tokens;
    fresh is {(a, b): (tokens, "a:line and b:line")} for the first clone of each pair with MIN_NEW or more
    tokens on `added` lines, whatever the pair's size."""
    ids, owner, starts, lineno, edited = tokenise(root, files, added)
    last = {}
    for p, fi in enumerate(owner):
        last[fi] = p
    seen = {}
    for p in starts:
        if p + window <= last[owner[p]]:
            seen.setdefault(hash(tuple(ids[p:p + window])), []).append(p)
    pairs = []
    for ps in seen.values():
        if len(ps) > 1:
            span = range(len(ps)) if len(ps) <= MAX_COPIES else ()
            pairs += [(ps[j], ps[i]) for i in span for j in range(i)] if span else list(zip(ps, ps[1:]))
    pairs.sort(key=lambda pq: (pq[1], pq[0]))
    reach, cover, fresh = {}, {}, {}

    def place(pos):
        i = bisect.bisect_right(starts, pos) - 1
        return "%s:%d" % (files[owner[pos]], lineno[i])
    for p, q in pairs:
        d = q - p
        if q < reach.get(d, 0) or ids[p:p + window] != ids[q:q + window]:
            continue
        s, e = 0, window
        while p - s > 0 and q - s > p and ids[p - s - 1] == ids[q - s - 1]:
            s += 1
        while ids[p + e] == ids[q + e] >= 0:
            e += 1
        reach[d] = q + e
        fa, fb, length = owner[p], owner[q], s + e
        spans = [(p - s, p - s + length)]
        if fa == fb:
            spans.append((q - s, q - s + length))
        elif files[fa] > files[fb]:
            fa, fb, spans = fb, fa, [(q - s, q - s + length)]
        pair = (files[fa], files[fb])
        cover.setdefault(pair, []).extend(spans)
        if added and pair not in fresh and any(sum(edited[a:b]) >= MIN_NEW for a, b in ((p - s, p - s + length), (q - s, q - s + length))):
            fresh[pair] = (length, "%s and %s" % (place(p - s), place(q - s)))
    out = {k: union(v) for k, v in cover.items()}
    return {k: n for k, n in out.items() if n >= MIN_CLUSTER}, fresh


def union(spans):
    total, end = 0, -1
    for a, b in sorted(spans):
        total += max(0, b - max(a, end))
        end = max(end, b)
    return total


def added_lines(root, base, files):
    """{file: set of line numbers} the working tree adds against `base`, for `files`."""
    out = test_names.git(root, "diff", "-U0", "--no-renames", base, "--", "*.rs").decode("utf-8", "replace")
    added, name = {}, None
    for line in out.split("\n"):
        if line.startswith("+++ "):
            name = line[6:] if line.startswith("+++ b/") else None
        elif name and line.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            first, count = int(m.group(1)), int(m.group(2) or 1)
            added.setdefault(name, set()).update(range(first, first + count))
    return {f: ls for f, ls in added.items() if f in files}


def scan(root, base=None):
    files = tracked(root)
    return clusters(root, files, added=added_lines(root, base, set(files)) if base else None)


def baseline_path(root):
    return os.path.join(root, BASELINE)


def load_baseline(root):
    base = {}
    for line in area_tables.lines(baseline_path(root)):
        if line.strip() and not line.startswith("#"):
            n, a, b = line.rstrip("\n").split("\t")
            base[(a, b)] = int(n)
    return base


def write_baseline(root, cur):
    header = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
              "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
              "# Baseline of tools/lint/duplication_lint.py: the clusters of duplicated code, one line per pair of\n"
              "# files that share clones (the same file twice for a clone inside it): the tokens of the first file\n"
              "# inside a clone shared with the second, biggest first. A cluster may not grow and no new one may\n"
              "# appear; when one shrinks or goes, lower it in the same commit with\n"
              "# `python3 tools/lint/duplication_lint.py --update`.\n"
              "# tokens\tfile\tfile\n")
    rows = ("%d\t%s\t%s\n" % (n, a, b) for (a, b), n in sorted(cur.items(), key=lambda kv: (-kv[1], kv[0])))
    area_tables.write(baseline_path(root), header, rows)


def compare(cur, base, fresh={}):
    fails = []
    for k, n in sorted(cur.items()):
        pair = k[0] if k[0] == k[1] else "%s and %s" % k
        at = " (%s)" % fresh[k][1] if k in fresh else ""
        if k not in base:
            fails.append("%s: %d duplicated tokens%s, a new cluster; reuse the existing code instead of copying it" % (pair, n, at))
        elif n > base[k]:
            fails.append("%s: %d duplicated tokens%s, above the baseline %d; reuse the existing code" % (pair, n, at, base[k]))
        elif n < base[k]:
            fails.append("%s: fell from %d to %d; duplication_lint.py --update lowers it" % (pair, base[k], n))
    for k in sorted(set(base) - set(cur)):
        fails.append("%s and %s: no longer a cluster; duplication_lint.py --update drops it" % k)
    for k, (n, at) in sorted(fresh.items()):
        if k not in cur and k not in base:
            fails.append("%s: a copy of %d tokens in new lines, at %s; reuse the existing code instead of copying it"
                         % (k[0] if k[0] == k[1] else "%s and %s" % k, n, at))
    return fails


def body(tag, n):
    """n distinct statements of ten tokens each; `tag` makes another run."""
    return "".join("let v%s%d = f(%d, %d);\n" % (tag, i, i, i + 1) for i in range(n))


def check(root, base):
    cur, fresh = scan(root, base)
    return compare(cur, load_baseline(root), fresh), cur


def repo_self_test():
    """The branch mode on a throwaway repo: a copy added in a commit is red with its place, an unrelated file is not."""
    bad, small = [], body("a", 12)

    def git(d, *args):
        return test_names.git(d, *args).decode().strip()

    def put(d, name, text):
        os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)

    def commit(d, files, msg):
        for name, text in files.items():
            put(d, name, text)
        git(d, "add", "-A")
        git(d, "commit", "-q", "-m", msg)
        return git(d, "rev-parse", "HEAD")

    with test_names.isolated_git(), tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q", "-b", "main")
        base = commit(d, {"crates/a/one.rs": "fn one() {\n" + small + "}\n", BASELINE: "# SPDX\n"}, "base")
        commit(d, {"crates/a/other.rs": "fn other() {\n" + body("z", 12) + "}\n"}, "unrelated")
        fails, _ = check(d, base)
        if fails:
            bad.append("an unrelated file: got %r" % fails)
        commit(d, {"crates/a/two.rs": "fn two() {\n" + small + "}\n"}, "copy")
        fails, _ = check(d, base)
        if len(fails) != 1 or "crates/a/two.rs:1" not in fails[0]:
            bad.append("canary: a copy added in a commit: got %r" % fails)
        commit(d, {"crates/a/two.rs": "fn two() {\n" + small + "    x();\n}\n"}, "touch the copy")
        fails, _ = check(d, git(d, "rev-parse", "HEAD~1"))
        if fails:
            bad.append("one more line beside an old small copy: got %r" % fails)
    return bad


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    with tempfile.TemporaryDirectory() as d:
        def put(name, text):
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
        run = body("a", 20)
        put("one.rs", "fn one() {\n" + run + "}\n")
        put("two.rs", "// another place\nfn two() {\n" + run.replace(";\n", "; // c\n") + "    other();\n}\n")
        put("diff.rs", "fn d() {\n" + body("b", 20) + "}\n")
        put("short.rs", "fn s() {\n" + body("a", 6) + "}\n")
        put("self.rs", "fn x() {\n" + run + "}\nfn y() {\n" + run + "}\n")
        put("renamed.rs", "fn r() {\n" + run.replace("va", "wa") + "}\n")
        lines = run.splitlines(True)
        put("half1.rs", "fn h() {\n" + "".join(lines[:6]))
        put("half2.rs", "".join(lines[6:12]) + "}\n")
        put("three_a.rs", "fn a() {\n" + body("t", 20) + "}\n")
        put("three_b.rs", "fn b() {\n" + body("t", 20) + "}\n")
        put("three_c.rs", "fn c() {\n" + body("t", 20) + "}\n")

        def get(files, added=None):
            return clusters(d, files, window=MIN_TOKENS, added=added)[0]
        got = get(["one.rs", "two.rs"])
        eq("a copy and its comments", list(got), [("one.rs", "two.rs")])
        eq("size of the copy", got[("one.rs", "two.rs")] >= 200, True)
        eq("distinct code", get(["one.rs", "diff.rs"]), {})
        eq("below the window", get(["one.rs", "short.rs"]), {})
        eq("renamed identifiers are not found", get(["one.rs", "renamed.rs"]), {})
        eq("no window crosses a file", get(["one.rs", "half1.rs", "half2.rs"]), {})
        eq("a clone inside one file", list(get(["self.rs"])), [("self.rs", "self.rs")])
        eq("three copies make three clusters", sorted(get(["three_a.rs", "three_b.rs", "three_c.rs"])),
           [("three_a.rs", "three_b.rs"), ("three_a.rs", "three_c.rs"), ("three_b.rs", "three_c.rs")])
        eq("canary: a planted copy fails against an empty baseline", compare(got, {}) != [], True)
        eq("same size passes", compare(got, dict(got)), [])
        eq("canary: a larger cluster fails", len(compare({("a", "b"): 300}, {("a", "b"): 200})), 1)
        eq("a smaller cluster asks for --update", len(compare({("a", "b"): 100}, {("a", "b"): 200})), 1)
        eq("a gone cluster asks for --update", len(compare({}, {("a", "b"): 200})), 1)
        os.makedirs(os.path.join(d, os.path.dirname(BASELINE)))
        with open(os.path.join(d, BASELINE), "w") as fh:
            fh.write("# SPDX\n")
        write_baseline(d, got)
        eq("baseline round trip", load_baseline(d), got)
        eq("union", union([(0, 10), (5, 20), (30, 40)]), 30)

        small = body("a", 12)
        put("small1.rs", "fn s1() {\n" + small + "}\n")
        put("small2.rs", "fn s2() {\n" + small + "}\n")
        pair = ("small1.rs", "small2.rs")
        files = list(pair)

        def fresh(added):
            return clusters(d, files, window=MIN_TOKENS, added=added)[1]
        eq("a copy below the cluster size is no cluster", get(files), {})
        eq("an unchanged copy is not fresh", fresh({}), {})
        eq("a few changed lines are not fresh", fresh({"small2.rs": {2, 3}}), {})
        got = fresh({"small2.rs": set(range(1, 15))})
        eq("canary: a small copy in added lines is fresh, with its place", got.get(pair, (0, ""))[1], "small1.rs:1 and small2.rs:1")
        eq("canary: a fresh small copy fails", len(compare({}, {}, got)), 1)
        eq("a fresh copy of a baselined pair that did not grow passes", compare({pair: 150}, {pair: 150}, got), [])
        eq("a fresh copy of a baselined pair that grew fails", len(compare({pair: 160}, {pair: 150}, got)), 1)
        eq("a fresh new cluster is placed", "small1.rs:1" in compare({pair: 160}, {}, got)[0], True)
    bad += repo_self_test()
    for b in bad:
        print("duplication self-test FAIL: " + b)
    if not bad:
        print("duplication self-test: ok")
    return 1 if bad else 0


def main(argv):
    rev = None
    if argv[:1] == ["--base"] and len(argv) == 2:
        rev, argv = argv[1], []
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--report"]:
        cur = scan(ROOT)[0]
        for (a, b), n in sorted(cur.items(), key=lambda kv: (-kv[1], kv[0])):
            print("%6d  %s" % (n, a if a == b else a + "  <>  " + b))
        print("duplication: %d clusters, %d duplicated tokens" % (len(cur), sum(cur.values())))
        return 0
    if argv == ["--update"]:
        cur = scan(ROOT)[0]
        write_baseline(ROOT, cur)
        print("duplication: baseline of %d clusters, %d tokens" % (len(cur), sum(cur.values())))
        return 0
    if argv:
        print(__doc__)
        return 2
    try:
        fails, cur = check(ROOT, test_names.diff_base(ROOT, rev))
    except ValueError as e:
        print("FAIL: %s" % e)
        return 1
    for f in fails:
        print("FAIL: " + f)
    if not fails:
        print("duplication ok: %d clusters, %d tokens, none grew" % (len(cur), sum(cur.values())))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
