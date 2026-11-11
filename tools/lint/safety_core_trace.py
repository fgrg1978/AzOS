#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The safety core's requirement trace: every requirement has code and a test.

tools/lint/safety_core.tsv holds the boundary (the files of the safety core, what
it depends on, and the tests that verify it) and the requirement IDs. The code
and the tests carry the IDs as comment lines above the item they belong to:

    // REQ: SC-GATE-001 SC-REC-003
    /// doc comment
    pub fn issue(...)

A tag in a `core` or `depends` file is an implementation tag, in a `test` file a
test tag. The lint fails when:

  1. a requirement has no implementation tag or no test tag;
  2. a tag names an ID the file does not list, is not attached to an item
     (fn, struct, enum, const, static, trait, type, mod, union, impl), or is
     spelled so that it is not read; or a tag sits in a file the boundary does
     not list;
  3. a file the boundary lists does not exist, a `core_dir` holds a .rs file
     that is not listed as `core`, or an ID is listed twice;
  4. the generated matrix (Documentation/design/safety-core-matrix.md) is not
     the one the tags produce.

  safety_core_trace.py              check the tree
  safety_core_trace.py --write      regenerate the matrix
  safety_core_trace.py --reviews [--since REV] [--enforce]
                                    commits since REV (default: the last 200) that touch a
                                    `core`, `depends` or `test` file with no row in
                                    tools/lint/safety_core_reviews.tsv; a report, and
                                    only with --enforce an exit status
  safety_core_trace.py --self-test  the lint's own canaries

Review rows: <commit><TAB><files><TAB><reviewer><TAB><date>. `commit` is a hash
prefix (7 or more characters), `files` is `*` or a comma-separated list of
the boundary files the review covered, `date` is YYYY-MM-DD. A commit is
reviewed when its rows together cover every boundary file it touches.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

DATA = "tools/lint/safety_core.tsv"
REVIEWS = "tools/lint/safety_core_reviews.tsv"
MATRIX = "Documentation/design/safety-core-matrix.md"
SCAN_ROOTS = ("crates", "kernel", "arch", "userspace", "tests", "tools")
SKIP_DIRS = {"target", "build", ".git", "third_party", "node_modules"}

ID = re.compile(r"^SC-[A-Z]+-\d{3}$")
TAG = re.compile(r"^\s*//[/!]?\s*REQ:(.*)$")
ITEM = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|unsafe|async|extern\s+\"[^\"]*\")\s+)*"
    r"(fn|struct|enum|trait|type|static|const|mod|union|impl)\b\s*(?:<[^>]*>\s*)?([A-Za-z_][A-Za-z0-9_:]*)?"
)
SKIPPABLE = re.compile(r"^\s*(//|#\[|#!\[)")


def parse_data(root, data=DATA):
    reqs, files, dirs, errs = {}, {"core": [], "depends": [], "test": []}, [], []
    path = os.path.join(root, data)
    if not os.path.isfile(path):
        return reqs, files, dirs, ["%s: missing" % data]
    for no, line in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        kind = f[0]
        if len(f) < 3 or not f[1].strip() or not f[2].strip():
            errs.append("%s:%d: a row is `kind<TAB>subject<TAB>text`" % (data, no))
        elif kind == "req":
            if not ID.match(f[1]):
                errs.append("%s:%d: bad requirement ID `%s`" % (data, no, f[1]))
            elif f[1] in reqs:
                errs.append("%s:%d: ID `%s` listed twice" % (data, no, f[1]))
            else:
                reqs[f[1]] = f[2]
        elif kind in files:
            if f[1] in files[kind]:
                errs.append("%s:%d: `%s` listed twice" % (data, no, f[1]))
            files[kind].append(f[1])
        elif kind == "core_dir":
            dirs.append(f[1])
        else:
            errs.append("%s:%d: unknown row kind `%s`" % (data, no, kind))
    return reqs, files, dirs, errs


def attached(lines, k):
    """The (kind, name) of the item the tag at line k is attached to, or None."""
    j = k + 1
    while j < len(lines):
        l = lines[j]
        if SKIPPABLE.match(l):
            if l.lstrip().startswith("#"):
                depth = l.count("[") - l.count("]")
                while depth > 0 and j + 1 < len(lines):
                    j += 1
                    depth += lines[j].count("[") - lines[j].count("]")
            j += 1
            continue
        m = ITEM.match(l)
        return (m.group(1), m.group(2) or "") if m else None
    return None


def scan_file(root, rel, errs):
    """The tags of one file: [(id, item)] and the parse errors found."""
    out = []
    try:
        lines = open(os.path.join(root, rel), encoding="utf-8").read().split("\n")
    except OSError:
        return out
    for k, l in enumerate(lines):
        m = TAG.match(l)
        if not m:
            continue
        ids = [x for x in re.split(r"[\s,]+", m.group(1).strip()) if x]
        if not ids or not all(ID.match(x) for x in ids):
            errs.append("%s:%d: tag `%s` is not `// REQ: SC-AREA-nnn ...`" % (rel, k + 1, l.strip()))
            continue
        it = attached(lines, k)
        if it is None:
            errs.append("%s:%d: tag is not attached to an item (it must sit above it, comments and attributes between)" % (rel, k + 1))
            continue
        name = it[1] or it[0]
        out.extend((i, name) for i in ids)
    return out


def rs_files(root):
    found = []
    for top in SCAN_ROOTS:
        for d, dirs, names in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            found.extend(os.path.relpath(os.path.join(d, n), root) for n in names if n.endswith(".rs"))
    return sorted(found)


def trace(root, data=DATA):
    """(requirements, impl, tests, errors): impl and tests map an ID to [(file, item)]."""
    reqs, files, dirs, errs = parse_data(root, data)
    role = {}
    for kind, rel in ((k, r) for k in ("core", "depends", "test") for r in files[k]):
        if not os.path.isfile(os.path.join(root, rel)):
            errs.append("%s: listed in %s but does not exist" % (rel, data))
        role[rel] = "test" if kind == "test" else "impl"
    for d in dirs:
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            errs.append("%s: core_dir does not exist" % d)
            continue
        for dp, dn, names in os.walk(base):
            dn[:] = [x for x in dn if x not in SKIP_DIRS]
            for n in names:
                rel = os.path.relpath(os.path.join(dp, n), root)
                if n.endswith(".rs") and rel not in files["core"]:
                    errs.append("%s: inside core_dir %s but not listed as `core`" % (rel, d))
    impl = {i: [] for i in reqs}
    tests = {i: [] for i in reqs}
    for rel in rs_files(root):
        tags = scan_file(root, rel, errs)
        if tags and rel not in role:
            errs.append("%s: carries a REQ tag but is not in the boundary (%s)" % (rel, data))
            continue
        for i, name in tags:
            if i not in reqs:
                errs.append("%s: tag names unknown ID %s (%s)" % (rel, i, name))
            else:
                (tests if role[rel] == "test" else impl)[i].append((rel, name))
    for i in reqs:
        if not impl[i]:
            errs.append("%s: no implementation tagged" % i)
        if not tests[i]:
            errs.append("%s: no test tagged" % i)
    return reqs, impl, tests, errs


def cell(items):
    return "<br>".join("`%s::%s`" % (f, n) for f, n in sorted(set(items)))


def matrix(reqs, impl, tests):
    out = [
        "# Safety core: requirement to code to test matrix",
        "",
        "Generated by `tools/lint/safety_core_trace.py --write` from the `// REQ:` tags in the",
        "code and the tests and the requirement list in `tools/lint/safety_core.tsv`. Do not",
        "edit it by hand; the lint fails when it is not the one the tags produce. The method is",
        "in [safety-core.md](safety-core.md).",
        "",
        "| ID | Requirement | Implementation | Tests |",
        "|----|-------------|----------------|-------|",
    ]
    for i in sorted(reqs):
        out.append("| %s | %s | %s | %s |" % (i, reqs[i].replace("|", "\\|"), cell(impl[i]), cell(tests[i])))
    return "\n".join(out) + "\n"


def check(root, write=False):
    reqs, impl, tests, errs = trace(root)
    want = matrix(reqs, impl, tests)
    path = os.path.join(root, MATRIX)
    if write:
        with open(path, "w", encoding="utf-8") as f:
            f.write(want)
    elif not errs:
        have = open(path, encoding="utf-8").read() if os.path.isfile(path) else None
        if have != want:
            errs.append("%s is not the matrix the tags produce: run `python3 tools/lint/safety_core_trace.py --write`" % MATRIX)
    return errs


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=False).stdout


def review_gaps(root, since):
    """(commits touching the boundary with no covering review row, data errors)."""
    reqs, files, dirs, errs = parse_data(root)
    bound = set(files["core"]) | set(files["depends"]) | set(files["test"])
    rows = []
    path = os.path.join(root, REVIEWS)
    if os.path.isfile(path):
        for no, line in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
            if not line.strip() or line.startswith("#"):
                continue
            f = line.split("\t")
            if len(f) != 4 or not re.match(r"^[0-9a-f]{7,40}$", f[0]) or not re.match(r"^\d{4}-\d\d-\d\d$", f[3]) or not f[2].strip():
                errs.append("%s:%d: a row is `commit<TAB>files<TAB>reviewer<TAB>YYYY-MM-DD`" % (REVIEWS, no))
                continue
            rows.append((f[0], {x.strip() for x in f[1].split(",")}))
    rng = [since + "..HEAD"] if since else ["-n", "200"]
    cur, touched = None, {}
    for line in git(root, "log", "--format=@%H", "--name-only", *rng).split("\n"):
        if line.startswith("@"):
            cur = line[1:]
            touched[cur] = set()
        elif line and cur:
            touched[cur].add(line)
    missing = []
    for sha, fs in touched.items():
        hit = fs & bound
        if not hit:
            continue
        covered = set()
        for c, cf in rows:
            if sha.startswith(c):
                covered |= hit if "*" in cf else cf
        if hit - covered:
            missing.append((sha, sorted(hit - covered)))
    return missing, errs


def reviews(root, since, enforce):
    missing, errs = review_gaps(root, since)
    for e in errs:
        print("review data: " + e)
    for sha, fs in missing:
        print("no review record: %s touches %s" % (sha[:12], ", ".join(fs)))
    print("safety core reviews: %d commit(s) touch the boundary without a review record (%s)"
          % (len(missing), "enforced" if enforce else "report only"))
    return 1 if enforce and (missing or errs) else 0


# ── canaries ────────────────────────────────────────────────────────────

BASE = {
    DATA: "req\tSC-A-001\tfirst\nreq\tSC-A-002\tsecond\ncore_dir\tcrates/x/src\twhole crate\ncore\tcrates/x/src/a.rs\ta\ncore\tcrates/x/src/b.rs\tb\ntest\ttests/t.rs\tt\n",
    "crates/x/src/a.rs": "// REQ: SC-A-001\n/// doc\n#[inline]\npub fn one() {}\n\n// REQ: SC-A-002\n#[cfg(any(\n    test,\n    unix\n))]\npub fn two() {}\n",
    "crates/x/src/b.rs": "pub fn other() {}\n",
    "tests/t.rs": "// REQ: SC-A-001 SC-A-002\n#[test]\nfn covers() {}\n",
}


def build(root, files):
    for rel, body in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(body)


def self_test():
    bad = []

    def run(name, files, want=None, write_first=True):
        with tempfile.TemporaryDirectory() as root:
            build(root, files)
            os.makedirs(os.path.join(root, "Documentation/design"), exist_ok=True)
            if write_first:
                check(root, write=True)
            errs = check(root)
        got = [e for e in errs if want and want in e]
        if want is None and errs:
            bad.append("%s: expected a clean tree, got %s" % (name, errs[:2]))
        if want is not None and not got:
            bad.append("%s: expected a finding with `%s`, got %s" % (name, want, errs[:2]))

    def with_(rel, old, new):
        f = dict(BASE)
        assert old in f[rel], (rel, old)
        f[rel] = f[rel].replace(old, new)
        return f

    run("clean tree", BASE)
    run("requirement without a test", with_("tests/t.rs", "SC-A-001 SC-A-002", "SC-A-001"), "SC-A-002: no test tagged")
    run("requirement without code", with_("crates/x/src/a.rs", "// REQ: SC-A-002", "// plain"), "SC-A-002: no implementation tagged")
    run("unknown ID", with_("tests/t.rs", "SC-A-002", "SC-A-009"), "unknown ID SC-A-009")
    run("misspelled tag", with_("tests/t.rs", "REQ: SC-A-001", "REQ: SC-1"), "is not `// REQ:")
    run("tag on nothing", with_("crates/x/src/a.rs", "pub fn two() {}\n", "\n"), "not attached to an item")
    run("listed file is missing", with_(DATA, "core\tcrates/x/src/b.rs\tb\n", "core\tcrates/x/src/b.rs\tb\ncore\tcrates/x/src/gone.rs\tg\n"), "crates/x/src/gone.rs: listed")
    run("file escaped the boundary", dict(BASE, **{"crates/x/src/c.rs": "pub fn c() {}\n"}), "not listed as `core`")
    run("duplicate ID", with_(DATA, "req\tSC-A-002\tsecond\n", "req\tSC-A-002\tsecond\nreq\tSC-A-002\tagain\n"), "listed twice")
    with tempfile.TemporaryDirectory() as root:
        build(root, dict(BASE, **{"kernel/x.rs": "// REQ: SC-A-001\nfn f() {}\n"}))
        os.makedirs(os.path.join(root, "Documentation/design"), exist_ok=True)
        if not any("not in the boundary" in e for e in check(root, write=True)):
            bad.append("tag outside the boundary: not found")
    with tempfile.TemporaryDirectory() as root:
        build(root, BASE)
        os.makedirs(os.path.join(root, "Documentation/design"), exist_ok=True)
        check(root, write=True)
        with open(os.path.join(root, MATRIX), "a", encoding="utf-8") as f:
            f.write("stale\n")
        if not any("not the matrix" in e for e in check(root)):
            bad.append("stale matrix: not found")
    with tempfile.TemporaryDirectory() as root:
        build(root, BASE)
        g = ["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(g + ["init", "-q"], check=True)
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "c"], check=True)
        sha = git(root, "rev-parse", "HEAD").strip()
        if not review_gaps(root, None)[0]:
            bad.append("review gap: a boundary commit without a row was not reported")
        for files in ("*", "crates/x/src/a.rs,crates/x/src/b.rs,tests/t.rs"):
            build(root, {REVIEWS: "%s\t%s\tr\t2026-01-01\n" % (sha[:8], files)})
            if review_gaps(root, None)[0]:
                bad.append("review gap: a covered commit (files %s) was reported" % files)
        build(root, {REVIEWS: "%s\tcrates/x/src/a.rs\tr\t2026-01-01\n" % sha[:8]})
        if not review_gaps(root, None)[0]:
            bad.append("review gap: a partly covered commit was not reported")
    for b in bad:
        print("self-test FAIL: " + b)
    if not bad:
        print("safety_core_trace self-test: ok")
    return 1 if bad else 0


def main(argv):
    root = azos_tools.ROOT
    if "--self-test" in argv:
        return self_test()
    if "--reviews" in argv:
        since = argv[argv.index("--since") + 1] if "--since" in argv else None
        return reviews(root, since, "--enforce" in argv)
    errs = check(root, write="--write" in argv)
    for e in errs:
        print(e)
    if errs:
        print("safety core trace: %d finding(s)" % len(errs))
        return 1
    print("safety core trace: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
