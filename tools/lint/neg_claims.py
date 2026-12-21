#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A public line that says a thing is not served names the file that makes it so.

A negative claim (`not served`, `not supported`, `not implemented`, `not provided`, `not offered`, `not exposed`,
`never served`, `is unsupported`, a `Not provided` heading) goes stale without a trace when the code under it
changes. Every such line of a public `*.md` (not `CHANGELOG.md`, not `third_party/`, not `rfcs/`, not the
prior-art notes, which describe other systems) is a row of `tools/lint/neg_claims.tsv`:

    doc<TAB>text<TAB>source [source ...]

`text` is a piece of the line, `source` a tracked file or directory whose code makes the claim true. A row whose
doc has no such line, or whose source does not exist, is a finding.

    python3 tools/lint/neg_claims.py                lint the tree
    python3 tools/lint/neg_claims.py --touched A..B the claims whose source the range A..B changes (docs and
                                                    index read at B); land.py check prints them
    python3 tools/lint/neg_claims.py --touched BASE the claims whose source changed in the working tree against BASE
    python3 tools/lint/neg_claims.py --touched --files PATH... use these changed paths with the working-tree index
    python3 tools/lint/neg_claims.py --self-test    the canary: an unindexed claim in a fixture must turn it red
"""

import os
import re
import subprocess
import sys
import tempfile
from functools import partial

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import doc_lint  # noqa: E402
import public_docs_lint  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
INDEX = "tools/lint/neg_claims.tsv"
PRIOR_ART = "Documentation/design/prior-art/"
NEG = re.compile(
    r"\bnot (?:served|supported|implemented|provided|offered|exposed)\b(?! again)|"
    r"\bnever (?:served|offered|provided)\b|\b(?:is|are) unsupported\b|^#+ Not (?:served|provided|supported)\b", re.I)


def parse_rows(text):
    """([(doc, text, [source])], [problem]) of the index text."""
    rows, bad = public_docs_lint.tsv_rows(INDEX, text, 3, "doc<TAB>text<TAB>source [source ...]")
    return [(doc, t, src.split()) for doc, t, src in rows], bad


def lines_of(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().split("\n")


def lint(root):
    tree = doc_lint.Tree(root)
    rows, findings = parse_rows(public_docs_lint.read_text(root, INDEX))
    used = set()
    for rel in public_docs_lint.public_md(tree.files, changelog=False):
        if rel.startswith(PRIOR_ART):
            continue
        for no, line in enumerate(lines_of(os.path.join(root, rel)), 1):
            m = NEG.search(line)
            if m:
                hit = [i for i, r in enumerate(rows) if r[0] == rel and r[1] in line]
                used.update(hit)
                if not hit:
                    findings.append("%s:%d: a negative claim names no source: add a row to %s: %s"
                                    % (rel, no, INDEX, m.group(0)))
    for i, (doc, text, sources) in enumerate(rows):
        if i not in used:
            findings.append("%s: no negative claim of %s holds `%s`: drop or fix the row" % (INDEX, doc, text))
        findings += ["%s: %s names a source that does not exist: %s" % (INDEX, doc, s)
                     for s in sources if not tree.exists(s)]
    return findings


def touched(read, files):
    """The claim lines whose source a file of `files` is or lies under; `read(path)` gives a file's text or None."""
    out = []
    rows, _ = parse_rows(read(INDEX))
    for doc, text, sources in rows:
        hit = [s for s in sources if any(f == s or f.startswith(s.rstrip("/") + "/") for f in files)]
        if not hit:
            continue
        for no, line in enumerate((read(doc) or "").split("\n"), 1):
            if text in line:
                out.append("%s:%d: %s  (source %s changed)" % (doc, no, text, hit[0]))
    return out


def git_reader(rev):
    def read(rel):
        r = subprocess.run(["git", "-C", ROOT, "show", "%s:%s" % (rev, rel)], capture_output=True)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
    return read


def git_paths(*args):
    out = subprocess.run(["git", "-C", ROOT, *args], stdout=subprocess.PIPE, check=True).stdout
    return [os.fsdecode(path) for path in out.split(b"\0") if path]


def _w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def lint_touched_self_test(doc, row):
    with tempfile.TemporaryDirectory() as root:
        for rel in ("tools/lint/lint_touched.sh", "tools/lint/neg_claims.py", "tools/lint/doc_lint.py",
                    "tools/lint/public_docs_lint.py", "tools/lib/azos_tools.py"):
            _w(root, rel, public_docs_lint.read_text(ROOT, rel))
        _w(root, "tools/lint/lint_select.py", "")  # Isolate the advisory from lint execution.
        _w(root, "Documentation/a.md", doc)
        _w(root, INDEX, row)
        _w(root, "bin/git", "#!/bin/sh\n"
           'case "$3:$4:$5:$6:$7" in\n'
           '    diff:--name-only:--no-renames:-z:HEAD) printf "crates/x/src/lib.rs\\000" ;;\n'
           '    ls-files:--others:--exclude-standard:-z:) ;;\n'
           '    *) exit 2 ;;\n'
           'esac\n')
        os.chmod(os.path.join(root, "bin/git"), 0o755)
        cmd = ["bash", "tools/lint/lint_touched.sh"]
        env = dict(os.environ, GATE_BASE="HEAD", GATE_DRY="0", BUILDQ="0", LINT_FILES="",
                   PATH=os.path.join(root, "bin") + os.pathsep + os.environ["PATH"])
        for label, overrides, expected in (
            ("lists a claim from the base diff", {}, True),
            ("lists a claim for a supplied path", {"LINT_FILES": "crates/x/src/lib.rs"}, True),
            ("omits claims for unrelated paths", {"LINT_FILES": "crates/x/src/other.rs"}, False),
            ("omits claims in dry runs", {"GATE_DRY": "1"}, False),
        ):
            result = subprocess.run(cmd, cwd=root, env=dict(env, **overrides), capture_output=True, text=True)
            claim = "Documentation/a.md:3: queue form is not served  (source crates/x/src/lib.rs changed)"
            good = result.returncode == 0 and not result.stderr and (claim in result.stdout.splitlines()) == expected
            print("  %-46s %s" % ("lint-touched: " + label, "ok" if good else "FAIL"))
            if not good:
                print(result.stdout + result.stderr, end="")
                return False
    return True


def self_test():
    ok = True
    doc = "# A\n\nThe queue form is not served here.\nA fine line.\n"
    row = "Documentation/a.md\tqueue form is not served\tcrates/x/src/lib.rs\n"

    def case(label, files, needle):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            _w(root, "crates/x/src/lib.rs", "//! x\n")
            _w(root, "Documentation/a.md", doc)
            _w(root, INDEX, row)
            for rel, t in files.items():
                _w(root, rel, t)
            got = lint(root)
            good = (not got) if needle is None else any(needle in g for g in got)
            print("  %-46s %s" % (label, "ok" if good else "FAIL"))
            if not good:
                ok = False
                print("      " + "; ".join(got[:3] or ["(no findings)"]))

    case("an indexed claim is green", {}, None)
    case("a new unindexed claim", {"Documentation/b.md": "It is not supported.\n"}, "b.md:1: a negative claim names no source")
    case("a claim added to an indexed doc", {"Documentation/a.md": doc + "Raw frames are never served.\n"}, "a.md:5")
    case("heading form", {"Documentation/b.md": "## Not provided\n"}, "b.md:1")
    case("a row whose line is gone", {"Documentation/a.md": "# A\n"}, "no negative claim of Documentation/a.md")
    case("a row whose source is gone", {INDEX: "Documentation/a.md\tqueue form is not served\tcrates/x/src/gone.rs\n"}, "does not exist")
    case("a source directory counts", {INDEX: "Documentation/a.md\tqueue form is not served\tcrates/x/src\n"}, None)
    case("a row without a source", {INDEX: "Documentation/a.md\tqueue form is not served\t\n"}, "a row is")
    case("CHANGELOG keeps history", {"CHANGELOG.md": "It was not supported.\n"}, None)
    case("prior art describes other systems", {"Documentation/design/prior-art/x.md": "It is not supported.\n"}, None)
    case("'not offered again' is not a claim", {"Documentation/b.md": "A skip is not offered again.\n"}, None)

    texts = {INDEX: row, "Documentation/a.md": doc}
    got = touched(texts.get, ["crates/x/src/lib.rs"])
    good = len(got) == 1 and "a.md:3" in got[0]
    print("  %-46s %s" % ("touched: the changed source lists its claim", "ok" if good else "FAIL"))
    ok = ok and good
    got = touched(texts.get, ["crates/x/src/other.rs", "crates/y/src/lib.rs"])
    print("  %-46s %s" % ("touched: another file lists nothing", "ok" if not got else "FAIL"))
    ok = ok and not got
    dir_texts = {INDEX: row.replace("crates/x/src/lib.rs", "crates/x"), "Documentation/a.md": doc}
    got = touched(dir_texts.get, ["crates/x/src/lib.rs"])
    print("  %-46s %s" % ("touched: a file under a source directory", "ok" if got else "FAIL"))
    integration_ok = lint_touched_self_test(doc, row)
    return ok and bool(got) and integration_ok


def main():
    argv = sys.argv[1:]
    if not argv:
        findings = lint(ROOT)
        for finding in findings:
            print(finding)
        sys.exit(1 if findings else 0)
    if argv == ["--self-test"]:
        sys.exit(0 if self_test() else 1)
    read = partial(public_docs_lint.read_text, ROOT)
    if argv[:2] == ["--touched", "--files"]:
        files = argv[2:]
    elif len(argv) == 2 and argv[0] == "--touched" and not argv[1].startswith("-"):
        rev = argv[1]
        files = git_paths("diff", "--name-only", "--no-renames", "-z", rev, "--")
        if ".." in rev:
            tip = re.split(r"\.\.\.?", rev, maxsplit=1)[1] or "HEAD"
            read = git_reader(tip)
        else:
            files += git_paths("ls-files", "--others", "--exclude-standard", "-z")
    else:
        print(__doc__)
        sys.exit(2)
    for line in touched(read, files):
        print(line)


if __name__ == "__main__":
    main()
