#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A pipe table of any public markdown file renders as written.

Over every public `*.md` (not `third_party/`, not `rfcs/`; `CHANGELOG.md` included):

  * every row has as many unescaped cells as its header: a raw `|` in a cell, also inside a code span, splits it.
    `doc_lint.py` already checks this for `Documentation/`, `README.md` and `ARCHITECTURE.md`; this lint covers the
    other public files with the same check;
  * a table row has no raw `<tag>` outside a code span: the renderer reads it as HTML and drops it (`<br>` and
    autolinks such as `<https://x>` are fine).

    python3 tools/lint/table_shape_lint.py              lint the tree
    python3 tools/lint/table_shape_lint.py --self-test  the canary: each defect in a fixture must turn it red
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import doc_lint  # noqa: E402
import public_docs_lint  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
TAG = re.compile(r"<(?!br\s*/?>)(?![A-Za-z][A-Za-z0-9+.-]*:\S*>)(?!\S+@\S+>)[A-Za-z/!][^<>\n]*>")


def tag_findings(rel, text):
    fence = None
    for no, line in enumerate(text.splitlines(), 1):
        m = doc_lint.FENCE.match(line)
        if m:
            mark = m.group(1)[0] * 3
            fence = mark if fence is None else (None if mark == fence else fence)
            continue
        if fence is None and line.lstrip().startswith("|"):
            bare = doc_lint.CODE_SPAN.sub("", line)
            hit = TAG.search(bare)
            if hit:
                yield "%s:%d: raw %s in a table row is read as HTML: put it in a code span" % (rel, no, hit.group(0))


def lint(root):
    tree = doc_lint.Tree(root)
    covered = set(doc_lint.doc_files(tree))
    findings = []
    for rel in public_docs_lint.public_md(tree.files):
        text = public_docs_lint.read_text(root, rel)
        if rel not in covered:
            findings += doc_lint.table_findings(rel, text)
        findings += tag_findings(rel, text)
    return findings


def _w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def self_test():
    ok = True
    table = "| a | b |\n|---|---|\n| 1 | 2 |\n"

    def case(label, files, needle):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            for rel, t in files.items():
                _w(root, rel, t)
            got = lint(root)
            good = (not got) if needle is None else any(needle in g for g in got)
            print("  %-46s %s" % (label, "ok" if good else "FAIL"))
            if not good:
                ok = False
                print("      " + "; ".join(got[:3] or ["(no findings)"]))

    case("a clean table is green", {"SECURITY.md": table}, None)
    case("a raw pipe splits a cell", {"SECURITY.md": table + "| x | y | z |\n"}, "SECURITY.md:4: table row has 3 cells")
    case("a raw pipe inside a code span", {"sdk/README.md": table + "| `a|b` | 2 |\n"}, "sdk/README.md:4")
    case("an escaped pipe is green", {"SECURITY.md": table + "| a\\|b | 2 |\n"}, None)
    case("a raw tag in a cell", {"SECURITY.md": table + "| <file> | 2 |\n"}, "SECURITY.md:4: raw <file>")
    case("a tag in a code span is green", {"SECURITY.md": table + "| `<file>` | 2 |\n"}, None)
    case("a closing tag in a cell", {"SECURITY.md": table + "| x</b> | 2 |\n"}, "raw </b>")
    case("br and autolinks are green", {"SECURITY.md": table + "| a<br>b | <https://x.org> <a@b.c> |\n"}, None)
    case("a tag outside a table is green", {"SECURITY.md": table + "\nUse <file> here.\n"}, None)
    case("a fenced table is skipped", {"SECURITY.md": "```\n" + table + "| <file> | 2 | 3 |\n```\n"}, None)
    case("CHANGELOG is checked", {"CHANGELOG.md": table + "| 1 | 2 | 3 |\n"}, "CHANGELOG.md:4")
    case("rfcs is private", {"rfcs/a.md": table + "| <file> | 2 | 3 |\n"}, None)
    case("a doc_lint file reports its cells once",
         {"Documentation/a.md": table + "| 1 | 2 | 3 |\n"}, None)
    return ok


def main():
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        sys.exit(0 if self_test() else 1)
    if argv:
        print(__doc__)
        sys.exit(2)
    findings = lint(ROOT)
    for f in findings:
        print(f)
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
