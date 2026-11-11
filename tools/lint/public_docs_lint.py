#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The public documentation describes behaviour, never stage or weakness.

Over `README.md`, `ROADMAP.md`, `CHANGELOG.md`, `formal/README.md` and
`Documentation/**/*.md`, a line is a finding when it holds:

  * stage: a maturity or development-stage word (`alpha`, `early`,
    `prototype`, `not yet`, `work in progress`, ...);
  * weak: a weakness-disclosure phrase (`not yet enforced`, `is not checked`,
    `attacker can`, `bypass`, `known limit`, `unfixed`, ...);
  * link: a reference to the private `rfcs/` folder.

A justified exception is a row of `tools/lint/public_docs_lint.tsv`:
`rule<TAB>file<TAB>text<TAB>reason`, matching a finding of that rule in that
file whose line contains `text`. A row with no reason, or one that matches
nothing, is itself a finding.

    python3 tools/lint/public_docs_lint.py              lint the tree
    python3 tools/lint/public_docs_lint.py --self-test  the canary: a forbidden word in
                                                        a fixture must turn the lint red
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
ALLOW = "tools/lint/public_docs_lint.tsv"
TOP = ("README.md", "ROADMAP.md", "CHANGELOG.md", "formal/README.md")

RULES = [
    ("stage", re.compile(
        r"(?<![:\w])(alpha|beta)(?![:\w])|\bearly[- ](stage|access|preview|release|version|development|days|prototype)|"
        r"\b(prototypes?|pre-silicon|experimental|work in progress|wip|production-ready|"
        r"placeholders?|proof of concept|currently only|maturity)\b|"
        r"\bnot yet (production|implemented|built|supported|available|enforced|checked|done|ready|wired|released)|"
        r"\bnot yet:|\bnot (built|implemented)\b(?! in)", re.I)),
    ("weak", re.compile(
        r"(is not checked|are not checked|attackers? can|\b(can|could|may|might|to) bypass|"
        r"bypass(es|ed)? (the|a) (gate|check|filter|capability|enforcer|envelope|policy)|"
        r"known limits?|\bunfixed\b|todo:? security|no external (review|audit)|"
        r"can be forged|not validated)", re.I)),
    ("link", re.compile(r"\brfcs/")),
]


def doc_files(root):
    out = [t for t in TOP if os.path.isfile(os.path.join(root, t))]
    base = os.path.join(root, "Documentation")
    for d, _, fs in os.walk(base):
        for f in fs:
            if f.endswith(".md"):
                out.append(os.path.relpath(os.path.join(d, f), root))
    return sorted(out)


def load_allow(root):
    rows, bad = [], []
    path = os.path.join(root, ALLOW)
    if not os.path.isfile(path):
        return rows, bad
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        if not line.strip() or line.startswith("#"):
            continue
        p = line.rstrip("\n").split("\t")
        if len(p) != 4 or not all(x.strip() for x in p) or p[0] not in dict(RULES):
            bad.append("%s:%d: a row is rule<TAB>file<TAB>text<TAB>reason with a known rule and a reason" % (ALLOW, n))
        else:
            rows.append(p)
    return rows, bad


def lint(root):
    rows, findings = load_allow(root)
    used = set()
    for rel in doc_files(root):
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                for rule, rx in RULES:
                    m = rx.search(line)
                    if not m:
                        continue
                    hit = [i for i, r in enumerate(rows) if r[0] == rule and r[1] == rel and r[2] in line]
                    if hit:
                        used.update(hit)
                        continue
                    findings.append("%s:%d: %s: `%s`" % (rel, n, rule, m.group(0)))
    for i, r in enumerate(rows):
        if i not in used:
            findings.append("%s: unused allowlist row: %s %s %s" % (ALLOW, r[0], r[1], r[2]))
    return findings


def _w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w", encoding="utf-8").write(text)


def self_test():
    ok = True

    def case(label, files, allow, needle):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            _w(root, "README.md", "# AzOS\n\nA kernel.\n")
            for rel, t in files.items():
                _w(root, rel, t)
            if allow is not None:
                _w(root, ALLOW, allow)
            got = lint(root)
            good = (not got) if needle is None else any(needle in g for g in got)
            print("  %-46s %s" % (label, "ok" if good else "FAIL"))
            if not good:
                ok = False
                print("      " + "; ".join(got[:3] or ["(no findings)"]))

    case("clean tree is green", {}, None, None)
    case("stage word in the README", {"README.md": "An early-stage kernel.\n"}, None, "stage")
    case("stage phrase in Documentation", {"Documentation/a.md": "Not yet production.\n"}, None, "stage")
    case("weakness phrase", {"Documentation/a.md": "An attacker can bypass it.\n"}, None, "weak")
    case("link into rfcs/", {"Documentation/a.md": "See rfcs/x.md.\n"}, None, "link")
    case("roadmap is scanned", {"ROADMAP.md": "This is alpha.\n"}, None, "ROADMAP.md")
    case("allowlist row silences a finding", {"Documentation/a.md": "A prototype boot stage.\n"},
         "stage\tDocumentation/a.md\tprototype boot\tthe boot stage is named so\n", None)
    case("allowlist row without a reason is a finding", {"Documentation/a.md": "A prototype boot stage.\n"},
         "stage\tDocumentation/a.md\tprototype boot\t\n", "reason")
    case("unused allowlist row is a finding", {}, "stage\tDocumentation/a.md\tx\twhy\n", "unused")
    return ok


def main():
    if "--self-test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    f = lint(ROOT)
    for x in f:
        print(x)
    sys.exit(1 if f else 0)


if __name__ == "__main__":
    main()
