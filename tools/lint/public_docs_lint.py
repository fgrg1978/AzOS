#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The public documentation describes behaviour, never stage or weakness.

Over every `*.md` of the tree (not `third_party/`, not `rfcs/`) and the `description` of every `Cargo.toml`,
a line is a finding when it holds:

  * stage: a maturity or development-stage word (`alpha`, `early`,
    `prototype`, `not yet`, `work in progress`, ...);
  * weak: a weakness-disclosure phrase (`not yet enforced`, `is not checked`,
    `attacker can`, `bypass`, `known limit`, `unfixed`, ...);
  * link: a reference to the private `rfcs/` folder;
  * hist: development-session wording (`this session`, `phase 2`, `round 3`, `this change`): the text says what
    is, not when it was written.

The same rules, plus `priv`, run over the comments of `formal/**/*.tla`, the
`help` blocks of every `Kconfig*` file and the Cargo descriptions, which are public too:

  * priv: a private planning reference (an owner date, a decision id such as
    `D4` or `K-C12`, `plan decision`, `stage L0b`, `for now`, ...).

A justified exception is a row of `tools/lint/public_docs_lint.tsv`:
`rule<TAB>file<TAB>text<TAB>reason`, matching a finding of that rule in that
file whose line contains `text`. A row with no reason, or one that matches
nothing, is itself a finding.

`tools/lint/public_docs_lint.baseline` holds the findings that exist today, `rule<TAB>file<TAB>count`: a file may
not have more findings of a rule than its row, and a row above the real count is a finding, so the list only goes
down.

    python3 tools/lint/public_docs_lint.py              lint the tree
    python3 tools/lint/public_docs_lint.py --self-test  the canary: a forbidden word in
                                                        a fixture must turn the lint red
"""

import collections
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import doc_lint  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
ALLOW = "tools/lint/public_docs_lint.tsv"
BASELINE = "tools/lint/public_docs_lint.baseline"
OUTSIDE = ("third_party/", "rfcs/")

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
    ("hist", re.compile(
        r"\b(this|last|previous) session\b|\b(wave|round|sprint|milestone) \d+\b|\bthis (change|commit|patch)\b|"
        r"\bphases? (?:\d+|(?-i:[A-Z]\d?)\b)", re.I)),
]
PRIV = ("priv", re.compile(
    r"\bowner\b[^.\n]{0,24}\d{4}-\d{2}-\d{2}|\bowner\b[^.\n]{0,24}\d{1,2}-\d{2}\b|"
    r"\b(D\d{1,3}|C\d+-\d+|K-C\d+|I-D\d+)\b|"
    r"\bplan decisions?\b|\bstages? [A-Z]\d\w*|\bfor now\b|"
    r"\bnot on a volume image yet\b|\bnot yet\b"))
SRC_RULES = RULES + [PRIV]


def tla_comments(path):
    """Yield (line number, comment text) for `\\*` and `(* ... *)` comments."""
    block = False
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        text = []
        rest = line
        while rest:
            if block:
                end = rest.find("*)")
                text.append(rest if end < 0 else rest[:end])
                block = end < 0
                rest = "" if end < 0 else rest[end + 2:]
                continue
            a, b = rest.find("(*"), rest.find("\\*")
            if b >= 0 and (a < 0 or b < a):
                text.append(rest[b + 2:])
                break
            if a < 0:
                break
            block = True
            rest = rest[a + 2:]
        if text:
            yield n, " ".join(text)


def kconfig_help(path):
    """Yield (line number, text) for every `help` line and `#` comment line."""
    indent = None
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        body = line.rstrip("\n")
        if body.lstrip().startswith("#"):
            yield n, body.lstrip()[1:]
            continue
        if indent is not None:
            if not body.strip():
                continue
            if len(body) - len(body.lstrip()) > indent:
                yield n, body
                continue
            indent = None
        if body.strip() in ("help", "---help---"):
            indent = len(body) - len(body.lstrip())


CARGO_DESCRIPTION = re.compile(r'^description\s*=\s*(?:"""(.*?)"""|"((?:[^"\\\n]|\\.)*)")', re.S | re.M)


def cargo_description(path):
    """Yield (line number, text) for the lines of a `description = "..."` value."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    for m in CARGO_DESCRIPTION.finditer(text):
        group = 1 if m.group(1) is not None else 2
        for i, line in enumerate(m.group(group).split("\n")):
            yield text.count("\n", 0, m.start(group)) + 1 + i, line


def is_kconfig(rel):
    return os.path.basename(rel).startswith("Kconfig") and not rel.startswith(OUTSIDE)


def public_md(files, changelog=True):
    """The public markdown files of a file list: not `third_party/`, not `rfcs/`, `CHANGELOG.md` only if asked."""
    return sorted(f for f in files if f.endswith(".md") and not f.startswith(OUTSIDE)
                  and (changelog or os.path.basename(f) != "CHANGELOG.md"))


def read_text(root, rel):
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def tsv_rows(rel, text, width, shape, valid=lambda p: True):
    """([fields], [problem]) of the rows of a tab-separated text: `width` non-empty fields that pass `valid`."""
    rows, bad = [], []
    for n, line in enumerate((text or "").split("\n"), 1):
        if not line.strip() or line.startswith("#"):
            continue
        p = line.split("\t")
        if len(p) == width and all(x.strip() for x in p) and valid(p):
            rows.append(p)
        else:
            bad.append("%s:%d: a row is %s" % (rel, n, shape))
    return rows, bad


def kconfig_beside_code(root):
    """The Kconfig files config/Kconfig sources from outside config/: they sit beside the code they configure."""
    try:
        with open(os.path.join(root, "config", "Kconfig"), encoding="utf-8") as fh:
            menu = fh.read()
    except OSError:
        return set()
    return {m for m in re.findall(r'^source "([^"]+)"', menu, re.M) if not m.startswith("config/")}


def src_files(root):
    out = []
    beside = kconfig_beside_code(root)
    for rel in doc_lint.list_tree(root):
        f = os.path.basename(rel)
        if rel in beside:
            out.append((rel, kconfig_help))
            continue
        if rel.startswith(OUTSIDE) or rel.split("/")[0] in ("target", ".git", "out"):
            continue
        if is_kconfig(rel):
            out.append((rel, kconfig_help))
        elif f.endswith(".tla") and rel.startswith("formal/"):
            out.append((rel, tla_comments))
        elif f == "Cargo.toml":
            out.append((rel, cargo_description))
    return sorted(out, key=lambda x: x[0])


def doc_files(root):
    return public_md(doc_lint.list_tree(root))


def load_allow(root):
    return tsv_rows(ALLOW, read_text(root, ALLOW), 4, "rule<TAB>file<TAB>text<TAB>reason with a known rule and a reason",
                    lambda p: p[0] in dict(SRC_RULES))


def load_baseline(root):
    rows, bad = tsv_rows(BASELINE, read_text(root, BASELINE), 3, "rule<TAB>file<TAB>count with a known rule",
                         lambda p: p[0] in dict(SRC_RULES) and p[2].isdigit() and int(p[2]) > 0)
    return {(r, f): int(c) for r, f, c in rows}, bad


FINDING = re.compile(r"^(.+?):\d+: (\w+): ")


def apply_baseline(findings, rows):
    """Drop the findings of a (rule, file) the baseline covers; a row above the real count is a finding."""
    keyed = [(FINDING.match(f), f) for f in findings]
    count = collections.Counter((m.group(2), m.group(1)) for m, _ in keyed if m)
    out = [f for m, f in keyed if not m or count[(m.group(2), m.group(1))] > rows.get((m.group(2), m.group(1)), 0)]
    out += ["%s: %s %s lists %d, the file has %d: lower the row" % (BASELINE, rule, rel, n, count[(rule, rel)])
            for (rule, rel), n in sorted(rows.items()) if count[(rule, rel)] < n]
    return out


def paragraphs(lines):
    """Join runs of consecutive lines, so a phrase wrapped over two lines is one text."""
    run = []
    for n, text in lines:
        if run and n != run[-1][0] + 1:
            yield run
            run = []
        run.append((n, text))
    if run:
        yield run


def scan(rel, lines, rules, rows, used, findings, wrap=True):
    for run in paragraphs(lines) if wrap else ([x] for x in lines):
        joined = " ".join(t.strip() for _, t in run)
        starts, pos = [], 0
        for n, t in run:
            starts.append((pos, n))
            pos += len(t.strip()) + 1
        for rule, rx in rules:
            for m in rx.finditer(joined):
                n = [ln for st, ln in starts if st <= m.start()][-1]
                hit = [i for i, r in enumerate(rows) if r[0] == rule and r[1] == rel and r[2] in joined]
                if hit:
                    used.update(hit)
                    continue
                findings.append("%s:%d: %s: `%s`" % (rel, n, rule, m.group(0)))


def lint(root):
    rows, findings = load_allow(root)
    used = set()
    for rel in doc_files(root):
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            scan(rel, enumerate(fh, 1), RULES, rows, used, findings, wrap=False)
    for rel, extract in src_files(root):
        scan(rel, extract(os.path.join(root, rel)), SRC_RULES, rows, used, findings)
    for i, r in enumerate(rows):
        if i not in used:
            findings.append("%s: unused allowlist row: %s %s %s" % (ALLOW, r[0], r[1], r[2]))
    base, bad = load_baseline(root)
    return apply_baseline(findings, base) + bad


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
    case("Kconfig help: stage word", {"crates/x/Kconfig.x": "config X\n\tbool\n\thelp\n\t  An alpha feature.\n"}, None, "Kconfig.x:4: stage")
    case("Kconfig help: private id", {"config/Kconfig.x": "config X\n\tbool\n\thelp\n\t  Per plan decision D12.\n"}, None, "priv")
    case("Kconfig help: owner date", {"config/Kconfig.x": "config X\n\thelp\n\t  Set by the owner 2026-11-05.\n"}, None, "priv")
    case("Kconfig comment is scanned", {"config/Kconfig.x": "# plan decision D12\nconfig X\n\tbool\n"}, None, "Kconfig.x:1: priv")
    case("phrase wrapped over two lines", {"config/Kconfig.x": "config X\n\thelp\n\t  Set, not on a volume\n\t  image yet.\n"}, None, "Kconfig.x:3: priv")
    case("Kconfig prompt is not scanned", {"config/Kconfig.x": "config X\n\tbool \"alpha\"\n\tbool \"alpha\"\n\thelp\n\t  Fine.\n\nconfig Y\n\tbool\n"}, None, None)
    case("Kconfig help ends at the next entry", {"config/Kconfig.x": "config X\n\thelp\n\t  Fine.\nconfig Y\n\tdefault y # for now\n"}, None, None)
    case("tla line comment", {"formal/tla/a.tla": "\\* This is a prototype.\nVars == x\n"}, None, "a.tla:1: stage")
    case("tla block comment", {"formal/tla/a.tla": "(* header\n   for now, K-C12 *)\nVars == x\n"}, None, "a.tla:2: priv")
    case("tla code is not scanned", {"formal/tla/a.tla": "Vars == x \\in {D4}\n"}, None, None)
    case("allowlist row silences a finding", {"Documentation/a.md": "A prototype boot stage.\n"},
         "stage\tDocumentation/a.md\tprototype boot\tthe boot stage is named so\n", None)
    case("allowlist row without a reason is a finding", {"Documentation/a.md": "A prototype boot stage.\n"},
         "stage\tDocumentation/a.md\tprototype boot\t\n", "reason")
    case("unused allowlist row is a finding", {}, "stage\tDocumentation/a.md\tx\twhy\n", "unused")
    case("a markdown outside Documentation is scanned", {"sdk/README.md": "An alpha port.\n"}, None, "sdk/README.md:1: stage")
    case("a markdown under third_party is not", {"third_party/x/README.md": "An alpha port.\n"}, None, None)
    case("a markdown under rfcs is not", {"rfcs/a.md": "An alpha port.\n"}, None, None)
    case("hist: this session", {"Documentation/a.md": "Added this session.\n"}, None, "hist")
    case("hist: phase number", {"Documentation/a.md": "Phase 2 wires the gate.\n"}, None, "hist")
    case("hist: a link session is not", {"Documentation/a.md": "A frame of an earlier session fails.\n"}, None, None)
    case("Cargo description is scanned", {"crates/x/Cargo.toml": '[package]\nname = "x"\ndescription = "An alpha crate."\n'}, None, "Cargo.toml:3: stage")
    case("Cargo multi-line description", {"crates/x/Cargo.toml": 'description = """\nFine.\nPhase 2 prep.\n"""\n'}, None, "Cargo.toml:3: hist")
    case("Cargo comment is not scanned", {"crates/x/Cargo.toml": "# an alpha note, phase 2\n"}, None, None)
    case("baseline row covers its findings", {"Documentation/a.md": "Phase 2 here.\nPhase 3 there.\n",
         BASELINE: "hist\tDocumentation/a.md\t2\n"}, None, None)
    case("a finding past the baseline count", {"Documentation/a.md": "Phase 2 here.\nPhase 3 there.\n",
         BASELINE: "hist\tDocumentation/a.md\t1\n"}, None, "a.md:1: hist")
    case("a baseline row above the count", {"Documentation/a.md": "Fine.\n", BASELINE: "hist\tDocumentation/a.md\t1\n"}, None, "lower the row")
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
