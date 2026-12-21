#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Requirement tags in the code agree with the invariant ledger (SC-10).

`formal/INVARIANTS.md` is the trace from a safety property to the code that
maintains it and the test that checks it. Its ID cell carries two stable
names, `INV-n` and a requirement tag `REQ-nnn`. The code carries the tag too:

    // REQ-003
    #[test]
    fn missing_perms_rejected() { ... }

A `// REQ-nnn` comment line (several tags may share it, `// REQ-001 REQ-002`)
is attached to the next item below it: attributes and other comment lines may
sit between, a blank line may not. This lint reads the ledger and the
annotations and fails when:

  1. a ledger row has no tag, or two rows share a tag or an `INV-n`;
  2. an annotation names a tag no ledger row has, is not attached to an item
     (`fn`, `struct`, `enum`, `const`, `static`, `trait`, `type`, `mod`,
     `union`), or is spelled so that it is not recognised (a `REQ-nnn` in
     a `.rs` file anywhere else than in that comment form);
  3. a path a row names does not exist; a function, type or constant named in
     its "Enforced by" column is defined nowhere in the tree; a model
     identifier named in "Checked by" (CamelCase) is absent from
     `formal/tla/`; a quoted marker or gate-row name (the span has a space) is
     found in no source, script or gate table;
  4. a test or Kani harness named in "Checked by" does not exist, or no
     definition of that name carries the row's tag;
  5. an annotated item is named in neither column of its row (the ledger
     forgot it, or the tag was copied to the wrong place), or an enforcing
     item sits in a file other than the ones the row's "Enforced by" names;
  6. a row has no annotated item in its "Enforced by" column.

Decision traceability (FL.19): in `rfcs/innovation/owner-requests-for-plan.md`
and `decisions-*.md` every dated owner decision must carry a plan item id
(`FL.19`, `P-0689`, `INN-C3`) or the words `not planned` in its heading or body.
A `## ` section is dated by a date that opens its heading (after an optional
`Owner`), else by the first dated-with-a-year form anywhere in the heading, else
by the file name; a bare pair such as `10-12 Gbit` inside a title is no date.
Accepted forms: `dd-mm-yyyy`, `yyyy-mm-dd`, `d Mon yyyy` and a leading `dd-mm-yy`;
in a file name `yyyymmdd`, `yyyy-mm-dd` and `ddmm-yyyy`. In `decisions-*.md`
every section is a decision. Sections dated before DECISION_CUTOFF are the
backlog: they are counted and listed with `--legacy`, they do not fail. A date
with no year (`dd-mm`, `-ddmm`; a file name year completes a heading date) is a
`decision-no-year` finding, an impossible one (`04-13`, `31-02`) a
`decision-bad-date` finding. When the files are absent (a clean clone or a
worktree: rfcs/ is private) the check says so and checks nothing.

`--csv` prints the trace for an auditor: `req_id,inv_id,role,item,file`, one
line per annotated item (role `enforce` or `check`), plus one `check` line per
model identifier with the file `formal/tla/...`. The files looked at are the
tracked and untracked-unignored ones (a clean clone sees the same set);
`third_party/` and any `target/` or `build/` directory are not.

    python3 tools/lint/req_trace.py              lint the tree (exit 1 on a finding)
    python3 tools/lint/req_trace.py --csv        print the trace
    python3 tools/lint/req_trace.py --self-test  the canary: a synthetic violation
                                            of every rule must turn the lint
                                            red, naming that rule, and a clean
                                            tree must stay green
"""

import datetime
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)

LEDGER = "formal/INVARIANTS.md"
SKIP_PREFIX = ("third_party/",)
SKIP_DIRS = ("target", "build", ".git")
TEXT_EXT = (".rs", ".sh", ".py", ".tsv", ".toml")

TAG = re.compile(r"REQ-\d{3}\b")
ANNOT = re.compile(r"^\s*//\s*((?:REQ-\d{3})(?:[\s,]+REQ-\d{3})*)\s*(?:[:—-].*)?$")
ITEM = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:async\s+)?"
    r"(?:extern\s+\"[^\"]*\"\s+)?(fn|struct|enum|const|static|trait|type|mod|union)\s+"
    r"(?:mut\s+)?([A-Za-z_]\w*)")
ATTR = re.compile(r"^\s*(#\[|#!\[|//)")
ROW_ID = re.compile(r"^INV-(\d+)\s*\((REQ-\d{3})\)\s*$")
SNAKE = re.compile(r"^[a-z_][a-z0-9_]*$")
CAMEL = re.compile(r"^[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$")
IDENT = re.compile(r"^[A-Za-z_]\w*$")
BACKTICK = re.compile(r"`([^`]+)`")

DECISION_DIR = "rfcs/innovation"
DECISION_FILES = re.compile(r"^(owner-requests-for-plan|decisions-[\w-]+)\.md$")
DECISION_CUTOFF = (2026, 12, 14)
MONTHS = {}
for _no, _name in enumerate("january february march april may june july august september "
                            "october november december".split(), 1):
    MONTHS[_name] = MONTHS[_name[:3]] = _no
DATE_PROBLEMS = {"decision-bad-date": "has an impossible date",
                 "decision-no-year": "is dated without a year; write dd-mm-yyyy"}
LEAD = re.compile(r"^##\s+(?:owner\b:?\s*)?", re.I)


def _form(pattern, order, flags=0):
    return re.compile(r"\b" + pattern + r"\b", flags | re.A), order


def _ymd(order, parts):
    got = dict(zip(order, parts))
    month = got["m"]
    year = int(got["y"]) if "y" in got else None
    return (year + 2000 if year is not None and len(got["y"]) == 2 else year,
            MONTHS[month.lower()] if month.isalpha() else int(month), int(got["d"]))


YEAR_FORMS = (
    _form(r"(\d{4})-(\d\d)-(\d\d)", "ymd"),
    _form(r"(\d\d)-(\d\d)-(\d{4})", "dmy"),
    _form(r"(\d{1,2}) (%s) (\d{4})" % "|".join(sorted(MONTHS, key=len, reverse=True)), "dmy", re.I),
)
LEAD_FORMS = (_form(r"(\d\d)-(\d\d)-(\d\d)", "dmy"), _form(r"(\d\d)-(\d\d)", "dm"))
NAME_YEAR_FORMS = (
    (re.compile(r"-(\d{4})(\d\d)(\d\d)\b"), "ymd"),
    (re.compile(r"-(\d{4})-(\d\d)-(\d\d)\b"), "ymd"),
    (re.compile(r"-(\d\d)(\d\d)-(\d{4})\b"), "dmy"),
)
NAME_YEARLESS = ((re.compile(r"-(\d\d)(\d\d)\b"), "dm"),)
PLAN_MARK = re.compile(
    r"(?-i:\b[A-Z]{1,3}\d{0,2}\.\d{1,3}\b)|\bP-\d{4}\b|\bINN-[A-Z]?\d+\b|\bnot planned\b", re.I)


def list_tree(root):
    """Tracked + untracked-unignored files, or the files on disk outside git."""
    files = None
    if os.path.exists(os.path.join(root, ".git")):
        try:
            out = subprocess.run(
                ["git", "-C", root, "ls-files", "--cached", "--others",
                 "--exclude-standard", "-z"],
                check=True, capture_output=True).stdout.decode("utf-8", "replace")
            files = [p for p in out.split("\0") if p and os.path.isfile(os.path.join(root, p))]
        except (OSError, subprocess.CalledProcessError):
            files = None
    if files is None:
        files = []
        for d, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if x != ".git"]
            for n in names:
                files.append(os.path.relpath(os.path.join(d, n), root))
    keep = []
    for f in files:
        if f.startswith(SKIP_PREFIX) or any(p in SKIP_DIRS for p in f.split("/")[:-1]):
            continue
        keep.append(f)
    return sorted(keep)


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def split_row(line):
    """Split a markdown table row on `|` that is outside backticks."""
    cells, cur, tick = [], [], False
    for ch in line.strip().strip("|"):
        if ch == "`":
            tick = not tick
        if ch == "|" and not tick:
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    cells.append("".join(cur).strip())
    return cells


class Row:
    def __init__(self, inv, tag, enforced, checked, line):
        self.inv, self.tag, self.line = inv, tag, line
        self.enforced_raw, self.checked_raw = enforced, checked
        self.paths, self.enf_paths, self.markers, self.models = [], [], [], []
        self.enf_items, self.chk_tests = set(), set()
        self.enf_defs = []  # names that must be defined somewhere
        for tok in BACKTICK.findall(enforced):
            self.add_enforced(tok)
        for tok in BACKTICK.findall(checked):
            self.add_checked(tok)

    @staticmethod
    def is_path(tok):
        return " " not in tok and ("/" in tok or tok.endswith((".rs", ".tla", ".md", ".sh")))

    def add_enforced(self, tok):
        if self.is_path(tok):
            self.paths.append(tok)
            self.enf_paths.append(tok)
            return
        parts = re.split(r"[\s(]", tok, maxsplit=1)[0].split("::")
        name = parts[-1]
        if IDENT.match(name):
            self.enf_items.add(name)
            self.enf_defs.append((parts[-2] if len(parts) > 1 else "", name))

    def add_checked(self, tok):
        if self.is_path(tok):
            self.paths.append(tok)
        elif " " in tok or tok.startswith("["):
            self.markers.append(tok)
        elif SNAKE.match(tok):
            self.chk_tests.add(tok)
        elif CAMEL.match(tok):
            self.models.append(tok)


def parse_ledger(text):
    """Return (rows, findings). A row is a table line whose first cell begins INV-."""
    rows, findings = [], []
    for no, line in enumerate(text.splitlines(), 1):
        if not line.startswith("| INV-"):
            continue
        cells = split_row(line)
        if len(cells) < 4:
            findings.append((LEDGER, no, "bad-row", "a ledger row needs ID, invariant, enforced by, checked by"))
            continue
        m = ROW_ID.match(cells[0])
        if not m:
            findings.append((LEDGER, no, "no-tag", "ID cell `%s` is not `INV-n (REQ-nnn)`" % cells[0]))
            continue
        rows.append(Row(int(m.group(1)), m.group(2), cells[2], cells[3], no))
    return rows, findings


def annotations(root, rel):
    """Yield (lineno, tags, kind, name) for every annotation in a .rs file;
    kind is 'item' with the attached name, 'loose' or 'malformed'."""
    pending = []  # (lineno, tags) waiting for the item below
    tags_now = []
    first = 0

    def flush(item_name):
        nonlocal pending, tags_now, first
        out = None
        if tags_now:
            out = (first, tags_now, "item" if item_name else "loose", item_name or "")
        pending, tags_now, first = [], [], 0
        return out

    for no, line in enumerate(read(root, rel).splitlines(), 1):
        m = ANNOT.match(line)
        if m:
            if not tags_now:
                first = no
            tags_now = tags_now + TAG.findall(m.group(1))
            continue
        if TAG.search(line) and not line.lstrip().startswith("///"):
            yield no, [], "malformed", line.strip()
            continue
        if tags_now and ATTR.match(line):
            continue
        im = ITEM.match(line)
        res = flush(im.group(2) if im else None)
        if res:
            yield res
    res = flush(None)
    if res:
        yield res


def lint(root):
    """Return (findings, trace). findings: (file, line, code, message)."""
    findings = []
    trace = []  # (req, inv, role, item, file)
    files = list_tree(root)
    if LEDGER not in files:
        return [(LEDGER, 0, "no-ledger", "the invariant ledger is missing")], trace
    rows, f = parse_ledger(read(root, LEDGER))
    findings += f
    by_tag, seen_inv = {}, {}
    for r in rows:
        if r.tag in by_tag:
            findings.append((LEDGER, r.line, "dup-tag", "%s is also the tag of INV-%d" % (r.tag, by_tag[r.tag].inv)))
        by_tag.setdefault(r.tag, r)
        if r.inv in seen_inv:
            findings.append((LEDGER, r.line, "dup-tag", "INV-%d appears twice" % r.inv))
        seen_inv[r.inv] = r

    rs = [p for p in files if p.endswith(".rs")]
    defs = {}      # name -> set of files defining an item of that name
    annotated = {}  # (tag, name) -> [files]
    anns = []      # (file, line, tag, name)
    # A lookahead, so that `const fn name` yields `name` and not `fn`.
    item_def = re.compile(
        r"(?=\b(?:fn|struct|enum|const|static|trait|type|mod|union)\s+(?:mut\s+)?([A-Za-z_]\w*))")
    text_of = {}
    for p in rs:
        text = text_of[p] = read(root, p)
        for m in item_def.finditer(text):
            defs.setdefault(m.group(1), set()).add(p)
        for no, tags, kind, name in annotations(root, p):
            if kind == "malformed":
                findings.append((p, no, "bad-annotation", "`REQ-nnn` outside the `// REQ-nnn` comment form: " + name))
                continue
            if kind == "loose":
                findings.append((p, no, "loose-annotation", "annotation is not attached to an item"))
                continue
            for t in tags:
                if t not in by_tag:
                    findings.append((p, no, "dangling-req", "%s is not in %s" % (t, LEDGER)))
                    continue
                annotated.setdefault((t, name), []).append(p)
                anns.append((p, no, t, name))

    tla = "".join(read(root, p) for p in files if p.startswith("formal/tla/") and p.endswith(".tla"))
    tla_files = [p for p in files if p.startswith("formal/tla/") and p.endswith(".tla")]
    texts = None
    for r in rows:
        where = (LEDGER, r.line)
        for p in r.paths:
            if p not in files and not any(x.startswith(p.rstrip("/") + "/") for x in files):
                findings.append(where + ("missing-path", "%s names `%s`, which does not exist" % (r.tag, p)))
        for qual, name in r.enf_defs:
            # `Enum::Variant` is a definition of the variant when `Enum` is defined.
            variant = qual in defs and any(
                re.search(r"\b" + re.escape(name) + r"\b", text_of[q]) for q in defs[qual])
            if name not in defs and not variant:
                findings.append(where + ("missing-item", "%s: `%s` is defined nowhere" % (r.tag, name)))
        for name in sorted(r.chk_tests):
            if name not in defs:
                findings.append(where + ("missing-test", "%s: test `%s` does not exist" % (r.tag, name)))
            elif (r.tag, name) not in annotated:
                findings.append(where + ("untagged-test", "%s: no definition of `%s` carries `// %s`" % (r.tag, name, r.tag)))
        for m in r.models:
            if not re.search(r"\b" + re.escape(m) + r"\b", tla):
                findings.append(where + ("missing-model", "%s: `%s` is not in formal/tla/" % (r.tag, m)))
            else:
                src = next((p for p in tla_files if re.search(r"\b" + re.escape(m) + r"\b", read(root, p))), "formal/tla")
                trace.append((r.tag, "INV-%d" % r.inv, "check", m, src))
        for mk in r.markers:
            if texts is None:
                texts = "\n".join(read(root, p) for p in files if p.endswith(TEXT_EXT))
            if mk not in texts:
                findings.append(where + ("missing-marker", "%s: marker `%s` appears in no source, script or gate table" % (r.tag, mk)))
        if not any(t == r.tag and n in r.enf_items for (t, n) in annotated):
            findings.append(where + ("no-enforcer", "%s: no annotated item among its \"Enforced by\" names" % r.tag))

    for p, no, t, name in anns:
        r = by_tag[t]
        if name in r.chk_tests:
            role = "check"
        elif name in r.enf_items:
            role = "enforce"
            if r.enf_paths and not any(p == x or p.startswith(x.rstrip("/") + "/") for x in r.enf_paths):
                findings.append((p, no, "wrong-file", "`%s` carries %s but %s names its code in %s, not here"
                                 % (name, t, t, ", ".join(r.enf_paths))))
                continue
        else:
            findings.append((p, no, "not-in-ledger", "`%s` carries %s but %s names it in neither column" % (name, t, t)))
            continue
        trace.append((t, "INV-%d" % r.inv, role, name, p))
    trace.sort()
    return findings, trace


def first_date(forms, text, start=None):
    best = None
    for pattern, order in forms:
        m = pattern.match(text, start) if start is not None else pattern.search(text)
        if m and (best is None or m.start() < best.start()):
            best, best_order = m, order
    return _ymd(best_order, best.groups()) if best else None


def decision_date(head, name):
    """((year, month, day) or None, finding code or None) of a decision section."""
    found = (first_date(YEAR_FORMS + LEAD_FORMS, head, LEAD.match(head).end())
             or first_date(YEAR_FORMS, head))
    file_found = first_date(NAME_YEAR_FORMS, name) or first_date(NAME_YEARLESS, name)
    if found and found[0] is None and file_found:
        found = (file_found[0],) + found[1:]
    found = found or file_found
    if not found:
        return None, None
    year, month, day = found
    try:
        datetime.date(2024 if year is None else year, month, day)
    except ValueError:
        return None, "decision-bad-date"
    return (None, "decision-no-year") if year is None else ((year, month, day), None)


def decision_lint(root):
    """(findings, backlog, scanned): dated decision sections with no plan id."""
    base = os.path.join(root, DECISION_DIR)
    try:
        names = sorted(n for n in os.listdir(base) if DECISION_FILES.match(n))
    except OSError:
        return [], [], 0
    findings, backlog, scanned = [], [], 0
    for name in names:
        rel = "%s/%s" % (DECISION_DIR, name)
        sections = []
        for no, line in enumerate(read(root, rel).split("\n"), 1):
            if line.startswith("## "):
                sections.append([no, line, []])
            elif sections:
                sections[-1][2].append(line)
        for no, head, body in sections:
            when, problem = decision_date(head, name)
            if when is None and problem is None and not name.startswith("decisions-"):
                continue
            scanned += 1
            title = head[3:60].strip()
            if problem:
                findings.append((rel, no, problem, "decision `%s` %s" % (title, DATE_PROBLEMS[problem])))
                if problem == "decision-bad-date":
                    continue
            if PLAN_MARK.search(head + "\n" + "\n".join(body)):
                continue
            row = (rel, no, "decision-unplanned",
                   "decision `%s` has no plan item id and no 'not planned' mark" % title)
            (backlog if when and when < DECISION_CUTOFF else findings).append(row)
    return findings, backlog, scanned


def report(findings):
    for f, no, code, msg in sorted(findings, key=lambda x: (x[0], x[1], x[2])):
        print("req_trace: %s:%d: [%s] %s" % (f, no, code, msg))


# ---- self-test -------------------------------------------------------------

LEDGER_OK = """# Invariants

| ID | Invariant | Enforced by | Checked by |
|---|---|---|---|
| INV-1 (REQ-001) | A thing holds. | `Table::resolve` in `src/lib.rs`, `LIMIT`, `Mode::Strict` | Kani `holds_always`; host test `a_thing_holds` in `tests/t.rs`; `SpecHolds` in `formal/tla/s.tla`; the gate's `thing ok` row |
| INV-2 (REQ-002) | Another holds. | `check_other` | host test `other_holds` |
"""
SRC_OK = """pub const LIMIT: u32 = 4;

pub enum Mode {
    Strict,
}

pub struct Table;

impl Table {
    // REQ-001
    pub fn resolve(&self) -> bool { true }
}

// REQ-002
pub const fn check_other() {}

#[cfg(kani)]
mod proofs {
    // REQ-001
    #[kani::proof]
    fn holds_always() {}
}
"""
TEST_OK = """// REQ-001
#[test]
fn a_thing_holds() {}

// REQ-002
// a note between
#[test]
fn other_holds() {}
"""
BASE = {
    LEDGER: LEDGER_OK,
    "src/lib.rs": SRC_OK,
    "tests/t.rs": TEST_OK,
    "formal/tla/s.tla": "SpecHolds == TRUE\n",
    "tools/gate.sh": "echo 'thing ok'\n",
}


def build(tree, files):
    for rel, text in files.items():
        path = os.path.join(tree, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def self_test():
    ok = True

    def run(label, files, want):
        nonlocal ok
        with tempfile.TemporaryDirectory(prefix="req_trace.") as tree:
            build(tree, files)
            found, _ = lint(tree)
        codes = sorted({c for _, _, c, _ in found})
        good = (codes == []) if want is None else (want in codes)
        print("  %-34s %s%s" % (label, "ok" if good else "FAIL",
                                "" if good else "  (wanted %s, got %s)" % (want, codes)))
        ok &= good

    def with_(path, old, new):
        d = dict(BASE)
        assert old in d[path], (path, old)
        d[path] = d[path].replace(old, new)
        return d

    run("clean tree", BASE, None)
    run("ledger row without a tag", with_(LEDGER, "INV-2 (REQ-002)", "INV-2"), "no-tag")
    run("two rows, one tag", with_(LEDGER, "INV-2 (REQ-002)", "INV-2 (REQ-001)"), "dup-tag")
    run("dangling annotation", with_("src/lib.rs", "// REQ-002\npub const fn", "// REQ-009\npub const fn"), "dangling-req")
    run("annotation on nothing", with_("src/lib.rs", "// REQ-002\npub const fn check_other() {}",
                                        "// REQ-002\n\npub const fn check_other() {}"), "loose-annotation")
    run("misspelled annotation", with_("src/lib.rs", "// REQ-002\npub const fn", "// see REQ-002\npub const fn"), "bad-annotation")
    run("named path is gone", with_(LEDGER, "`tests/t.rs`", "`tests/gone.rs`"), "missing-path")
    run("enforcer not defined", with_(LEDGER, "`check_other`", "`check_gone`"), "missing-item")
    run("enum variant gone", with_("src/lib.rs", "    Strict,\n", ""), "missing-item")
    run("const fn enforcer renamed", with_("src/lib.rs", "pub const fn check_other", "pub const fn check_else"),
        "missing-item")
    run("enforcer in another file", dict(BASE, **{"src/other.rs": "// REQ-001\npub fn resolve() {}\n"},
                                         **{"src/lib.rs": SRC_OK.replace("// REQ-001\n    pub fn resolve", "    pub fn resolve")}),
        "wrong-file")
    run("test not defined", with_(LEDGER, "`a_thing_holds`", "`a_thing_gone`"), "missing-test")
    run("test without the tag", with_("tests/t.rs", "// REQ-001\n#[test]\nfn a_thing", "#[test]\nfn a_thing"),
        "untagged-test")
    run("test with the wrong tag", with_("tests/t.rs", "// REQ-001\n#[test]\nfn a_thing", "// REQ-002\n#[test]\nfn a_thing"),
        "untagged-test")
    run("model identifier missing", with_("formal/tla/s.tla", "SpecHolds", "SpecOther"), "missing-model")
    run("marker nowhere", with_("tools/gate.sh", "thing ok", "thing bad"), "missing-marker")
    run("annotated item not in ledger", with_("src/lib.rs", "// REQ-002\npub const fn check_other",
                                               "// REQ-002\npub const fn stray() {}\n\n// REQ-002\npub fn check_other"),
        "not-in-ledger")
    run("row with no annotated enforcer", with_("src/lib.rs", "// REQ-002\npub const fn check_other", "pub fn check_other"),
        "no-enforcer")
    run("tag on a skipped dir is ignored", dict(BASE, **{SKIP_DIRS[0] + "/x.rs": "// REQ-009\nfn z() {}\n"}), None)
    dec_path = DECISION_DIR + "/owner-requests-for-plan.md"

    def dec(label, text, want, old=0, path=dec_path):
        nonlocal ok
        with tempfile.TemporaryDirectory(prefix="req_trace.") as tree:
            build(tree, {path: text})
            found, backlog, _ = decision_lint(tree)
        codes = sorted({c for _, _, c, _ in found})
        expected = [] if want is None else sorted(want.split())
        good = codes == expected and len(backlog) == old
        print("  %-34s %s" % (label, "ok" if good else "FAIL  %r %d" % (codes, len(backlog))))
        ok &= good

    named = DECISION_DIR + "/decisions-%s.md"
    dec("decision with a plan id", "## 15-12-2026 owner: x\nbody FL.19\n", None)
    dec("plan row id with a layer digit", "## 15-12-2026 owner: x\nbody Q8.3 and K10.30\n", None)
    dec("lowercase version is no plan id", "## 15-12-2026 owner: x\nbody v2.1 and x86.64\n", "decision-unplanned")
    dec("row family without a number", "## 15-12-2026 owner: x\nbody Q8 and K.x\n", "decision-unplanned")
    dec("decision marked not planned", "## 15-12-2026 owner: x\nNot planned: y\n", None)
    dec("decision without a mark", "## 15-12-2026 owner: x\nbody\n", "decision-unplanned")
    dec("september 2027 is checked", "## 01-09-2027 owner: x\nbody\n", "decision-unplanned")
    dec("iso date 2027 is checked", "## 2027-09-01 owner: x\nbody\n", "decision-unplanned")
    dec("two-digit year is kept", "## 01-09-27 owner: x\nbody FL.19\n", None)
    dec("two-digit year 2027 is checked", "## 01-09-27 owner: x\nbody\n", "decision-unplanned")
    dec("named month is checked", "## 1 Sep 2027 owner: x\nbody\n", "decision-unplanned")
    dec("owner prefix is skipped", "## Owner: 15-12 x\nbody FL.19\n", "decision-no-year")
    dec("explicit old year is backlog", "## 01-09-2026 owner: x\nbody\n", None, old=1)
    dec("date after the title is checked", "## Decision (15-12-2026)\nbody\n", "decision-unplanned")
    dec("pair inside a title is no date", "## Link of 10-12 Gbit\nbody\n", None)
    dec("leading date wins over citation", "## 2026-12-15 owner (source 01-09-2026)\n", "decision-unplanned")
    dec("first date after title wins", "## Decision 15-12-2026 (source 2026-09-01)\n", "decision-unplanned")
    dec("year zero is impossible", "## 0000-12-15 decision\n", "decision-bad-date")
    dec("new date without year", "## 15-12 owner: x\nbody FL.19\n", "decision-no-year")
    dec("old-looking date without year", "## 01-09 owner: x\nbody FL.19\n", "decision-no-year")
    dec("year-less unmarked has both", "## 27-11 owner: x\nbody\n", "decision-no-year decision-unplanned")
    dec("month 13 is impossible", "## 04-13 owner: x\nbody FL.19\n", "decision-bad-date")
    dec("day 0 is impossible", "## 00-12-2026 owner: x\nbody\n", "decision-bad-date")
    dec("31 february is impossible", "## 31-02-2026 owner: x\nbody\n", "decision-bad-date")
    dec("iso day 30 february", "## 2026-02-30 owner: x\nbody\n", "decision-bad-date")
    dec("29 february of a leap year", "## 29-02-2028 owner: x\nbody FL.19\n", None)
    dec("29 february of a common year", "## 29-02-2027 owner: x\nbody FL.19\n", "decision-bad-date")
    dec("file name with year 2027", "## Owner decision\nbody\n", "decision-unplanned",
        path=named % "20270901")
    dec("file name day-month-year after", "## Owner decision\nbody\n", "decision-unplanned",
        path=named % "0109-2027")
    dec("file name day 20 with year", "## Owner decision\n", "decision-unplanned", path=named % "2001-2027")
    dec("file name before 2000", "## Owner decision\n", None, old=1, path=named % "19991215")
    dec("file name day-month-year before", "## Owner decision\nbody\n", None, old=1,
        path=named % "0109-2026-notes")
    dec("file name iso with dashes", "## Owner decision\nbody\n", "decision-unplanned",
        path=named % "2027-09-01")
    dec("file year completes a heading", "## 01-09 owner: x\nbody\n", "decision-unplanned",
        path=named % "20270901")
    dec("full file date supplies the year", "## 01-09 owner: x\n", "decision-unplanned",
        path=named % "0109-update-20270901")
    dec("heading date wins over file", "## 15-12-2026 owner: x\nbody\n", "decision-unplanned",
        path=named % "0109-2026")
    dec("file name without year", "## Owner decision\nbody FL.19\n", "decision-no-year",
        path=named % "0512-notes")
    dec("file name month 13", "## Owner decision\nbody FL.19\n", "decision-bad-date",
        path=named % "0113-2026")
    dec("undated decision with a plan id", "## Owner decision\nFL.19\n", None, path=named % "owner")
    dec("undated decision file is checked", "## Owner decision\nbody\n", "decision-unplanned",
        path=named % "owner")
    dec("old decision is backlog", "## 27-11-2026 owner: x\nbody\n", None, old=1)
    dec("undated heading is ignored", "## Notes\nbody\n", None)
    with tempfile.TemporaryDirectory(prefix="req_trace.") as tree:
        good = decision_lint(tree) == ([], [], 0)
    print("  %-34s %s" % ("files absent checks nothing", "ok" if good else "FAIL"))
    ok &= good
    # --csv shape: every annotated item and the model identifier are listed.
    with tempfile.TemporaryDirectory(prefix="req_trace.") as tree:
        build(tree, BASE)
        found, trace = lint(tree)
    roles = sorted((t, r, n) for t, _, r, n, _ in trace)
    want = [("REQ-001", "check", "SpecHolds"), ("REQ-001", "check", "a_thing_holds"),
            ("REQ-001", "check", "holds_always"), ("REQ-001", "enforce", "resolve"),
            ("REQ-002", "check", "other_holds"), ("REQ-002", "enforce", "check_other")]
    good = roles == sorted(want)
    print("  %-34s %s" % ("trace lists every link", "ok" if good else "FAIL  " + repr(roles)))
    ok &= good
    print("req_trace self-test: %s" % ("ok" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    findings, trace = lint(ROOT)
    dfound, dbacklog, dscanned = decision_lint(ROOT)
    findings = findings + dfound
    if "--legacy" in argv:
        report(dbacklog)
    if "--csv" in argv:
        print("req_id,inv_id,role,item,file")
        for row in trace:
            print(",".join(row))
        return 1 if findings else 0
    if findings:
        report(findings)
        print("req_trace: %d finding(s)" % len(findings))
        return 1
    print("req_trace: ok (%d requirements, %d links; decisions: %s)" % (
        len({t[0] for t in trace}), len(trace),
        "%d dated, %d backlog unmarked" % (dscanned, len(dbacklog)) if dscanned
        else "files absent, not checked"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
