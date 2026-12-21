#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Prove that the split gate (rows/<area>.sh + .tsv) is the unsplit gate, moved.

  split_equiv.py --base DIR [--root DIR]    compare an unchanged base checkout with ROOT
  split_equiv.py --self-test

Compared, each against the base checkout's own reader:
  * the shell the inventory sees (gate_text) line for line, apart from DECLARED;
  * every gate row: key, ISA, runner, arguments, environment, body, tier, deps,
    features, QEMU options and hazards, as a multiset;
  * the manifest (key, tier, deps) as a multiset;
  * the statements of the physical sources (every lint and tier invocation
    included) as a multiset, without the wrapper scaffolding;
  * `gate_rows.py --dry-run` byte for byte, for both tiers;
  * `gate_rows.py --check` and `--check-deps`: the same exit status and output (a red the base
    already has must stay the same red, a new one is a difference);
  * lint selection: every part file selects at least the lints its unsplit file selected
    (tools/lint/lint_select.py --files);
  * MAINTAINERS.tsv: only the declared ownership lines are added;
  * scope: a wrapper body runs in a function, so declare/local/return/trap/$0
    outside a nested function would change meaning.
The last line printed is the verdict; the exit status is 0 only for EQUIVALENT.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

# (old text, new text, only comment lines): the edits the split makes to the engine.
DECLARED = (
    ("tools/gate/gate_rows.tsv", "tools/gate/rows/*.tsv", True),
    ("a64_elf_boot_hits tools/gate/ci_check.sh Makefile",
     "a64_elf_boot_hits tools/gate/ci_check.sh tools/gate/rows/*.sh Makefile", False),
    ('ledger_check.py" check "$CI_LEDGER" "$CI_CHECK_DIR/gate/gate_rows.tsv"',
     'ledger_check.py" check "$CI_LEDGER" "$CI_GATE_SRC/rows"', False),
)
OWNER_LINE = re.compile(r"^tools/gate/rows/([a-z0-9][a-z0-9_-]*)\.\{sh,tsv\}\t\1$")
SCAFFOLD = (
    re.compile(r"^\s*gate_rows_[a-z0-9_]+ \"\$@\"$"),
    re.compile(r"^gate_rows_[a-z0-9_]+\(\) \{$"),
    re.compile(r"^\} # gate rows$"),
    re.compile(r"^\. \"\$CI_GATE_SRC/rows/[a-z0-9_-]+\.sh\" \|\| exit 2$"),
)
SCOPE = re.compile(r"^\s*(declare|typeset|local|readonly|return|trap|getopts|shift|unset)\b"
                   r"|BASH_SOURCE|\$\{?0\b|FUNCNAME|^\s*set\s+[-+]")
NESTED_FN = re.compile(r"^(\s*)(?:function\s+)?[A-Za-z_][\w-]*\(\)\s*\{")

DUMP = r"""
import hashlib, json, subprocess, sys
root = sys.argv[1]
sys.path[:0] = [root + "/tools/lib", root + "/tools/gate"]
import azos_tools, gate_rows
text = azos_tools.gate_text(root)
sources = [(r, open(root + "/" + r).read()) for r in
           (azos_tools.gate_sources(root) if hasattr(azos_tools, "gate_sources") else [azos_tools.GATE_MAIN])]
manifest = gate_rows.read_manifest()
recs = []
for r in gate_rows.rows(text):
    tier, deps = manifest.get(r["key"], (None, None))
    rec = {k: r[k] for k in ("key", "flags", "fn", "args", "env", "body", "boots", "in_fn", "template", "prior")}
    rec.update(isa=gate_rows.isa_of(r), features=gate_rows.features_of(r), qemu=gate_rows.qemu_opts(r),
               hazards=gate_rows.hazards(r), tier=tier, deps=deps)
    recs.append(json.dumps(rec, sort_keys=True))
import glob, os
from concurrent.futures import ThreadPoolExecutor
paths = ["tools/gate/ci_check.sh"] + sorted(os.path.relpath(p, root) for p in glob.glob(root + "/tools/gate/rows/*.*"))
if not os.path.isdir(root + "/tools/gate/rows"):
    paths.append("tools/gate/gate_rows.tsv")
def select(path):
    out = subprocess.run([sys.executable, root + "/tools/lint/lint_select.py", "--files", path], cwd=root,
                         capture_output=True, text=True)
    return path, sorted(out.stdout.split("\n")) if out.returncode == 0 else ["!" + out.stderr[-200:]]
with ThreadPoolExecutor(4) as pool:
    sel = dict(pool.map(select, paths))
def verdict_of(flag):
    out = subprocess.run([sys.executable, root + "/tools/gate/gate_rows.py", flag], cwd=root,
                         capture_output=True, text=True)
    return [out.returncode, hashlib.sha256((out.stdout + out.stderr).encode()).hexdigest()]
with ThreadPoolExecutor(2) as pool:
    checks = dict(zip(("--check", "--check-deps"), pool.map(verdict_of, ("--check", "--check-deps"))))
dry = [hashlib.sha256(subprocess.check_output(
    [sys.executable, root + "/tools/gate/gate_rows.py", "--dry-run"] + extra, cwd=root)).hexdigest()
    for extra in ([], ["--tier", "n1"])]
print(json.dumps({"text": text, "sources": sources, "rows": recs,
                  "manifest": sorted([k, *v] for k, v in manifest.items()), "dry": dry, "sel": sel, "checks": checks,
                  "owners": open(root + "/MAINTAINERS.tsv").read()}))
"""


def dump(root):
    out = subprocess.run([sys.executable, "-c", DUMP, str(root)], cwd=root, capture_output=True, text=True)
    if out.returncode:
        raise SystemExit(f"split_equiv: cannot read {root}: {out.stderr.strip()[-400:]}")
    return json.loads(out.stdout)


def declare(lines):
    """Apply DECLARED to base lines; returns the new lines and how often each edit fired."""
    fired = [0] * len(DECLARED)
    out = []
    for line in lines:
        for i, (old, new, comment_only) in enumerate(DECLARED):
            if old in line and (not comment_only or line.lstrip().startswith("#")):
                line = line.replace(old, new)
                fired[i] += 1
        out.append(line)
    return out, fired


def statements(lines):
    """Multiset of the executable lines: no blanks, comments or wrapper scaffolding."""
    count = Counter()
    for line in lines:
        s = line.rstrip()
        if not s.strip() or s.lstrip().startswith("#") or any(p.match(s) for p in SCAFFOLD):
            continue
        count[s] += 1
    return count


def scaffold_ok(sources):
    """The engine may only gain loads and calls; area files hold wrappers and a license header."""
    problems = []
    for rel, text in sources:
        if rel.endswith("ci_check.sh"):
            continue
        depth = None
        for n, line in enumerate(text.split("\n"), 1):
            if depth is None:
                if SCAFFOLD[1].match(line):
                    depth = n
                elif line.strip() and not line.startswith("# SPDX-"):
                    problems.append(f"{rel}:{n}: stray line outside a wrapper")
            elif SCAFFOLD[2].match(line):
                depth = None
        if depth is not None:
            problems.append(f"{rel}:{depth}: wrapper never closed")
    return problems


def scope_hazards(sources):
    """Lines of a wrapper body (outside nested functions) whose meaning depends on running in a function."""
    found = []
    for rel, text in sources:
        if rel.endswith("ci_check.sh"):
            continue
        inside, nested = False, None
        for n, line in enumerate(text.split("\n"), 1):
            if SCAFFOLD[1].match(line):
                inside = True
            elif SCAFFOLD[2].match(line):
                inside, nested = False, None
            elif inside and nested is not None:
                if line == nested + "}":
                    nested = None
            elif inside:
                m = NESTED_FN.match(line)
                if m:
                    if not line.rstrip().endswith("}"):
                        nested = m.group(1)
                elif SCOPE.search(line) and not line.lstrip().startswith("#"):
                    found.append(f"{rel}:{n}: {line.strip()[:90]}")
    return found


def owners_added(base, new):
    old, cur = Counter(base.splitlines()), Counter(new.splitlines())
    gone = sorted((old - cur).elements())
    extra = sorted((cur - old).elements())
    return gone, [e for e in extra if not OWNER_LINE.match(e)], [e for e in extra if OWNER_LINE.match(e)]


def compare(base, new):
    """Return (problems, facts) for two dumps."""
    problems, facts = [], {}
    base_lines = base["text"].splitlines(keepends=True)
    edited, fired = declare(base_lines)
    new_lines = new["text"].splitlines(keepends=True)
    facts["declared"] = fired
    if min(fired) == 0:
        problems.append(f"a declared edit never applied to the base {fired}")
    if len(edited) != len(new_lines):
        problems.append(f"gate text has {len(new_lines)} lines, base {len(edited)}")
    else:
        for n, (a, b) in enumerate(zip(edited, new_lines), 1):
            if a != b:
                problems.append(f"gate text line {n} differs: {a.strip()[:70]!r} vs {b.strip()[:70]!r}")
                if len(problems) > 20:
                    break
    for label, key in (("row", "rows"), ("manifest entry", "manifest")):
        a = Counter(json.dumps(x, sort_keys=True) for x in base[key])
        b = Counter(json.dumps(x, sort_keys=True) for x in new[key])
        facts[key] = sum(b.values())
        for item in (a - b):
            problems.append(f"{label} lost: {item[:100]}")
        for item in (b - a):
            problems.append(f"{label} added: {item[:100]}")
    a = statements(declare([l for _, t in base["sources"] for l in t.splitlines(keepends=True)])[0])
    b = statements([l for _, t in new["sources"] for l in t.splitlines(keepends=True)])
    facts["statements"] = sum(b.values())
    facts["lint_tier"] = sum(v for s, v in b.items() if re.search(r"tools/lint|lint|gate_tier|ci_row_begin", s))
    for s in (a - b):
        problems.append(f"statement lost: {s.strip()[:100]}")
    for s in (b - a):
        problems.append(f"statement added: {s.strip()[:100]}")
    if base["dry"] != new["dry"]:
        problems.append("gate_rows.py --dry-run differs")
    if base["checks"] != new["checks"]:
        problems.append("gate_rows.py --check/--check-deps differ: %s vs %s" % (base["checks"], new["checks"]))
    for path, labels in new["sel"].items():
        if path.endswith(".sh"):
            need = base["sel"]["tools/gate/ci_check.sh"]
        elif path.endswith(".tsv"):
            need = base["sel"]["tools/gate/gate_rows.tsv"]
        else:
            continue
        lost = sorted(set(need) - set(labels))
        if lost:
            problems.append(f"lint selection: {path} no longer selects {lost[:3]}")
    facts["selection"] = len(new["sel"])
    problems += scaffold_ok(new["sources"])
    problems += [f"scope hazard {h}" for h in scope_hazards(new["sources"])]
    gone, bad, added = owners_added(base["owners"], new["owners"])
    problems += [f"MAINTAINERS line removed: {g[:80]}" for g in gone]
    problems += [f"MAINTAINERS line added that is not a rows owner: {g[:80]}" for g in bad]
    facts["owner_lines"] = len(added)
    return problems, facts


def verdict(problems, facts):
    if problems:
        return "split-equivalence: NOT EQUIVALENT: %d problems; first: %s" % (len(problems), problems[0])
    return ("split-equivalence: EQUIVALENT: %d rows, %d manifest entries, %d statements (%d lint/tier), "
            "dry-run, --check and --check-deps identical, lint selection kept for %d files, declared edits %s, %d owner lines added" %
            (facts["rows"], facts["manifest"], facts["statements"], facts["lint_tier"], facts["selection"],
             "+".join(map(str, facts["declared"])), facts["owner_lines"]))


def synthetic(wrapped):
    row = 'par_row -s a_row "one: boots" rv "qemu,a-smoke"\nci_row "two: lint" python3 tools/lint/two.py\n'
    old_edits = ("# rows: tools/gate/gate_rows.tsv\n"
                 "a64_elf_boot_hits tools/gate/ci_check.sh Makefile\n"
                 'ledger_check.py" check "$CI_LEDGER" "$CI_CHECK_DIR/gate/gate_rows.tsv"\n')
    new_edits = ("# rows: tools/gate/rows/*.tsv\n"
                 "a64_elf_boot_hits tools/gate/ci_check.sh tools/gate/rows/*.sh Makefile\n"
                 'ledger_check.py" check "$CI_LEDGER" "$CI_GATE_SRC/rows"\n')
    if wrapped:
        text = new_edits + row
        sources = [("tools/gate/ci_check.sh",
                    new_edits + '. "$CI_GATE_SRC/rows/a.sh" || exit 2\n    gate_rows_one "$@"\n'),
                   ("tools/gate/rows/a.sh",
                    "# SPDX-License-Identifier: X\n\ngate_rows_one() {\n" + row + "} # gate rows\n")]
    else:
        text = old_edits + row
        sources = [("tools/gate/ci_check.sh", text)]
    manifest = [["one: boots", "n2", "a/**"], ["two: lint", "n1", "-"]]
    recs = [json.dumps({"key": k, "tier": t}, sort_keys=True) for k, t, _ in manifest]
    return {"text": text, "sources": sources, "rows": recs, "manifest": manifest, "dry": ["x", "y"], "checks": {"--check": [0, "a"]},
            "sel": {"tools/gate/ci_check.sh": ["a", "b"], "tools/gate/gate_rows.tsv": ["a"]} if not wrapped else
            {"tools/gate/ci_check.sh": ["a", "b"], "tools/gate/rows/a.sh": ["a", "b"], "tools/gate/rows/a.tsv": ["a"]},
            "owners": "a\tb\n" + ("tools/gate/rows/a.{sh,tsv}\ta\n" if wrapped else "")}


def self_test():
    def check(name, mutate, expect):
        base, new = synthetic(False), synthetic(True)
        mutate(base, new)
        problems, facts = compare(base, new)
        assert (any(expect in p for p in problems) if expect else not problems), \
            f"{name}: expected {expect or 'equivalence'}, got {problems}"
        assert verdict(problems, facts).startswith("split-equivalence: " + ("NOT " if expect else "") + "EQUIVALENT")

    def area(new, edit):
        rel, text = new["sources"][1]
        new["sources"][1] = (rel, edit(text))

    check("moved rows", lambda b, n: None, None)
    check("a lost row", lambda b, n: n["rows"].pop(), "row lost")
    check("an added row", lambda b, n: n["rows"].append("{}"), "row added")
    check("a changed tier", lambda b, n: n["manifest"].__setitem__(0, ["one: boots", "n1", "a/**"]), "manifest entry")
    check("a changed command", lambda b, n: area(n, lambda t: t.replace("two.py", "three.py")), "statement")
    check("a dropped statement", lambda b, n: area(n, lambda t: t.replace("ci_row \"two", "# ci_row \"two")), "statement lost")
    check("a part that selects fewer lints", lambda b, n: n["sel"].__setitem__("tools/gate/rows/a.sh", ["a"]),
          "lint selection")
    check("a new check failure", lambda b, n: n["checks"].__setitem__("--check", [1, "a"]), "--check")
    check("dry-run drift", lambda b, n: n.__setitem__("dry", ["x", "z"]), "dry-run")
    check("stray engine edit", lambda b, n: n.__setitem__("text", n["text"] + "echo hi\n"), "gate text")
    check("an undeclared edit", lambda b, n: n.__setitem__("text", n["text"].replace("Makefile", "Makefile x")), "gate text")
    check("function scope", lambda b, n: area(n, lambda t: t.replace("ci_row", "local x; ci_row", 1)), "scope hazard")
    check("stray area line", lambda b, n: area(n, lambda t: "echo stray\n" + t), "stray line")
    check("forged owner line", lambda b, n: n.__setitem__("owners", n["owners"] + "tools/**\tx\n"), "not a rows owner")
    check("dropped owner line", lambda b, n: n.__setitem__("owners", "b\n"), "removed")
    nested = "gate_rows_x() {\nf() {\n    local x\n}\nci_row a b\n} # gate rows\n"
    assert not scope_hazards([("tools/gate/rows/a.sh", nested)])
    assert len(scope_hazards([("tools/gate/rows/a.sh", nested.replace("f() {\n    local x\n}\n", "local x\n"))])) == 1
    print("split_equiv self-test ok")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", type=Path, help="unchanged checkout of the unsplit gate")
    parser.add_argument("--root", type=Path, default=Path(azos_tools.ROOT))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.base:
        parser.error("--base is required")
    problems, facts = compare(dump(args.base.resolve()), dump(args.root.resolve()))
    for p in problems[:30]:
        print("  " + p)
    print(verdict(problems, facts))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
