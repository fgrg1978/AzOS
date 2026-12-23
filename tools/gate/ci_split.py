#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Moves the column-0 function definitions of tools/gate/ci/ci_check.sh.in into the pieces under tools/gate/ci/area/.

  ci_split.py --plan    [--src F]    functions per piece
  ci_split.py --verify  [--src F]    split in memory and prove nothing was lost or changed
  ci_split.py --write   [--src F]    write the pieces and replace each moved definition by a `#@fn NAME` line
  ci_split.py --check                the tree as it stands: every definition sits in the piece its layout
                                     rule names, and an area's piece holds only what that area's rows use
The layout is the layout block of tools/gate/ci/SPLIT.md. tools/gate/gen_driver.py puts each definition
back at its `#@fn` line, so the generated driver is the same text as before the move."""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
from ci_shell import code_words, heredoc_end

GATE = os.path.dirname(os.path.abspath(__file__))
DEF = re.compile(r"^([A-Za-z_][\w:.-]*)\(\)\s*\{")
FN = re.compile(r"#@fn ([A-Za-z_][\w:.-]*)")
AREA = "area"
GATE_PIECE = "gate-"
HEADER = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
          "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
          "# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.\n")


def read(path):
    with open(path) as fh:
        return fh.read()


def parses(text):
    return subprocess.run(["bash", "-n"], input=text, text=True, capture_output=True).returncode == 0


def closes(lines, i, j):
    if j == i:
        return lines[j].rstrip().endswith("}")
    return re.match(r"^\}\s*(#.*)?$", lines[j]) is not None


def mixed(line):
    """A one-line definition followed by more code (`f() { :; }; row ...`): it cannot move whole."""
    return not line.rstrip().endswith("}") and parses(line + "\n")


def chunks(lines):
    """[(first, last, name)] of column-0 definitions with their leading comment block (0-based, inclusive; a
    `#@` directive of the generator is not part of it). A definition ends at the first column-0 `}` that makes
    it parse alone, and the next one is looked for after that, so text inside a here-document is no definition."""
    out, floor, i = [], 0, 0
    while i < len(lines):
        m = DEF.match(lines[i])
        if not m or mixed(lines[i]):
            i = heredoc_end(lines, i) + 1
            continue
        end = next((j for j in range(i, len(lines)) if closes(lines, i, j) and parses("\n".join(lines[i:j + 1]) + "\n")), None)
        if end is None:
            sys.exit("ci_split: no closing line parses for %s at line %d" % (m[1], i + 1))
        end = max(end, heredoc_end(lines, end))
        first = i
        while first > floor and lines[first - 1].startswith("#") and not lines[first - 1].startswith("#@"):
            first -= 1
        out.append((first, end, m[1]))
        floor, i = end + 1, end + 1
    return out


def layout(md):
    block = re.search(r"```layout\n(.*?)```", md, re.S)
    if not block:
        sys.exit("ci_split: no layout block")
    return [(f, re.compile(p)) for f, p in (l.split(None, 1) for l in block.group(1).splitlines() if l.strip())]


def piece_of(rules, name):
    f = next((f for f, p in rules if p.match(name)), None)
    if f is None:
        sys.exit("ci_split: no layout rule for " + name)
    return f


def split(text, rules):
    """(template with a `#@fn NAME` line for each moved definition, {piece file: body})."""
    lines = text.split("\n")
    cs = chunks(lines)
    names = [n for _, _, n in cs]
    dups = sorted({n for n in names if names.count(n) > 1})
    if dups:
        sys.exit("ci_split: defined twice, rename one first: " + " ".join(dups))
    files, where = {}, {}
    for a, b, n in cs:
        f = piece_of(rules, n)
        if f != "stay":
            where[a] = (b, n)
            files.setdefault(f, []).append("\n".join(lines[a:b + 1]))
    template, i = [], 0
    while i < len(lines):
        if i in where:
            b, n = where[i]
            template.append("#@fn " + n)
            i = b + 1
        else:
            template.append(lines[i])
            i += 1
    return "\n".join(template), {f: HEADER + "\n" + "\n\n".join(c) + "\n" for f, c in files.items()}


def pieces(files):
    """{name: definition text} of piece files given as {path: body}; ValueError for a name defined twice."""
    out = {}
    for path, body in sorted(files.items()):
        lines = body.split("\n")
        rest = lines.copy()
        for a, b, n in chunks(lines):
            if n in out:
                raise ValueError("%s: %s is defined in two pieces" % (path, n))
            out[n] = "\n".join(lines[a:b + 1])
            rest[a:b + 1] = [""] * (b + 1 - a)
        for number, line in enumerate(rest, 1):
            if line.strip() and not line.lstrip().startswith("#"):
                raise ValueError(f"{path}:{number}: expected a function definition")
    return out


def expand(template, defs):
    """The template with each `#@fn NAME` line replaced by that definition; ValueError for a gap or a leftover."""
    left, out = dict(defs), []
    for line in template.split("\n"):
        m = FN.fullmatch(line)
        if not m:
            out.append(line)
        elif m[1] not in left:
            raise ValueError("`#@fn %s`: no piece defines it" % m[1])
        else:
            out.append(left.pop(m[1]))
    if left:
        raise ValueError("no `#@fn` line in the driver template for: " + " ".join(sorted(left)))
    return "\n".join(out)


def bash_defs(paths):
    r = subprocess.run(["bash", "-c", 'for f; do . "$f" || exit 1; done; declare -f', "x"] + paths,
                       text=True, capture_output=True)
    if r.returncode:
        sys.exit("ci_split: sourcing failed: " + r.stderr[:300])
    return r.stdout


def verify(text, template, files):
    problems = []
    lines = text.split("\n")
    orig = {n: "\n".join(lines[a:b + 1]) for a, b, n in chunks(lines)}
    problems += ["%s does not parse" % f for f, body in files.items() if not parses(body)]
    try:
        got = pieces(files)
        if expand(template, got) != text:
            problems.append("the driver with its pieces put back is not the original")
    except ValueError as err:
        return problems + [str(err)]
    kept = {n for _, _, n in chunks(template.split("\n"))}
    if set(orig) != set(got) | kept or set(got) & kept:
        problems.append("function sets differ: lost %s" % sorted(set(orig) - set(got) - kept))
    problems += ["body of %s differs" % n for n in got if n in orig and got[n] != orig[n]]
    if not problems:
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for f, body in sorted(files.items()):
                paths.append(os.path.join(d, f.replace("/", "_")))
                with open(paths[-1], "w") as fh:
                    fh.write(body)
            whole = os.path.join(d, "_whole")
            with open(whole, "w") as fh:
                fh.write("\n".join(orig[n] for n in sorted(got)) + "\n")
            if bash_defs(paths) != bash_defs([whole]):
                problems.append("bash declare -f differs between the files and the original chunks")
    return problems


def check(root, rules=None):
    """What the tree keeps true after the move, as a list of problems."""
    ci = os.path.join(root, "tools/gate/ci")
    if rules is None:
        rules = layout(read(os.path.join(ci, "SPLIT.md")))
    template = read(os.path.join(ci, "ci_check.sh.in"))
    files = {os.path.relpath(p, ci): read(p) for p in sorted(glob.glob(os.path.join(ci, AREA, "*.sh")))}
    problems = ["%s stays in the driver template" % n for _, _, n in chunks(template.split("\n"))
                if piece_of(rules, n) != "stay"]
    try:
        expand(template, pieces(files))
    except ValueError as err:
        return problems + [str(err)]
    where = {}
    for f, body in files.items():
        lines = body.split("\n")
        for a, b, n in chunks(lines):
            where[n] = f, "\n".join(lines[a:b + 1])
            if piece_of(rules, n) != f:
                problems.append("%s is in %s; the layout says %s" % (n, f, piece_of(rules, n)))
    for label, text in [("the driver", template)] + [("ci/" + os.path.basename(p), read(p)) for p in glob.glob(os.path.join(ci, "*.sh"))]:
        problems += ["%s is defined in %s and in %s" % (n, where[n][0], label)
                     for _, _, n in chunks(text.split("\n")) if n in where]
    rows = {}
    for p in glob.glob(os.path.join(root, "tools/gate/rows/*.sh")) + glob.glob(os.path.join(root, "tools/gate/rows/*.d/*.sh")):
        rows[p] = os.path.relpath(p, os.path.join(root, "tools/gate/rows")).partition(".d/")[0].removesuffix(".sh")
    texts = [("the driver", "\n".join(l for l in template.split("\n") if not FN.fullmatch(l)))]
    texts += [("ci/" + os.path.basename(p), read(p)) for p in glob.glob(os.path.join(ci, "*.sh"))]
    texts += [("definition " + n, text) for n, (f, text) in where.items()]
    texts += [("rows of " + a, read(p)) for p, a in rows.items()]
    users = {}
    for label, body in texts:
        for w in set(code_words(body)) & set(where):
            users.setdefault(w, set()).add(label)
    for f in sorted(files):
        stem = os.path.basename(f)[:-len(".sh")]
        if stem.startswith(GATE_PIECE):
            continue
        if stem not in rows.values():
            problems.append("%s is an area piece and tools/gate/rows has no rows of %s" % (f, stem))
        mine = {n for n, (g, _) in where.items() if g == f}
        reached = {n for n in mine if "rows of " + stem in users.get(n, ())}
        while True:
            more = {n for n in mine - reached if any(u == "definition " + m for u in users.get(n, ()) for m in reached)}
            if not more:
                break
            reached |= more
        for n in sorted(mine):
            other = sorted(users.get(n, set()) - {"rows of " + stem} - {"definition " + m for m in mine})
            if other:
                problems.append("%s of %s is also used by %s" % (n, f, ", ".join(other)))
            if n not in reached:
                problems.append("%s of %s is not called from the rows of %s" % (n, f, stem))
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", default=os.path.join(GATE, "ci", "ci_check.sh.in"))
    ap.add_argument("--layout", default=os.path.join(GATE, "ci", "SPLIT.md"))
    ap.add_argument("--out", default=os.path.join(GATE, "ci"))
    g = ap.add_mutually_exclusive_group(required=True)
    for k in ("plan", "verify", "write", "check"):
        g.add_argument("--" + k, action="store_true")
    a = ap.parse_args()
    if a.check:
        bad = check(os.path.dirname(os.path.dirname(GATE)), layout(read(a.layout)))
        print("\n".join("ci_split: " + p for p in bad) or "ci_split: check ok")
        sys.exit(1 if bad else 0)
    with open(a.src) as fh, open(a.layout) as lh:
        text, rules = fh.read(), layout(lh.read())
    driver, files = split(text, rules)
    if a.plan or a.verify:
        for f, body in sorted(files.items()):
            print("%-22s %4d functions %6d lines" % (f, len(chunks(body.split("\n"))), body.count("\n")))
        print("driver                 %d -> %d lines" % (text.count("\n"), driver.count("\n")))
    if a.verify:
        bad = verify(text, driver, files)
        print("\n".join("ci_split: " + p for p in bad) or "ci_split: verify ok")
        sys.exit(1 if bad else 0)
    if a.write:
        if files and any(FN.fullmatch(line) for line in text.splitlines()):
            sys.exit("ci_split: template already contains #@fn lines; edit the existing pieces")
        os.makedirs(os.path.join(a.out, AREA), exist_ok=True)
        for f, body in files.items():
            with open(os.path.join(a.out, f), "w") as fh:
                fh.write(body)
        with open(a.src, "w") as fh:
            fh.write(driver)


if __name__ == "__main__":
    main()
