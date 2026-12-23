#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""One CPU ceiling: a per-CPU table is sized from `azos_limits::NR_CPUS`, never from a literal.

Fails when code under `arch/`, `crates/` or `kernel/` declares `const <NAME>: usize = <numbers only>;` with a
CPU-count name (NAME ends in CPUS, HARTS or NCPU, or is CPUS_MAX/HARTS_MAX) and a value of 16 or more: a copy of the
ceiling that someone raises in one place and not in another. Smaller values are board or test counts. A
`#[cfg(test)]` module and any `tests/` directory are not scanned.

`tools/lint/cpu_ceiling.baseline` lists the copies that still exist (path, name, count, TAB separated) so the list
can only shrink: a copy not listed, a count above the listed one, or a listed copy that is gone all fail.

    python3 tools/lint/cpu_ceiling_lint.py              lint the tree (exit 1 on a finding)
    python3 tools/lint/cpu_ceiling_lint.py --self-test  the canary: each rule must turn red on a synthetic tree
    python3 tools/lint/cpu_ceiling_lint.py --update     rewrite the baseline, refusing to raise a count
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
BASELINE = "tools/lint/cpu_ceiling.baseline"
SCAN = ("arch", "crates", "kernel")
MIN_CEILING = 16

CONST = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*usize\s*=\s*([^;]+);")
NAME = re.compile(r"(?:^|_)(?:CPUS|HARTS|NCPU)(?:_MAX)?$")
NUMBER = re.compile(r"^\(*\s*[0-9][0-9_]*(?:\s*(?:[-+*/]|<<)\s*\(*\s*[0-9][0-9_]*\s*\)*)*\s*\)*$")
TOKEN = re.compile(r"[0-9][0-9_]*")


def scrub(text):
    """The source with comments blanked, line structure kept."""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return "\n".join(re.sub(r"//.*", "", line) for line in text.split("\n"))


def value_of(expr):
    expr = expr.strip()
    if not NUMBER.match(expr):
        return None
    try:
        return int(eval(expr.replace("_", ""), {"__builtins__": {}}, {}))
    except Exception:
        return max(int(t.replace("_", "")) for t in TOKEN.findall(expr))


def strip_test_modules(text):
    """Drop every `#[cfg(test)] mod x { ... }` block (braces matched on the scrubbed text)."""
    out, i = [], 0
    pat = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{")
    while True:
        m = pat.search(text, i)
        if not m:
            out.append(text[i:])
            return "".join(out)
        out.append(text[i:m.start()])
        depth, j = 1, m.end()
        while j < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        out.append(re.sub(r"[^\n]", " ", text[m.start():j]))
        i = j


def rust_files(root):
    for top in SCAN:
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in ("tests", "target", ".git")]
            for f in files:
                if f.endswith(".rs") and f != "tests.rs" and not f.endswith("_tests.rs"):
                    yield os.path.join(d, f)


def copies(root):
    """{(path, name): count} of the literal ceilings in the tree."""
    found = {}
    for path in rust_files(root):
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = strip_test_modules(scrub(fh.read()))
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        for m in CONST.finditer(text):
            name, expr = m.group(1), m.group(2)
            v = value_of(expr)
            if v is not None and v >= MIN_CEILING and NAME.search(name):
                found[(rel, name)] = found.get((rel, name), 0) + 1
    return found


def read_baseline(root):
    rows = {}
    p = os.path.join(root, BASELINE)
    if not os.path.exists(p):
        return rows
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                path, name, n = line.rstrip("\n").split("\t")
                rows[(path, name)] = int(n)
    return rows


def lint(root):
    found, base = copies(root), read_baseline(root)
    errs = []
    for (path, name), n in sorted(found.items()):
        b = base.get((path, name), 0)
        if n > b:
            errs.append(f"cpu ceiling: {path}: `const {name}: usize` is a literal ceiling; derive it from azos_limits::NR_CPUS"
                        + (f" (baseline allows {b}, found {n})" if b else ""))
    for (path, name), b in sorted(base.items()):
        if (path, name) not in found:
            errs.append(f"cpu ceiling: {BASELINE}: row `{path} {name}` no longer matches the code; delete it")
        elif found[(path, name)] < b:
            errs.append(f"cpu ceiling: {BASELINE}: row `{path} {name}` lists {b}, found {found[(path, name)]}; lower it")
    return errs


HEADER = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
          "# Literal CPU ceilings that remain (tools/lint/cpu_ceiling_lint.py): path, TAB, const name, TAB, count. Rows only go away.\n")


def update(root):
    found, base = copies(root), read_baseline(root)
    raised = [k for k, n in found.items() if n > base.get(k, 0)]
    if raised:
        for path, name in raised:
            print(f"refusing to add or raise: {path} {name}", file=sys.stderr)
        return 1
    with open(os.path.join(root, BASELINE), "w", encoding="utf-8") as fh:
        fh.write(HEADER)
        for (path, name), n in sorted(found.items()):
            fh.write(f"{path}\t{name}\t{n}\n")
    return 0


def put(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def self_test():
    ok = True

    def case(label, files, baseline, want):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            for rel, text in files.items():
                put(root, rel, text)
            put(root, BASELINE, baseline)
            errs = lint(root)
            hit = any(want in e for e in errs) if want else not errs
            if not hit:
                ok = False
                print(f"SELF-TEST FAIL: {label}: wanted {want or 'clean'}, got {errs}", file=sys.stderr)

    lit = "pub const X_CPUS: usize = 64;\n"
    base_row = "arch/a/src/x.rs\tX_CPUS\t1\n"
    case("a new literal ceiling in arch/", {"arch/a/src/x.rs": lit}, "", "literal ceiling")
    case("a new literal ceiling in crates/", {"crates/c/src/x.rs": "const NUM_HARTS: usize = 128;\n"}, "", "literal ceiling")
    case("a new literal ceiling in kernel/", {"kernel/src/x.rs": "pub(crate) const CPUS_MAX: usize = 1 << 6;\n"}, "", "literal ceiling")
    case("derived from NR_CPUS", {"arch/a/src/x.rs": "pub const X_CPUS: usize = azos_limits::NR_CPUS;\n"}, "", None)
    case("a board count below the floor", {"arch/a/src/x.rs": "const LOOPBACK_HARTS: usize = 2;\n"}, "", None)
    case("not a CPU-count name", {"arch/a/src/x.rs": "pub const MAX_VCPUS: usize = 64;\n"}, "", None)
    case("a comment is not code", {"arch/a/src/x.rs": "// const X_CPUS: usize = 64;\n"}, "", None)
    case("a test module is not scanned",
         {"arch/a/src/x.rs": "#[cfg(test)]\nmod tests {\n    const X_CPUS: usize = 64;\n}\n"}, "", None)
    case("a listed copy passes", {"arch/a/src/x.rs": lit}, base_row, None)
    case("a copy above its baseline count",
         {"arch/a/src/x.rs": lit + "#[cfg(a)]\nconst X_CPUS: usize = 64;\n"}, base_row, "baseline allows")
    case("a listed copy that is gone", {"arch/a/src/x.rs": "pub const X_CPUS: usize = azos_limits::NR_CPUS;\n"},
         base_row, "delete it")
    case("a count lowered but still listed high",
         {"arch/a/src/x.rs": lit}, "arch/a/src/x.rs\tX_CPUS\t2\n", "lower it")
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--update" in argv:
        return update(ROOT)
    errs = lint(ROOT)
    for e in errs:
        print(e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
