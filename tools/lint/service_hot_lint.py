#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: no `dyn` and no function-pointer call reachable from the 4 hot lanes (trap, syscall, fault, IRQ).

Report mode with a ratchet: tools/lint/service_hot.baseline holds, per lane, file and kind, the findings of today; a
count above its line fails, `--update-baseline` only lowers. The lanes' entry functions are the `lane` rows of
tools/lint/areas/core-abi/services.tsv, the code they traverse its `scope` rows.

There is no exact call graph without a compiler, so reachability is by NAME over the production source under the
scope (comments, strings and `#[cfg(test)]` modules removed): a call `name(` reaches every function of that name
(two unrelated functions with one name are both followed); a name defined more than MAX_DEFS times (`new`, `get`) is
not followed; a trait method called through a generic is followed to every impl. Findings, per reachable function:
  dyn    the word `dyn`;
  fnptr  a function-pointer type `fn(`;
  call   `f(..)` on a parameter or local declared with a function-pointer type, or `(x.f)(..)` on a field declared
         with one, where no function has that name.
Not seen: `impl Fn` closures (static dispatch, no finding), a pointer reached through a macro or type alias, a field
pointer called through a local copy.

  service_hot_lint.py [--list | --update-baseline | --self-test]
"""
import os
import re
import sys
import tempfile
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from dep_direction_lint import graph  # noqa: E402
from service_map_lint import MAP, Checks, cli, closure, judge, read_map, rs_files, strip, workspace  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/service_hot.baseline"
MAX_DEFS = 3
FN = re.compile(r"\bfn\s+([A-Za-z_]\w*)")
CALL = re.compile(r"(?<![\w$])([A-Za-z_]\w*)\s*(?:::\s*<[^()]*>)?\(")
CALL_PAREN = re.compile(r"\(\s*\*?(?:[\w.]*\.)?([a-z_]\w*)\s*\)\s*\(")
PTR_DECL = re.compile(r"\b([a-z_]\w*)\s*:\s*(?:Option\s*<\s*)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s*\(")
FN_TYPE = re.compile(r"(?<![\w])fn\s*\(")
DYN = re.compile(r"\bdyn\b")
KEYWORDS = {"if", "while", "match", "for", "return", "loop", "in", "as", "let", "else", "fn", "Some", "Ok", "Err", "Self"}


def functions(code):
    """[(name, signature and body text)] of every fn item with a body."""
    close, stack = {}, []
    for m in re.finditer(r"[{}]", code):
        if m.group() == "{":
            stack.append(m.start())
        elif stack:
            close[stack.pop()] = m.start()
    out = []
    for m in FN.finditer(code):
        depth, i = 0, m.end()
        while i < len(code):
            c = code[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == ";" and depth <= 0:
                break
            elif c == "{" and depth <= 0:
                if i in close:
                    out.append((m.group(1), code[m.start():close[i] + 1]))
                break
            i += 1
    return out


def index(root, mp, pkgs, clo):
    """{name: [(file, text)]} of the function items under the lanes' scope, and the names declared there with a
    function-pointer type."""
    defs, ptrs = defaultdict(list), set()
    for c in sorted(clo):
        for f in rs_files(root, pkgs[c]):
            if not f.startswith(tuple(mp["scope"])):
                continue
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as h:
                code = strip(h.read())
            ptrs.update(PTR_DECL.findall(code))
            for name, text in functions(code):
                defs[name].append((f, text))
    return defs, ptrs


def reach(defs, seeds):
    """({(file, name): text} reachable from the seeds, number of over-common names not followed)"""
    seen, todo, skipped = {}, list(seeds), set()
    done = set()
    while todo:
        name = todo.pop()
        if name in done:
            continue
        done.add(name)
        if len(defs.get(name, ())) > MAX_DEFS and not seeds.get(name):
            skipped.add(name)
            continue
        for f, text in defs.get(name, ()):
            if seeds.get(name) and f not in seeds[name]:
                continue
            seen[(f, name)] = text
            todo.extend(n for n in CALL.findall(text) if n not in KEYWORDS and n not in done)
    return seen, len(skipped)


def seeds_of(mp, lane, defs):
    out = defaultdict(set)
    for ln, f, fns in mp["lanes"]:
        if ln != lane:
            continue
        for name in fns:
            if name != "*":
                out[name].add(f)
        if "*" in fns:
            for name, items in defs.items():
                out[name].update(file for file, _ in items if file == f)
    return {k: v for k, v in out.items() if v}


def findings(defs, ptrs, mp):
    """({(lane, file, kind): [function names]}, skipped names per lane)"""
    out, skipped = defaultdict(list), {}
    for lane in sorted({ln for ln, _, _ in mp["lanes"]}):
        seen, skipped[lane] = reach(defs, seeds_of(mp, lane, defs))
        for (f, name), text in sorted(seen.items()):
            local = set(PTR_DECL.findall(text))
            calls = sum(1 for c in CALL.findall(text) if c in local and c not in defs)
            calls += sum(1 for c in CALL_PAREN.findall(text) if c in ptrs)
            for kind, n in (("dyn", len(DYN.findall(text))), ("fnptr", len(FN_TYPE.findall(text))), ("call", calls)):
                out[(lane, f, kind)].extend([name] * n)
    return {k: v for k, v in out.items() if v}, skipped


def run(root, mp):
    pkgs, edges = graph(root)
    clo = closure(edges)
    defs, ptrs = index(root, mp, pkgs, clo)
    found, skipped = findings(defs, ptrs, mp)
    return found, skipped


def self_test():
    check = Checks()
    code = ("pub fn enter() { helper(); new(); }\nfn helper() { let x: &dyn Foo = y(); (self.hook)(); do_it(1); }\n"
            "fn cold() { let x: &dyn Foo; }\nfn do_it(v: u32) {}\nstruct S { hook: fn(u32), cb: Option<fn()> }\n"
            "fn new() {}\nfn new2() {} // dyn\nmod m { fn new() {} }\nfn a() { new(); }\n")
    lib = "crates/azos_kernel/src/lib.rs"
    with tempfile.TemporaryDirectory() as td:
        workspace(td, {"azos_kernel": ([], code)})
        found, _ = run(td, {"scope": ["crates/"], "lanes": [("t", lib, ["enter"]), ("u", lib, ["*"])]})
        check("a dyn in a reachable function is found, in a cold one and in a comment it is not",
              found.get(("t", lib, "dyn")) == ["helper"])
        check("a call of a field declared as a function pointer is found", found.get(("t", lib, "call")) == ["helper"])
        check("a `*` lane seeds every function of the file", found.get(("u", lib, "dyn")) == ["cold", "helper"])
        tsv = os.path.join(td, "services.tsv")
        with open(tsv, "w", encoding="utf-8") as f:
            f.write("crate\tazos_kernel\tarch\n" "root\tkernel/src/main.rs\tbinds several groups\n"
                    "path\tkernel/src/x.rs\tio\n" "scope\tcrates/\n" f"lane\tt\t{lib}\tenter\n")
        mp = read_map(tsv)
        check("a root row is read as a path row of group root, with its reason",
              ("kernel/src/main.rs", "root") in mp["paths"] and mp["roots"] == {"kernel/src/main.rs": "binds several groups"})
        check("the lanes and the scope of a map with root rows are kept", mp["lanes"] == [("t", lib, ["enter"])] and mp["scope"] == ["crates/"])
    key = ("t", "f", "dyn")
    check("a count above its baseline line goes red", len(judge({key: (2,)}, {key: (1,)})[0]) == 1)
    check("a finding with no line goes red", len(judge({key: (1,)}, {})[0]) == 1)
    return check.fails


def main(argv):
    def compute():
        found, skipped = run(ROOT, read_map(os.path.join(ROOT, MAP)))
        counts = {k: (len(v),) for k, v in found.items()}
        lines = [f"{lane}\t{kind}\t{f}\t{','.join(sorted(set(names)))}" for (lane, f, kind), names in sorted(found.items())]
        return counts, lines, f"{len(counts)} lines, {sum(n for n, in counts.values())} findings, {sum(skipped.values())} common names not followed"

    return cli("service_hot_lint", argv, self_test, compute, BASELINE, "service_hot_lint.py ratchet: lane, file, kind, findings reachable from the lane.",
               "a dyn or function-pointer call reachable from a hot lane: bind it statically (services trait or generic)")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
