#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a merge without a conflict breaks and a compiler would refuse, read from the source alone.

Two branches that each compile can join into a tree that does not: one adds a field, a variant or an argument, the
other a new use of the old shape. The scans, over the tracked .rs files outside third_party/:

  fields    a struct literal or pattern without `..` that misses a field, or names one that is not there
  arms      a `match` over one enum's variants, without a catch-all, that misses a variant
  args      a call by path or bare name whose argument count no definition of that name has; only names whose `fn` line
            changed since BASE, since a name alone does not say which function it is
  features  a feature a manifest forwards to a crate of the tree that has none of that name (the features a source pulled
            in by path names are tools/lint/host_cfg_features.py's)

They read text, not types: a name with several definitions passes when one of them fits, and method calls, types,
borrows and macros are not looked at. A clean scan is no build. BASE is a commit every joined branch had.

With --lost, for one merge: each line a side added since the common commit that the result does not have as often. A
resolution drops such a line on purpose or by mistake, and only a reader can tell, so it is a list and no failure.

  join_scan.py --base BASE [--only SCAN]...
  join_scan.py --lost [MERGE]
  join_scan.py --self-test
"""
import argparse
import collections
import os
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
SCANS = ("fields", "arms", "args", "features")

TOKEN = re.compile(r"""//[^\n]*|/\*.*?\*/|b?r(\#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^\n]*?|[^'\\\n])'""", re.S)
ATTR = re.compile(r"#\s*!?\[(?:[^\[\]]|\[(?:[^\[\]]|\[[^\[\]]*\])*\])*\]")
TURBOFISH = re.compile(r"::\s*<(?:[^<>;{}]|<(?:[^<>;{}]|<[^<>;{}]*>)*>)*>")
OPEN, CLOSE = "{([", "})]"


def strip(text):
    """`text` with comments blank and every string or character a `0`, offsets kept."""
    def blank(m):
        t = re.sub(r"[^\n]", " ", m.group(0))
        return t if m.group(0)[0] == "/" else "0" + t[1:]
    return TOKEN.sub(blank, text)


def end_of(t, i):
    """The offset of the bracket that closes the one at `i`, or -1."""
    depth = 0
    for j in range(i, len(t)):
        if t[j] in OPEN:
            depth += 1
        elif t[j] in CLOSE:
            depth -= 1
            if depth == 0:
                return j
    return -1


def split(body, sep=","):
    out, cur, depth = [], [], 0
    for c in body:
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
        if c == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    out.append("".join(cur))
    return [p for p in out if p.strip()]


def without_generics(t):
    t = re.sub(r"[-=]>|<=|>=|<<|>>(?=\s*\d)", "  ", t)
    while True:
        cut = re.sub(r"<[^<>]*>", "", t)
        if cut == t:
            return t
        t = cut


def crate_of(path):
    m = re.match(r"(.*?)/(?:src|tests|benches|fuzz_targets)/", path)
    return m.group(1) if m else os.path.dirname(path)


def aliases(t):
    return {b: a for a, b in re.findall(r"\b([A-Z]\w*)\s+as\s+([A-Z]\w*)", t)}


def line(t, at):
    return t.count("\n", 0, at) + 1


Shape = collections.namedtuple("Shape", "file must may")


def members(body, name):
    """The members of a declaration body whose text matches `name`: those always there, those under a cfg."""
    must, may = set(), set()
    for part in split(without_generics(body)):
        m = name.match(ATTR.sub("", part))
        if m:
            (may if re.search(r"#\s*\[\s*cfg", part) else must).add(m.group(1))
    return must, may


FIELD = re.compile(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:r#)?(\w+)\s*:")
VARIANT = re.compile(r"\s*(\w+)")
DECL = r"\b%s\s+(\w+)\s*(?:<[^{;(]*?>)?\s*(?:where[^{;]*)?\{"


class Tree:
    def __init__(self, files):
        # `::<A, B>` goes too: its commas split no list of these scans.
        self.src = {f: TURBOFISH.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), strip(t)) for f, t in files.items() if f.endswith(".rs")}
        self.raw = files
        self.structs = collections.defaultdict(list)
        self.enums = collections.defaultdict(list)
        self.variants = collections.defaultdict(list)
        # A struct whose declaration does not read as one (a macro's, or bounds with braces): its name says nothing.
        self.unread = set()
        for f, t in self.src.items():
            for m in re.finditer(DECL % "struct", t):
                self.structs[m.group(1)].append(Shape(f, *members(t[m.end():end_of(t, m.end() - 1)], FIELD)))
            read = {n for n, shapes in self.structs.items() if any(s.file == f for s in shapes)}
            self.unread |= {(crate_of(f), n) for n in re.findall(r"\bstruct\s+(\w+)[^;(]*?[;{(]", t) if n not in read}
            for m in re.finditer(DECL % "enum", t):
                body = t[m.end():end_of(t, m.end() - 1)]
                self.enums[m.group(1)].append(Shape(f, *members(body, VARIANT)))
                for part in split(body):
                    v = re.match(r"\s*(\w+)\s*\{", ATTR.sub("", part))
                    if v:
                        inner = ATTR.sub("", part)
                        at = inner.index("{")
                        self.variants[m.group(1), v.group(1)].append(Shape(f, *members(inner[at + 1:end_of(inner, at)], FIELD)))
        self.bare = collections.defaultdict(list)
        for (_, variant), shapes in self.variants.items():
            self.bare[variant] += shapes


NOT_A_LITERAL = re.compile(r"(?:\b(?:struct|enum|union|trait|impl|for|mod|dyn|as|where)\b|->|[:+])[^{};=(,]*$")


def scan_fields(tree):
    out = []
    for f, t in tree.src.items():
        alias = aliases(t)
        impls = [(m.start(), end_of(t, m.end() - 1), m.group(1))
                 for m in re.finditer(r"^[ \t]*(?:unsafe\s+)?impl\b[^;{]*?(?:\bfor\s+)?([A-Z]\w*)(?:\s*<[^{;]*>)?\s*(?:where[^{;]*)?\{", t, re.M)]
        for m in re.finditer(r"(?<![\w.!$])((?:\w+\s*::\s*)*)([A-Z]\w*)\s*(?:::\s*<[^{;]*?>\s*)?\{", t):
            name, path = m.group(2), m.group(1)
            if NOT_A_LITERAL.search(t[max(0, m.start() - 160):m.start()].split("\n\n")[-1]) and not re.search(
                    r"(?:\b(?:let|return|match|in)\b|=>|[=({,|&])\s*$", t[max(0, m.start() - 12):m.start()]):
                continue
            of_enum = re.search(r"([A-Z]\w*)\s*::\s*$", path)
            if of_enum:
                shapes = tree.variants.get((alias.get(of_enum.group(1), of_enum.group(1)), name), [])
            else:
                shapes = tree.bare.get(name, []) + tree.structs.get(name, [])
            if (crate_of(f), name) in tree.unread:
                continue
            if name == "Self":
                inside = [i for i in impls if i[0] < m.start() < i[1]]
                name = inside[-1][2] if inside else name
                shapes = [s for s in tree.structs.get(name, []) if s.file == f]
            if not shapes:
                continue
            close = end_of(t, m.end() - 1)
            parts = [ATTR.sub("", p).strip() for p in split(t[m.end():close])]
            if close < 0 or not parts or any(p.startswith("..") for p in parts) or ";" in t[m.end():close].split("{")[0]:
                continue
            named = [re.match(r"(?:ref\s+)?(?:mut\s+)?(?:r#)?([a-z_]\w*)\s*(?::(?!:)|$)", p) for p in parts]
            if not all(named):
                continue
            got = {n.group(1) for n in named}
            if any(s.must <= got <= s.must | s.may for s in shapes):
                continue
            near = [s for s in shapes if s.file == f] or [s for s in shapes if crate_of(s.file) == crate_of(f)] or shapes
            best = max(near, key=lambda s: len((s.must | s.may) & got))
            if not (best.must | best.may) & got:
                continue
            out.append((f, line(t, m.start()), f"{name} misses {sorted(best.must - got)}, has no {sorted(got - best.must - best.may)} ({best.file})"))
    return out


def arms_of(body):
    """The patterns of a match body."""
    out, i = [], 0
    while i < len(body):
        depth, j = 0, i
        while j < len(body) - 1 and not (depth == 0 and body[j:j + 2] == "=>"):
            depth += (body[j] in OPEN) - (body[j] in CLOSE)
            j += 1
        if j >= len(body) - 1:
            break
        out.append(body[i:j])
        j += 2
        while j < len(body) and body[j].isspace():
            j += 1
        if j < len(body) and body[j] == "{":
            j = end_of(body, j) + 1
            m = re.compile(r"\s*,").match(body, j)
            j = m.end() if m else j
        else:
            depth = 0
            while j < len(body) and not (depth == 0 and body[j] == ","):
                depth += (body[j] in OPEN) - (body[j] in CLOSE)
                j += 1
            j += 1
        i = j
    return out


ANY = re.compile(r"^(?:ref\s+)?(?:mut\s+)?[a-z_]\w*$|^_$")
PATH = re.compile(r"^(?:(?:\w+\s*::\s*)*)([A-Z]\w*)\s*::\s*([A-Z]\w*)\b", re.S)


def alternatives(pat):
    """Each alternative of a pattern: the wrapper it is in, and the pattern inside."""
    for alt in split(pat, "|"):
        alt = re.sub(r"^\w+\s*@\s*", "", alt.strip()).lstrip("&").strip()
        if alt.startswith("(") and end_of(alt, 0) == len(alt) - 1 and len(split(alt[1:-1])) == 1:
            yield from alternatives(alt[1:-1])
            continue
        w = re.match(r"^(Ok|Err|Some)\s*\((.*)\)$", alt, re.S)
        if w:
            for _, inner in alternatives(w.group(2)):
                yield w.group(1), inner
        else:
            yield "", alt


def scan_arms(tree):
    out = []
    for f, t in tree.src.items():
        alias = aliases(t)
        for m in re.finditer(r"\bmatch\b", t):
            j, depth = m.end(), 0
            while j < len(t) and not (depth == 0 and t[j] in "{;"):
                depth += (t[j] in "([") - (t[j] in ")]")
                j += 1
            if j >= len(t) or t[j] != "{" or end_of(t, j) < 0:
                continue
            seen, loose = collections.defaultdict(set), set()
            for arm in arms_of(t[j + 1:end_of(t, j)]):
                arm = ATTR.sub("", arm)
                guard = re.search(r"\bif\b", arm)
                for wrap, pat in alternatives(arm[:guard.start()] if guard else arm):
                    v = PATH.match(pat)
                    if v:
                        seen[wrap, alias.get(v.group(1), v.group(1))].add(v.group(2))
                    elif ANY.match(pat) and not guard:
                        loose.add(wrap)
            for (wrap, enum), got in seen.items():
                shapes = tree.enums.get(enum, [])
                if wrap in loose or "" in loose or not shapes or any(s.must <= got for s in shapes):
                    continue
                near = [s for s in shapes if got <= s.must | s.may]
                if near:
                    miss = min((s.must - got for s in near), key=len)
                    out.append((f, line(t, m.start()), f"match over {enum} misses {sorted(miss)}"))
    return out


def arity(params):
    return len(split(re.sub(r"\|[^|\n]*\|", lambda m: m.group(0).replace(",", " "), params)))


def scan_args(tree, changed):
    counts, opaque = collections.defaultdict(set), set()
    for f, t in tree.src.items():
        for m in re.finditer(r"\bfn\s+(\w+)\s*", t):
            i = m.end()
            if t[i:i + 1] == "<":
                depth = 0
                while i < len(t):
                    depth += (t[i] == "<") - (t[i] == ">" and t[i - 1] not in "-=")
                    i += 1
                    if depth == 0:
                        break
                i += len(t[i:]) - len(t[i:].lstrip()) if t[i:i + 1].isspace() else 0
            if t[i:i + 1] != "(":
                opaque.add(m.group(1))
                continue
            counts[m.group(1)].add(arity(without_generics(t[i + 1:end_of(t, i)])))
        opaque.update(re.findall(r"\bstruct\s+(\w+)\s*(?:<[^;{(]*>)?\s*\(", t))
    out = []
    for f, t in tree.src.items():
        std = set(re.findall(r"\w+", " ".join(re.findall(r"\buse\s+(?:core|std|alloc)\s*::[^;]*;", t))))
        bound = re.findall(r"\|([^|\n;]*)\||\bfor\s+([^;{]*?)\s+in\b|\blet\s+([(\[][^=;]*)=", t)
        params = set(re.findall(r"\w+", " ".join(x for groups in bound for x in groups)))
        local = std | params | {"any", "all", "not"} | set(re.findall(r"\blet\s+(?:mut\s+)?(\w+)\b", t)) | set(re.findall(r"\b(\w+)\s*:\s*(?:&\s*)?(?:mut\s+)?(?:impl|dyn|fn|unsafe|extern|F)\b", t))
        # A quote before the name: the lifetime of `&'a ()`, no call.
        for m in re.finditer(r"(?<![\w.!$'])((?:\w+\s*::\s*)*)(\w+)\s*\(", t):
            name = m.group(2)
            if name not in changed or name not in counts or name in opaque or (not m.group(1) and name in local):
                continue
            first = re.match(r"\w*", m.group(1)).group(0)
            if first in ("core", "std", "alloc") or first in std:
                continue
            if re.search(r"\bfn\s+$", t[max(0, m.start() - 8):m.start()]):
                continue
            close = end_of(t, m.end() - 1)
            args = t[m.end():close]
            if close < 0 or "$" in args:
                continue
            n = arity(args)
            if n not in counts[name]:
                out.append((f, line(t, m.start()), f"{m.group(1)}{name} is given {n}, takes {sorted(counts[name])}"))
    return out


def scan_features(tree):
    out, manifests = [], {}
    for f, t in tree.raw.items():
        if os.path.basename(f) == "Cargo.toml":
            manifests[os.path.dirname(f)] = tomllib.loads(t)
    for crate, d in manifests.items():
        deps = {}
        for table in [d, *d.get("target", {}).values()]:
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps.update({n: v for n, v in table.get(kind, {}).items() if isinstance(v, dict)})
        for feature, turns_on in d.get("features", {}).items():
            for x in turns_on:
                dep, _, name = x.partition("/")
                to = deps.get(dep.rstrip("?"), {}).get("path")
                at = os.path.normpath(os.path.join(crate, to)) if to else None
                if name and at in manifests:
                    there = manifests[at]
                    if name not in there.get("features", {}) and name not in there.get("dependencies", {}):
                        out.append((crate + "/Cargo.toml", 1, f"{feature} turns on {x}, which {at} does not declare"))
    return sorted(set(out))


def lost_lines(bases, side, result):
    """The lines `side` has more often than any of `bases` and than `result`, in order; a line of brackets says nothing."""
    def count(text):
        return collections.Counter(s.strip() for s in text.splitlines() if re.search(r"\w", s))

    had, now = collections.Counter(), count(result)
    for base in bases:
        had |= count(base)
    return [(s, n) for s, n in ((s, min(n - had[s], n - now[s])) for s, n in count(side).items()) if n > 0]


def scan_lost(merge):
    parents = git("rev-list", "--parents", "-n1", merge).split()[1:]
    if len(parents) != 2:
        sys.exit(f"join_scan: {merge} is no merge of two commits")
    bases = git("merge-base", "--all", *parents).split()
    if len(bases) > 1:
        print(f"join_scan: {len(bases)} common commits (the branches crossed): a line settled in an earlier join may be listed")

    def show(rev, path):
        r = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=ROOT, capture_output=True, text=True, errors="replace")
        return r.stdout if r.returncode == 0 else ""

    total, changed = 0, [set(git("diff", "--name-only", bases[0], p).splitlines()) for p in parents]
    for side, parent in enumerate(parents):
        # A file only one side changed is that side's, whole.
        for path in sorted(changed[side] & changed[1 - side]):
            for text, n in lost_lines([show(b, path) for b in bases], show(parent, path), show(merge, path)):
                total += 1
                print(f"{path}: {parent[:10]} added{f' {n} times' if n > 1 else ''}: {text[:200]}")
    print(f"join_scan: {total} added line(s) not in {git('rev-parse', '--short', merge).strip()}")


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True, errors="replace").stdout


def changed_since(base):
    diff = git("diff", base, "--", "*.rs", ":!third_party")
    return set(re.findall(r"^[+-].*?\bfn\s+(\w+)", diff, re.M))


def load():
    files = {}
    for f in git("ls-files", "--", "*.rs", "*Cargo.toml", ":!third_party").splitlines():
        path = os.path.join(ROOT, f)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as h:
                files[f] = h.read()
    return files


def self_test():
    toml = '[package]\nname = "x"\n[features]\n'
    files = {
        "a/Cargo.toml": toml + 'known = []\n',
        "a/src/lib.rs": """
            pub struct P { pub x: u32, #[cfg(feature = "known")] pub y: u32, map: Map<u8, u8>, }
            pub enum E { One, Two { a: u8, b: u8 }, #[cfg(feature = "known")] Three }
            impl P { fn new() -> Self { Self { x: 1, map: m() } } }
            fn whole(p: P) { let P { x, map } = p; let P { x, .. } = p; }
            fn all(e: E) -> u8 { match e { E::One => 1, E::Two { a, b } => a + b } }
            fn fish(e: E) -> u8 { match e { E::One => g::<u8, u8>(1), E::Two { a, b } => a + b } }
            fn some(r: Result<E, u8>) -> u8 { match r { Ok(E::One) => 1, Ok(_) => 2, Err(e) => e } }
            pub fn three(a: u32, b: Map<u8, u8>, f: impl Fn(u8, u8) -> u8) {}
            fn calls() { crate::three(1, "a, b", |x, y| x); }
            struct Held<'three> { of: PhantomData<&'three ()> }
            """,
        "b/Cargo.toml": toml + 'known = []\non = ["a/known"]\n[dependencies]\na = { path = "../a" }\n',
    }

    def run(**edit):
        t = dict(files)
        for f, (old, new) in ((k.replace("__", "/").replace("_dot_", "."), v) for k, v in edit.items()):
            assert old in t[f], (f, old)
            t[f] = t[f].replace(old, new, 1)
        tree = Tree(t)
        return [(s, r[2]) for s, rows in (("fields", scan_fields(tree)), ("arms", scan_arms(tree)),
                                          ("args", scan_args(tree, {"three"})), ("features", scan_features(tree))) for r in rows]

    lib, manifest = "a__src__lib_dot_rs", "b__Cargo_dot_toml"
    assert run() == [], run()
    cases = [
        ("fields", {lib: ("pub x: u32,", "pub x: u32, z: u8,")}, 2),
        ("fields", {lib: ("let P { x, map } = p", "let P { x, map, w } = p")}, 1),
        ("fields", {lib: ("Self { x: 1, map: m() }", "Self { map: m() }")}, 1),
        ("arms", {lib: ("pub enum E { One,", "pub enum E { One, Four,")}, 2),
        ("args", {lib: ("pub fn three(a: u32,", "pub fn three(")}, 1),
        ("args", {lib: ('three(1, "a, b", |x, y| x)', "three(1, 2)")}, 1),
        ("features", {manifest: ("a/known", "a/gone")}, 1),
    ]
    for scan, edit, n in cases:
        got = run(**edit)
        assert len(got) == n and all(s == scan for s, _ in got), (scan, edit, got)
    base, side = "a();\nb();\n}\n", "a();\nnew();\nb();\nb();\n}\n}\n"
    assert sorted(lost_lines([base], side, base)) == [("b();", 1), ("new();", 1)]
    assert lost_lines([base], side, side + "more();\n") == []
    assert lost_lines([base, "new();\n"], side, base) == [("b();", 1)]
    print(f"join_scan self-test: {len(cases)} broken joins found, the whole one is clean")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", help="a commit every joined branch had")
    ap.add_argument("--only", action="append", choices=SCANS)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--lost", nargs="?", const="HEAD", metavar="MERGE", help="list what a merge left out, HEAD by default")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if a.lost:
        return scan_lost(a.lost)
    scans = a.only or SCANS
    if "args" in scans and not a.base:
        ap.error("the args scan needs --base")
    tree, bad = Tree(load()), 0
    for scan in scans:
        rows = scan_args(tree, changed_since(a.base)) if scan == "args" else globals()["scan_" + scan](tree)
        for f, n, what in rows:
            print(f"{f}:{n}: {scan}: {what}")
        bad += len(rows)
    print(f"join_scan: {len(tree.src)} files, {bad} finding(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
