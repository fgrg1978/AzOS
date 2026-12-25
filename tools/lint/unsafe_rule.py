#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Unsafe rule: every unsafe operation sits in a documented unsafe block, and the debt only shrinks.

The root Cargo.toml states the rule once:
  [workspace.lints.rust]   unsafe_op_in_unsafe_fn = "deny"
  [workspace.lints.clippy] undocumented_unsafe_blocks = "warn"
A member takes it with `[lints] workspace = true`. A crate outside the workspace, or a member
with a [lints] table of its own, takes it with `unsafe_op_in_unsafe_fn = "deny"` in that table
or `#![deny(unsafe_op_in_unsafe_fn)]` on every crate root. Such a crate is checked: the compiler
refuses an unsafe operation outside an unsafe block in its unsafe fns.

The lint tier runs no compiler, so the debt is counted from the source with the lexer and the
file walk of tools/lint/unsafe_budget.py (tests excluded), per area (the owner of the file):
  undoc  unsafe blocks and impls with no `SAFETY:` comment on their line or in the comment and
         attribute lines right above it, as clippy::undocumented_unsafe_blocks reads them
  bare   unsafe fns of unchecked crates whose body holds no unsafe block. A lower bound: a body
         with one block may still hold a bare operation; checking the crate settles it.
tools/lint/areas/<area>/unsafe_rule.tsv holds `area<TAB>undoc<TAB>bare` for each area above zero.
A count above its row fails, and --update refuses it; a count below its row fails until --update
lowers the row. A member with no [lints] table, no unsafe fn in any of its sources (tests and
#[path] files included) and no rule fails, so a new crate starts checked. So does a root table
without the two lints.

An `unsafe impl` of Send or Sync for a generic type says what its parameter must be: with none, a
static of that type hands one thread's raw pointer or guard to another. A parameter with no bound,
or with only bounds a raw pointer meets (IDLE_BOUNDS), fails. A const or lifetime parameter does
not count. UNBOUNDED holds the impls still to bound; a row that excuses nothing fails.

  unsafe_rule.py              check the tree (the gate row)
  unsafe_rule.py --update     lower the rows to the tree; refuses any rise
  unsafe_rule.py --report     counts per area and the crates still unchecked
  unsafe_rule.py --self-test  the tool's canaries, on fixtures
"""
import os
import re
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import area_tables
import maintainers_lint
import unsafe_budget

ROOT = unsafe_budget.ROOT
BASELINE = "tools/lint/unsafe_rule.tsv"
RULE = unsafe_budget.RULE
LINT = "unsafe_op_in_unsafe_fn"
CHECKED = ("deny", "forbid")
HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    "# Unsafe rule debt (tools/lint/unsafe_rule.py): unsafe blocks and impls without SAFETY,\n"
    "# and unsafe fns of unchecked crates with no unsafe block. Rows only go down:\n"
    "# python3 tools/lint/unsafe_rule.py --update\n"
    "# area\tundoc\tbare\n"
)
# `path:Type` of the impls whose parameter still has no bound. Only shrinks.
UNBOUNDED = frozenset()
IDLE_BOUNDS = {"Sized", "Copy", "Clone", "Default", "Unpin"}
_GENERIC_IMPL = re.compile(r"\bunsafe\s+impl\s*<")
_INCLUDED = re.compile(r'#\[path\s*=\s*"([^"]+)"\]|\binclude!\(\s*"([^"]+)"\s*\)')


def manifest(root, crate):
    try:
        with open(os.path.join(root, crate, "Cargo.toml"), "rb") as f:
            return tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _level(v):
    return v.get("level") if isinstance(v, dict) else v


def root_rule(ws):
    """-> (the root table refuses unsafe operations outside a block, its problems)."""
    lints = ws.get("workspace", {}).get("lints", {})
    deny = _level(lints.get("rust", {}).get(LINT)) in CHECKED
    bad = [] if deny else [f"Cargo.toml: [workspace.lints.rust] {LINT} must be deny"]
    if _level(lints.get("clippy", {}).get("undocumented_unsafe_blocks")) not in ("warn",) + CHECKED:
        bad.append("Cargo.toml: [workspace.lints.clippy] undocumented_unsafe_blocks is missing")
    return deny, bad


def checked(root, crate, members, ws_deny):
    lints = manifest(root, crate).get("lints", {})
    if lints.get("workspace") is True:
        return crate in members and ws_deny
    if _level(lints.get("rust", {}).get(LINT)) in CHECKED:
        return True
    return unsafe_budget.roots_carry(root, crate, LINT, CHECKED)


def defines_unsafe_fn(src):
    t = unsafe_budget.lex(src)
    for i, x in enumerate(t):
        if x == ("id", "unsafe"):
            j = i + 1
            if t[j:j + 1] == [("id", "extern")]:
                j += 2 if t[j + 1:j + 2] and t[j + 1][0] == "str" else 1
            if t[j:j + 1] == [("id", "fn")] and t[j + 1:j + 2] and t[j + 1][0] == "id":
                return True
    return False


def all_sources(root):
    """-> {crate: {path: text}}: every tracked .rs file of the crate, tests included, and the
    files its #[path] and include!("..") name."""
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--", "*.rs"],
                         check=True, capture_output=True).stdout.decode("utf-8", "replace")
    found = {}
    for rel in out.split("\0"):
        if rel.endswith(".rs") and "third_party/" not in rel and os.path.isfile(os.path.join(root, rel)):
            found.setdefault(unsafe_budget.crate_of(root, rel), {})[rel] = None
    for files in found.values():
        todo = list(files)
        while todo:
            rel = todo.pop()
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
                    files[rel] = f.read()
            except OSError:
                files[rel] = ""
            for m in _INCLUDED.finditer(files[rel]):
                inc = os.path.normpath(os.path.join(os.path.dirname(rel), m.group(1) or m.group(2)))
                if inc.endswith(".rs") and inc not in files:
                    files[inc] = None
                    todo.append(inc)
    return found


def unruled(root, members, ws_deny):
    """Members with no [lints] table and no unsafe fn anywhere that do not take the rule."""
    sources = None
    bad = []
    for crate in sorted(members):
        if "lints" in manifest(root, crate) or checked(root, crate, members, ws_deny):
            continue
        sources = sources if sources is not None else all_sources(root)
        if not any(defines_unsafe_fn(s) for s in sources.get(crate, {}).values()):
            bad.append(f"{crate}/Cargo.toml: no unsafe fn and no rule: add [lints] workspace = true")
    return bad


def _split(toks):
    """Tokens split at the commas outside every bracket. The `>` of `->` closes nothing."""
    parts, depth, prev = [[]], 0, None
    for t in toks:
        if t == ("p", ",") and depth == 0:
            parts.append([])
        else:
            if t[0] == "p" and t[1] in "<([{":
                depth += 1
            elif t[0] == "p" and t[1] in ")]}" or t == ("p", ">") and prev != ("p", "-"):
                depth -= 1
            parts[-1].append(t)
        prev = t
    return parts


def _generics_end(toks, i):
    """Index after the `>` that closes the `<` at `i`."""
    depth = 0
    for j in range(i, len(toks)):
        if toks[j] == ("p", "<"):
            depth += 1
        elif toks[j] == ("p", ">") and toks[j - 1] != ("p", "-"):
            depth -= 1
            if depth == 0:
                return j + 1
    return len(toks)


def _bounds(param):
    """The traits after the `:` of `T: a::A + B<X> = Default`, less the ones a raw pointer meets."""
    if param[1:2] != [("p", ":")] or param[2:3] == [("p", ":")]:
        return set()
    names, last, depth, prev = set(), None, 0, None
    for t in param[2:]:
        if depth == 0 and t in (("p", "="), ("p", "+")):
            names.add(last)
            last = None
            if t[1] == "=":
                break
        elif t[0] == "p" and t[1] in "<(":
            depth += 1
        elif t == ("p", ")") or t == ("p", ">") and prev != ("p", "-"):
            depth -= 1
        elif depth == 0 and t[0] == "id" and prev != ("p", ">"):
            last = t[1]
        prev = t
    return (names | {last}) - IDLE_BOUNDS - {None}


def unbounded(src):
    """-> [(type, parameter)] of the `unsafe impl` of Send or Sync with a type parameter that has no bound."""
    if not _GENERIC_IMPL.search(src):
        return []
    t, found = unsafe_budget.lex(src), []
    for i in range(len(t) - 2):
        if t[i:i + 3] != [("id", "unsafe"), ("id", "impl"), ("p", "<")]:
            continue
        end = _generics_end(t, i + 2)
        stop = next((j for j in range(end, len(t)) if t[j] in (("p", "{"), ("p", ";"))), len(t))
        head = t[end:stop]
        if ("id", "for") not in head:
            continue
        at = head.index(("id", "for"))
        if at == 0 or head[at - 1] not in (("id", "Send"), ("id", "Sync")):
            continue
        where = head[head.index(("id", "where")) + 1:] if ("id", "where") in head else []
        bound = {p[0][1] for p in _split(where) if p and p[0][0] == "id" and _bounds(p)}
        name = next((x[1] for x in head[at + 1:] if x[0] == "id"), "?")
        for p in _split(t[i + 3:end - 1]):
            if p and p[0][0] == "id" and p[0][1] != "const" and p[0][1] not in bound and not _bounds(p):
                found.append((name, p[0][1]))
    return found


def unbounded_impls(root, files, known=UNBOUNDED):
    """The problems of the non-test `files`: a new unbounded impl, a row whose file has none."""
    bad, used = [], set()
    for rel in sorted(files):
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            for name, param in unbounded(f.read()):
                key = f"{rel}:{name}"
                used |= {key} & known
                if key not in known:
                    bad.append(f"{rel}: unsafe impl of Send or Sync for {name}: {param} has no bound (want {param}: Send)")
    return bad + [f"{k}: bounded now, delete it from UNBOUNDED in tools/lint/unsafe_rule.py"
                  for k in sorted(known - used) if k.rsplit(":", 1)[0] in files]


def scan(root):
    """-> ({area: {undoc, bare}} above zero, {unchecked crate: bare}, problems)."""
    ws = manifest(root, ".")
    members = {os.path.normpath(m) for m in ws.get("workspace", {}).get("members", [])}
    ws_deny, problems = root_rule(ws)
    files = unsafe_budget.file_scan(root)
    per_file = {rel: v[2] for rel, v in files.items() if any(v[2].values())}
    crate = {rel: unsafe_budget.crate_of(root, rel) for rel in per_file}
    bare = {}
    for rel, r in per_file.items():
        bare[crate[rel]] = bare.get(crate[rel], 0) + r["bare"]
    unchecked = {c: n for c, n in sorted(bare.items()) if n and not checked(root, c, members, ws_deny)}
    owner = area_tables.owners(root, per_file) if per_file else {}
    areas = {}
    for rel, r in per_file.items():
        a = areas.setdefault(owner[rel], dict.fromkeys(RULE, 0))
        a["undoc"] += r["undoc"]
        a["bare"] += r["bare"] if crate[rel] in unchecked else 0
    problems += unruled(root, members, ws_deny) + unbounded_impls(root, files)
    return {a: v for a, v in sorted(areas.items()) if any(v.values())}, unchecked, problems


def read_baseline(root):
    base, bad = {}, []
    try:
        rows = list(area_tables.rows(os.path.join(root, BASELINE)))
    except ValueError as e:
        raise SystemExit(str(e))
    for part, no, f in rows:
        if len(f) != 3 or not all(x.isdigit() for x in f[1:]) or f[0] in base:
            raise SystemExit(f"{part}:{no}: want a new area<TAB>undoc<TAB>bare, got {f!r}")
        if part.parent.parent.name == "areas" and part.parent.name != f[0]:
            bad.append(f"{part}:{no}: row of {f[0]} in the file of {part.parent.name}")
        base[f[0]] = dict(zip(RULE, map(int, f[1:])))
    return base, bad


def write_baseline(root, cur):
    area_tables.write(os.path.join(root, BASELINE), HEADER,
                      (f"{a}\t{v['undoc']}\t{v['bare']}\n" for a, v in cur.items()))


def compare(base, cur):
    """-> (grew, stale) messages."""
    grew, stale = [], []
    zero = dict.fromkeys(RULE, 0)
    for area in sorted(set(base) | set(cur)):
        b, c = base.get(area, zero), cur.get(area, zero)
        for k in RULE:
            if c[k] != b[k]:
                (grew if c[k] > b[k] else stale).append(f"{area}: {k} {b[k]} -> {c[k]}")
    return grew, stale


def check(root):
    if not area_tables.exists(os.path.join(root, BASELINE)):
        print(f"FAIL: {BASELINE} is missing (python3 tools/lint/unsafe_rule.py --update)")
        return 1
    base, bad = read_baseline(root)
    cur, unchecked, problems = scan(root)
    grew, stale = compare(base, cur)
    for m in problems + bad:
        print("FAIL: " + m)
    for m in grew:
        print("FAIL (unsafe rule debt grew: document the block, wrap the operation): " + m)
    for m in stale:
        print("FAIL (stale, lower it: python3 tools/lint/unsafe_rule.py --update): " + m)
    if problems or bad or grew or stale:
        return 1
    print(f"unsafe rule ok: undoc {sum(v['undoc'] for v in cur.values())}, "
          f"bare {sum(v['bare'] for v in cur.values())} in {len(unchecked)} unchecked crates, {len(cur)} areas")
    return 0


def update(root):
    cur, _, _ = scan(root)
    if area_tables.exists(os.path.join(root, BASELINE)):
        grew, _ = compare(read_baseline(root)[0], cur)
        if grew:
            for m in grew:
                print("REFUSED (the rows only go down): " + m)
            return 1
    write_baseline(root, cur)
    return 0


def report(root):
    cur, unchecked, problems = scan(root)
    print("area\tundoc\tbare")
    for a, v in sorted(cur.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        print(f"{a}\t{v['undoc']}\t{v['bare']}")
    print("unchecked crates (bare unsafe fns):")
    for c, n in sorted(unchecked.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {n}\t{c}")
    for m in problems:
        print("problem: " + m)
    return 0


def self_test():
    fails = []

    def eq(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    put = unsafe_budget._put
    ws = ('[workspace]\nmembers = ["a", "b", "c", "d"]\nexclude = ["x"]\n'
          '[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = "deny"\n'
          '[workspace.lints.clippy]\nundocumented_unsafe_blocks = "warn"\n')
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, area_tables.AREAS))
        put(root, maintainers_lint.TABLE, "**\tother\na/**\tka\nb/**\tkb\n")
        put(root, "Cargo.toml", ws)
        put(root, "a/Cargo.toml", '[package]\nname = "a"\n')
        put(root, "a/src/lib.rs", "pub unsafe fn f(p: *const u8) -> u8 { *p }\nfn g() { unsafe { h() } }\n")
        put(root, "b/Cargo.toml", '[package]\nname = "b"\n[lints]\nworkspace = true\n')
        put(root, "b/src/lib.rs", "pub unsafe fn f(p: *const u8) -> u8 { *p }\n"
                                  "fn g() {\n    // SAFETY: fixture.\n    unsafe { h() }\n}\n")
        put(root, "c/Cargo.toml", '[package]\nname = "c"\n[lints.rust]\nunexpected_cfgs = "warn"\n')
        put(root, "c/src/lib.rs", "#![deny(unsafe_op_in_unsafe_fn)]\npub unsafe fn f() { g() }\n")
        put(root, "d/Cargo.toml", '[package]\nname = "d"\n[lints]\nworkspace = true\n')
        put(root, "d/src/lib.rs", "pub fn f() {}\n")
        put(root, "x/Cargo.toml", '[package]\nname = "x"\n[workspace]\n[lints]\nworkspace = true\n')
        put(root, "x/src/lib.rs", "pub unsafe fn f() { g() }\n")
        subprocess.run(["git", "-C", root, "init", "-q"], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)

        def run(*argv):
            old = sys.argv, sys.stdout
            sys.argv, sys.stdout = ["unsafe_rule.py"] + list(argv), open(os.devnull, "w")
            try:
                return main(root)
            finally:
                sys.stdout.close()
                sys.argv, sys.stdout = old

        def track():
            subprocess.run(["git", "-C", root, "add", "-A"], check=True)

        for name, src, want in [
            ("no bound", "unsafe impl<T> Sync for Cell<T> {}", [("Cell", "T")]),
            ("Send too", "unsafe impl<T> Send for Cell<T> {}", [("Cell", "T")]),
            ("path to the trait", "unsafe impl<T> core::marker::Sync for Cell<T> {}", [("Cell", "T")]),
            ("bounds a raw pointer meets", "unsafe impl<T: ?Sized + core::marker::Copy + 'static> Sync for Cell<T> {}",
             [("Cell", "T")]),
            ("one of two", "unsafe impl<A: Send, B, const N: usize> Sync for Pair<A, B, N> {}", [("Pair", "B")]),
            ("an associated type is not the parameter", "unsafe impl<T> Sync for C<T> where T::A: Send {}", [("C", "T")]),
            ("inline", "unsafe impl<T: Send> Sync for Cell<T> {}", []),
            ("where", "unsafe impl<T, F> Sync for Cell<T, F> where T: Send, F: Fn(u8) -> u8 + Send {}", []),
            ("a trait of its own", "unsafe impl<H: Regs<Word = u32>, const N: usize> Sync for Area<H, N> {}", []),
            ("arrow in a bound", "unsafe impl<F: Fn(u8) -> u8, T> Sync for Cell<F, T> {}", [("Cell", "T")]),
            ("const and lifetime", "unsafe impl<'a, const N: usize> Sync for Words<'a, N> {}", []),
            ("another trait", "unsafe impl<T> PreemptOff for Guard<'_, T> {}", []),
            ("a comment", "// unsafe impl<T> Sync for Cell<T> {}", []),
        ]:
            eq("unbounded, " + name, unbounded(src), want)
        cell = "a/src/cell.rs"
        put(root, cell, "// SAFETY: fixture.\nunsafe impl<T> Sync for Cell<T> {}\n")
        eq("a new one is a problem", len(unbounded_impls(root, [cell], frozenset())), 1)
        eq("a listed one is not", unbounded_impls(root, [cell], frozenset({cell + ":Cell"})), [])
        track()
        eq("the check reads every tracked file", len(scan(root)[2]), 1)
        put(root, cell, "// SAFETY: fixture.\nunsafe impl<T: Send> Sync for Cell<T> {}\n")
        eq("a listed one that got its bound is", len(unbounded_impls(root, [cell], frozenset({cell + ":Cell"}))), 1)
        os.remove(os.path.join(root, cell))
        track()

        cur, unchecked, problems = scan(root)
        eq("per area", cur, {"ka": {"undoc": 1, "bare": 1}, "other": {"undoc": 0, "bare": 1}})
        eq("checked by workspace, attribute; outside workspace not", unchecked, {"a": 1, "x": 1})
        eq("no problems", problems, [])
        eq("missing baseline fails", run(), 1)
        eq("first update", run("--update"), 0)
        eq("equal passes", run(), 0)
        put(root, "a/src/lib.rs", "pub unsafe fn f(p: *const u8) -> u8 { *p }\nfn g() { unsafe { h() } }\n"
                                  "fn k() { unsafe { h() } }\n")
        eq("new undocumented block fails", run(), 1)
        eq("update refuses a rise", run("--update"), 1)
        put(root, "a/src/lib.rs", "pub unsafe fn f(p: *const u8) -> u8 { *p }\nfn g() {\n    // SAFETY: x\n"
                                  "    unsafe { h() }\n}\n")
        eq("documented block is stale", run(), 1)
        eq("update lowers", run("--update"), 0)
        eq("lowered passes", run(), 0)
        put(root, "a/Cargo.toml", '[package]\nname = "a"\n[lints]\nworkspace = true\n')
        eq("crate taking the rule drops its bare fns", scan(root)[0], {"other": {"undoc": 0, "bare": 1}})
        run("--update")
        put(root, "a/Cargo.toml", '[package]\nname = "a"\n')
        eq("dropping the rule fails", run(), 1)
        put(root, "a/Cargo.toml", '[package]\nname = "a"\n[lints]\nworkspace = true\n')
        put(root, "d/Cargo.toml", '[package]\nname = "d"\n')
        eq("member with no unsafe fn and no rule", scan(root)[2],
           ["d/Cargo.toml: no unsafe fn and no rule: add [lints] workspace = true"])
        eq("so it fails", run(), 1)
        put(root, "shared/t.rs", '#[cfg(test)]\nunsafe fn t() {}\n')
        put(root, "d/src/lib.rs", 'pub fn f() {}\n#[path = "../../shared/t.rs"]\nmod t;\n')
        track()
        eq("a test or #[path] unsafe fn exempts it", scan(root)[2], [])
        put(root, "d/Cargo.toml", '[package]\nname = "d"\n[lints]\nworkspace = true\n')
        put(root, "Cargo.toml", ws.replace('"deny"', '"warn"'))
        eq("root without deny", scan(root)[2][:1], [f"Cargo.toml: [workspace.lints.rust] {LINT} must be deny"])
        eq("and workspace crates fall back to unchecked", sorted(scan(root)[1]), ["a", "b", "x"])
        put(root, "Cargo.toml", ws.replace("undocumented_unsafe_blocks", "other"))
        eq("root without the clippy lint", scan(root)[2], ["Cargo.toml: [workspace.lints.clippy] "
                                                           "undocumented_unsafe_blocks is missing"])
        put(root, "Cargo.toml", ws)
        put(root, "tools/lint/areas/kb/unsafe_rule.tsv", HEADER + "ka\t0\t0\n")
        try:
            eq("row in the wrong area", read_baseline(root)[1][:1] != [], True)
        except SystemExit:
            fails.append("misplaced row read as a duplicate")
        put(root, "tools/lint/areas/kb/unsafe_rule.tsv", HEADER + "other\t0\t1\n")
        try:
            read_baseline(root)
            fails.append("a row in two areas accepted")
        except SystemExit:
            pass
        os.remove(os.path.join(root, "tools/lint/areas/kb/unsafe_rule.tsv"))
        put(root, "tools/lint/areas/ka/unsafe_rule.tsv", HEADER + "ka\tx\t0\n")
        try:
            read_baseline(root)
            fails.append("malformed row accepted")
        except SystemExit:
            pass
    if fails:
        print("unsafe_rule self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("unsafe_rule self-test ok")
    return 0


def main(root=ROOT):
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    if args == ["--update"]:
        return update(root)
    if args == ["--report"]:
        return report(root)
    if args:
        print(__doc__)
        return 2
    return check(root)


if __name__ == "__main__":
    sys.exit(main())
