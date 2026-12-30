#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: every runtime hook of the kernel is in tools/lint/areas/*/hooks.tsv, with who installs it.

A hook is a seam a lower crate leaves for the layer above to fill at run time:

  * a function `set_*hook(s)`, `set_*sink(s)`, `install_*hook(s)`, `install_*sink`
    or `register_*sink` (a free function, or a method with no `self`; the
    `_for_test` ones are test harness and not counted), and
  * a `static NAME` declared inside `azos_common::ro_hook! { }`.

The table has one row per hook, `FILE<TAB>NAME<TAB>INSTALLERS<TAB>KIND<TAB>NOTE`, in the
file of the area that owns FILE (a row in another area's file fails):
the file that defines it, its name, the files that install it (comma
separated; `-` when only its own file does), and what it is meant to become.

  trait-pending  the seam becomes a trait of a contract crate; NOTE names it
  const          it stays a function pointer; NOTE says why a trait does not fit
  extension      an extension (robot, hypervisor, ...) fills it; NOTE names it

An installer is a file that calls the function or sets the static (`NAME.set(`).
A file's own `static NAME` outside `ro_hook!` hides a hook of that name from its
bare `NAME.set(`.
When two hooks share a name, a call qualified by the defining module (or made
inside the defining crate) is charged to that hook; a call that cannot be told
apart is charged to every hook of the name, so no installer goes unseen.

Fails: a hook that has no row; a file that installs a hook and is not in its
row; an unknown KIND or an empty NOTE; a malformed line. A row whose hook is
gone, or that names an installer that no longer installs it, only passes with
a note: the table may only shrink without a review.

Scope: `.rs` files of arch/, crates/, kernel/ and micro/ outside `tests/`
directories.

  python3 tools/lint/hooks_lint.py               check (the gate row)
  python3 tools/lint/hooks_lint.py --strict      a stale row (hook gone, installer gone) fails too
  python3 tools/lint/hooks_lint.py --list        every hook and its installers (the table's source)
  python3 tools/lint/hooks_lint.py --self-test   the lint's own canaries
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402

ROOT = azos_tools.ROOT
TABLE = "tools/lint/hooks.tsv"
KINDS = ("trait-pending", "const", "extension")
SCAN_ROOTS = ("arch", "crates", "kernel", "micro")

FN_RE = re.compile(r"^[ \t]*pub(?:\([a-z]+\))?[ \t]+(?:unsafe[ \t]+)?fn[ \t]+"
                   r"((?:set|install|register)_\w*?(?:hook|hooks|sink|sinks)\w*)[ \t]*(?:<[^>]*>)?\(([^)]*)", re.M)
# The body holds statics and no braces, on one line or many.
RO_RE = re.compile(r"ro_hook!\s*\{([^{}]*)\}")
STATIC_RE = re.compile(r"static\s+(?:mut\s+)?(\w+)\s*:")
OWN_STATIC_RE = re.compile(r"^(?:pub(?:\([a-z]+\))?[ \t]+)?static[ \t]+(\w+)[ \t]*:", re.M)


def rust_files(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    for p in sorted(out.decode("utf-8", "replace").split("\0")):
        if p.endswith(".rs") and p.split("/")[0] in SCAN_ROOTS and "/tests/" not in p:
            yield p


def stems(path):
    """The names a caller may qualify this file's items with."""
    parts = path[:-3].split("/")
    base = parts[-1]
    if base == "mod":
        return {parts[-2]}
    if base == "lib" or base == "main":
        crate = parts[-3] if len(parts) > 2 and parts[-2] == "src" else parts[-2]
        crate = crate.replace("-", "_")
        return {crate, "azos_" + crate}
    return {base}


def crate_dir(path):
    return path.split("/src/")[0]


def strip_comments(t):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", t, flags=re.S)


def scan(root, files=None):
    """{(definer file, name): sorted installer files}."""
    texts = {}
    for p in (files if files is not None else rust_files(root)):
        with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
            texts[p] = f.read()
    hooks = []
    for p in texts:
        texts[p] = t = strip_comments(texts[p])
        if "hook" not in t and "sink" not in t:
            continue
        for m in FN_RE.finditer(t):
            if "self" not in m.group(2) and not m.group(1).endswith("_for_test"):
                hooks.append((p, m.group(1)))
        for m in RO_RE.finditer(t):
            hooks += [(p, s.group(1)) for s in STATIC_RE.finditer(m.group(1))]
    by_name = {}
    for p, n in hooks:
        by_name.setdefault(n, []).append(p)
    call = re.compile(r"(?<![\w])(?:(\w+)\s*::\s*)?(%s)(?![\w])\s*(\.\s*set\w*\s*)?\(" %
                      "|".join(sorted(map(re.escape, by_name), key=len, reverse=True)))
    out = {(p, n): set() for p, n in hooks}
    for q, t in texts.items():
        own = {s.group(1) for s in OWN_STATIC_RE.finditer(t)} - {n for p, n in hooks if p == q}
        for m in call.finditer(t):
            qual, name, dotset = m.groups()
            defs = by_name[name]
            if name.isupper() != bool(dotset) or (qual is None and (name in own or q in defs)):
                continue
            if len(defs) > 1:
                same = [d for d in defs if qual in stems(d)] or [d for d in defs if crate_dir(d) == crate_dir(q)]
                defs = same if len(same) == 1 else defs
            for d in defs:
                if d != q:
                    out[(d, name)].add(q)
    return {k: sorted(v) for k, v in out.items()}


def read_table(path):
    rows = {}
    for part, ln, parts in area_tables.rows(path):
        if len(parts) != 5 or not all(parts):
            raise ValueError(f"{part}:{ln}: malformed line {chr(9).join(parts)!r} "
                             "(want FILE<TAB>NAME<TAB>INSTALLERS<TAB>KIND<TAB>NOTE)")
        if parts[3] not in KINDS:
            raise ValueError(f"{part}:{ln}: kind {parts[3]!r} is not one of {', '.join(KINDS)}")
        key = (parts[0], parts[1])
        if key in rows:
            raise ValueError(f"{part}:{ln}: {parts[0]} {parts[1]} listed twice")
        rows[key] = (set(parts[2].split(",")) - {"-"}, parts[3], parts[4])
    return rows


def judge(found, rows, strict=False):
    """(errors, notes); when strict the notes are errors too."""
    errors, notes = [], []
    for (p, n), inst in sorted(found.items()):
        row = rows.get((p, n))
        if row is None:
            errors.append(f"{p}: hook {n} is not in {TABLE}")
            continue
        for q in inst:
            if q not in row[0]:
                errors.append(f"{q}: installs {n} ({p}) and is not in its row of {TABLE}")
    for (p, n), (inst, _, _) in sorted(rows.items()):
        if (p, n) not in found:
            notes.append(f"{p} {n}: gone from the tree")
        else:
            for q in sorted(inst - set(found[(p, n)])):
                notes.append(f"{p} {n}: {q} no longer installs it")
    if strict:
        errors += [f"{x} (strict: drop the row or the installer)" for x in notes]
    return errors, notes


def self_test():
    fails = 0

    def report(name, ok):
        nonlocal fails
        fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")

    def put(root, rel, text):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as h:
            h.write(text)

    def tree(td, extra=None):
        put(td, "crates/core/a/src/lib.rs",
            "pub fn set_tick_hook(f: fn()) {}\n// pub fn set_doc_hook(f: fn()) {}\n"
            "pub fn set_x_for_test(f: fn()) {}\nimpl S { pub fn set_sink(&mut self, f: fn()) {} }\n"
            "azos_common::ro_hook! {\n    /// doc\n    static WAKE_HOOK: fn(u32);\n}\n")
        put(td, "kernel/src/boot/early.rs", "fn boot() { azos_a::set_tick_hook(f); WAKE_HOOK.set(g); }\n")
        put(td, "crates/core/a/tests/it.rs", "fn t() { set_tick_hook(f); }\n")
        for rel, text in (extra or {}).items():
            put(td, rel, text)
        subprocess.run(["git", "init", "-q", td], check=True)
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)

    with tempfile.TemporaryDirectory() as td:
        tree(td)
        found = scan(td)
        report("fn, static, and their installers are found",
               found == {("crates/core/a/src/lib.rs", "set_tick_hook"): ["kernel/src/boot/early.rs"],
                         ("crates/core/a/src/lib.rs", "WAKE_HOOK"): ["kernel/src/boot/early.rs"]})
        rows = {("crates/core/a/src/lib.rs", "set_tick_hook"): ({"kernel/src/boot/early.rs"}, "trait-pending", "T"),
                ("crates/core/a/src/lib.rs", "WAKE_HOOK"): ({"kernel/src/boot/early.rs"}, "const", "c")}
        errs, notes = judge(found, rows)
        report("a listed hook with its installer passes", not errs and not notes)

        errs, _ = judge(found, {k: v for k, v in rows.items() if k[1] != "set_tick_hook"})
        report("a new set_*hook not in the table goes red", errs == [f"crates/core/a/src/lib.rs: hook set_tick_hook is not in {TABLE}"])

        errs, _ = judge(found, {k: v for k, v in rows.items() if k[1] != "WAKE_HOOK"})
        report("a new ro_hook! static not in the table goes red", len(errs) == 1 and "WAKE_HOOK" in errs[0])

        put(td, "kernel/src/other.rs", "fn late() { azos_a::set_tick_hook(h); }\n")
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        errs, _ = judge(scan(td), rows)
        report("an installer outside its row goes red", errs == [f"kernel/src/other.rs: installs set_tick_hook (crates/core/a/src/lib.rs) and is not in its row of {TABLE}"])

        os.unlink(os.path.join(td, "kernel/src/other.rs"))
        os.unlink(os.path.join(td, "kernel/src/boot/early.rs"))
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        errs, notes = judge(scan(td), rows)
        report("a row whose installer is gone passes with a note", not errs and len(notes) == 2)
        errs, _ = judge(scan(td), rows, strict=True)
        report("strict: a row whose installer is gone goes red", len(errs) == 2 and "strict" in errs[0])

        put(td, "crates/core/b/src/lib.rs", "pub fn set_tick_hook(f: fn()) {}\n")
        put(td, "kernel/src/boot/late.rs", "fn l() { b::set_tick_hook(f); set_tick_hook(f); }\n")
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        f2 = scan(td)
        report("a shared name is attributed by its module, an unqualified call to both",
               f2[("crates/core/b/src/lib.rs", "set_tick_hook")] == ["kernel/src/boot/late.rs"]
               and f2[("crates/core/a/src/lib.rs", "set_tick_hook")] == ["kernel/src/boot/late.rs"])
        put(td, "kernel/src/boot/late.rs", "fn l() { azos_b::set_tick_hook(f); }\n")
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        f3 = scan(td)
        report("a qualified call is charged to one hook only",
               f3[("crates/core/b/src/lib.rs", "set_tick_hook")] == ["kernel/src/boot/late.rs"]
               and f3[("crates/core/a/src/lib.rs", "set_tick_hook")] == [])

        put(td, "arch/x/src/ipi.rs", "static WAKE_HOOK: Mask = Mask::new();\nfn wake(c: usize) { WAKE_HOOK.set(c); }\n")
        put(td, "arch/x/src/far.rs", "static WAKE_HOOK: Mask = Mask::new();\nfn wake() { azos_a::WAKE_HOOK.set(g); }\n")
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        report("a file that sets its own static of the name installs nothing, and a qualified set still counts",
               scan(td)[("crates/core/a/src/lib.rs", "WAKE_HOOK")] == ["arch/x/src/far.rs"])

        put(td, "arch/x/src/one.rs", "azos_common::ro_hook! { static ONE_HOOK: fn(); }\nstatic COUNT: u32 = 0;\n"
            "pub fn set_one_hooks(f: fn()) {}\nfn x() {\n}\n")
        put(td, "arch/x/src/two.rs", "pub fn set_one_hooks(f: fn()) {}\n")
        subprocess.run(["git", "-C", td, "add", "-A"], check=True)
        f4 = scan(td)
        report("a one-line ro_hook! takes its own statics only",
               ("arch/x/src/one.rs", "ONE_HOOK") in f4 and ("arch/x/src/one.rs", "COUNT") not in f4)
        report("a file that defines the name installs no namesake",
               f4[("arch/x/src/one.rs", "set_one_hooks")] == [] and f4[("arch/x/src/two.rs", "set_one_hooks")] == [])
        put(td, "MAINTAINERS.tsv", "**\tbuild-gate\ncrates/core/b/**\tb\n")
        put(td, "tools/lint/areas/build-gate/hooks.tsv", "crates/core/b/src/lib.rs\tH\t-\tconst\tn\n")
        report("a row placed in an area that does not own its file goes red",
               len(area_tables.misplaced(td, TABLE, lambda fields: fields[:1])) == 1)
        tbl = os.path.join(td, "t.tsv")
        for bad in ("a\tb\tc\ttrait-pending\n", "a\tb\t-\tmaybe\tn\n", "a\tb\t-\tconst\tn\na\tb\t-\tconst\tn\n"):
            put(td, "t.tsv", bad)
            try:
                read_table(tbl)
                report(f"a bad table {bad!r} is an error", False)
            except ValueError:
                report(f"a bad table {bad!r} is an error", True)
    return fails


def main(argv):
    if "--self-test" in argv:
        n = self_test()
        print("self-test:", "FAIL" if n else "ok")
        return 1 if n else 0
    try:
        found = scan(ROOT)
        if "--list" in argv:
            for (p, n), inst in sorted(found.items()):
                print(f"{p}\t{n}\t{','.join(inst) or '-'}")
            return 0
        rows = read_table(os.path.join(ROOT, TABLE))
        wrong = area_tables.misplaced(ROOT, TABLE, lambda fields: fields[:1])
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"hooks_lint: {e}")
        return 2
    errors, notes = judge(found, rows, "--strict" in argv)
    errors = wrong + errors
    if errors:
        for e in errors[:20]:
            print(e)
        print(f"a runtime hook is a contract change: add its row to tools/lint/areas/<owner of FILE>/hooks.tsv with the trait it becomes "
              "(trait-pending), why it stays a function (const) or the extension that fills it")
        return 1
    print(f"hooks_lint: {len(found)} hooks, every one listed"
          + (f"; {len(notes)} rows are stale: {notes[0]}" if notes else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
