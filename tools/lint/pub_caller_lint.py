#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A `pub fn`, `pub const` or `pub static` of a workspace crate that no non-test code names.

  pub_caller_lint.py              the items, one per line; exit 1 when any
  pub_caller_lint.py --self-test  the canary: a seeded dead item is reported, a used one is not

A name counts as used when it appears as a word, strings included, in a tracked source outside
the test trees and #[cfg(test)] items more often than it is defined, so a generator or macro that
spells the name hides it. Skipped: extern items, items with a link or entry attribute, macro
bodies, `main`, and the rows of tools/lint/pub_caller_allow.tsv (path, TAB, name, TAB, reason).
"""
import collections
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from api_surface import clean, match_close  # noqa: E402

ALLOW = "tools/lint/pub_caller_allow.tsv"
DEF_DIRS = ("arch/", "crates/", "kernel/", "micro/", "sdk/driver/", "userspace/")
REF_EXT = (".rs", ".S", ".s", ".ld", ".c", ".h", ".py")
TEST = re.compile(r"(^|/)(tests|benches|examples|fuzz)/|(^|/|_)tests?\.rs$")
WORD = re.compile(r"[A-Za-z_]\w*")
ITEM = re.compile(r"\bpub\s+(?:(?:const|unsafe|async)\s+)*(fn|const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)")
DEFN = re.compile(r"\b(?:fn|const|static(?:\s+mut)?)\s+([A-Za-z_]\w*)")
CFG_TEST = re.compile(r"#\[cfg\(test\)\]")
SKIP_BODY = re.compile(r"\bmacro_rules!\s*\w+\s*|\bextern\s+\"[^\"]*\"\s*(?=\{)")
ATTRS = re.compile(r"(?:#!?\[[^\]]*\]\s*)*$")
LINK = re.compile(r"no_mangle|export_name|link_section|\bused\b|_handler\b|global_allocator|naked|proc_macro|\bentry\b")


def blank(text, mask, starts, item):
    """text with each bracketed body after a match of starts blanked; with item, the item after it."""
    out = list(text)
    for m in starts.finditer(mask):
        i = m.end()
        if item:
            j = min((k for k in (mask.find("{", i), mask.find(";", i)) if k >= 0), default=len(mask))
            end = match_close(mask, j) if mask[j:j + 1] == "{" else j + 1
        else:
            end = match_close(mask, i)
        out[m.start():end] = [c if c == "\n" else " " for c in out[m.start():end]]
    return "".join(out)


def scan(root, paths):
    """(definitions [(path, line, kind, name)], word counts, definition counts) over the non-test paths."""
    refs, defs, items = collections.Counter(), collections.Counter(), []
    for p in paths:
        if not p.endswith(REF_EXT) or TEST.search(p) or p.startswith("third_party/"):
            continue
        with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
            src = f.read()
        if p.endswith(".rs"):
            code, mask = clean(src)
            code, mask = blank(code, mask, CFG_TEST, True), blank(mask, mask, CFG_TEST, True)
            defs.update(DEFN.findall(code))
            if p.startswith(DEF_DIRS):
                bare = blank(mask, mask, SKIP_BODY, False)
                for m in ITEM.finditer(bare):
                    attrs = ATTRS.search(bare[max(0, m.start() - 400):m.start()]).group(0)
                    if not LINK.search(attrs) and m.group(2) != "main":
                        items.append((p, bare.count("\n", 0, m.start()) + 1, m.group(1), m.group(2)))
            src = code
        refs.update(WORD.findall(src))
    return items, refs, defs


def allowed(root):
    rows = set()
    with open(os.path.join(root, ALLOW), encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if line.strip() and not line.startswith("#"):
                p = line.rstrip("\n").split("\t")
                if len(p) != 3 or not p[2].strip():
                    raise SystemExit(f"{ALLOW}:{n}: want path, name and a reason")
                rows.add((p[0], p[1]))
    return rows


def findings(root, paths):
    items, refs, defs = scan(root, paths)
    allow = allowed(root)
    return [f"{p}:{line}: pub {kind} {name} has no non-test caller" for p, line, kind, name in items
            if refs[name] <= defs[name] and (p, name) not in allow]


FIXTURE = {
    "crates/a/src/lib.rs": "pub fn used() {}\npub fn dead() {}\npub const DEAD_K: u32 = 1;\n"
                           "#[no_mangle]\npub extern \"C\" fn exported() {}\n#[unsafe(no_mangle)]\npub fn linked() {}\n"
                           "pub fn kept() {}\nmacro_rules! m { () => { pub fn in_macro() {} } }\n"
                           "#[cfg(test)]\nmod t { fn x() { super::dead(); } }\n",
    "crates/b/src/lib.rs": "// dead\nfn f() { a::used(); }\nconst S: &str = \"generated_by_name\";\n",
    "crates/b/src/gen.rs": "pub fn generated_by_name() {}\n",
    "tests/host/t/src/lib.rs": "fn g() { let _ = a::DEAD_K; }\n",
    ALLOW: "# path\tname\treason\ncrates/a/src/lib.rs\tkept\tcalled from assembly\n",
}


def self_test():
    with tempfile.TemporaryDirectory() as root:
        for rel, text in FIXTURE.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                f.write(text)
        bad = findings(root, list(FIXTURE))
        with open(os.path.join(root, "crates/b/src/lib.rs"), "a", encoding="utf-8") as f:
            f.write("fn h() -> u32 { a::dead(); a::DEAD_K }\n")
        clean_run = findings(root, list(FIXTURE))
    want = ["crates/a/src/lib.rs:2: pub fn dead has no non-test caller",
            "crates/a/src/lib.rs:3: pub const DEAD_K has no non-test caller"]
    if bad != want or clean_run:
        print(f"pub_caller_lint: self-test FAILED: {bad} / {clean_run}")
        return 1
    print("pub_caller_lint: self-test: ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    root = azos_tools.ROOT
    paths = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    out = findings(root, paths)
    print("\n".join(out) or "pub_caller_lint: every pub item has a non-test caller")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
