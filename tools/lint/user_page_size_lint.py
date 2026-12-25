#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""user_page_size_lint.py: ring 3 has no page size of its own.

A program built with a page constant rounds and counts wrongly on a kernel of
another granule: the lengths it maps, and the size it reads from an object's
page count. The one source is `azos_rt_core::page` (`azos_libsys::page_size`),
read from the running kernel. Two rules over the Rust sources of ring 3:

  constant  no `PAGE_SIZE`, `PAGE_FLOOR`, `PAGE_SHIFT` or `AZOS_PAGE_SIZE`
            in code (`VDSO_PAGE_SIZE_MIN` and `_MAX` are the ABI's range)
  literal   no rounding or counting of pages by a written 4096

  user_page_size_lint.py              check the tree
  user_page_size_lint.py --self-test  the lint's own canaries
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from host_cfg_features import strip_comments  # noqa: E402

SCAN = ("userspace", "sdk", "crates/core/libsys", "crates/core/libsys-macros", "crates/core/stdrt", "crates/core/rt-core")
# A move out of these paths must not leave the lint reading nothing.
FILES_MIN = 200
CONSTANT = re.compile(r"\b(?:AZOS_PAGE_SIZE|PAGE_(?:SIZE|FLOOR|SHIFT))\b")
LITERAL = re.compile(r"\b(?:div_ceil|(?:checked_)?next_multiple_of|(?:saturating|checked)_mul)\(\s*(?:4096|4_096|0x1000)(?:_?[ui]\w+)?\s*\)")


def findings(text):
    """(line, why) of every page constant in the code of `text`."""
    code = strip_comments(text)
    for rx, why in ((CONSTANT, "a page constant"), (LITERAL, "pages counted by a literal")):
        for m in rx.finditer(code):
            yield text.count("\n", 0, m.start()) + 1, f"{why}, `{m.group(0)}`: use the running kernel's (`azos_libsys::page_size`)"


def sources(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", *SCAN], capture_output=True, text=True, check=True).stdout
    return [p for p in out.split("\0") if p.endswith(".rs") and os.path.isfile(os.path.join(root, p))]


def check(root):
    files = sources(root)
    bad = 0
    if len(files) < FILES_MIN:
        print(f"user_page_size_lint: FAIL only {len(files)} ring-3 sources found under {', '.join(SCAN)}")
        bad = 1
    for path in files:
        with open(os.path.join(root, path), encoding="utf-8", errors="replace") as f:
            for line, why in findings(f.read()):
                print(f"user_page_size_lint: FAIL {path}:{line}: {why}")
                bad += 1
    if not bad:
        print(f"user_page_size_lint: ok, {len(files)} files scanned")
    return bad


def self_test():
    cases = [
        ("let n = pages * sys::PAGE_SIZE;", 1),
        ("use azos_libsys::{mem::Prot, PAGE_SIZE};", 1),
        ("const PAGE: u64 = 1 << azos_limits::PAGE_SHIFT;", 1),
        ("pub use azos_abi::vdso::PAGE_FLOOR as PAGE;", 1),
        ('const P: Option<&str> = option_env!("AZOS_PAGE_SIZE");', 1),
        ("let n = len.div_ceil(4096);", 1),
        ("let n = len.next_multiple_of( 0x1000 );", 1),
        ("if pages.saturating_mul(4096_usize) < len {}", 1),
        ("// one PAGE_SIZE\nlet n = PAGE_SIZE;", 1),
        ("let n = pages * sys::page_size();", 0),
        ("assert!(BYTES >= azos_abi::vdso::VDSO_PAGE_SIZE_MAX);", 0),
        ("// rounds to PAGE_SIZE, or div_ceil(4096)", 0),
        ("const BATCH: usize = 4096;", 0),
        ("let bytes = len.div_ceil(512);", 0),
    ]
    bad = 0
    for text, want in cases:
        got = list(findings(text))
        if len(got) != want:
            print(f"user_page_size_lint: FAIL self-test: {text!r} gave {got}, wanted {want}")
            bad += 1
    if [n for n, _ in findings(cases[8][0])] != [2]:
        print("user_page_size_lint: FAIL self-test: the line number is not the constant's")
        bad += 1
    print("user_page_size_lint: self-test " + ("FAILED" if bad else "ok"))
    return bad


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(1 if self_test() else 0)
    if sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(1 if check(azos_tools.ROOT) else 0)
