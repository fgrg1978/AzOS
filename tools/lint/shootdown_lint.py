#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: every invalidation that waits for other CPUs goes through `azos_mm::shoot`, where lockdep orders it as a wait.

A call straight to the ISA is a wait lockdep never hears of: a raw lock held around it hangs the machine with no report.
The code of an ISA (`arch/`, `kernel/src/entry/<isa>/`) is below the wrapper and calls what it likes.

  python3 tools/lint/shootdown_lint.py               check
  python3 tools/lint/shootdown_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
WRAPPER = "crates/core/mm/src/shoot.rs"
WAITS = ("tlb_shootdown", "flush_tlb_page_all", "icache_sync_all")
CALL = re.compile(r"(?:\.|::)\s*(" + "|".join(WAITS) + r"|shootdown_kernel)\s*\(")


def strip(src):
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def calls(path, src):
    code = strip(src)
    return [f"{path}:{code.count(chr(10), 0, m.start(1)) + 1}: {m.group(1)}() goes round azos_mm::shoot, so lockdep does not see the wait"
            for m in CALL.finditer(code)]


def wrapped(src):
    """Each wait the wrapper sends is between `SHOOT.enter()` and `SHOOT.leave()`, but where the ISA waits for nobody."""
    out, seen = [], set()
    for body in re.split(r"\bfn\s+", strip(src))[1:]:
        name = re.match(r"\w+", body).group(0)
        for m in CALL.finditer(body):
            seen.add(m.group(1))
            before, after = body[:m.start()], body[m.end():]
            if "SHOOT.enter()" in before and "SHOOT.leave()" in after or "tlb_remote_flush_masked_ok()" in before:
                continue
            out.append(f"{WRAPPER}: {name} calls {m.group(1)}() and does not tell lockdep")
    return out + [f"{WRAPPER}: {w}() is not wrapped: the lint's table is stale" for w in WAITS if w not in seen]


def check():
    errs = []
    for top in ("crates", "kernel/src"):
        for path in sorted(glob.glob(os.path.join(ROOT, top, "**/*.rs"), recursive=True)):
            rel = os.path.relpath(path, ROOT)
            if rel == WRAPPER or rel.startswith("kernel/src/entry/"):
                continue
            with open(path) as f:
                errs += calls(rel, f.read())
    with open(os.path.join(ROOT, WRAPPER)) as f:
        return errs + wrapped(f.read())


def self_test():
    assert calls("x.rs", "fn f() { ARCH.icache_sync_all(); }") != [], "a direct call is found"
    assert calls("x.rs", "fn f() { azos_arch::ARCH\n    .tlb_shootdown(r, v, l); }") != [], "and across a line break"
    assert calls("x.rs", "// ARCH.icache_sync_all()\nfn icache_sync_all(&self) {}") == [], "a comment and a definition are no calls"
    assert calls("x.rs", "fn f() { crate::shoot::code(); ARCH.flush_tlb_page(va); }") == [], "the wrapper and a local flush are accepted"
    one = "fn {0}() {{ SHOOT.enter(); ARCH.{0}(); SHOOT.leave(); }}\n"
    good = "".join(one.format(w) for w in WAITS)
    assert wrapped(good) == [], "a wrapper that tells lockdep is accepted"
    assert wrapped(good.replace("SHOOT.enter(); ARCH.icache", "ARCH.icache")) != [], "one that does not is found"
    assert wrapped(one.format(WAITS[0])) != [], "a wait with no wrapper is found"
    masked = "fn m() { if ARCH.tlb_remote_flush_masked_ok() { ARCH.flush_tlb_page_all(va); } }\n"
    assert wrapped(good + masked) == [], "an ISA that waits for nobody is accepted"
    print("self-test ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
        sys.exit(0)
    errs = check()
    for e in errs:
        print(e)
    sys.exit(1 if errs else 0)
