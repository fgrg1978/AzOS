#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: the size of an ABI struct is `size_of`, never a number. A struct that grows leaves a number behind that still compiles.

The structs are the `repr(C)` ones of crates/core/abi/src. Comments and strings are removed before the rules look.
  S1  `chunks*(N)` or `step_by(N)`, N a number above 8, in crates/core/abi/src, or in a function that names an ABI struct.
  S2  a number that is the size of an ABI struct, added or multiplied in an expression that also names the size of a
      block with a tail (`SPAWN_REQ_SIZE`, `STARTUP_BLOCK_SIZE`, `size_of::<an ABI struct>()`).
A run of words (`chunks_exact(8)`) is not a struct. A number behind a constant of another name is not seen.

  abi_stride_lint.py [--self-test]
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
ABI = "crates/core/abi/src/"
DIRS = ("crates/", "userspace/", "micro/", "kernel/", "tests/", "arch/", "sdk/")

STRUCT = re.compile(r"#\[repr\(C[^\]]*\)\]\s*(?:#\[[^\]]*\]\s*)*pub struct (\w+)")
SIZE = re.compile(r"size_of::<(\w+)>\(\)\s*==\s*(\d+)")
CHUNK = re.compile(r"\b(?:r?chunks(?:_exact)?(?:_mut)?|step_by)\(\s*(\d+)\s*\)")
FN = re.compile(r"\bfn\s+\w+")
BASE = r"\b(?:SPAWN_REQ_SIZE|STARTUP_BLOCK_SIZE|SPAWN_REQ_MIN_SIZE|STARTUP_MIN_SIZE)\b"
NOISE = re.compile(r'b?"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*', re.S)


def strip(text):
    return NOISE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def lineno(text, pos):
    return text.count("\n", 0, pos) + 1


def abi_structs(texts):
    names, sizes = set(), {}
    for t in texts:
        names |= set(STRUCT.findall(t))
        sizes.update((n, int(v)) for n, v in SIZE.findall(t))
    return names, {v for n, v in sizes.items() if n in names and v > 8}


def scan(path, text, names, sizes):
    t = strip(text)
    out = []
    starts = [m.start() for m in FN.finditer(t)] + [len(t)]
    one = "|".join(sorted(names))
    named = re.compile(r"\b(?:%s)\b" % one)
    for m in CHUNK.finditer(t):
        if int(m.group(1)) <= 8:
            continue
        begin = max((s for s in starts if s <= m.start()), default=0)
        end = min(s for s in starts if s > m.start())
        if path.startswith(ABI) or named.search(t, begin, end):
            out.append((lineno(t, m.start()), "S1", m.group(0)))
    base = re.compile(BASE + r"|size_of::<(?:\w+::)*(?:%s)>\(\)" % one)
    size = "|".join(map(str, sorted(sizes)))
    # `32 * size_of::<X>()` counts entries.
    count = r"(?!\s*\*\s*(?:\w+::)*size_of::<)"
    number = re.compile(r"[+*]\s*(?:%s)\b(?!\s*\.\.)%s|\b(?:%s)\b%s\s*[+*]" % (size, count, size, count))
    pos = 0
    # An expression ends at `;`, `,` or a brace. A layout assertion states the numbers on purpose.
    for part in re.split(r"([;,{}])", t):
        if base.search(part) and "assert" not in part:
            for m in number.finditer(part):
                out.append((lineno(t, pos + m.start()), "S2", " ".join(m.group(0).split())))
        pos += len(part)
    return out


def tree():
    files = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "--", *[d + "*.rs" for d in DIRS]],
                           check=True, capture_output=True, text=True).stdout.split("\0")
    texts = {}
    for f in files:
        full = os.path.join(ROOT, f)
        if f and os.path.isfile(full):
            with open(full, encoding="utf-8", errors="replace") as h:
                texts[f] = h.read()
    return texts


def run():
    texts = tree()
    names, sizes = abi_structs(v for k, v in texts.items() if k.startswith(ABI))
    if len(names) < 5 or len(sizes) < 3:
        print("abi_stride_lint: found %d ABI structs and %d sizes: the scan is broken" % (len(names), len(sizes)))
        return 1
    bad = [(f, *b) for f, text in sorted(texts.items()) for b in scan(f, text, names, sizes)]
    for f, line, rule, what in bad:
        print("%s:%d: %s `%s`: the size of an ABI struct as a number; use size_of" % (f, line, rule, what))
    if not bad:
        print("abi_stride_lint: ok (%d files, %d structs)" % (len(texts), len(names)))
    return 1 if bad else 0


def self_test():
    abi = "#[repr(C)]\n#[derive(Clone)]\npub struct Entry { a: u64 }\nconst _: () = assert!(size_of::<Entry>() == 24);\n"
    names, sizes = abi_structs([abi])
    assert (names, sizes) == ({"Entry"}, {24})
    red = {
        "S1": [(ABI + "x.rs", "fn f(o: &mut [u8]) { for b in o.chunks_exact_mut(16) {} }"),
               ("userspace/a.rs", "fn f(o: &[u8]) { o.chunks_exact(24).map(|e| Entry::from_bytes(e)) }")],
        "S2": [("userspace/a.rs", "fn f() { let s = [0u8; SPAWN_REQ_SIZE + 24 + NAME_MAX]; }"),
               ("userspace/a.rs", "const C: usize = SPAWN_REQ_SIZE + MAX * 24 + ARGV;"),
               ("tests/a.rs", "fn f() { let n = size_of::<abi::Entry>() + 24; }")],
    }
    green = [("userspace/a.rs", "fn f(o: &[u8]) { o.chunks_exact(24) }\nfn g(e: Entry) {}"),
             ("userspace/a.rs", "fn f(e: Entry, o: &[u8]) { o.chunks_exact(8) }"),
             ("userspace/a.rs", "fn f() { let s = SPAWN_REQ_SIZE + MAX * size_of::<Entry>(); }"),
             ("userspace/a.rs", "fn f() { let s = SPAWN_REQ_SIZE + 24 * core::mem::size_of::<Entry>(); }"),
             ("userspace/a.rs", "// SPAWN_REQ_SIZE + 24\nfn f() { let s = N + 24; }"),
             (ABI + "x.rs", abi)]
    for rule, cases in red.items():
        for path, text in cases:
            got = [r for _, r, _ in scan(path, text, names, sizes)]
            if got != [rule]:
                print("abi_stride_lint: self-test: %s missed in %r: %r" % (rule, text, got))
                return 1
    for path, text in green:
        got = scan(path, text, names, sizes)
        if got:
            print("abi_stride_lint: self-test: false finding in %r: %r" % (text, got))
            return 1
    print("abi_stride_lint: self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if "--self-test" in sys.argv[1:] else run())
