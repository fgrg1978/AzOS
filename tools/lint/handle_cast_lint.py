#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a capability handle is read from a register word and cut into fields in one place, crates/core/abi/src/cap.rs.

Every finding fails. Comments are removed before the rules look.
  R1  `CapHandle::from_raw(` or `CapHandle(` with ` as u32` inside: the high half of a word is dropped.
  R2  `u32::try_from(` of a handle word next to `from_raw`, `admit`, `endpoint_dest` or `CapHandle`: a second decoder.
  R3  Raw handle accessors cast to u32, u16, u8 or i32; `.as_raw()`, `.to_wire()` or `.to_word()` cast to i64
      (a handle returned as a syscall word is `to_ret()`).
  R4  `.slot()` or `.generation()` cast to u16 or u8; in the caps and decision provenance code also ` as u16` of
      `i`, `slot` or `idx`.
  R5  `.slot()` or `.generation()` under userspace/: only the kernel knows the layout.
  R6  `CapHandle(` as a constructor, or `.raw().0`: they keep the field public.
  R7  A cast of a HandleWord (including a renamed alias) to u32 or i32.
  R8  Kernel wire conversions outside the syscall handle boundary.

  handle_cast_lint.py [--self-test]
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
HOME = "crates/core/abi/src/cap.rs"
DIRS = ("crates/", "userspace/", "micro/", "kernel/", "tests/", "arch/", "sdk/", "tools/", "formal/")
RULES = ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8")

R1 = re.compile(r"\bCapHandle(?:::from_raw)?\([^;\n]*\bas\s+u32\b")
R2 = re.compile(r"\bu32::try_from\(\s*&?(?:cap_raw|ep_raw|port_raw|dir_raw|handle|cap|h|a0)\b")
R2_NEAR = re.compile(r"\b(?:from_raw|admit|endpoint_dest|CapHandle)\b")
R3 = re.compile(r"\.(?:as_raw|raw|into_raw|to_wire|to_word)\(\)\s+as\s+(?:u32|u16|u8|i32)\b|\.(?:as_raw|to_wire|to_word)\(\)\s+as\s+i64\b")
R4 = re.compile(r"\.(?:slot|generation)\(\)\s+as\s+(?:u16|u8)\b")
R4_IDX = re.compile(r"\b(?:i|slot|idx)\s+as\s+u16\b")
R5 = re.compile(r"\.(?:slot|generation)\(\)")
R6 = re.compile(r"(?<!struct )\bCapHandle\((?!pub\b)|\.raw\(\)\.0\b")
R8 = re.compile(r"(?:\.|::)to_wire\s*\(|\bfrom_wire\s*\(")
R8_PATHS = ("crates/core/syscall/", "crates/core/ipc/", "crates/core/caps/", "crates/core/sched/", "kernel/")
R8_HOME = "crates/core/syscall/src/caps.rs"
R4_IDX_PATHS = ("crates/core/caps/src/", "crates/core/decision/src/prov.rs")


def strip(text):
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def lineno(text, pos):
    return text.count("\n", 0, pos) + 1


def word_casts(t):
    """Recognise explicitly typed words, including local type and import aliases."""
    aliases = {"HandleWord"}
    while True:
        types = "|".join(sorted(aliases))
        more = set(re.findall(r"\b(?:" + types + r")\s+as\s+(\w+)", t))
        more.update(re.findall(r"\btype\s+(\w+)\s*=\s*(?:\w+::)*(?:" + types + r")\b", t))
        if more <= aliases:
            break
        aliases.update(more)

    word_type = r"(?:\w+::)*(?:" + "|".join(sorted(aliases)) + r")\b"
    # Keep declaration names and fields as well as native-word accessors.
    names = set(re.findall(r"\b(\w+)\s*:\s*" + word_type, t))
    returns = set(re.findall(r"\bfn\s+(\w+)\s*\([^)]*\)\s*->\s*" + word_type, t))
    # A local bound to a typed word inherits the width.
    if returns:
        calls = r"(?:" + "|".join(sorted(returns)) + r")\([^;{}]*\)"
        names.update(re.findall(r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*" + calls + r"\s*;", t))
    while names:
        names_re = "|".join(sorted(names))
        more = set(re.findall(r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*\(*(?:" + names_re + r")\)*\s*;", t))
        if more <= names:
            break
        names.update(more)
    for m in re.finditer(r"\bas\s+(?:u32|i32)\b", t):
        prefix = t[:m.start()].rstrip()
        operand = re.search(r"\b(\w+)\s*\)*$", prefix)
        direct = operand and operand.group(1) in names
        call = any(re.search(r"\b" + fn + r"\([^;{}]*\)\s*$", prefix) for fn in returns)
        cast = re.search(r"\bas\s+" + word_type + r"\s*\)+$", prefix)
        if direct or call or cast:
            yield m


def scan_text(path, text):
    """[(rule, line)] of one file."""
    if path == HOME:
        return []
    t = strip(text)
    out = []
    for m in R1.finditer(t):
        out.append(("R1", lineno(t, m.start())))
    for m in R2.finditer(t):
        window = t[max(0, m.start() - 400): m.end() + 400]
        if R2_NEAR.search(window) and not re.match(r"\s*\.(?:to_wire|to_word)\(\)", t[m.end():]):
            out.append(("R2", lineno(t, m.start())))
    for m in R3.finditer(t):
        out.append(("R3", lineno(t, m.start())))
    for m in R4.finditer(t):
        out.append(("R4", lineno(t, m.start())))
    if path.startswith(R4_IDX_PATHS):
        for m in R4_IDX.finditer(t):
            out.append(("R4", lineno(t, m.start())))
    if path.startswith("userspace/"):
        for m in R5.finditer(t):
            out.append(("R5", lineno(t, m.start())))
    for m in R6.finditer(t):
        out.append(("R6", lineno(t, m.start())))
    if "HandleWord" in t:
        for m in word_casts(t):
            out.append(("R7", lineno(t, m.start())))
    if path.startswith(R8_PATHS) and path != R8_HOME:
        for m in R8.finditer(t):
            out.append(("R8", lineno(t, m.start())))
    return out


def counts(found):
    c = {}
    for path, rule, _ in found:
        c[(path, rule)] = c.get((path, rule), 0) + 1
    return c


def files():
    out = subprocess.run(["git", "ls-files", "*.rs"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if f.startswith(DIRS) and os.path.isfile(os.path.join(ROOT, f))]


def scan_tree():
    found = []
    for f in files():
        with open(os.path.join(ROOT, f), encoding="utf-8", errors="replace") as fh:
            found += [(f, r, n) for r, n in scan_text(f, fh.read())]
    return found


def judge(cur, base):
    """The refusals of the ratchet: a count above its baseline, or below it."""
    bad = []
    for key in sorted(set(cur) | set(base)):
        have, want = cur.get(key, 0), base.get(key, 0)
        if key[1] == "R8" and have:
            bad.append(f"{key[0]}: R8 wire conversion outside caps.rs")
        elif have > want:
            bad.append(f"{key[0]}: {key[1]} {have} > baseline {want} (new site)")
        elif have < want:
            bad.append(f"{key[0]}: {key[1]} {have} < baseline {want} (stale exception)")
    return bad



CASES = [
    ("R8", "a bypass of sealing", "kernel/a.rs", "let w = h.to_wire();"),
    ("R8", "a qualified wire conversion", "kernel/a.rs", "let w = CapHandle::to_wire(h);"),
    ("R8", "a bypass of opening", "crates/core/ipc/src/a.rs", "let h = CapHandle::from_wire(w);"),
    ("R1", "a handle cut to u32", "x.rs", "let h = CapHandle::from_raw(a as u32);"),
    ("R1", "a tuple handle cut to u32", "x.rs", "let h = CapHandle(a as u32);"),
    ("R2", "u32::try_from of a handle word", "x.rs", "let r = u32::try_from(a0).ok().map(CapHandle::from_raw);"),
    ("R3", "a raw handle cast to u16", "x.rs", "let n = h.as_raw() as u16;"),
    ("R3", "a handle returned as i64 without to_ret", "x.rs", "Some(cap) => cap.raw().as_raw() as i64,"),
    ("R4", "a slot cast to u8", "x.rs", "let n = h.slot() as u8;"),
    ("R4", "a table index cast to u16 in caps", "crates/core/caps/src/t.rs", "let s = idx as u16;"),
    ("R5", "userspace reading the slot", "userspace/a/b.rs", "let s = h.slot();"),
    ("R6", "a public-field handle constructor", "x.rs", "let h = CapHandle(5);"),
    ("R6", "a raw().0 read", "x.rs", "let w = c.raw().0;"),
    ("R7", "a handle parameter narrowed", "x.rs", "fn f(h: HandleWord) { let x = h as u32; }"),
    ("R7", "a renamed handle narrowed", "x.rs", "use abi::HandleWord as Word; fn f(h: Word) { let x = h as i32; }"),
    ("R7", "a type alias narrowed", "x.rs", "type Word = abi::HandleWord; let h: Word = 1; let x = h as u32;"),
    ("R7", "a copied handle narrowed", "x.rs", "let h: HandleWord = 1; let w = h; let x = w as u32;"),
    ("R7", "a returned handle narrowed", "x.rs", "fn word() -> HandleWord { 1 } let x = word() as i32;"),
    ("R7", "a returned handle bound then narrowed", "x.rs", "fn word() -> HandleWord { 1 } let h = word(); let x = h as u32;"),
    ("R7", "an explicitly cast handle narrowed", "x.rs", "let x = (w as HandleWord) as u32;"),
    ("R7", "a handle field narrowed", "x.rs", "struct H { cap: HandleWord } let x = h.cap as u32;"),
    ("R3", "a native word narrowed", "x.rs", "let x = h.to_word() as u32;"),
]
CLEAN = [
    (R8_HOME, "let w = h.to_wire();"),
    ("x.rs", "let h = CapHandle::from_wire(w);"),
    ("x.rs", "// CapHandle::from_raw(a as u32)"),
    ("x.rs", "let r = u32::try_from(len).ok();"),
    ("x.rs", "Some(cap) => cap.raw().to_ret(),"),
    ("crates/core/abi/src/cap.rs", "let h = CapHandle(a as u32);"),
    ("x.rs", "pub struct CapHandle(pub u32);"),
    ("kernel/a.rs", "let s = h.slot();"),
    ("x.rs", "fn f(h: HandleWord, n: usize) { let x = n as u32; }"),
]


def self_test():
    bad = []
    for rule, what, path, text in CASES:
        if rule not in {r for r, _ in scan_text(path, text)}:
            bad.append(f"{what} passes")
    for path, text in CLEAN:
        if scan_text(path, text):
            bad.append(f"clean source flagged: {text}")
    if judge({("a", "R1"): 2}, {("a", "R1"): 3}) == []:
        bad.append("a stale baseline passes")
    if judge({("a", "R1"): 4}, {("a", "R1"): 3}) == []:
        bad.append("a new site passes")
    if judge({("a", "R1"): 3}, {("a", "R1"): 3}):
        bad.append("an equal count fails")
    if judge({("a", "R8"): 1}, {("a", "R8"): 1}) == []:
        bad.append("a baseline excuses a wire conversion")
    if judge({("b", "R2"): 1}, {}) == []:
        bad.append("a finding in a file with no baseline line passes")
    for line in bad:
        print(f"self-test: {line}")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    cur = counts(scan_tree())
    if argv:
        print(__doc__)
        return 2
    bad = judge(cur, {})
    for line in bad:
        print(line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
