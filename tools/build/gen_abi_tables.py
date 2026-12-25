#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Keep the numbers of the ABI documents equal to the constants of the sources.

Usage: python3 tools/build/gen_abi_tables.py [--write | --check | --list | --self-test]
(no flag = --check; any other flag is an error and nothing is written then)

The facts are the ones tools/lint/abi_snapshot.py reads from the sources (its extractor and its
constant evaluator are imported, there is no second parser). Three things are kept, in
Documentation/abi.md, capabilities.md and packages.md; the text around them is never touched:

  generated blocks   `<!-- abi-gen: NAME -->` .. `<!-- /abi-gen -->`: the lines between are
                     written whole (the handle word layouts).
  number slots       `<!-- abi-gen-slots: NAME -->` directly above a table: the numbers of
                     the cells SLOTS names (a version, a size) are written, row by row, in
                     order; the other cells of the row are hand text.
  constant claims    prose that quotes a constant with its value is read as a claim and held to
                     the source: `NAME` (N), `NAME` = N, `NAME` 1.2 (a version), `NAME` 4 MiB, a
                     table row `| `NAME` | 0x8101 |` and a numbered row `| 6 | `SYS_NAME` |`. A
                     name that is not exactly one constant of the sources is not a claim.
                     Fenced blocks are not read.

--write      rewrite the documents; refuses (exit 1) when a marker, a row or a slot cannot be resolved.
--check      exit 1 and name each line that is out of date; write nothing.
--list       the blocks, slots and claims it holds today.
--self-test  drifted fixtures that must fail, and pass again once regenerated (the lint tier runs it).
"""

import argparse
import contextlib
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../lib"))
sys.path.insert(0, os.path.join(HERE, "../lint"))
import abi_snapshot as S  # noqa: E402
import azos_tools  # noqa: E402

REPO = azos_tools.ROOT
DOCS = ("Documentation/abi.md", "Documentation/capabilities.md", "Documentation/packages.md")
BLOCK_OPEN = re.compile(r"<!-- abi-gen: ([a-z0-9-]+) -->")
BLOCK_CLOSE = "<!-- /abi-gen -->"
SLOT_OPEN = re.compile(r"<!-- abi-gen-slots: ([a-z0-9-]+) -->")
CELL_SPLIT = re.compile(r"(?<!\\)\|")
NUMBER = re.compile(r"(?<![\w.`])\d+(?:\.\d+)?(?![\w]|\.\d)")
UNITS = {"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30}
CLAIM = re.compile(r"`([A-Z][A-Z0-9_]{2,})`(?P<sep>\s*\(|\s*=\s*|,\s+|\s+)"
                   r"(?P<val>0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?: [KMG]iB)?)(?![\w]|\.\d)")
OP_ROW = re.compile(r"^(\| `([A-Z][A-Z0-9_]{2,})` \| )(0x[0-9a-fA-F]+|\d+)( \|)")
NUM_NAME = re.compile(r"(?<=\| )(\d+)( \| `([A-Z][A-Z0-9_]{2,})`(?= \|| \())")
# A quoted form with no constant name beside it: (regex whose group 1 is the number, what fills it).
PHRASES = [(re.compile(r'`format = "(\d+\.\d+)"`'), "ver:pkg#3")]
KIND = re.compile(r"`([A-Z][a-z][A-Za-z0-9]*)` (\d+)(?![\w.]|\.\d)")
OP_CALL = re.compile(r"\bop\(CapKind::(\w+),\s*([\w:]+),\s*(\w+)\)")
WORD = re.compile(r"=([A-Z_][A-Z0-9_]*)\.to_word\(\)$")

# Row key (the first cell) -> {cell index: [what fills its numbers, in order]}. A source is
# `ver:SURFACE#N` (major.minor of the surface's Nth version spec), `maj:` / `min:` (the one
# part), or `num:SURFACE:EXPR` (an integer expression over the constants of that surface).
SLOTS = {
    "version-header": {
        "`SpawnReq` (`SPAWN_REQ_*`)": {1: ["maj:spawn_req#0"], 2: ["min:spawn_req#0"], 3: ["num:spawn_req:SPAWN_REQ_SIZE"]},
        "`StartupBlock` (`STARTUP_*`)": {1: ["maj:startup#0"], 2: ["min:startup#0"], 3: ["num:startup:STARTUP_BLOCK_SIZE"]},
        "`MsgDesc` (`MSG_*`)": {1: ["maj:ipc_msg#0"], 2: ["min:ipc_msg#0"], 3: ["num:ipc_msg:MSG_MIN_SIZE"]},
        "io_ring page (`IO_RING_*`)": {1: ["maj:io_ring#0"], 2: ["min:io_ring#0"], 3: ["num:io_ring:RING_LAYOUT_SIZE"]},
    },
    "freeze": {
        "syscall table, `SYS_INVOKE` ops": {1: ["ver:syscall#0"]},
        "shared types": {1: ["ver:abi_types#0"]},
        "`cap` (register-wide handle word, non-negative return)": {1: ["ver:cap#0"]},
        "errors": {1: ["ver:errors#0"]},
        "`SpawnReq`, `StartupBlock`": {1: ["ver:spawn_req#0", "ver:startup#0"]},
        "io_ring page": {1: ["ver:io_ring#0"]},
        "`MsgDesc`": {1: ["ver:ipc_msg#0"]},
        "vDSO page, per-task page": {1: ["ver:vdso#0", "ver:vdso#1"]},
        "ELF note": {1: ["num:syscall:ABI_NOTE_TYPE"]},
        "record region": {1: ["ver:records#0"]},
        "security log": {1: ["ver:seclog#0"]},
        "decision records, full and compact": {1: ["ver:decision#1", "ver:decision#0"]},
        "node RPC frame": {1: ["ver:rpc#0"]},
        "e-stop frame": {1: ["ver:estop#0"]},
        "package metadata canonical grammar": {1: ["ver:pkg#3"]},
        "package container, index, index body": {1: ["ver:pkg#0", "ver:pkg#1", "ver:pkg#2"]},
        "OTA header, delta": {1: ["ver:image#0", "ver:image#1"]},
        "`CAPS.TOML`": {1: ["ver:topology#1"]},
        "`CONFIG.SIG` sidecar": {1: ["ver:topology#0"]},
        "extension contract": {1: ["maj:ext_api#0", "min:ext_api#0"]},
        "lx host ABI": {1: ["ver:lx_host#0"]},
        "monitor ABI": {1: ["ver:hyp#0"]},
        "audit contract": {1: ["ver:audit#0"]},
    },
}


class Problem(Exception):
    """A marker, row or slot that cannot be resolved: nothing is written."""


class Source:
    """The constants of the sources, as abi_snapshot reads them."""

    def __init__(self):
        names = {n for n in S.SURFACE_NAMES if n != "kconfig"}
        ex = S.extract(S.Tree(REPO), only=names)
        self.snap = {s: {k: f.value for k, f in d.items()} for s, d in ex.items()}
        self.ev = S.Eval(self.snap)
        self.held = 0

    def _each(self, name):
        return self.ev.by_last.get(name, [])

    def integer(self, name):
        vals = {self.value(s, v) for s, _, v in self._each(name)} - {None}
        return vals.pop() if len(vals) == 1 else None

    def value(self, surf, fact):
        """The integer of a fact value: a word of a version, an op word `op(kind, class, n)`, or what Eval reads."""
        word = self.word(fact)
        if word is not None:
            return word
        kind = lambda m: self.snap["cap"].get(f"variant CapKind::{m.group(1)}", "=?")[1:]  # noqa: E731
        expr = OP_CALL.sub(lambda m: f"(({kind(m)}<<12)|({m.group(2)}<<8)|{m.group(3)})", fact.split("=", 1)[-1])
        return self.ev.calc(surf, expr)

    def word(self, fact):
        """The word of a version constant (`NAME.to_word()`): major in bits 0..16, minor in 16..32."""
        m = WORD.search(fact)
        got = m and self.version(m.group(1))
        return got[0] | got[1] << 16 if got else None

    def version(self, name):
        vals = {S.parse_version(self.snap, s, v) for s, _, v in self._each(name)} - {None}
        return vals.pop() if len(vals) == 1 else None

    def spec(self, surf, idx):
        v = S.version_of(self.snap, surf, S.VKEYS[surf][idx])
        if v is None:
            raise Problem(f"the version spec {idx} of {surf} does not resolve")
        return v

    def slot(self, ref):
        kind, _, rest = ref.partition(":")
        if kind == "num":
            surf, _, expr = rest.partition(":")
            n = self.ev.calc(surf, expr)
            if n is None:
                raise Problem(f"{expr} of {surf} does not resolve")
            return str(n)
        surf, _, idx = rest.partition("#")
        major, minor = self.spec(surf, int(idx))
        return {"ver": f"{major}.{minor}", "maj": str(major), "min": str(minor)}[kind]


def bits(shift, width):
    return f"{shift + width - 1}..{shift}" if width > 1 else str(shift)


def layout(src, mod):
    """{field: (shift, width)} of one handle word of the registry."""
    out = {}
    for label, key in (("zero", "ZERO"), ("type", "TYPE"), ("check", "CHECK"), ("generation", "GEN"), ("slot", "SLOT")):
        shift, width = (src.ev.calc("cap", f"{mod}::{key}_{p}") for p in ("SHIFT", "BITS"))
        if shift is not None and width is not None:
            out[label] = (shift, width)
    if "type" not in out or "slot" not in out:
        raise Problem(f"the handle word {mod} does not resolve")
    return out


def span(f, name):
    shift, width = f[name]
    return f"{name} {shift}..{shift + width - 1}"


def block_handle_word(src):
    f = layout(src, "word64")
    classes = src.ev.calc("cap", "CapType::CLASSES")
    if not classes:
        raise Problem("CapType::CLASSES does not resolve")
    class_bits = classes.bit_length() - 1
    return ["| Bits | Field |", "|---|---|",
            f"| {bits(*f['zero'])} | always 0 |",
            f"| {bits(*f['type'])} | type tag (`CapType`: kind in {f['type'][1] - class_bits} bits, class in {class_bits}) |",
            f"| {bits(*f['check'])} | check ({f['check'][1]} bits): 0 under the Domain's mask |",
            f"| {bits(*f['generation'])} | generation ({f['generation'][1]} bits, per slot; "
            "restarts after a sweep past `MAX_GENERATION`) |",
            f"| {bits(*f['slot'])} | slot in the task's capability table ({f['slot'][1]} bits) |"]


def block_handle_words(src):
    w32, w64, micro = layout(src, "word32"), layout(src, "word64"), layout(src, "micro32")
    masked = src.ev.calc("cap", "word64::MASKED_BITS")
    if masked is None:
        raise Problem("word64::MASKED_BITS does not resolve")
    rows = [
        ("`word32`, in no kernel", ", ".join(span(w32, n) for n in ("type", "generation", "slot"))),
        ("`word64` (64-bit kernels)", f"{w64['zero'][0]} always 0, {span(w64, 'type')} (in the clear), {span(w64, 'check')}, "
                     f"{span(w64, 'generation')}, {span(w64, 'slot')}; the Domain's mask covers bits 0..{masked - 1}"),
        ("`micro32` (rv32 micro kernel)", f"{micro['zero'][0]} always 0, {span(micro, 'type')}, "
                                          f"{span(micro, 'generation')}, {span(micro, 'slot')} "
                                          f"({1 << micro['slot'][1]} slots, no mask, no check)"),
    ]
    return ["| Layout | Bits, high to low |", "|---|---|"] + [f"| {a} | {b} |" for a, b in rows]


BLOCKS = {"handle-word": block_handle_word, "handle-words": block_handle_words}


def fmt_claim(old, n):
    if re.fullmatch(r"0x[0-9a-fA-F]+", old):
        digits = old[2:]
        return "0x" + (f"{n:0{len(digits)}X}" if digits.upper() == digits and digits.lower() != digits else f"{n:0{len(digits)}x}")
    m = re.fullmatch(r"(\d+) ([KMG]iB)", old)
    if m:
        unit = UNITS[m.group(2)]
        return f"{n // unit} {m.group(2)}" if n % unit == 0 else f"{n} bytes"
    return str(n)


def fix_claims(src, line, lineno, notes):
    def one(m):
        name, old = m.group(1), m.group("val")
        if "." in old:
            got = src.version(name)
            src.held += got is not None
            new = None if got is None else f"{got[0]}.{got[1]}"
        else:
            n = src.integer(name)
            src.held += n is not None
            new = None if n is None else fmt_claim(old, n)
            if re.fullmatch(r"\d+", old) and src.version(name) is not None:
                new = None
        if new is None or new == old:
            return m.group(0)
        notes.append((lineno, f"`{name}` is {new}, the text says {old}"))
        return m.group(0)[: m.start("val") - m.start(0)] + new + m.group(0)[m.end("val") - m.start(0):]

    def op(m):
        n = src.integer(m.group(2))
        src.held += n is not None
        new = None if n is None else fmt_claim(m.group(3), n)
        if new is None or new == m.group(3):
            return m.group(0)
        notes.append((lineno, f"`{m.group(2)}` is {new}, the table says {m.group(3)}"))
        return m.group(1) + new + m.group(4)

    def num_name(m):
        n = src.integer(m.group(3))
        src.held += n is not None
        new = None if n is None else str(n)
        if new is None or new == m.group(1):
            return m.group(0)
        notes.append((lineno, f"`{m.group(3)}` is {new}, the table says {m.group(1)}"))
        return new + m.group(2)

    def phrase(ref):
        def one(m):
            new = src.slot(ref)
            src.held += 1
            if new == m.group(1):
                return m.group(0)
            notes.append((lineno, f"{ref} is {new}, the text says {m.group(1)}"))
            return m.group(0)[: m.start(1) - m.start(0)] + new + m.group(0)[m.end(1) - m.start(0):]
        return one

    def kind(m):
        got = src.snap["cap"].get(f"variant CapKind::{m.group(1)}", "")[1:]
        if not got.isdigit():
            return m.group(0)
        src.held += 1
        if got == m.group(2):
            return m.group(0)
        notes.append((lineno, f"CapKind::{m.group(1)} is {got}, the text says {m.group(2)}"))
        return m.group(0)[: m.start(2) - m.start(0)] + got + m.group(0)[m.end(2) - m.start(0):]

    line = KIND.sub(kind, line)
    for rx, ref in PHRASES:
        line = rx.sub(phrase(ref), line)
    line = OP_ROW.sub(op, line)
    line = NUM_NAME.sub(num_name, line)
    return CLAIM.sub(one, line)


def fill_row(src, key, line, cols, lineno, notes):
    cells = CELL_SPLIT.split(line)
    for col, refs in cols.items():
        if col + 1 >= len(cells) - 1:
            raise Problem(f"line {lineno}: row {key!r} has no cell {col}")
        found = list(NUMBER.finditer(cells[col + 1]))
        if len(found) != len(refs):
            raise Problem(f"line {lineno}: cell {col} of row {key!r} holds {len(found)} numbers, the slots are {len(refs)}")
        text, shift = cells[col + 1], 0
        for m, ref in zip(found, refs):
            new = src.slot(ref)
            if new != m.group(0):
                notes.append((lineno, f"{key}: {ref} is {new}, the text says {m.group(0)}"))
                text = text[: m.start() + shift] + new + text[m.end() + shift:]
                shift += len(new) - len(m.group(0))
        cells[col + 1] = text
    return "|".join(cells)


def render(text, src, name="document", slots=None, blocks=None):
    """(new text, [(line, what is out of date)]); Problem if a marker, row or slot does not resolve."""
    slots, blocks = SLOTS if slots is None else slots, BLOCKS if blocks is None else blocks
    lines, out, notes, i, fence = text.split("\n"), [], [], 0, False
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            fence = not fence
        if fence or ln.startswith("```"):
            out.append(ln)
            i += 1
            continue
        m = BLOCK_OPEN.fullmatch(ln)
        if m:
            if m.group(1) not in blocks:
                raise Problem(f"{name}:{i + 1}: no block named {m.group(1)}")
            try:
                j = lines.index(BLOCK_CLOSE, i + 1)
            except ValueError:
                raise Problem(f"{name}:{i + 1}: block {m.group(1)} is not closed") from None
            body = blocks[m.group(1)](src)
            if body != lines[i + 1:j]:
                notes.append((i + 1, f"block {m.group(1)} is out of date"))
            out += [ln] + body + [BLOCK_CLOSE]
            i = j + 1
            continue
        m = SLOT_OPEN.fullmatch(ln)
        if m:
            if m.group(1) not in slots:
                raise Problem(f"{name}:{i + 1}: no slots named {m.group(1)}")
            spec, seen = slots[m.group(1)], set()
            out.append(ln)
            i += 1
            while i < len(lines) and lines[i].startswith("|"):
                key = CELL_SPLIT.split(lines[i])[1].strip()
                if key in spec:
                    seen.add(key)
                    out.append(fill_row(src, key, lines[i], spec[key], i + 1, notes))
                else:
                    out.append(fix_claims(src, lines[i], i + 1, notes))
                i += 1
            if seen != set(spec):
                raise Problem(f"{name}: the table of {m.group(1)} lacks the rows {sorted(set(spec) - seen)}")
            continue
        out.append(fix_claims(src, ln, i + 1, notes))
        i += 1
    return "\n".join(out), notes


def process(src, paths, write):
    changed = []
    for rel in paths:
        path = os.path.join(REPO, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        new, notes = render(text, src, rel)
        for no, what in notes:
            print(f"{rel}:{no}: {what}")
        if new != text:
            changed.append((path, new))
    if write:
        for path, new in changed:
            with open(path, "w", encoding="utf-8") as f:
                f.write(new)
        return 0
    if changed:
        print("the ABI documents are out of date: run python3 tools/build/gen_abi_tables.py --write")
    return 1 if changed else 0


def listing(src):
    for rel in DOCS:
        with open(os.path.join(REPO, rel), encoding="utf-8") as f:
            text = f.read()
        before = src.held
        render(text, src, rel)
        print(f"{rel}: {len(BLOCK_OPEN.findall(text))} blocks, {len(SLOT_OPEN.findall(text))} slot tables, "
              f"{src.held - before} claims held to a constant")


def self_test():
    src = Source()
    fails = []

    def expect(label, text, want, **kw):
        try:
            new, notes = render(text, src, label, **kw)
        except Problem as e:
            if want != "problem":
                fails.append(f"{label}: problem: {e}")
            return None
        if want == "problem":
            fails.append(f"{label}: no problem raised")
            return None
        if (new != text) != (want == "drift"):
            fails.append(f"{label}: {'drift' if new != text else 'current'}, want {want}")
        if want == "drift":
            again, _ = render(new, src, label, **kw)
            if again != new:
                fails.append(f"{label}: not stable after regeneration")
        return new

    for name, fn in BLOCKS.items():
        body = fn(src)
        good = "\n".join(["before", f"<!-- abi-gen: {name} -->"] + body + [BLOCK_CLOSE, "after"])
        expect(f"block {name} current", good, "current")
        expect(f"block {name} one cell drifted", good.replace(body[-1], body[-1].replace("0", "7", 1) if "0" in body[-1] else body[-1] + "x"), "drift")
        expect(f"block {name} a row missing", good.replace(body[-1] + "\n", "", 1), "drift")
    expect("unknown block", "<!-- abi-gen: nope -->\n<!-- /abi-gen -->", "problem")
    expect("unclosed block", "<!-- abi-gen: handle-words -->\nx", "problem")

    major, minor = src.spec("rpc", 0)
    spec = {"t": {"node RPC frame": {1: ["ver:rpc#0"], 2: ["maj:rpc#0", "min:rpc#0"]}}}
    head = "<!-- abi-gen-slots: t -->\n| Surface | Version | Parts | Where |\n|---|---|---|---|\n"
    good = head + f"| node RPC frame | {major}.{minor} | {major}, {minor} | `userspace/lib/rpc` |"
    expect("slot current", good, "current", slots=spec)
    drifted = good.replace(f"{major}.{minor}", f"{major}.{minor - 1 if minor else 9}", 1)
    new = expect("slot drifted version", drifted, "drift", slots=spec)
    if new is not None and "userspace/lib/rpc" not in new:
        fails.append("slot: the hand cell was rewritten")
    expect("slot wrong count", head + f"| node RPC frame | {major}.{minor} | {major} | x |", "problem", slots=spec)
    expect("slot row missing", head + f"| other | {major}.{minor} | {major}, {minor} | x |", "problem", slots=spec)
    expect("slot table unknown", good.replace("slots: t", "slots: u"), "problem", slots=spec)

    n = src.integer("MSG_WORDS_MAX")
    v = src.version("ABI")
    if n is None or v is None:
        fails.append("MSG_WORDS_MAX or ABI no longer resolves to one constant")
    else:
        good = f"At most `MSG_WORDS_MAX` ({n}) words; `ABI` {v[0]}.{v[1]}, and `NOT_A_CONSTANT_X` (5)."
        expect("claim current", good, "current")
        expect("claim int drifted", good.replace(f"({n})", f"({n + 1})"), "drift")
        expect("claim version drifted", good.replace(f"{v[0]}.{v[1]}", f"{v[0]}.{v[1] + 1}"), "drift")
        expect("claim in a fenced block", f"```\n`MSG_WORDS_MAX` ({n + 1})\n```", "current")
        expect("claim equals sign", f"`MSG_WORDS_MAX` = {n + 1}", "drift")
    op = src.integer("LOG_CONSOLE_WRITE")
    if op is None:
        fails.append("LOG_CONSOLE_WRITE no longer resolves to one constant")
    else:
        expect("op row current", f"| `LOG_CONSOLE_WRITE` | {op:#06x} | WRITE |", "current")
        expect("op row drifted", f"| `LOG_CONSOLE_WRITE` | {op + 1:#06x} | WRITE |", "drift")
    sys_n = src.integer("SYS_THREAD_CREATE")
    if sys_n is None:
        fails.append("SYS_THREAD_CREATE no longer resolves to one constant")
    else:
        expect("syscall row current", f"| {sys_n} | `SYS_THREAD_CREATE` | domain |", "current")
        expect("syscall row drifted", f"| {sys_n + 1} | `SYS_THREAD_CREATE` | domain |", "drift")

    for flag in ("--chek", "--write-all", "--check=yes"):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                main([flag])
            fails.append(f"{flag}: accepted")
        except SystemExit as e:
            if e.code != 2:
                fails.append(f"{flag}: exit {e.code}, want 2")
    if fails:
        print("gen_abi_tables self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("gen_abi_tables self-test ok")
    return 0


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="rewrite the documents")
    mode.add_argument("--check", action="store_true", help="exit 1 if a document is out of date (the default)")
    mode.add_argument("--list", action="store_true", help="what the documents hold today")
    mode.add_argument("--self-test", action="store_true")
    return ap.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        return self_test()
    src = Source()
    if args.list:
        listing(src)
        return 0
    try:
        return process(src, DOCS, args.write)
    except Problem as e:
        print(f"gen_abi_tables: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
