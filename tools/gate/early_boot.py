#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check that a kernel relocates itself before it runs any Rust, without a boot.

    tools/gate/early_boot.py <kernel ELF>        riscv64, aarch64 or x86_64, read from the ELF

A position-independent kernel starts with every relocated word (a jump table, a
constant pointer, a vtable) still zero: Rust that reads one hangs or jumps
nowhere before the console says a word. The entry (kernel/src/entry/<isa>/asm/
boot.S) runs the loop `relocate_in_place` first and may call after it. This walks
every path from the entry in the built kernel and refuses, before the loop ends:

  * a call, a return, an indirect jump or a jump out of the entry code;
  * a load, unless it reads an address the code names and no relocation fills;
  * a way to `relocated_in_place` other than the loop's own exit;
  * no loop, or one that stores nothing or does not come back.

A few early functions run where a relocated word is of no use, whatever the
loop did (QUIET below). The code each one reaches may take no relocated word's
address, load none and make no indirect call. A panic is not followed: it stops
the boot either way. A table reached through an address computed at run time is
not seen.

A kernel with an empty relocation table has nothing to relocate and passes.
Exit 0 when all hold, 1 with one line per failure.
"""

import os
import re
import subprocess
import sys
from collections import namedtuple

LOOP, DONE = "relocate_in_place", "relocated_in_place"
INSN = re.compile(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)(?:\s+(.*))?$")
COMMENT = re.compile(r"\s+(//|# ).*$")
SYMBOL = re.compile(r"^([0-9a-f]+) (.{7}) \S+\s([0-9a-f]+) (?:\.hidden )?(\S+)$")
TARGET = re.compile(r"(0x[0-9a-f]+)(?: <[^>]*>)?$")
PANIC = re.compile(r"4core(9panicking|\w*_fail(ed)?$)")

# `start` is the entry, `asm` the assembly helpers it may call before the loop, `quiet` the Rust that must need no relocated word.
Isa = namedtuple("Isa", "start asm quiet leave jump branch load store")
# x86_64 starts at the first 64-bit instruction: the 32-bit stage only jumps to it.
# aarch64: `aarch64_early_mmu_init` runs with the MMU off, before the loop on the boot CPU and at the physical address on every other;
# the other two run at the physical address once the words name the upper half, which is not mapped yet.
ISAS = {
    243: Isa("_start", (), (), r"(jalr?|jr|ret|mret|sret|call|tail)\b", r"j ", r"b(eq|ne|lt|ge|gt|le)u?z? ", r"(l[bhwd]u?|fl[wd]) ", r"sd "),
    183: Isa("_start", ("_azos_drop_to_el1",), ("aarch64_early_mmu_init", "aarch64_early_ttbr1_alias", "aarch64_secondary_ttbr1_attach"),
             r"(bl|blra[ab]z?|blr|br|bra[ab]z?|e?ret(a[ab])?)( |$)", r"b ", r"(b\.\w+|cbn?z|tbn?z) ", r"ld", r"st[rp] "),
    62: Isa("long_entry", ("early_idt_load",), (), r"(call|ljmp|lcall|l?ret|iret|sysret)", r"jmpq? ", r"j(?!mp)\w+ ",
            r"(?!lea|nop)(?!mov\w* [^(]*, ?\S*\([^(]*\)$).*\(", r"mov\w* [^(]*, ?\S*\([^(]*\)$"),
}
ARM_PRINT = "azos_early_print"


def parse(listing):
    """`llvm-objdump -d --no-show-raw-insn` as {address: "mnemonic operands"}."""
    out = {}
    for line in listing.splitlines():
        m = INSN.match(line)
        if m:
            out[int(m.group(1), 16)] = COMMENT.sub("", " ".join(f"{m.group(2)} {m.group(3) or ''}".split()))
    return out


def symbols(table):
    """`llvm-objdump -t` as {name: (address, size)}, and the functions as [(address, end, name)]."""
    names, funcs = {}, []
    for m in filter(None, map(SYMBOL.match, table.splitlines())):
        at, size = int(m.group(1), 16), int(m.group(3), 16)
        names[m.group(4)] = (at, size)
        if "F" in m.group(2) and size:
            funcs.append((at, at + size, m.group(4)))
    return names, sorted(funcs)


def relocated(listing):
    """The words `llvm-objdump -R` says a relocation fills."""
    return {int(m.group(1), 16) for m in re.finditer(r"^([0-9a-f]+) R_\w+", listing, re.M)}


def named_addresses(code):
    """aarch64: {instruction: the address it forms or loads from}, following `adrp`/`add` in listing order."""
    regs, out = {}, {}
    for at in sorted(code):
        op, _, args = code[at].partition(" ")
        page = re.match(r"([xw]\d+), (0x[0-9a-f]+)", args)
        add = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+|\d+)$", args)
        mem = re.search(r"\[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]$", args)
        value = None
        if op in ("adr", "adrp") and page:
            value = int(page.group(2), 16)
        elif op == "add" and add and add.group(2) in regs:
            value = regs[add.group(2)] + int(add.group(3), 0)
        elif op.startswith("ld") and page:
            out[at] = int(page.group(2), 16)
        elif op.startswith("ld") and mem and mem.group(1) in regs:
            out[at] = regs[mem.group(1)] + int(mem.group(2) or "0", 0)
        if op.startswith("st") or op in ("cmp", "msr", "tst"):
            continue
        for reg in re.findall(r"\bx\d+", args.partition("[")[0])[:2 if op.startswith("ldp") else 1]:
            regs.pop(reg, None)
        if value is not None:
            regs[page.group(1) if page else add.group(1)] = value
            if op != "adrp":
                out[at] = value
    return out


class Entry:
    """The entry code of one kernel, and where each of its instructions goes."""

    def __init__(self, isa, code, may_call, words):
        self.isa, self.code, self.may_call, self.words = isa, code, may_call, words
        ats = sorted(code)
        self.after = {at: ats[i + 1:i + 2] for i, at in enumerate(ats)}
        self.named = named_addresses(code) if isa.quiet else {}

    def successors(self, at, in_loop=False):
        """(the addresses it may go to, why it may not run before the relocations)."""
        text, isa = self.code[at], self.isa
        here = f"{at:#x}: {text}"
        m = TARGET.search(text)
        to = int(m.group(1), 16) if m else None
        if re.match(isa.leave, text):
            if to in self.may_call and not in_loop:
                return self.after[at], None
            return [], f"{here}: a call or an indirect jump"
        jump = re.match(isa.jump, text)
        if jump or re.match(isa.branch, text):
            if to not in self.code:
                return [], f"{here}: " + ("leaves the entry code" if m else "a call or an indirect jump")
            return ([to] if jump else [to] + self.after[at]), None
        if re.match(isa.load, text) and not in_loop and self.named.get(at, None) in self.words | {None}:
            return self.after[at], f"{here}: a load, maybe of a word not relocated yet"
        return self.after[at], None

    def walk(self, starts, stops, in_loop=False):
        """Every instruction reached without going through a stop: ({address: next}, reasons, stops met)."""
        seen, bad, met, todo = {}, [], set(), list(starts)
        while todo:
            at = todo.pop()
            if at in stops:
                met.add(at)
            elif at not in seen:
                seen[at], why = self.successors(at, in_loop)
                if why:
                    bad.append(why)
                elif not seen[at]:
                    bad.append(f"{at:#x}: runs past the end of the entry code")
                todo += seen[at]
        return seen, bad, met

    def failures(self, start, loop, done):
        _, bad, met = self.walk([start], {loop, done})
        if loop not in met:
            bad.append(f"no path from the entry reaches {LOOP}")
        if done in met:
            bad.append(f"a path from the entry reaches {DONE} without the loop")
        # The loop's loads read the relocation table, which holds no relocated word.
        gate = loop
        while not re.match(f"{self.isa.branch}|{self.isa.jump}|{self.isa.leave}", self.code[gate]) and self.after[gate]:
            gate = self.after[gate][0]
        exits, _ = self.successors(gate, in_loop=True)
        if done not in exits:
            bad.append(f"{LOOP} does not open with the branch to {DONE}")
        body, whys, _ = self.walk([at for at in exits if at != done], {gate, loop, done}, in_loop=True)
        bad += whys
        bad += [f"{at:#x}: leaves the loop before its end" for at, to in body.items() if done in to]
        if not any(loop in to for to in body.values()):
            bad.append(f"{LOOP} does not come back: it is no loop")
        if not any(re.match(self.isa.store, self.code[at]) for at in body):
            bad.append(f"{LOOP} stores nothing")
        return bad


def panics(code, ats, at, calls):
    """The straight line from `at` ends in a call that panics (aarch64)."""
    met = set()
    while at not in met:
        met.add(at)
        if re.match(r"(bl|blr|br|b\..*|cb.*|tb.*|ret.*)( |$)", code[at]) or PANIC.search(calls.get(at, "")):
            return bool(PANIC.search(calls.get(at, "")))
        m = TARGET.search(code[at]) if code[at].startswith("b ") else None
        at = int(m.group(1), 16) if m else next((j for j in ats if j > at), at)
        if at not in code:
            return False
    return False


def noisy(root, names, funcs, words, disassemble):
    """Why the code reached from the function `root` may need a relocated word (aarch64)."""
    bad, seen, todo = [], set(), [names[root][0]]
    printer = names.get(ARM_PRINT, (None, 0))[0]
    while todo:
        at = todo.pop()
        home = next(((a, end, n) for a, end, n in funcs if a <= at < end), None)
        if home is None:
            bad.append(f"{root}: reaches {at:#x}, which is in no function")
            continue
        first, end, name = home
        if first in seen:
            continue
        seen.add(first)
        code = parse(disassemble(first, end))
        ats, named, calls = sorted(code), named_addresses(code), {}
        for i in ats:
            m = TARGET.search(code[i])
            if m and re.match(r"(bl?|b\.\w+|cbn?z|tbn?z) ", code[i]):
                to = int(m.group(1), 16)
                calls[i] = next((n for a, e, n in funcs if a <= to < e), "")
                if not first <= to < end and to != printer and not PANIC.search(calls[i]):
                    todo.append(to)
        for i in ats:
            here = f"{root}: {name}: {i:#x}: {code[i]}"
            if re.match(r"(blr|br)(a[ab]z?)? ", code[i]):
                bad.append(f"{here}: an indirect jump")
            if named.get(i) in words and not panics(code, ats, i, calls):
                bad.append(f"{here}: names a relocated word")
    return bad


def check(isa, table, relocations, disassemble):
    """The failures of a kernel, from its symbol table, `relocations()` and `disassemble(first, end)`."""
    names, funcs = symbols(table)
    lost = [n for n in ("__rela_start", "__rela_end") if n not in names]
    if lost:
        return [f"no symbol {', '.join(lost)}"]
    if names["__rela_start"][0] == names["__rela_end"][0]:
        return []
    lost = [n for n in (LOOP, DONE) if n not in names]
    if lost:
        return [f"no relocation loop: the kernel has relocated words and no {' nor '.join(lost)}"]
    lost = [n for n in (isa.start, *isa.asm, *isa.quiet) if n not in names]
    if lost:
        return [f"no symbol {', '.join(lost)}"]
    words = relocated(relocations())
    if not words:
        return ["the relocation table is not empty, and no relocated word was read from it"]
    at = {n: names[n][0] for n in names}
    # Past the loop only the ways out of the entry are needed: the park loops that follow it.
    code = parse(disassemble(at[isa.start], at[DONE] + 0x400))
    lost = [f"{n} is not an instruction of the entry code" for n in (isa.start, LOOP, DONE) if at[n] not in code]
    if lost:
        return lost
    # Of the quiet functions, only the first runs before the loop.
    may_call = {at[n] for n in (*isa.asm, *isa.quiet[:1])}
    bad = Entry(isa, code, may_call, words).failures(at[isa.start], at[LOOP], at[DONE])
    for root in isa.quiet:
        bad += noisy(root, names, funcs, words, disassemble)
    return bad


def main(argv):
    if len(argv) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    def run(*cmd):
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    with open(argv[0], "rb") as fh:
        machine = int.from_bytes(fh.read(20)[18:20], "little")
    if machine not in ISAS:
        print(f"early_boot: FAIL {argv[0]}: ELF machine {machine} is none of {sorted(ISAS)}")
        return 1
    host = re.search(r"^host: (.*)$", run("rustc", "-vV"), re.M).group(1)
    objdump = os.path.join(run("rustc", "--print", "sysroot").strip(), "lib/rustlib", host, "bin/llvm-objdump")
    bad = check(ISAS[machine], run(objdump, "-t", argv[0]), lambda: run(objdump, "-R", argv[0]),
                lambda a, b: run(objdump, "-d", "--no-show-raw-insn", f"--start-address={a:#x}", f"--stop-address={b:#x}", argv[0]))
    for line in bad:
        print(f"early_boot: FAIL {line}")
    if not bad:
        print("early_boot: ok, no Rust runs before the relocations")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
