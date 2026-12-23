#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a number two changes could both take is claimed in tools/lint/areas/core-abi/numbers.tsv before it is used.

Each number of a family (FAMILIES) in the sources has one row there, with its name.
  N1  a number in the sources has no row, or its row names something else (an enum that numbers itself moves
      every later variant when one goes in before it).
  N2  two rows give one number of a family.
  N3  a row is not `family, number, name, who`, or its family is not one of FAMILIES.
A row whose number is not in the sources is a claim, or a number that was retired: neither may be taken.

The CAPS.TOML minors, the package refusal steps and the coded numbers of the decision records have lists of their own.

  abi_numbers_lint.py [--self-test]
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
TABLE = "tools/lint/areas/core-abi/numbers.tsv"
NOISE = re.compile(r'b?"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*', re.S)
INT = r"(0x[0-9a-fA-F_]+|\d[\d_]*)(?:[ui](?:8|16|32|64|size))?"


def value(text):
    """The number, or the text itself, which no row has: a value the lint cannot read is a finding, not a gap."""
    m = re.fullmatch(INT, text.strip())
    return int(m.group(1).replace("_", ""), 0) if m else " ".join(text.split())


def consts(pattern):
    """`const NAME: T = N;` of the names that match, and each number of a list."""
    find = re.compile(r"\bconst (%s): (?:\w+|\[[^\]]*\]) = \[?([^;\]]+)\]?;" % pattern)
    return lambda t: [(m.group(1), value(v)) for m in find.finditer(t) for v in m.group(2).split(",") if v.strip()]


def arms(kind, shape):
    """`Kind::Name(..) => N` of a match that numbers an enum. `shape` is what stands around the number."""
    find = re.compile(r"\b%s::(\w+)(?: \{[^{}]*\}|\([^()]*\))? => %s," % (kind, shape))
    return lambda t: [(m.group(1), value(m.group(2))) for m in find.finditer(t)]


def variants(name):
    """The variants of an enum without fields, numbered as the compiler does."""
    head = re.compile(r"\benum %s \{([^{}]*)\}" % name)

    def read(t):
        m, out, n = head.search(t), [], 0
        for part in re.sub(r"#\[[^\]]*\]", "", m.group(1)).split(",") if m else ():
            v = re.fullmatch(r"\s*(\w+)\s*(?:=\s*%s)?\s*" % INT, part)
            if v:
                n = value(v.group(2)) if v.group(2) else n
                out.append((v.group(1), n))
                n += 1
            elif part.strip():
                return []
        return out
    return read


def ops(t):
    """`op(CapKind::Node, CLASS_READ, 16)` is `Node READ 16`. One without a name is in the list of the retired ones."""
    find = re.compile(r"(?:\bconst (\w+): u16 = )?\bop\(\s*(CapKind::[^()]*)\)")
    return [(m.group(1), " ".join(re.sub(r"CapKind::|super::|CLASS_|,", " ", m.group(2)).split())) for m in find.finditer(t)]


ABI = "crates/core/abi/src/"
FAMILIES = {
    "op": (ABI + "invoke.rs", ops),
    "io_ring minor": (ABI + "io_ring.rs", consts(r"IO_RING_MINOR_\w+")),
    "io_ring op": (ABI + "io_ring.rs", consts(r"OP_\w+")),
    "message minor": (ABI + "ipc_msg.rs", consts(r"MSG_MINOR_\w+")),
    "vdso layout minor": (ABI + "vdso.rs", consts(r"VDSO_LAYOUT_(?:MINOR|RESERVED)_\w+")),
    "vdso task minor": (ABI + "vdso.rs", consts(r"VDSO_TASK_(?:MINOR|RESERVED)_\w+")),
    "port event type": (ABI + "syscall_nr.rs", consts(r"PORT_EVENT_(?!\w*OFFSET)\w+")),
    "spawn flag": (ABI + "ushell.rs", consts(r"SPAWN_F_(?!KNOWN\b)\w+")),
    "NodeKind word": (ABI + "fs.rs", arms("Self", r"(\d+)")),
    "policy state": (ABI + "power.rs", consts(r"POLICY_STATE_(?!\w*_(?:BASE|STRIDE)\b)\w+")),
    "decision rule": ("crates/core/decision/src/lib.rs", variants("Rule")),
    "KmemClass": ("crates/core/mm/src/budget.rs", variants("KmemClass")),
    "TPM NV index": ("crates/drivers/tpm/src/tpm.rs", consts(r"\w+_INDEX")),
}


def number(text):
    """An op is written `Node READ 16`; every other family counts."""
    try:
        return int(text, 0)
    except ValueError:
        return text


def read_table(text):
    rows, bad = {}, []
    for i, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cells = line.split("\t")
        if len(cells) != 4 or not all(c.strip() for c in cells) or cells[0] not in FAMILIES:
            bad.append((i, "N3", "not `family, number, name, who` of a family of the lint: %r" % line))
            continue
        key = (cells[0], number(cells[1]))
        if key in rows:
            bad.append((i, "N2", "%s %s is taken by `%s` (line %d)" % (cells[0], cells[1], rows[key][0], rows[key][1])))
            continue
        rows[key] = (cells[2], i)
    return rows, bad


def used(read):
    """(family, path, name, number) of every number in the sources, and the sources that gave none."""
    out, empty = [], []
    for family, (path, find) in FAMILIES.items():
        hits = find(NOISE.sub(" ", read(path)))
        out += [(family, path, name, n) for name, n in dict.fromkeys(hits)]
        if not hits:
            empty.append((family, path))
    return out, empty


def check(rows, numbers):
    bad = []
    for family, path, name, n in numbers:
        row = rows.get((family, n))
        if row is None:
            bad.append((path, "N1", "%s %s (%s) has no row in %s" % (family, n, name or "retired", TABLE)))
        elif name is not None and row[0] != name:
            bad.append((path, "N1", "%s %s is `%s` here, and `%s` claimed it (%s:%d)" % (family, n, name, row[0], TABLE, row[1])))
    return bad


def from_disk(path):
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as h:
            return h.read()
    except FileNotFoundError:
        return ""


def run():
    rows, bad = read_table(from_disk(TABLE))
    numbers, empty = used(from_disk)
    for family, path in empty:
        print("abi_numbers_lint: no `%s` found in %s: the scan is broken" % (family, path))
    for line, rule, what in bad:
        print("%s:%d: %s %s" % (TABLE, line, rule, what))
    wrong = check(rows, numbers)
    for path, rule, what in wrong:
        print("%s: %s %s" % (path, rule, what))
    if empty or bad or wrong:
        return 1
    print("abi_numbers_lint: ok (%d numbers, %d families, %d rows)" % (len(numbers), len(FAMILIES), len(rows)))
    return 0


def self_test():
    head = "decision rule\t0\tFirst\ttree\n"
    red = {
        "taken twice": (head + "decision rule\t0x0\tOther\tw/x\n", ["N2"]),
        "no owner": ("decision rule\t0\tFirst\n", ["N3"]),
        "family unknown": ("decision rules\t0\tFirst\ttree\n", ["N3"]),
        "claimed": (head + "decision rule\t1\tLater\tw/x\n", []),
    }
    for label, (text, want) in red.items():
        got = [r for _, r, _ in read_table(text)[1]]
        if got != want:
            print("abi_numbers_lint: self-test: %s: %r" % (label, got))
            return 1
    reads = [
        (variants("Rule"), "enum Rule { #[doc(hidden)] A = 4, B, C = 9, D, }", [("A", 4), ("B", 5), ("C", 9), ("D", 10)]),
        (variants("Rule"), "enum Rule { A(u8), B }", []),
        (consts(r"M_\w+"), "pub const M_A: u16 = 0x1_0;\nconst N_B: u16 = 2;", [("M_A", 16)]),
        (consts(r"M_\w+"), "const M_A: [u32; 2] = [1, 2];\nconst M_B: u16 = M_C + 1;", [("M_A", 1), ("M_A", 2), ("M_B", "M_C + 1")]),
        (arms("Refusal", r"\(([^,()]+)"), "Refusal::A => (48u64, 0), Refusal::B(i) => (49, i), Refusal::C { a, .. } => (N, a),",
         [("A", 48), ("B", 49), ("C", "N")]),
        (ops, "pub const NODE_X: u16 = op(CapKind::Node, CLASS_READ, 7);\n[op(CapKind::Node, CLASS_CTL, 1)]",
         [("NODE_X", "Node READ 7"), (None, "Node CTL 1")]),
    ]
    for find, text, want in reads:
        if find(text) != want:
            print("abi_numbers_lint: self-test: %r read as %r" % (text, find(text)))
            return 1
    rows = read_table(head + "decision rule\t1\tSecond\ttree\n")[0]
    cases = [([("First", 0), ("Second", 1)], []), ([("First", 0), ("New", 1), ("Second", 2)], ["N1", "N1"]),
             ([("First", 0), ("Second", 1), ("Third", 2)], ["N1"]), ([(None, 0)], [])]
    for hits, want in cases:
        got = [r for _, r, _ in check(rows, [("decision rule", "x.rs", *h) for h in hits])]
        if got != want:
            print("abi_numbers_lint: self-test: %r gave %r" % (hits, got))
            return 1
    if not used(lambda _: "")[1]:
        print("abi_numbers_lint: self-test: an empty source passed")
        return 1
    print("abi_numbers_lint: self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if "--self-test" in sys.argv[1:] else run())
