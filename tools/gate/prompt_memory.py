#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a freshly booted image holds at its prompt, against a recorded number.

The console's `inspect memory/page_size` and `inspect memory/pages_used` answers, after the component manager settled, are
every frame the machine has in use: the kernel image and its tables, every program and the shared library it maps, page
tables and heaps. tools/gate/prompt_memory.tsv records that in KiB per cell (`<isa>/<preset>`). More than TOLERANCE over the
number is red; more than TOLERANCE under it is red too until it is recorded, so a gain cannot silently go back.

  prompt_memory.py CELL LOG [--table TSV]                      the verdict of one boot's console log
  prompt_memory.py CELL LOG --update [--reason TEXT] [--table TSV]  record a lower number, or a higher one with its reason
  prompt_memory.py CELL --lowered PCT --table OUT              a copy of the table with CELL's number PCT % lower (a canary)"""
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
TABLE = os.path.join(ROOT, "tools/gate/prompt_memory.tsv")
ISAS = ("riscv64", "aarch64", "x86_64")
TOLERANCE_PCT = 3
HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    "# Memory in use at the prompt of a freshly booted cell (tools/gate/prompt_memory.py): the kernel, every program, the\n"
    "# shared library and page tables, from the console's `inspect memory/pages_used`. A raise keeps its reason.\n"
    "# isa/preset\tKiB[\twhy it was raised]\n"
)


def cell_ok(cell):
    isa, slash, preset = cell.partition("/")
    return isa in ISAS and slash == "/" and re.fullmatch("[a-z][a-z0-9_]*", preset) is not None


def read_table(path):
    """-> {cell: (KiB, reason or "")}."""
    out = {}
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            c = line.split("\t")
            if len(c) not in (2, 3) or not cell_ok(c[0]) or not c[1].isdigit() or int(c[1]) == 0:
                raise SystemExit(f"{path}:{no}: want isa/preset, KiB[, why]: {line!r}")
            if c[0] in out:
                raise SystemExit(f"{path}:{no}: second line for {c[0]}")
            out[c[0]] = (int(c[1]), c[2] if len(c) == 3 else "")
    return out


def write_table(path, table):
    with open(path, "w", encoding="utf-8") as f:
        f.write(HEADER)
        for cell, (kib, why) in sorted(table.items()):
            f.write(f"{cell}\t{kib}" + (f"\t{why}" if why else "") + "\n")


def answer(text, leaf):
    """The last `memory/<leaf> = N` the console printed, or None."""
    found = re.findall(rf"^memory/{leaf} = ([0-9]+)\r?$", text, re.M)
    return int(found[-1]) if found else None


def measured_kib(text):
    """-> (KiB in use, None) or (None, why not)."""
    page, used = answer(text, "page_size"), answer(text, "pages_used")
    if not page or page & (page - 1):
        return None, "the console gave no page size (inspect memory/page_size)"
    if not used:
        return None, "the console gave no pages in use (inspect memory/pages_used)"
    return used * page // 1024, None


def over(now, rec):
    return now * 100 > rec * (100 + TOLERANCE_PCT)


def under(now, rec):
    return now * 100 < rec * (100 - TOLERANCE_PCT)


def verdict(table, cell, now):
    """-> the lines that fail `now` KiB on `cell`."""
    rec = table.get(cell)
    if rec is None:
        return [f"{cell}: no number recorded ({now} KiB at the prompt)"]
    if over(now, rec[0]):
        return [f"{cell}: grew from {rec[0]} KiB to {now} KiB at the prompt, over {TOLERANCE_PCT} %"]
    if under(now, rec[0]):
        return [f"{cell}: fell from {rec[0]} KiB to {now} KiB at the prompt: record it"]
    return []


def update(table, cell, now, reason):
    """Record a lower or first number; a higher one only with a reason. -> what was left as it was."""
    rec = table.get(cell)
    if rec is None or now <= rec[0]:
        table[cell] = (now, rec[1] if rec else "")
    elif not over(now, rec[0]):
        pass
    elif reason:
        table[cell] = (now, reason)
    else:
        return [f"{cell}: {rec[0]} KiB -> {now} KiB"]
    return []


def lowered(table, cell, pct):
    """`table` with `cell`'s number `pct` % lower, or None when it has none."""
    rec = table.get(cell)
    if rec is None:
        return None
    return {**table, cell: (max(1, rec[0] * (100 - pct) // 100), rec[1])}


def take(args, flag):
    if flag not in args:
        return None
    i = args.index(flag)
    value = "".join(args[i + 1:i + 2])
    del args[i:i + 2]
    return value


def main(args):
    upd = "--update" in args
    if upd:
        args.remove("--update")
    reason, path, pct = take(args, "--reason"), take(args, "--table"), take(args, "--lowered")
    path = TABLE if path is None else path
    if not args or not cell_ok(args[0]) or path == "" or reason == "" or (reason is not None and not upd):
        raise SystemExit(__doc__)
    cell, table = args[0], read_table(path)
    if pct is not None:
        low = lowered(table, cell, int(pct)) if pct.isdigit() and 0 < int(pct) < 100 and len(args) == 1 else None
        if low is None:
            print(f"FAIL (prompt memory): {cell}: no number to lower, or not a percentage: {pct!r}")
            return 1
        write_table(path, low)
        return 0
    if len(args) != 2:
        raise SystemExit(__doc__)
    with open(args[1], encoding="utf-8", errors="replace") as f:
        now, why = measured_kib(f.read())
    if now is None:
        print(f"FAIL (prompt memory): {cell}: {why}")
        return 1
    if upd:
        kept = update(table, cell, now, reason)
        write_table(path, table)
        for k in kept:
            print(f"FAIL (grew, not raised without --reason): {k}")
        return 1 if kept else 0
    bad = verdict(table, cell, now)
    for m in bad:
        print("FAIL (prompt memory): " + m)
    if not bad:
        print(f"prompt memory ok: {cell}, {now} KiB (recorded {table[cell][0]} KiB)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
