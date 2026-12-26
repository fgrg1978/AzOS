#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The core tier of the gate: the rows that boot what people use, at most 15 for each ISA.

  core_rows.py rows <aarch64|riscv64|x86_64>            its row keys, one per line (CI_TIER=core asks this)
  core_rows.py ran <isa> <ledger.tsv> <rows.tsv>        exit 0 when every one of them ran and none was skipped
  core_rows.py check                                    the two tables against the rows and the presets
  core_rows.py --self-test

core_rows.tsv gives each topic its row on each ISA, or the reason it has none, so a row cannot leave in silence.
core_features.tsv gives each feature a preset turns on by default (a Kconfig bool with a prompt that is `y` in one
of the cells `make defconfig` offers, on any ISA) its topic, or the reason it has none: a new one is refused until
somebody decides. A choice (the console program, the page size) is not a bool and is not asked about.
"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path[1:1] = [os.path.join(HERE, "../lib"), os.path.join(HERE, "../build")]
from ledger_check import manifest_keys, read_ledger  # noqa: E402
from row_kernels import WORD_RE, WORDS  # noqa: E402

ROWS = os.path.join(HERE, "core_rows.tsv")
FEATURES = os.path.join(HERE, "core_features.tsv")
ISAS = ("aarch64", "riscv64", "x86_64")
TOPICS = ("console", "abitest", "ntest", "package", "file", "network", "stop", "link", "update", "rollback", "memory",
          "races", "sata", "nvme", "desktop", "server")
MAX_ROWS = 15
MIN_REASON = 20
LINUX_RE = re.compile(r"^(linux|lx|foreign)\b")


def table(path, columns):
    """The fields of each line; ValueError for a line with another count of them or an empty one."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f.read().splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) != columns or not all(c.strip() for c in cols):
                raise ValueError(f"{os.path.basename(path)}:{n}: expected {columns} fields, none empty")
            out.append(cols)
    return out


def rows_of(isa, lines):
    """The ISA's row keys, each once, in the table's order."""
    return list(dict.fromkeys(row for _, on, row, _ in lines if on == isa and row != "-"))


def row_problems(lines, registered):
    bad, seen = [], set()
    for topic, isa, row, note in lines:
        where = f"{topic} on {isa}"
        if topic not in TOPICS or isa not in ISAS:
            bad.append(f"{where}: no such topic or ISA")
        if (topic, isa) in seen:
            bad.append(f"{where}: two lines, a topic has one row")
        seen.add((topic, isa))
        if row == "-":
            if len(note) < MIN_REASON:
                bad.append(f"{where}: no row and no reason why")
            continue
        if row not in registered:
            bad.append(f"{where}: '{row}' is not a row of the gate")
        if LINUX_RE.match(row):
            bad.append(f"{where}: '{row}' is a row of the Linux personality")
        # A label without an ISA is a riscv64 row's.
        named = {WORDS[w] for w in WORD_RE.findall(row)} or {"rv"}
        if named != {WORDS[isa]} and isa in ISAS:
            bad.append(f"{where}: '{row}' boots another ISA")
    bad += [f"{t} on {i}: no line; give its row, or `-` and the reason it has none"
            for t in TOPICS for i in ISAS if (t, i) not in seen]
    bad += [f"{i}: {len(rows_of(i, lines))} rows, the tier holds {MAX_ROWS}" for i in ISAS if len(rows_of(i, lines)) > MAX_ROWS]
    return bad


def feature_problems(lines, on, registered):
    """`on`: {symbol: a preset cell that turns it on}."""
    bad, placed = [], {}
    for topic, why, symbols in lines:
        if topic != "-" and topic not in TOPICS:
            bad.append(f"{topic}: no such topic")
        if len(why) < MIN_REASON:
            bad.append(f"{symbols[:40]}: no reason why")
        bad += [f"'{k}' is not a row of the gate" for k in re.findall(r"`([^`]+)`", why) if k not in registered]
        for s in symbols.split():
            if s in placed:
                bad.append(f"{s}: listed twice")
            placed[s] = topic
    bad += [f"{s}: on by default in {on[s]}, and no line of core_features.tsv gives its row or a reason" for s in sorted(set(on) - set(placed))]
    bad += [f"{s}: no preset turns it on, take it out of core_features.tsv" for s in sorted(set(placed) - set(on))]
    return bad


def on_by_default():
    """{symbol: the first preset cell where a bool with a prompt, outside a choice, is y}."""
    import azos_tools
    import defconfig_menu
    import gen_defconfigs
    import kconfiglib
    os.chdir(azos_tools.ROOT)
    kconf, on = kconfiglib.Kconfig("Kconfig", warn=False), {}
    asked = [s for s in kconf.unique_defined_syms
             if s.type == kconfiglib.BOOL and s.choice is None and any(n.prompt for n in s.nodes)]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "cell.config")
        for preset in gen_defconfigs.axis_values("presets"):
            for isa in ISAS:
                cell = defconfig_menu.defconfig_name(preset, isa, defconfig_menu.preset_hwclass(preset))
                with open(path, "w", encoding="utf-8") as f:
                    f.write(gen_defconfigs.assemble(cell))
                kconf.load_config(path)
                for s in asked:
                    if s.str_value == "y":
                        on.setdefault(s.name, cell)
    return on


def not_run(keys, ran):
    """Why the listed rows are not all verdicts: `ran` is ledger_check.read_ledger."""
    bad = [f"{k}: did not run" for k in keys if k not in ran]
    for k in keys:
        for verdicts, skips in ran.get(k, ()):
            if skips or not verdicts:
                bad.append(f"{k}: skipped" if skips else f"{k}: no verdict")
    return bad


def ran(isa, ledger, times):
    keys = rows_of(isa, table(ROWS, 4))
    if not keys:
        print(f"core tier: no rows for '{isa}'")
        return 1
    bad = not_run(keys, read_ledger(ledger))
    for b in bad:
        print(b)
    spent = {}
    with open(times, encoding="utf-8") as f:
        for line in f.read().splitlines()[1:]:
            cols = line.split("\t")
            spent[cols[0]] = spent.get(cols[0], 0) + int(cols[2]) + int(cols[3])
    for k in keys:
        print(f"{spent.get(k, 0):5d} s  {k}")
    return 1 if bad else 0


def check():
    registered = set(manifest_keys(os.path.join(HERE, "rows")))
    if not registered:
        print("core_rows: the gate has no rows")
        return 1
    lines = table(ROWS, 4)
    on = on_by_default()
    bad = row_problems(lines, registered) + feature_problems(table(FEATURES, 3), on, registered)
    if not on:
        bad.append("no preset turns any feature on: the presets were not read")
    for b in bad:
        print("core_rows: " + b)
    if not bad:
        print("core_rows: ok (%s; %d features on by default placed)"
              % (", ".join(f"{i} {len(rows_of(i, lines))} rows" for i in ISAS), len(on)))
    return 1 if bad else 0


def self_test():
    fails = []

    def expect(what, problems, text):
        """`text` None: no problem; else exactly one problem, and it holds the text."""
        if (problems if text is None else len(problems) != 1 or text not in problems[0]):
            fails.append(f"{what}: {problems}")

    word = {"aarch64": "(arm)", "riscv64": "(rv)", "x86_64": "(x86)"}
    # As in the real table, one row carries both disks.
    good = [[t, i, f"{'sata' if t == 'nvme' else t} {word[i]}", "-"] for t in TOPICS for i in ISAS]
    known = {r[2] for r in good} | {"linux: file (arm)", "spare (rv)"}

    def edited(at, **new):
        cols = dict(zip(("topic", "isa", "row", "note"), good[at]), **new)
        return good[:at] + [list(cols.values())] + good[at + 1:]

    expect("a full table", row_problems(good, known), None)
    expect("a line taken out", row_problems(good[1:], known), "no line; give its row")
    expect("a row taken out in silence", row_problems(edited(0, row="-"), known), "no row and no reason")
    expect("a row taken out with a reason", row_problems(edited(0, row="-", note="the machine has no such device"), known), None)
    expect("a renamed row", row_problems(edited(0, row="gone (arm)"), known), "not a row of the gate")
    expect("another ISA's row", row_problems(edited(0, row="spare (rv)"), known), "boots another ISA")
    expect("a Linux row", row_problems(edited(0, row="linux: file (arm)"), known), "Linux personality")
    expect("two rows for a topic", row_problems(good + [good[0]], known), "two lines")
    many = MAX_ROWS + 1
    crowd = [["t%d" % n, "aarch64", "r%d (arm)" % n, "-"] for n in range(many)]
    if not any(f"{many} rows, the tier holds" in p for p in row_problems(crowd, {r[2] for r in crowd})):
        fails.append("a tier past its size passes")
    if rows_of("aarch64", [["a", "aarch64", "one", "-"], ["b", "aarch64", "one", "-"], ["c", "x86_64", "two", "-"]]) != ["one"]:
        fails.append("a row of two topics is not listed once")

    on = {"NET": "cell", "USB": "cell"}
    placed = [["network", "the stack to the lease", "NET"], ["-", "needs a bus: `spare (rv)`", "USB"]]
    expect("every feature placed", feature_problems(placed, on, known), None)
    expect("a new feature", feature_problems(placed, dict(on, NEW="robot-cell"), known), "NEW: on by default in robot-cell")
    expect("a feature with no reason", feature_problems([placed[0], ["-", "later", "USB"]], on, known), "no reason why")
    expect("a feature no preset has", feature_problems(placed, {"NET": "cell"}, known), "no preset turns it on")
    expect("a topic that is not one", feature_problems([["nets", placed[0][1], "NET"], placed[1]], on, known), "no such topic")
    expect("a reason that names no row", feature_problems([placed[0], ["-", "needs a bus: `gone (rv)`", "USB"]], on, known), "not a row")
    expect("a feature placed twice", feature_problems(placed + [["-", "a second reason for it", "USB"]], on, known), "listed twice")

    expect("rows that ran", not_run(["a", "b"], {"a": [(1, 0)], "b": [(1, 0)]}), None)
    expect("a row that never ran", not_run(["a", "b"], {"a": [(1, 0)]}), "b: did not run")
    expect("a skipped row", not_run(["a"], {"a": [(0, 1)]}), "a: skipped")
    expect("a row of two boots that skipped one", not_run(["a"], {"a": [(1, 1)]}), "a: skipped")
    expect("a row with no verdict", not_run(["a"], {"a": [(0, 0)]}), "no verdict")
    for f in fails:
        print("core_rows self-test: FAIL " + f)
    if not fails:
        print("core_rows self-test: ok")
    return 1 if fails else 0


def main(argv):
    try:
        if argv == ["--self-test"]:
            return self_test()
        if argv == ["check"]:
            return check()
        if len(argv) == 2 and argv[0] == "rows":
            keys = rows_of(argv[1], table(ROWS, 4))
            if argv[1] not in ISAS or not keys:
                print(f"core_rows: CI_CORE_ISA is '{argv[1]}', it must be one of {', '.join(ISAS)}")
                return 2
            print("\n".join(keys))
            return 0
        if len(argv) == 4 and argv[0] == "ran":
            return ran(*argv[1:])
    except (OSError, ValueError) as err:
        print(f"core_rows: {err}")
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
