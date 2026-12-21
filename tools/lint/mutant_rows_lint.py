#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every mutant of tools/test/mutants.tsv runs in a gate row, and every row names a mutant.

  mutant_rows_lint.py              the mutants no `mutant_row` gate row runs; exit 1 when any
  mutant_rows_lint.py --self-test  the canary: a mutant with no row is reported, one with a row is not
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../gate"), os.path.join(HERE, "../test")]
import gate_rows  # noqa: E402
import mutate  # noqa: E402


def findings(mutants, rows):
    ran = {r["args"][1]: r["key"] for r in rows if r["fn"] == "mutant_row" and len(r["args"]) > 1}
    ids = {m["id"]: m["line"] for m in reversed(mutants)}
    out = [f"{mutate.MUTANTS}:{line}: mutant {i} has no `mutant_row` gate row"
           for i, line in sorted(ids.items(), key=lambda x: x[1]) if i not in ran]
    return out + [f"gate row {key!r} names mutant {i}, which {mutate.MUTANTS} lacks"
                  for i, key in ran.items() if i not in ids]


def self_test():
    text = 'gate_rows_a() {\nhost_job mutant_row "a: canary" kept\n}\n'
    rows = gate_rows.rows(text)
    bad = findings([{"id": "kept", "line": 7}, {"id": "lost", "line": 8}], rows)
    clean = findings([{"id": "kept", "line": 7}], rows)
    if bad != [f"{mutate.MUTANTS}:8: mutant lost has no `mutant_row` gate row"] or clean:
        print(f"mutant_rows_lint: self-test FAILED: {bad} / {clean}")
        return 1
    if not findings([], rows):
        print("mutant_rows_lint: self-test FAILED: a row naming no mutant passed")
        return 1
    print("mutant_rows_lint: self-test: ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    out = findings(mutate.read_mutants(gate_rows.ROOT), gate_rows.rows())
    print("\n".join(out) or "mutant_rows_lint: every mutant has a gate row")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
