#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Prove that the generated gate scripts run what the hand-written ones ran, in the same order and tiers.

  driver_equiv.py --base DIR [--root DIR]    DIR: an unmigrated checkout; ROOT (default: this one): the migrated one
  driver_equiv.py --self-test

Compared, each tree through its own reader:
  * tools/gate/ci_check.sh and tools/gate/gate_tier.sh line for line: only the title line differs, and it is
    the declared edit (gate_tier.sh: every lint, in order, with its text);
  * the shell the inventory sees (azos_tools.gate_text): the same sha, row calls and section bodies included;
  * `gate_rows.py --dry-run` for tier n1 and for tier n2, byte for byte: every row, in order, with its tier and ISA;
  * `gate_rows.py --check` and `--check-deps`: the same exit status and output;
  * the generated files equal the generator's output, `bash -n` takes them, `lint_select.py --check` agrees.
The last line printed is the verdict; the exit status is 0 only for EQUIVALENT.
"""
import argparse
import difflib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../lib"))
import azos_tools  # noqa: E402
import gen_driver  # noqa: E402

TEXT = """
import hashlib, sys
sys.path[:0] = [sys.argv[1] + "/tools/lib", sys.argv[1] + "/tools/gate"]
import azos_tools
print(hashlib.sha256(azos_tools.gate_text(sys.argv[1]).replace(sys.argv[2], sys.argv[3]).encode()).hexdigest())
"""


def run(root, *cmd):
    done = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def views(root):
    rel = "tools/gate/gate_rows.py"
    out = {"text": run(root, sys.executable, "-c", TEXT, root, gen_driver.Ci.generated, gen_driver.Ci.title),
           "lint selection": run(root, sys.executable, "tools/lint/lint_select.py", "--check")}
    for tier in ("n1", "n2"):
        out["dry-run " + tier] = run(root, sys.executable, rel, "--dry-run", "--tier", tier)
    for flag in ("--check", "--check-deps"):
        out[flag] = run(root, sys.executable, rel, flag)
    return out


def declared_only(old, new, target=gen_driver.Ci):
    """The two scripts differ by the declared title line and nothing else."""
    diff = [d for d in difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True), n=0)
            if d[:1] in "+-" and d[:3] not in ("+++", "---")]
    return diff == ["-" + target.title, "+" + target.generated]


def compare(base, root):
    bad = []
    for target in gen_driver.TARGETS.values():
        if not declared_only(open(os.path.join(base, target.out)).read(), open(os.path.join(root, target.out)).read(), target):
            bad.append(f"{target.out} differs beyond its title line")
        if gen_driver.check(root, target):
            bad.append(f"{target.out} is not the generator's output")
        if run(root, "bash", "-n", target.out)[0]:
            bad.append(f"bash -n refuses {target.out}")
    a, b = views(base), views(root)
    for name in a:
        if a[name] != b[name]:
            bad.append(f"{name}: {a[name][0]} / {b[name][0]}, first difference: " + next(
                (f"{x!r} != {y!r}" for x, y in zip(a[name][1].splitlines(), b[name][1].splitlines()) if x != y),
                "length"))
    rows = len(a["dry-run n2"][1].splitlines()) - 2
    return bad, rows


def self_test():
    old = "a\n" + gen_driver.Ci.title + "gate_rows_x \"$@\"\ngate_rows_y \"$@\"\n"
    new = old.replace(gen_driver.Ci.title, gen_driver.Ci.generated)
    swapped = new.replace('gate_rows_x "$@"\ngate_rows_y', 'gate_rows_y "$@"\ngate_rows_x')
    fine = (gen_driver.self_test() == 0 and declared_only(old, new) and not declared_only(old, old)
            and not declared_only(old, swapped) and not declared_only(old, new + "z\n"))
    print("driver_equiv self-test: " + ("ok" if fine else "FAIL"))
    return 0 if fine else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(HERE)))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.base:
        ap.error("--base is required")
    bad, rows = compare(os.path.abspath(args.base), os.path.abspath(args.root))
    for line in bad:
        print("driver_equiv: " + line)
    print(f"driver_equiv: {'DIFFERENT' if bad else f'EQUIVALENT ({rows} gate rows, tiers n1 and n2)'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
