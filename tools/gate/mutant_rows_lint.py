#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check that every tools/test/mutants.tsv ID has a runner.

A gate call to mutant_row with the literal ID covers that mutant. The nightly
registry may also cover it with a row running nightly_mutants.py without
arguments. That job runs every ID without a gate row in its named host suite.
A listing or a run of only one suite does not cover the whole table.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import mutate  # noqa: E402


def main(argv, root=azos_tools.ROOT):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args(argv)
    findings = mutate.run_by_nothing(root)
    for finding in findings:
        print(finding)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
