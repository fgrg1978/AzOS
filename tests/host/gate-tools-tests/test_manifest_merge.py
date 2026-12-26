#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every gate manifest table, drop-ins included, merges by row key (tools/dev/merge_gate_rows.py): a table git
merges line by line loses one side's rows on a "take ours" resolution, and those rows fall to tier n2 unseen.
Run: python3 tests/host/gate-tools-tests/test_manifest_merge.py"""
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402


def merge_attr(paths):
    out = subprocess.run(["git", "-C", str(REPO), "check-attr", "merge", "--stdin"], input="\n".join(paths) + "\n",
                         text=True, stdout=subprocess.PIPE, check=True).stdout
    return {line.rsplit(": merge: ", 1)[0]: line.rsplit(": merge: ", 1)[1] for line in out.splitlines()}


class ManifestMerge(unittest.TestCase):
    def test_every_manifest_table_has_the_row_key_driver(self):
        paths = [str(p.relative_to(REPO)) for _, p in gate_rows.manifest_files(str(REPO))]
        self.assertTrue(any(".d/" in p for p in paths), "no drop-in manifest found: the check would see only the area tables")
        wrong = {p: a for p, a in merge_attr(paths).items() if a != "gaterows"}
        self.assertEqual(wrong, {}, "tables git merges line by line (.gitattributes)")

    def test_canary_a_table_outside_the_patterns_is_seen(self):
        self.assertNotEqual(merge_attr(["tools/gate/rows/x.d/deeper/y.tsv"])["tools/gate/rows/x.d/deeper/y.tsv"],
                            "gaterows")


if __name__ == "__main__":
    unittest.main()
