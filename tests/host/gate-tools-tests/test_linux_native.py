#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""check_linux_native is green on the shipped table and red for each defect of a copy of it.
Run: python3 tests/host/gate-tools-tests/test_linux_native.py"""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

LINES = [l for l in Path(gate_rows.LINUX_NATIVE).read_text().splitlines() if l and not l.startswith("#")]


def run(lines):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "linux_native.tsv"
        p.write_text("\n".join(lines) + "\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = gate_rows.check_linux_native(path=str(p))
    return rc, out.getvalue()


def first(kind):
    return next(i for i, l in enumerate(LINES) if l.split("\t")[1] == kind)


class LinuxNative(unittest.TestCase):
    def test_shipped_table_is_green(self):
        rc, out = run(LINES)
        self.assertEqual(rc, 0, out)

    def test_row_set_covers_both_prefixes(self):
        keys = [l.split("\t")[0] for l in LINES]
        self.assertTrue(120 <= len(keys) <= 400, len(keys))
        for prefix in ("linux", "x86_64 linux"):
            self.assertTrue(any(k.startswith(prefix) for k in keys), prefix)

    def test_a_row_without_a_line_is_red(self):
        rc, out = run(LINES[1:])
        self.assertEqual(rc, 1)
        self.assertIn("has no line", out)

    def test_a_renamed_row_is_red_twice(self):
        i = 5
        key, rest = LINES[i].split("\t", 1)
        rc, out = run(LINES[:i] + [key + " renamed\t" + rest] + LINES[i + 1:])
        self.assertEqual(rc, 1)
        self.assertIn("is not a linux row", out)
        self.assertIn("'%s' has no line" % key, out)

    def test_an_unknown_kind_is_red(self):
        i = first("abi")
        key = LINES[i].split("\t")[0]
        rc, out = run(LINES[:i] + [key + "\tnone\tnothing to shadow here"] + LINES[i + 1:])
        self.assertEqual(rc, 1)
        self.assertIn("is not native, abi or gap", out)

    def test_an_empty_or_short_value_is_red(self):
        for kind, bad in (("gap", ""), ("native", ""), ("abi", "too short")):
            i = first(kind)
            key = LINES[i].split("\t")[0]
            rc, out = run(LINES[:i] + ["%s\t%s\t%s" % (key, kind, bad)] + LINES[i + 1:])
            self.assertEqual(rc, 1, kind)
            self.assertIn("needs a value", out)

    def test_native_pointing_at_a_linux_row_is_red(self):
        i = first("native")
        key = LINES[i].split("\t")[0]
        rc, out = run(LINES[:i] + ["%s\tnative\t%s" % (key, "linux: pthreads (rv)")] + LINES[i + 1:])
        self.assertEqual(rc, 1)
        self.assertIn("not a gate row outside the linux rows", out)

    def test_native_pointing_at_nothing_is_red(self):
        i = first("native")
        key = LINES[i].split("\t")[0]
        rc, _ = run(LINES[:i] + ["%s\tnative\tno such row" % key] + LINES[i + 1:])
        self.assertEqual(rc, 1)

    def test_a_duplicate_key_is_red(self):
        rc, out = run(LINES + [LINES[0]])
        self.assertEqual(rc, 1)
        self.assertIn("duplicate key", out)


if __name__ == "__main__":
    unittest.main()
