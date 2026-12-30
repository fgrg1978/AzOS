#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/table_cell.py: no kernel of the gate is built with the image table of another cell's programs, and a table
already right is not made again.  Run: python3 tests/host/gate-tools-tests/test_table_cell.py"""
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import ci_cargo  # noqa: E402
import table_cell  # noqa: E402

A64 = ["--target", "aarch64-unknown-none-softfloat", "-p", "azos_kernel"]


class Cells(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name, "out")  # out-dir-lint: ok (a scratch tree)
        self.build = self.out / "build"  # out-dir-lint: ok (a scratch tree)
        self.build.mkdir(parents=True)
        self.runs = Path(tmp.name, "runs")
        self.cfg = {}
        for name in ("gate", "gate-a64", "robot", "lx-robot", "row", "preset"):
            self.cfg[name] = str(Path(tmp.name, name + ".config"))
            Path(self.cfg[name]).write_text("CONFIG_NAME=%s\n" % name)
        self.rv, self.a64 = (str(self.build / t) for t in ("image_hashes.rs", "image_hashes_aarch64.rs"))
        # The make the tables come from: what it was asked, and from which configuration and keys.
        make = Path(tmp.name, "bin/make")
        make.parent.mkdir()
        make.write_text('#!/bin/sh\necho "$* $KCONFIG_CONFIG ${PROD_PUBKEY_PATH-no key}" >>%s\necho a long make; exit ${MAKE_FAILS:-0}\n'
                        % self.runs)
        make.chmod(0o755)
        env = {"AZOS_OUT": str(self.out), "PATH": "%s:%s" % (make.parent, os.environ["PATH"]), "PROD_PUBKEY_PATH": "the row's",
               "CI_TABLE_CELLS": "%s=%s;%s=%s,%s" % (self.rv, self.cfg["gate"], self.a64, self.cfg["gate"], self.cfg["gate-a64"]),
               "CI_ROBOT_KCONFIG": "%s=%s" % (self.cfg["gate"], self.cfg["robot"]),
               "CI_LX_KCONFIG": "%s=%s" % (self.cfg["robot"], self.cfg["lx-robot"])}
        for patch in (mock.patch.dict(os.environ, env), mock.patch.object(ci_cargo, "kernel_call", lambda argv: True),
                      mock.patch.object(ci_cargo, "UCACHE", ""), mock.patch.object(ci_cargo, "ACC", "")):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("CI_FAST", None)

    def made_from(self, table, name):
        Path(table).write_text("a table\n")
        table_cell.note(table, self.cfg[name])

    def kernel(self, asked, argv=(), routed=None):
        """The makes this kernel's build ran."""
        before = self.made()
        with contextlib.redirect_stderr(io.StringIO()) as said:
            ci_cargo.table_of_own_cell(["build", "--release", *argv], self.cfg[asked], self.cfg[routed or asked])
        self.said = said.getvalue()
        return self.made()[len(before):]

    def made(self):
        return self.runs.read_text().splitlines() if self.runs.exists() else []

    def test_a_table_a_preset_left_is_made_again_once_from_the_gates_cell(self):
        for table, argv in ((self.rv, []), (self.a64, A64)):
            self.made_from(table, "preset")
            self.assertEqual(self.kernel("row", argv), ["%s %s no key" % (table, self.cfg["gate"])])
            self.assertIn("listed the programs of %s" % self.cfg["preset"], self.said)
            self.assertIsNone(re.search(r"(?m)^(error|warning)", self.said), "a build row counts such a line as the kernel's")
            self.assertEqual(self.kernel("row", argv), [])

    def test_a_right_table_is_not_made_again(self):
        self.made_from(self.rv, "gate")
        self.made_from(self.a64, "gate-a64")
        for asked in ("gate", "robot", "row"):
            self.assertEqual(self.kernel(asked) + self.kernel(asked, A64), [])

    def test_a_row_that_made_its_own_programs_keeps_them(self):
        self.made_from(self.rv, "row")
        self.assertEqual(self.kernel("row"), [])
        self.made_from(self.rv, "robot")
        self.assertEqual(self.kernel("lx-robot"), [], "the shell routed the build")
        self.assertEqual(self.kernel("robot", routed="lx-robot"), [])
        self.assertEqual(len(self.kernel("gate")), 1, "and the next row does not inherit them")

    def test_no_kernel_when_the_table_cannot_be_made(self):
        self.made_from(self.rv, "preset")
        os.environ["MAKE_FAILS"] = "2"
        with contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit) as end:
            ci_cargo.table_of_own_cell(["build"], self.cfg["row"], self.cfg["row"])
        self.assertEqual(end.exception.code, 2)
        self.assertRegex(said.getvalue(), r"(?m)^error: image_hashes\.rs lists the programs of .*preset\.config")
        self.assertIn("a long make", said.getvalue())
        del os.environ["MAKE_FAILS"]
        self.assertEqual(len(self.kernel("row")), 1, "a failed make leaves the table refused")

    def test_a_table_nobody_noted_is_not_trusted(self):
        Path(self.rv).write_text("a table\n")
        self.assertEqual(len(self.kernel("gate")), 1)
        Path(self.rv + ".of").write_text("")  # a make that died in the recipe
        self.assertEqual(len(self.kernel("gate")), 1)

    def test_other_tables_and_fast_repeats_are_left_alone(self):
        self.made_from(self.rv, "preset")
        self.made_from(self.a64, "preset")
        self.assertEqual(self.kernel("row", ["--features", "qemu,board-image"]), [])
        self.assertEqual(self.kernel("row", A64 + ["--features", "page-16k"]), [])
        self.assertEqual(self.kernel("row", ["--target=x86_64-unknown-none"]), [])
        with mock.patch.dict(os.environ, CI_FAST="1"):
            self.assertEqual(self.kernel("row"), [])
        with mock.patch.dict(os.environ, AZOS_OUT=str(self.out / "sub")):
            self.assertEqual(self.kernel("row"), [])
        os.unlink(self.rv)
        self.assertEqual(self.kernel("row"), [])


class Wiring(unittest.TestCase):
    def test_each_table_is_noted_last_and_forgotten_first(self):
        text = (REPO / "mk/images.mk").read_text()
        for target in ("$(IMAGE_HASHES)", "$(IMAGE_HASHES_AARCH64)"):
            rule = text[text.index("\n%s: " % target):].lstrip("\n").split("\n\n")[0].splitlines()
            recipe = [line for line in rule if line.startswith("\t")]
            self.assertTrue(recipe[0].endswith(": >$@.of"), target)
            self.assertEqual(recipe[-1], "\t@python3 tools/gate/table_cell.py note $@ $(KCONFIG_CONFIG)", target)

    def test_the_gate_names_the_cells_and_builds_kernels_through_the_wrapper(self):
        gate = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
        self.assertIn('export CI_TABLE_CELLS="$AZOS_OUT/build/image_hashes.rs=$PRIMARY_CONFIG;', gate)
        self.assertIn('CARGO="$CI_CHECK_DIR/gate/ci_cargo.py"', gate)
        self.assertIn("    table_of_own_cell(argv, asked, routed)\n", (REPO / "tools/gate/ci_cargo.py").read_text())


if __name__ == "__main__":
    unittest.main()
