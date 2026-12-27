# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The verdict of tools/gate/prompt_memory.py on made-up console logs.  Run: python3 tests/host/gate-tools-tests/test_prompt_memory.py"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/gate"))
import prompt_memory  # noqa: E402

CELL = "riscv64/server"


def console(pages, page_size=4096):
    return f"[compmgr] settled started=9\r\nazos$ inspect memory/page_size\r\nmemory/page_size = {page_size}\r\n" \
           f"azos$ inspect memory/pages_used\r\nmemory/pages_used = {pages}\r\nazos$ "


class PromptMemory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.table = os.path.join(self.tmp.name, "t.tsv")
        self.log = os.path.join(self.tmp.name, "console.log")

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args, pages=5120, page_size=4096):
        with open(self.log, "w") as f:
            f.write(console(pages, page_size))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = prompt_memory.main([CELL, self.log, "--table", self.table, *args])
        return rc, out.getvalue()

    def record(self, kib, why=""):
        prompt_memory.write_table(self.table, {CELL: (kib, why)})

    def test_a_cell_without_a_number_is_red(self):
        rc, out = self.run_tool()
        self.assertEqual((rc, "no number recorded (20480 KiB" in out), (1, True), out)

    def test_the_number_is_every_page_in_use_in_kib(self):
        self.record(20480)
        self.assertEqual(self.run_tool()[0], 0)
        self.assertEqual(self.run_tool(pages=1280, page_size=16384)[0], 0)
        self.assertEqual(prompt_memory.measured_kib("memory/page_size = 4096\nmemory/pages_used = 9\nmemory/pages_used = 10\n"), (40, None))

    def test_a_program_with_one_mib_more_is_red(self):
        self.record(20480)
        rc, out = self.run_tool(pages=5120 + 256)
        self.assertEqual((rc, "grew from 20480 KiB to 21504 KiB" in out), (1, True), out)

    def test_three_percent_is_the_line(self):
        self.record(100000)
        self.assertEqual(self.run_tool(pages=103000 * 1024 // 4096)[0], 0)
        self.assertEqual(self.run_tool(pages=103004 * 1024 // 4096)[0], 1)
        self.assertEqual(self.run_tool(pages=97000 * 1024 // 4096)[0], 0)
        rc, out = self.run_tool(pages=96996 * 1024 // 4096)
        self.assertEqual((rc, "record it" in out), (1, True), out)

    def test_a_lower_number_is_recorded_and_a_higher_one_needs_a_reason(self):
        self.record(20480, "kept")
        self.assertEqual(self.run_tool("--update", pages=4096)[0], 0)
        self.assertEqual(prompt_memory.read_table(self.table)[CELL], (16384, "kept"))
        rc, out = self.run_tool("--update", pages=8192)
        self.assertEqual((rc, "not raised" in out), (1, True), out)
        self.assertEqual(prompt_memory.read_table(self.table)[CELL][0], 16384)
        self.assertEqual(self.run_tool("--update", "--reason", "a new service", pages=8192)[0], 0)
        self.assertEqual(prompt_memory.read_table(self.table)[CELL], (32768, "a new service"))

    def test_a_log_without_the_answers_is_red(self):
        self.record(20480)
        with open(self.log, "w") as f:
            f.write("azos$ inspect memory/pages_used\r\ninspect: off (no introspection region granted)\r\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = prompt_memory.main([CELL, self.log, "--table", self.table])
        self.assertEqual((rc, "no page size" in out.getvalue()), (1, True), out.getvalue())
        self.assertEqual(prompt_memory.measured_kib("memory/page_size = 4096\n")[0], None)
        self.assertEqual(prompt_memory.measured_kib("memory/page_size = 3000\nmemory/pages_used = 9\n")[0], None)

    def test_the_canary_table_is_lowered_past_the_line(self):
        self.record(20480)
        self.assertEqual(prompt_memory.main([CELL, "--lowered", "4", "--table", self.table]), 0)
        self.assertEqual(prompt_memory.read_table(self.table)[CELL][0], 19660)
        rc, out = self.run_tool()
        self.assertEqual((rc, "grew from 19660 KiB" in out), (1, True), out)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(prompt_memory.main(["x86_64/desktop", "--lowered", "4", "--table", self.table]), 1)

    def test_malformed_lines_are_refused(self):
        for row in ("riscv64\t1\n", "riscv64/server\tx\n", "riscv64/server\t0\n", "mips/server\t1\n", "riscv64/server\t1\n" * 2):
            with open(self.table, "w") as f:
                f.write(row)
            with self.assertRaises(SystemExit, msg=row):
                prompt_memory.read_table(self.table)

    def test_the_recorded_table_reads(self):
        prompt_memory.read_table(prompt_memory.TABLE)


if __name__ == "__main__":
    unittest.main()
