#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/locked_console_lint.py on planted rows: what a row types at a locked console, and how its scripts are read.
Nothing is built or booted. Run: python3 tests/host/gate-tools-tests/test_locked_console.py"""
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import locked_console_lint as lint  # noqa: E402

MAY = lint.console()
ROW = """# gate-slot: s 1
gate_rows_planted() {
planted_row() { # planted_row <label> <expect>
    nested() { script="$1"; }
    nested "echo a > /fat/A.TXT"
    USH_PRESET=desktop ushell_row "$1" x86 - "$2" "$script" 300 "a marker" "re:^two"
}
par -s "planted" planted_row "planted" PASS
par_row planted_row "planted canary" FAIL
} # gate rows
"""


def why(script, *markers, on=lambda symbol: True):
    """What the lint says of each line it refuses."""
    row = lint.Typed("f", "desktop", "row", "x86", "PASS", script, markers)
    return [said for _, said in lint.refused(row, MAY, on)]


class Typed(unittest.TestCase):
    def test_a_write_outside_tmp_is_refused(self):
        for line in ("echo a > /fat/A.TXT", "echo a >> /fat/A.TXT", "!echo a >/fat/A.TXT", "echo a | tee /fat/A.TXT",
                     "cp /tmp/A /fat/A.TXT", "mv /tmp/A /fat/A.TXT", "mkdir /fat/D", "rm /fat/A.TXT", "touch /fat/A.TXT",
                     "cd /fat\necho a > A.TXT", "echo a > /tmp/../fat/A.TXT", "echo a > /tmpx"):
            with self.subTest(line=line):
                self.assertEqual(len(why(line)), 1)
                self.assertIn("outside /tmp", why(line)[0])

    def test_a_write_to_tmp_and_a_read_are_allowed(self):
        for line in ("echo a > /tmp/A.TXT", "cd /tmp\necho a > A.TXT", "cp /fat/A.TXT /tmp/A.TXT", "wc < /fat/A.TXT",
                     "cat /fat/A.TXT", "echo a 2>&1", "echo 'a > /fat/A.TXT'", "host release.test", "#wait rm /fat/A.TXT"):
            with self.subTest(line=line):
                self.assertEqual(why(line), [])

    def test_a_command_with_no_right_there_is_refused(self):
        for line in ("fsck 0", "clock step 1800000000", "ntp", "ps", "swapoff swap0", "echo a | wc; ps"):
            with self.subTest(line=line):
                self.assertIn("holds no right", " ".join(why(line)))

    def test_sound_needs_its_option_and_a_login(self):
        self.assertEqual((MAY.option, MAY.gated), ("CONSOLE_LOGIN_SOUND", {"TOOLBOX_AUDIO_CAP"}))
        self.assertEqual(why("beep"), [])
        for off in ("CONSOLE_LOGIN_SOUND", "CONSOLE_FIRST_USER"):
            with self.subTest(off=off):
                self.assertEqual(why("beep", on=lambda symbol: symbol != off), ["the tool holds no right for `beep` there"])

    def test_power_takes_only_the_two_orders_of_a_person(self):
        self.assertEqual(why("power shutdown\npower reboot"), [])
        self.assertEqual(len(why("power sched_hz 500")), 1)
        self.assertEqual(len(why("power shutdown", on=lambda symbol: symbol != "CONSOLE_LOGIN")), 1)

    def test_a_row_may_type_what_it_expects_refused(self):
        self.assertEqual(why("power sched_hz 500", "power: this console takes `power shutdown`"), [])
        self.assertEqual(len(why("power sched_hz 500", "another marker")), 1)

    def test_a_line_that_does_not_parse_is_refused(self):
        self.assertEqual(why("echo 'a"), ["the line does not parse"])


class Rows(unittest.TestCase):
    def read(self, row):
        with tempfile.TemporaryDirectory() as d:
            for rel, text in (("ci_check.sh", ""), ("ci/ci_check.sh.in", "    ushell_row() {\n    }\n"),
                              ("ci/area/a.sh", "helper() {\n    :\n}\n"), ("rows/a.sh", row)):
                path = Path(d) / "tools/gate" / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return lint.typed(d)

    def test_each_script_of_a_planted_row_is_read_and_refused(self):
        rows, errs = self.read(ROW)
        self.assertEqual(errs, [])
        self.assertEqual([(r.fn, r.preset, r.label, r.isa, r.expect, r.markers) for r in rows],
                         [("planted_row", "desktop", "planted", "x86", "PASS", ("a marker", "re:^two")),
                          ("planted_row", "desktop", "planted canary", "x86", "FAIL", ("a marker", "re:^two"))])
        for r in rows:
            self.assertEqual(len(lint.refused(r, MAY, lambda symbol: True)), 1)

    def test_a_preset_row_nothing_calls_is_named(self):
        rows, errs = self.read("\n".join(line for line in ROW.split("\n") if not line.startswith("par")))
        self.assertEqual(rows, [])
        self.assertEqual(errs, ["gate_rows_planted: it boots a preset, and no script of it was read",
                                "planted_row: it boots a preset, and no row reached it"])

    def test_a_section_that_stops_early_is_named(self):
        errs = self.read(ROW.replace("par -s", "exit 0\npar -s"))[1]
        self.assertIn("the rows stopped early, in gate_rows_planted", errs)

    def test_every_preset_row_of_the_gate_is_read(self):
        rows, errs = lint.typed()
        self.assertEqual(errs, [])
        self.assertIn("release_two_boots", {r.fn for r in rows})

    def test_the_desktop_console_is_locked_and_the_generic_one_is_not(self):
        on = lint.options({("desktop", "x86_64"), ("generic", "x86_64")})
        self.assertTrue(on["desktop", "x86_64"]("CONSOLE_LOCKDOWN"))
        self.assertFalse(on["generic", "x86_64"]("CONSOLE_LOCKDOWN"))

    def test_the_desktop_gives_sound_to_a_login(self):
        cells = {("desktop", isa) for isa in lint.ISA.values()}
        for cell, on in lint.options(cells).items():
            with self.subTest(cell=cell):
                self.assertTrue(on("CONSOLE_LOGIN_SOUND") and on("CONSOLE_FIRST_USER"))


if __name__ == "__main__":
    unittest.main()
