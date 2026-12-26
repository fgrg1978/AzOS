# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/console_allow.tsv: a row that boots a whole desktop or server fails when one of its services does not start."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/gate"))
import console_judge  # noqa: E402

LOGIN = "[compmgr] start SH.ELF tid=12 code=0 attempt=0\nlogin: "
REFUSED = "[compmgr] spawn-refused PKGD.ELF tid=0 code=-1 attempt=0"
MISSING = "[DRVLAUNCH] SSHD.ELF is not on this volume -- the component manager does not start it"
WHOLE = ("preset boot: desktop x86_64", "preset boot: server aarch64 (hvf)",
         "release: turned off from the console (desktop x86_64)", "release: reboot keeps a written file (server x86_64)",
         "x86_64: desktop cell boots on q35 under OVMF (own EFI)", "x86_64: server cell boots on q35 under OVMF (own EFI)")


def judge(row, *lines):
    with tempfile.TemporaryDirectory() as work:
        log, reg = Path(work, "boot.log"), Path(work, "reg")
        log.write_text("\n".join((*lines, LOGIN)))
        reg.write_text(f"{log}\n")
        with redirect_stdout(StringIO()):
            return console_judge.judge(str(reg), row, console_judge.DEFAULT_ALLOW)


class WholePresets(unittest.TestCase):
    def test_a_clean_boot_passes(self):
        for row in WHOLE:
            self.assertEqual(judge(row), 0, row)

    def test_a_refused_service_fails_the_row_though_the_login_is_reached(self):
        for row in WHOLE:
            self.assertEqual(judge(row, REFUSED), 1, row)
            self.assertEqual(judge(row, REFUSED.replace("spawn-refused", "give-up")), 1, row)

    def test_a_program_missing_from_the_volume_fails_the_row(self):
        for row in WHOLE:
            self.assertEqual(judge(row, MISSING), 1, row)

    def test_a_row_with_a_bare_volume_is_excused(self):
        self.assertEqual(judge("compmgr up: riscv64", REFUSED, MISSING), 0)

    def test_the_rows_named_here_are_the_gate_s(self):
        gate = "".join(p.read_text() for p in sorted((ROOT / "tools/gate/rows").glob("*.sh")))
        for start in ('"release: turned off from the console (desktop x86_64)"', '"release: reboot keeps a written file (server x86_64)"',
                      '"x86_64: desktop cell boots on q35', '"x86_64: server cell boots on q35', '"preset boot: $pb_preset $pb_isa"'):
            self.assertIn(start, gate)


if __name__ == "__main__":
    unittest.main()
