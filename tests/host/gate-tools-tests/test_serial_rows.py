#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/serial_rows.py: each `par -s` row's function says why it runs alone, and the port it names is the one it
binds. Reads planted shell; no row runs."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/gate"))
import serial_rows as sr  # noqa: E402

SHELL = '''gate_rows_one() {
net_row() { # net_row <label>
    local port=47999
}
time_row() {
    :
}
free_row() { :; }
par -s "net: a datagram" net_row "net: a datagram"
par -a -s -n 2 "$c" time_row "$c"
par_row -s time_row \\
    "time: two"
par "free" free_row
# par -s "said, not run" free_row
} # gate rows
'''
TABLE = "# why\nnet_row\tport 47999\tits datagram\ntime_row\tclock\ta bound\n"


def problems(table=TABLE, shell=SHELL):
    reasons, errs = sr.parse(table)
    return errs or sr.problems(reasons, shell)


class SerialRows(unittest.TestCase):
    def test_the_calls_are_read(self):
        self.assertEqual(sr.calls(SHELL), {"net_row": 1, "time_row": 2})

    def test_a_table_that_says_every_reason_is_green(self):
        self.assertEqual(problems(), [])

    def test_a_function_with_no_line_is_red(self):
        self.assertEqual(len(problems(TABLE.replace("time_row\tclock\ta bound\n", ""))), 1)

    def test_a_line_no_row_uses_is_red(self):
        self.assertEqual(problems(TABLE + "free_row\tdir\tits build\n"),
                         ["free_row: tools/gate/serial_rows.tsv has a line for it, and no `par -s` row calls it"])

    def test_a_port_the_function_does_not_name_is_red(self):
        said = problems(TABLE.replace("time_row\tclock", "time_row\tport 48000"))
        self.assertEqual(said, ["time_row: tools/gate/serial_rows.tsv says it binds port 48000, and it does not name it"])

    def test_a_machine_with_no_ssh_port_is_red(self):
        for start in ('"${mk[@]}" qemu %sQEMU_ACCEL=tcg <"$fifo" &', 'pmk=("$TOOL" -C "$REPO_ROOT" qemu %sQEMU_DISK=nvme',
                      'args="$("${mk[@]}" -s print-X86_EFI_QEMU_ARGS %s\\\n    OVMF_CODE="$code")"',
                      'args = ["-s", "print-QEMU_SYSTEM_" + isa, "%s"]'):
            with self.subTest(start=start):
                self.assertEqual(sr.fixed_ports(start % 'QEMU_SSH_PORT="$(free_tcp_port)" '), [])
                self.assertEqual(len(sr.fixed_ports(start % "")), 1)
        self.assertEqual(sr.fixed_ports('# "${mk[@]}" qemu\n'), ["no machine taken from mk/ was read: this lint read nothing"])

    def test_every_machine_the_gate_takes_from_mk_has_a_free_ssh_port(self):
        self.assertEqual(sr.fixed_ports("".join(sr.sources())), [])

    def test_a_port_another_function_names_is_red(self):
        said = problems(shell=SHELL.replace("free_row() { :; }", "free_row() { listen 47999; }"))
        self.assertEqual(said, ["free_row: it names port 47999 of net_row, and tools/gate/serial_rows.tsv does not say so"])

    def test_a_gate_with_no_serial_row_is_no_answer(self):
        self.assertEqual(problems("", "par \"free\" free_row\n"), ["no `par -s` call was read: this lint read nothing"])

    def test_a_line_that_is_no_reason_is_refused(self):
        for line in ("f\tslow\tw", "f\tport\tw", "f\tclock 5\tw", "f\tport x\tw", "f\tclock\t ", "f\tclock"):
            with self.subTest(line=line):
                self.assertEqual(len(sr.parse(line)[1]), 1)
        self.assertEqual(len(sr.parse("f\tclock\tw\nf\tdir\tw\n")[1]), 1)


if __name__ == "__main__":
    unittest.main()
