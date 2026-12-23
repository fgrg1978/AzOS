#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A row a closed layer disables is a recorded skip, and the row runs again once the layer is open;
an opt-in variable that keeps a row out leaves a recorded skip, never an absent row.
Run: python3 tests/host/gate-tools-tests/test_layer_skips.py"""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402
import skip_allow  # noqa: E402

ALLOW = "lx: .*\tthe personality is rethought\tgate\tlayer:L1\nold row\tr\tgate\t2027-01-01\n"
STUBS = r"""
ci_ledger() { echo "LEDGER $1 $2 $3"; }
ci_tier_skips() { return 1; }
skip_row() { echo "SKIPROW $1"; }
"""


class LayerSkips(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fns = gate_rows.functions((REPO / "tools/gate/ci/layers.sh").read_text())
        cls.lib = STUBS + fns["ci_layer_skips"][2] + "\n" + fns["ci_opt_in"][2]

    def layers_out(self, layer_l1):
        with tempfile.TemporaryDirectory() as d:
            allow, lay = Path(d, "a.tsv"), Path(d, "l.tsv")
            allow.write_text(ALLOW)
            lay.write_text(f"L0\topen\nL1\t{layer_l1}\n")
            run = subprocess.run([sys.executable, str(REPO / "tools/gate/skip_allow.py"), "layers", str(allow), str(lay)],
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.rstrip("\n")

    def skips(self, label, layers, env=None):
        run = subprocess.run(["bash", "-c", self.lib + f'\nci_layer_skips "$1"; echo "rc=$?"', "x", label],
                             env={"PATH": "/usr/bin:/bin", "CI_LAYER_SKIPS": layers, **(env or {})},
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return run.stdout

    def test_a_closed_layer_skips_the_row_and_records_it(self):
        out = self.skips("lx: hwcap (arm)", self.layers_out("closed"))
        self.assertIn("SKIPROW lx: hwcap (arm)", out)
        self.assertIn("LEDGER lx: hwcap (arm) 0 1", out)
        self.assertIn("until L1", out)
        self.assertIn("rc=0", out)

    def test_an_open_layer_runs_the_row_again(self):
        out = self.skips("lx: hwcap (arm)", self.layers_out("open"))
        self.assertNotIn("SKIPROW", out)
        self.assertIn("rc=1", out)

    def test_the_whole_label_must_match(self):
        out = self.skips("xlx: hwcap (arm)", self.layers_out("closed"))
        self.assertIn("rc=1", out)

    def test_a_date_entry_never_skips_before_the_row_runs(self):
        out = self.skips("old row", self.layers_out("closed"))
        self.assertIn("rc=1", out)

    def test_an_opened_layer_on_the_command_line_runs_the_row(self):
        out = self.skips("lx: hwcap (arm)", self.layers_out("closed"), {"CI_LAYER_OPEN": "L1"})
        self.assertIn("rc=1", out)

    def test_an_expired_layer_entry_fails_a_row_that_still_skips(self):
        layers = {"L1": "open"}
        entries = skip_allow.load(self.entries_file(), layers)
        self.assertEqual(len(skip_allow.judge(["lx: hwcap (arm)"], entries, skip_allow.datetime.date(2026, 12, 19), layers)), 1)
        layers = {"L1": "closed"}
        self.assertEqual(skip_allow.judge(["lx: hwcap (arm)"], entries, skip_allow.datetime.date(2026, 12, 19), layers), [])

    def entries_file(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False)
        f.write(ALLOW)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_an_opt_in_row_is_a_recorded_skip(self):
        run = subprocess.run(["bash", "-c", self.lib + '\nci_opt_in CI_KIBI "a (arm)" "b (arm)"; echo "rc=$?"'],
                             env={"PATH": "/usr/bin:/bin"}, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(run.stdout.count("SKIPROW"), 2, run.stdout)
        self.assertIn("LEDGER b (arm) 0 1", run.stdout)
        self.assertIn("CI_KIBI=1 runs it", run.stdout)
        self.assertIn("rc=1", run.stdout)

    def test_an_opted_in_row_runs(self):
        run = subprocess.run(["bash", "-c", self.lib + '\nci_opt_in CI_KIBI "a (arm)"; echo "rc=$?"'],
                             env={"PATH": "/usr/bin:/bin", "CI_KIBI": "1"}, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertNotIn("SKIPROW", run.stdout)
        self.assertIn("rc=0", run.stdout)

    def test_par_asks_the_layers_before_it_starts_a_row(self):
        text = (REPO / "tools/gate/ci/area/gate-core.sh").read_text()
        par = re.search(r"^par\(\) \{.*?^\}\n", text, re.S | re.M)[0]
        self.assertIn('ci_layer_skips "$key" && return 0', par)

    def test_every_layer_entry_names_a_row_of_the_gate(self):
        keys = [r["key"] for r in gate_rows.rows()]
        layers = skip_allow.load_layers(skip_allow.DEFAULT_LAYERS)
        used = {e[3] for e in skip_allow.load(skip_allow.DEFAULT_ALLOW, layers) if isinstance(e[3], str)}
        self.assertTrue(used)
        for layer in sorted(used):
            with self.subTest(layer=layer):
                with tempfile.TemporaryFile("w+") as sink:
                    stdout, sys.stdout = sys.stdout, sink
                    try:
                        rc = skip_allow.layer_audit(layer, keys)
                    finally:
                        sys.stdout = stdout
                self.assertEqual(rc, 0)

    def test_every_opt_in_label_is_allowlisted(self):
        text = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
        layers = skip_allow.load_layers(skip_allow.DEFAULT_LAYERS)
        entries = skip_allow.load(skip_allow.DEFAULT_ALLOW, layers)
        labels = [l for call in re.findall(r'ci_opt_in \w+ ((?:"[^"]+"\s*)+)', text) for l in re.findall(r'"([^"]+)"', call)]
        self.assertGreaterEqual(len(labels), 10)
        # The one opt-in inside a loop: it is asked for these two gaps of riscv64 only.
        labels = [l.replace("$gap", gap).replace("$ush_isa", "rv") for l in labels for gap in ("futex", "threads")]
        for label in labels:
            self.assertTrue([e for e in entries if e[0].fullmatch(label) and not isinstance(e[3], str)], label)


if __name__ == "__main__":
    unittest.main()
