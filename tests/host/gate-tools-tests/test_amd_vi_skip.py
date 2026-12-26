#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A row that boots AMD-Vi with DMA remapping asks QEMU for the property first: without it the row is a
recorded, allowed skip; with it, or when QEMU has no amd-iommu to ask, the row runs.
Run: python3 tests/host/gate-tools-tests/test_amd_vi_skip.py"""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import azos_tools  # noqa: E402
import gate_rows  # noqa: E402
import skip_allow  # noqa: E402

PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
HELPER = re.search(r"^amd_vi_missing\(\) \{.*?^\}\n", PIECE, re.S | re.M).group(0)
DEVICE = "amd-iommu,dma-remap=on"
OLD = "amd-iommu options:\\n  intremap=<OnOffAuto>   - on/off/auto (default: auto)\\n  xtsup=<bool>           - on/off (default: off)\\n"
NEW = OLD + "  dma-remap=<bool>       - on/off (default: off)\\n"
ROWS = gate_rows.rows(azos_tools.gate_text())


def ask(listing, device=DEVICE, status=0):
    """(skipped, output) of amd_vi_missing against a QEMU that prints `listing`."""
    with tempfile.TemporaryDirectory() as d:
        qemu = Path(d, "qemu-system-x86_64")
        qemu.write_text('#!/bin/sh\n[ "$*" = "-device amd-iommu,help" ] || { echo BOOTED >&2; exit 9; }\n'
                        "printf '%s'\nexit %d\n" % (listing, status))
        qemu.chmod(0o755)
        script = 'skip_row() { echo "COUNTED $1"; }\n' + HELPER + 'amd_vi_missing "a row" "%s"; echo "rc=$?"\n' % device
        r = subprocess.run(["bash", "-c", script], env={"PATH": d + ":/usr/bin:/bin"}, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return "rc=0" in r.stdout, r.stdout


def remap_rows():
    for r in ROWS:
        if "dma-remap=on" in r["body"] + " ".join(r["args"]):
            yield r


class AmdViSkip(unittest.TestCase):
    def test_a_qemu_without_the_property_is_a_counted_skip_with_its_reason(self):
        skipped, out = ask(OLD)
        self.assertTrue(skipped)
        self.assertRegex(out, r"COUNTED a row\.\.\.\n  a row\.\.\. +SKIP \(this QEMU's amd-iommu has no dma-remap property\)\nrc=0")

    def test_the_row_runs_where_the_property_is_listed(self):
        self.assertEqual(ask(NEW), (False, "rc=1\n"))

    def test_a_qemu_that_cannot_answer_is_no_skip(self):
        self.assertEqual(ask("", status=1), (False, "rc=1\n"))

    def test_another_iommu_is_not_asked(self):
        for device in ("", "intel-iommu,intremap=on", "amd-iommu"):
            self.assertEqual(ask(OLD, device), (False, "rc=1\n"), device)

    def test_every_row_that_needs_the_property_asks_before_it_builds(self):
        rows = list(remap_rows())
        self.assertGreaterEqual(len(rows), 15)
        for r in rows:
            asked = r["body"].find("amd_vi_missing ")
            self.assertGreater(asked, 0, r["key"] + ": boots amd-iommu,dma-remap=on and never asks QEMU for it")
            for step in ("x86_qemu ", "make x86_64", "x86_hardened_row "):
                at = r["body"].find(step)
                self.assertTrue(at < 0 or asked < at, r["key"] + ": asks after " + step)

    def test_the_skip_is_allowed_for_those_rows_and_no_other(self):
        entry = [e for e in skip_allow.load(skip_allow.DEFAULT_ALLOW) if "dma-remap" in e[1]]
        self.assertEqual(len(entry), 1)
        needs = {r["key"] for r in remap_rows() if DEVICE in r["args"] or r["fn"] == "x86_iommu_nvme2_row"
                 or r["fn"] == "blk_pci_row" and r["args"][0] == "x86_64"
                 or r["fn"] == "x86_ahci_row" and re.fullmatch("IOMMU|IOMMUCANARY|LATE", r["args"][1])}
        allowed = {r["key"] for r in ROWS if entry[0][0].fullmatch(r["key"])}
        self.assertEqual(allowed, needs)


if __name__ == "__main__":
    unittest.main()
