#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The nightly row of tools/gate/rows/build-gate.sh that measures the ring-3 LTO classes, run
with `make` and the vsbench harness replaced by stubs: which classes it turns thin in the
config it builds, and the line it records per class.

    python3 tests/host/gate-tools-tests/test_user_lto_bench_row.py
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/build"))
import elf_load_bytes  # noqa: E402

ROWS = ROOT / "tools/gate/rows/build-gate.sh"
TABLE = ROOT / "tools/build/user_lto_class.tsv"
CLASSES = ("drivers-hot", "net-stack", "hmi", "other")
PRIMARY = "CONFIG_ARCH_RISCV64=y\nCONFIG_USER_LTO_OTHER_THIN=y\nCONFIG_SHARED_SYSIMAGE=y\n"


def row_function():
    text = ROWS.read_text()
    return re.search(r"^user_lto_bench_row\(\) \{.*?^\}$", text, re.M | re.S).group(0)


def table():
    return [l.split("\t") for l in TABLE.read_text().splitlines() if l.strip() and not l.startswith("#")]


def run_row(work, *args, vsbench_ok=True, absent=None):
    out_root = work / "out"
    (out_root / "fake").mkdir(parents=True)
    elf = elf_load_bytes.elf([(elf_load_bytes.PT_LOAD, 4096), (elf_load_bytes.PT_LOAD, 8192)])
    (work / "primary.config").write_text(PRIMARY)
    stubs = f"""
ok() {{ echo VERDICT-OK; }}
bad() {{ echo VERDICT-BAD; }}
make() {{
    mkdir -p "$AZOS_OUT/build"
    cp "$KCONFIG_CONFIG" "$AZOS_OUT/build/used.config"
    for e in $(awk -F'\\t' '!/^#/ && $2 != "{absent}" {{print $1}}' "{TABLE}"); do cp "{work}/elf" "$AZOS_OUT/build/$e"; done
}}
bash() {{ {'echo lanes; true' if vsbench_ok else 'echo lanes failed; false'}; }}
REPO_ROOT="{ROOT}"; AZOS_OUT="{out_root}"; ROBOT_PRIMARY_CONFIG="{work}/primary.config"; QEMU=none
SECONDS=0
{row_function()}
user_lto_bench_row {' '.join(args)}
"""
    (work / "elf").write_bytes(elf)
    run = subprocess.run(["bash", "-c", stubs], capture_output=True, text=True)
    return run, out_root


class UserLtoBenchRow(unittest.TestCase):
    def thin_groups(self, args):
        with tempfile.TemporaryDirectory() as d:
            run, out_root = run_row(Path(d), *args)
            self.assertIn("VERDICT-OK", run.stdout, run.stdout + run.stderr)
            used = (out_root / "build" / f"user-lto-{args[0]}" / "build" / "used.config").read_text()
            results = (out_root / "build" / "user-lto-results.tsv").read_text().splitlines()
            return set(re.findall(r"CONFIG_USER_LTO_(\w+)_THIN=y", used)), used, results

    def test_each_class_alone(self):
        for name, group in (("a", "DRIVERS_HOT"), ("b", "NET_STACK"), ("c", "HMI"), ("d", "OTHER")):
            with self.subTest(group=group):
                thin, used, _ = self.thin_groups((name, group))
                self.assertEqual(thin, {group})
                self.assertEqual(used.count("CONFIG_USER_LTO_"), 4, used)
                self.assertIn("# CONFIG_SHARED_SYSIMAGE is not set", used)
                self.assertNotIn("CONFIG_SHARED_SYSIMAGE=y", used)

    def test_off_and_defaults(self):
        self.assertEqual(self.thin_groups(("off",))[0], set())
        self.assertEqual(self.thin_groups(("defaults", "DRIVERS_HOT", "NET_STACK"))[0], {"DRIVERS_HOT", "NET_STACK"})

    def test_results_line_per_class(self):
        _, _, results = self.thin_groups(("x", "HMI"))
        self.assertEqual(results[0].split("\t"), ["name", "build_s", "class", "binaries", "file_bytes", "mapped_bytes"])
        rows = {r.split("\t")[2]: r.split("\t") for r in results[1:]}
        self.assertEqual(set(rows), {c for _, c in table()})
        for cls, r in rows.items():
            self.assertEqual(r[0], "x")
            self.assertEqual(int(r[3]), sum(1 for _, c in table() if c == cls))
            self.assertEqual(int(r[5]), 12288 * int(r[3]))

    def test_a_class_without_binaries_has_no_line(self):
        with tempfile.TemporaryDirectory() as d:
            run, out_root = run_row(Path(d), "x", absent="hmi")
            self.assertIn("VERDICT-OK", run.stdout, run.stdout + run.stderr)
            classes = {l.split("\t")[2] for l in (out_root / "build" / "user-lto-results.tsv").read_text().splitlines()[1:]}
            self.assertEqual(classes, {c for _, c in table()} - {"hmi"})

    def test_failed_lanes_fail_the_row(self):
        with tempfile.TemporaryDirectory() as d:
            run, out_root = run_row(Path(d), "x", vsbench_ok=False)
            self.assertIn("VERDICT-BAD", run.stdout)
            self.assertFalse((out_root / "build" / "user-lto-results.tsv").exists())

    def test_every_class_of_the_table_has_a_row(self):
        text = (ROOT / "tools/gate/rows/build-gate.tsv").read_text()
        for cls in CLASSES:
            self.assertIn(f"bench: ring-3 LTO {cls} thin\t", text)
        self.assertIn("bench: ring-3 LTO off\t", text)
        self.assertLessEqual({c for _, c in table()}, set(CLASSES) | {"shared"})


if __name__ == "__main__":
    unittest.main()
