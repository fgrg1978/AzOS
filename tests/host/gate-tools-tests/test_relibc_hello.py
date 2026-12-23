#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""relibc's C hello reaches each ISA's volume, digest table and gate row, read from `make -n` and from
`relibc_ready` on stubs (nothing is built).  Run: python3 tests/host/gate-tools-tests/test_relibc_hello.py"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

VOLUMES = {"riscv64": ("disk-relibc.img", "disk-sh.img"), "aarch64": ("disk-aarch64-relibc.img", "disk-aarch64-sh.img"),
           "x86_64": ("disk-x86_64-relibc.img", "disk-x86_64.img")}
TABLES = {"riscv64": "thirdparty_hashes.rs", "aarch64": "thirdparty_hashes_aarch64.rs", "x86_64": "thirdparty_hashes_x86_64.rs"}
ROW_ISA = {"rv": "riscv64", "arm": "aarch64", "x86": "x86_64"}
STUBS = r"""
make() { echo "make $*" >>"$CALLS"; case "$*" in *"${MAKE_FAILS:-none}"*) return 1 ;; esac; }
make_disk() { echo "disk $*" >>"$CALLS"; }
"""


class Volumes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.build = Path(self.tmp.name, "build")

    def plan(self, target, *args):
        r = subprocess.run(["make", "-n", *args, target, f"AZOS_OUT={self.tmp.name}"], cwd=REPO, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 0, r.stderr)
        return re.sub(r"\\\n\s*", " ", r.stdout)

    def test_each_volume_has_its_own_hello(self):
        for isa, (volume, base) in VOLUMES.items():
            elf = self.build / "relibc" / isa / "hello.elf"
            elf.parent.mkdir(parents=True)
            elf.touch()
            (self.build / base).touch()
            text = self.plan(str(self.build / volume), "-o", str(self.build / base))
            self.assertIn(f"cp {self.build / base} {self.build / volume}", text)
            self.assertIn(f'mcopy -i {self.build / volume} "{elf}" ::HELLOC.ELF', text)

    def test_each_table_names_its_hello(self):
        lines = self.plan("thirdparty-hashes").splitlines()
        for isa, table in TABLES.items():
            (line,) = [x for x in lines if f"/{table} " in x]
            self.assertIn(f"HELLOC.ELF={self.build}/relibc/{isa}/hello.elf", line)

    def test_a_new_hello_renews_the_tables(self):
        for isa in TABLES:
            self.assertIn("--const THIRDPARTY_SHA256", self.plan("relibc-one", f"ISA={isa}"), isa)
        elsewhere = self.plan("relibc-one", "ISA=x86_64", f"RELIBC_OUT_x86_64={self.tmp.name}/probe")
        self.assertNotIn("--const THIRDPARTY_SHA256", elsewhere, "a private build is not the volume's")


class Ready(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = STUBS + gate_rows.functions((REPO / "tools/gate/ci/ci_check.sh.in").read_text())["relibc_ready"][2]

    def ready(self, isa, fails="none"):
        with tempfile.TemporaryDirectory() as d:
            calls = Path(d, "calls")
            calls.touch()
            Path(d, "build").mkdir()  # out-dir-lint: ok
            old = Path(d, "build/disk-x86_64-relibc.img.pristine")  # out-dir-lint: ok
            old.touch()
            env = {**os.environ, "AZOS_OUT": d, "CI_LOG_DIR": f"{d}/logs", "CALLS": str(calls), "MAKE_FAILS": fails,
                   "PRIMARY_CONFIG": "rv.config", "AARCH64_CONFIG": "arm.config", "GATE_LX_DEFC_X86": "x86-cell", "GATE_CELLS": "/cells"}
            run = subprocess.run(["bash", "-c", f'set -u\n{self.lib}\nrelibc_ready {isa}; echo "$RELIBC_STATE"'],
                                 env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return run.stdout.strip(), calls.read_text().replace(d, "OUT"), old.exists()

    def test_the_hello_is_built_from_the_gates_cell(self):
        for isa, cell in (("rv", "RELIBC_KCONFIG_riscv64=rv.config"), ("arm", "RELIBC_KCONFIG_aarch64=arm.config"),
                          ("x86", "X86_64_DEFCONFIG=/cells/x86-cell.config X86_64_KCONFIG=OUT/build/x86_64-x86-cell.config")):
            state, calls, _ = self.ready(isa)
            self.assertEqual(state, "yes")
            (one,) = [x for x in calls.splitlines() if "relibc-one" in x]
            self.assertIn(f"ISA={ROW_ISA[isa]} ", one)
            self.assertIn(cell, one)

    def test_an_older_volume_is_not_booted(self):
        self.assertIn("disk OUT/build/disk-relibc.img", self.ready("rv")[1])
        self.assertIn("disk OUT/build/disk-aarch64-relibc.img", self.ready("arm")[1])
        _, calls, stays = self.ready("x86")
        self.assertFalse(stays)
        self.assertNotIn("disk ", calls.replace("disk-", ""), "its row makes it, after the kernel")

    def test_a_failed_build_is_not_a_skip(self):
        self.assertEqual(self.ready("x86", "relibc-one")[0].split(";")[0], "make relibc-one ISA=x86_64 failed")


class Missing(unittest.TestCase):
    """Without the checkout every relibc row is the same recorded skip, and builds nothing."""

    ROWS = ('relibc_hello_row "relibc: hello runs (rv)" rv', 'entropy_process_row "aarch64: relibc random" aarch64 C',
            'entropy_process_row "x86_64: relibc stack guard" x86_64 G',
            'entropy_process_row "riscv64: relibc stack guard canary" riscv64 H', "relibc_build_row")
    STUBS = """
SKIP=0; PRIMARY_CONFIG=p; AARCH64_CONFIG=a; RELIBC_STATE="no build"
make() { case "$*" in *relibc-check) [ "$HERE" = yes ] || { echo "relibc: no checkout"; return 1; } ;; *) echo BUILT; return 1 ;; esac; }
ok() { echo ok; }; bad() { echo FAIL; }
kbuild() { echo BUILT; return 1; }; a64_kbuild() { kbuild; }; x86_kbuild() { kbuild; }; gate_defc() { echo cell; }
"""

    def run_row(self, call, here):
        fns = {}
        for src in ("ci/area/gate-rows.sh", "ci/area/gate-ledger.sh", "rows/userspace.sh", "rows/gate.sh"):
            fns.update(gate_rows.functions((REPO / "tools/gate" / src).read_text()))
        lib = "\n".join(fns[f][2] for f in ("relibc_missing", "skip_row", "relibc_hello_row", "entropy_process_row",
                                            "relibc_build_row"))
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "AZOS_OUT": d, "CI_LOG_DIR": f"{d}/logs", "CI_SKIP_LOG": f"{d}/skips", "ROW_DIR": d, "HERE": here}
            run = subprocess.run(["bash", "-c", f'set -u\n{self.STUBS}\n{lib}\n{call}; echo "SKIPS $SKIP"'], env=env,
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            log = Path(d, "skips")
            return run.stdout, log.read_text() if log.exists() else ""

    def test_no_checkout_is_a_recorded_skip(self):
        for call in self.ROWS:
            said, recorded = self.run_row(call, "no")
            self.assertIn("SKIP (relibc: no checkout)", said, call)
            self.assertIn("SKIPS 1", said, call)
            self.assertNotRegex(said, "FAIL|BUILT", call)
            self.assertRegex(recorded, r"^[^\t]*relibc[^\t]*\t\n$", call)

    def test_with_the_checkout_a_broken_build_fails(self):
        for call in self.ROWS:
            said, recorded = self.run_row(call, "yes")
            self.assertIn("FAIL", said, call)
            self.assertIn("SKIPS 0", said, call)
            self.assertEqual(recorded, "", call)


if __name__ == "__main__":
    unittest.main()
