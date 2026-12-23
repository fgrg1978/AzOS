#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The supervisor restart window row of tools/gate/ci_check.sh, run on stubs: the kernel it boots
includes the image table of the manager its disk carries, and the primary table is back before the
next kernel.  Run: python3 tests/host/gate-tools-tests/test_sup_window_table.py"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
import azos_tools  # noqa: E402

STUBS = r"""
note() { echo "$*" >>"$CALLS"; }
make() {
    local f state=""
    for f in compmgr.elf image_hashes.rs; do
        [ -e "$AZOS_OUT/build/$f" ] && state="$state $f-stale"
    done
    note "make ${KCONFIG_CONFIG##*/} $*$state"
    : >"$AZOS_OUT/build/compmgr.elf"; : >"$AZOS_OUT/build/image_hashes.rs"
}
kbuild() { note "kbuild ${KCONFIG_CONFIG##*/} $1"; }
logged() { "$@"; }
mcopy() { note "mcopy $*"; }
pristine_disk() { note "pristine_disk"; }
par_row() { [ "$1" = -s ] && shift; "$@"; }
ci_wants() { return 0; }
par_ready() { :; }
bad() { echo FAIL; }
ok() { echo ok; }
"""


class SupWindowTableTests(unittest.TestCase):
    def run_block(self):
        script = azos_tools.gate_text(REPO)
        row = script[script.index("sup_table() {"):script.index("\npar_row -s sup_row ")]
        start = script.index('    sup_window_cfg="${PRIMARY_DIR}/sup-window.config"')
        block = script[start:script.index('    rm -f "$sup_window_cfg"\n', start)]
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            out_root = Path(tmp)
            build = out_root / "build"
            build.mkdir()
            for name in ("disk-drv.img.pristine", "compmgr.elf", "image_hashes.rs"):
                (build / name).touch()
            primary = out_root / "primary.config"
            primary.write_text("CONFIG_SUP_RESTART_INTERVAL_S=300\n")
            calls = out_root / "calls"
            subprocess.run(
                ["bash", "-c", STUBS + row + "\n" + block],
                check=True, capture_output=True, text=True,
                env={**os.environ, "AZOS_OUT": str(out_root), "CI_LOG_DIR": str(out_root / "log"),
                     "PRIMARY_DIR": str(out_root), "PRIMARY_CONFIG": str(primary),
                     "KCONFIG_CONFIG": str(primary), "QEMU": "true", "CALLS": str(calls)},
            )
            return calls.read_text().splitlines()

    def index(self, calls, prefix, after=-1):
        for i, call in enumerate(calls):
            if i > after and call.startswith(prefix):
                return i
        self.fail(f"no call '{prefix}...' after {after} in {calls}")

    def test_window_kernel_includes_the_window_managers_table(self):
        calls = self.run_block()
        table = "/build/image_hashes.rs"
        window = self.index(calls, "make sup-window.config ")
        self.assertIn(table, calls[window])
        self.assertIn("compmgr.elf", calls[window])
        self.assertNotIn("-stale", calls[window])
        copied = self.index(calls, "mcopy ", window)
        kernel = self.index(calls, "kbuild sup-window.config qemu,sup-window-smoke", window)
        self.assertLess(self.index(calls, "pristine_disk"), window)
        primary = self.index(calls, "make primary.config ", max(copied, kernel))
        self.assertIn(table, calls[primary])
        self.assertNotIn("-stale", calls[primary])
        self.index(calls, "kbuild primary.config qemu", primary)


if __name__ == "__main__":
    unittest.main()
