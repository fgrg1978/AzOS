# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the gate's cell helpers (tools/gate/ci/area/gate-core.sh).  Run: python3 tests/host/gate-tools-tests/test_gate_cells.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/lib"))
import azos_tools  # noqa: E402,F401  (the vendored kconfiglib)
CORE = os.path.join(ROOT, "tools/gate/ci/area/gate-core.sh")


def shell_function(name):
    src = Path(CORE).read_text()
    m = re.search(r"^%s\(\) .*?^}$" % name, src, re.S | re.M)
    assert m, name
    return m.group(0)


def run(script, **env):
    body = "\n".join(shell_function(n) for n in ("ci_robot_feats", "ci_lx_feats", "gate_defc", "gate_hardened_defconfig"))
    full = dict(os.environ, REPO_ROOT=ROOT, **env)
    return subprocess.run(["bash", "-c", body + "\n" + script], env=full, capture_output=True, text=True, check=True).stdout


class GateCells(unittest.TestCase):
    def test_the_hardened_cell_is_the_plain_cell_plus_the_posture_relaxed_for_the_gate(self):
        cell = "generic-sbc-riscv64-dev+qemu+linux+gui"
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "h.config")
            run('gate_hardened_defconfig "%s" "%s"' % (cell, out))
            plain = Path(ROOT, "config/defconfigs/%s.config" % cell).read_text()
            self.assertEqual(Path(out).read_text(), plain + "CONFIG_SECURITY_HARDENED=y\n# CONFIG_SECURE_BOOT_ENFORCED is not set\n"
                             "# CONFIG_LINK_PROVISIONING_ENFORCED is not set\n")

    def test_a_cell_is_chosen_by_the_robot_and_the_linux_features(self):
        env = dict(CI_ROBOT_FEATS=",use-robot,", CI_LX_FEATS=",personality-linux,", GATE_DEFC_RV="g", GATE_ROBOT_DEFC_RV="r",
                   GATE_LX_DEFC_RV="gl", GATE_LX_ROBOT_DEFC_RV="rl")
        got = run('for f in qemu use-robot personality-linux use-robot,personality-linux; do gate_defc rv "$f"; done', **env).split()
        self.assertEqual(got, ["g", "r", "gl", "rl"])

    def test_hardened_cell_halts_a_bad_free(self):
        cell = "robot-sbc-riscv64-dev+qemu+native+gui"

        def expanded(hardened):
            with tempfile.TemporaryDirectory() as d:
                cfg = os.path.join(d, "c.config")
                if hardened:
                    run('gate_hardened_defconfig "%s" "%s"' % (cell, cfg))
                else:
                    shutil.copy(os.path.join(ROOT, "config/defconfigs/%s.config" % cell), cfg)
                subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=dict(os.environ, KCONFIG_CONFIG=cfg),
                               capture_output=True, check=True)
                return Path(cfg).read_text()

        hardened, plain = expanded(True), expanded(False)
        self.assertIn("CONFIG_PMM_BAD_FREE_HALT=y\n", hardened)
        self.assertNotIn("CONFIG_PMM_BAD_FREE_HALT=y\n", plain)
        for text in (hardened, plain):
            self.assertIn("CONFIG_CANARY_RUNTIME=y\n", text)


if __name__ == "__main__":
    unittest.main()
