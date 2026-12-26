#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The per-configuration walk of the built-in topology (tools/gate/topology_preset_walk.py) with a fake cargo:
nothing is built.  Run: python3 tests/host/gate-tools-tests/test_topology_preset_walk.py"""
import contextlib
import io
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import topology_preset_walk as walk  # noqa: E402

CARGO = """#!/bin/sh
echo "$KCONFIG_CONFIG $*" >>"$CALLS"
case "$KCONFIG_CONFIG" in
    *declined*) echo 'panicked: ["SH.ELF|declined|Endpoint|endpoint.x"]'; echo 'test result: FAILED. 0 passed; 1 failed'; exit 101 ;;
    *renamed*) echo 'test result: ok. 1 passed; 0 failed; 499 filtered out' ;;
    *.relaxed) echo 'test result: ok. 3 passed; 0 failed; 497 filtered out' ;;
    *cramped*) echo 'validation FAIL: KERNEL_HEAP_SIZE is not below RAM_SIZE'; exit 101 ;;
    *) echo 'test result: ok. 3 passed; 0 failed; 497 filtered out' ;;
esac
"""


def config(name, micro=False, preset="PRESET_A", kind="defconfig "):
    return SimpleNamespace(name=kind + name, cfg={f"CONFIG_{preset}": "y", "CONFIG_PRESET_OFF": "n"}, path=f"/configs/{name}.config", micro=micro,
                           features=["dev-key", "qemu-devices"], isa_feature="emit-target-x86_64")


class PresetWalk(unittest.TestCase):
    def walk(self, *configs):
        with tempfile.TemporaryDirectory() as d:
            cargo, calls = Path(d, "cargo"), Path(d, "calls")
            cargo.write_text(CARGO)
            cargo.chmod(0o755)
            calls.touch()
            out = io.StringIO()
            with patch.object(walk.check_neverallow, "configs", return_value=list(configs)), \
                    patch.dict(os.environ, {"CARGO": str(cargo), "CALLS": str(calls)}), contextlib.redirect_stdout(out):
                rc = walk.main([])
            return rc, out.getvalue(), calls.read_text().splitlines()

    def test_each_defconfig_is_built_with_its_own_values(self):
        rc, out, calls = self.walk(config("a"), config("b"), config("m", micro=True))
        self.assertEqual(rc, 0, out)
        self.assertEqual([c.split()[0] for c in calls], ["/configs/a.config", "/configs/b.config"])
        self.assertIn("--no-default-features --features dev-key azos_topology/qemu-devices emit-target-x86_64 ", calls[0])
        self.assertIn("2 of 2 configurations passed; not walked (micro): defconfig m", out)

    def test_one_red_defconfig_is_named_and_the_rest_run(self):
        rc, out, calls = self.walk(config("declined"), config("a"))
        self.assertEqual((rc, len(calls)), (1, 2))
        self.assertIn("FAIL defconfig declined", out)
        self.assertIn("SH.ELF|declined|Endpoint|endpoint.x", out)

    def test_a_run_without_one_of_the_tests_is_red(self):
        self.assertEqual(self.walk(config("renamed"))[0], 1)
        self.assertEqual(self.walk(config("m", micro=True))[0], 1, "nothing walked")

    def test_a_preset_is_walked_when_no_defconfig_is_made_from_it(self):
        rc, out, calls = self.walk(config("a"), config("A on x86_64", kind="PRESET_"),
                                   config("B on x86_64", preset="PRESET_B", kind="PRESET_"))
        self.assertEqual(rc, 0, out)
        self.assertEqual([c.split(".config")[0] for c in calls], ["/configs/a", "/configs/B on x86_64"])

    def test_a_preset_with_sizes_no_kernel_fits_is_walked_with_others(self):
        with patch.object(walk.check_neverallow, "relax_sizes", side_effect=lambda path, why: path + ".relaxed"):
            rc, out, calls = self.walk(config("cramped"))
        self.assertEqual((rc, [c.split()[0] for c in calls]), (0, ["/configs/cramped.config", "/configs/cramped.config.relaxed"]), out)

    def test_the_walked_tests_exist(self):
        for test in walk.TESTS:
            module, _, name = test.partition("::")
            src = (REPO / f"tests/host/topology-tests/src/{module}.rs").read_text()
            self.assertRegex(src, r"#\[test\]\nfn " + re.escape(name) + r"\(")

    def test_no_defconfig_and_no_preset_is_left_out(self):
        with tempfile.TemporaryDirectory() as d, patch.object(walk.check_neverallow, "CONFIG_DIR", d):
            walked = walk.to_walk(walk.check_neverallow.configs(None))
        self.assertEqual({c.name for c in walked if c.name.startswith("defconfig ")},
                         {f"defconfig {p.stem}" for p in (REPO / "config/defconfigs").glob("*.config")})
        presets = set(re.findall(r"^ +config (PRESET_\w+)", (REPO / "config/axes/Kconfig.preset").read_text(), re.M))
        self.assertTrue(presets)
        self.assertEqual({p for p in presets if not any(c.cfg.get(f"CONFIG_{p}") == "y" for c in walked)}, set())


if __name__ == "__main__":
    unittest.main()
