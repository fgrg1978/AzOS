#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The per-defconfig walk of the built-in topology (tools/gate/topology_preset_walk.py) with a fake cargo:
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
    *renamed*) echo 'test result: ok. 0 passed; 0 failed; 500 filtered out' ;;
    *) echo 'test result: ok. 1 passed; 0 failed; 499 filtered out' ;;
esac
"""


def config(name, micro=False):
    return SimpleNamespace(name=f"defconfig {name}", path=f"/configs/{name}.config", micro=micro,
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
        self.assertIn("2 of 2 defconfigs passed; not walked (micro): defconfig m", out)

    def test_one_red_defconfig_is_named_and_the_rest_run(self):
        rc, out, calls = self.walk(config("declined"), config("a"))
        self.assertEqual((rc, len(calls)), (1, 2))
        self.assertIn("FAIL defconfig declined", out)
        self.assertIn("SH.ELF|declined|Endpoint|endpoint.x", out)

    def test_a_run_without_the_test_is_red(self):
        self.assertEqual(self.walk(config("renamed"))[0], 1)
        self.assertEqual(self.walk(config("m", micro=True))[0], 1, "nothing walked")

    def test_the_walked_test_exists(self):
        module, _, name = walk.TEST.partition("::")
        src = (REPO / f"tests/host/topology-tests/src/{module}.rs").read_text()
        self.assertRegex(src, r"#\[test\]\nfn " + re.escape(name) + r"\(")

    def test_no_defconfig_is_left_out(self):
        with tempfile.TemporaryDirectory() as d, patch.object(walk.check_neverallow, "CONFIG_DIR", d):
            names = {c.name for c in walk.check_neverallow.configs("defconfig ")}
        self.assertEqual(names, {f"defconfig {p.stem}" for p in (REPO / "config/defconfigs").glob("*.config")})


if __name__ == "__main__":
    unittest.main()
