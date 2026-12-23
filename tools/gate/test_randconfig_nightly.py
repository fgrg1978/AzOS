#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import os
import sys
import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import randconfig_nightly as nightly
import randconfig

# BROKEN should depend on SUPPORT. The mock compiler rejects that combination.
FIXTURE = '''
config SUPPORT
    bool "Support"
    default y
config BROKEN
    bool "Feature missing its dependency"
    default n
config SECURITY_HARDENED
    bool "Hardened"
    default n
'''


class RandconfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.kconfig = self.directory / "Kconfig"
        self.kconfig.write_text(FIXTURE)
        self.base = self.directory / "base.config"
        self.base.write_text("CONFIG_SUPPORT=y\n")
        self.stop = self.directory / "STOP-LAUNCH"

    def generate(self, base, seed, output):
        return randconfig.generate(self.base, seed, output, self.kconfig)

    def test_seed(self):
        plan = nightly.cells(42, 3)
        self.assertEqual(plan, nightly.cells(42, 3))
        self.assertNotEqual(plan, nightly.cells(43, 3))
        self.assertEqual([isa for isa, _ in plan], [isa for isa in randconfig.ISAS for _ in range(3)])
        outputs = []
        for seed in (0, 0, 1):
            config = self.directory / f"seed-{len(outputs)}.config"
            self.generate(self.base, seed, config)
            outputs.append(config.read_text())
        self.assertEqual(outputs[0], outputs[1])
        self.assertNotEqual(outputs[0], outputs[2])

    def test_drone_names_limits(self):
        kconfig = self.directory / "Kconfig.drone"
        kconfig.write_text('''
config ROBOT_DRONE
    bool
    default y
config ESTOP_STALL_FLIGHT_MS
    int "stall"
    default 0
config KILL_SWITCH
    bool "stop pin"
    default n
''')
        config = self.directory / "drone.config"
        randconfig.generate(self.base, 0, config, kconfig)
        text = config.read_text()
        self.assertIn("CONFIG_ESTOP_STALL_FLIGHT_MS=50\n", text)
        self.assertIn("CONFIG_KILL_SWITCH=y\n", text, "a drone with no button")

    def test_native_cells(self):
        for isa in randconfig.ISAS:
            config = self.directory / f"{isa}.config"
            randconfig.generate(randconfig.base_config(isa), 42, config)
            text = config.read_text()
            for fixed in (f"ARCH_{isa.upper()}", "BOARD_QEMU", "BUILD_TYPE_DEV", "LOG_LEVEL_DEBUG"):
                self.assertIn(f"CONFIG_{fixed}=y\n", text)
            randconfig.generate(randconfig.base_config(isa), 42, config)
            self.assertEqual(config.read_text(), text)

    def test_compile_target(self):
        config = self.directory / "cell.config"
        log = config.with_suffix(".log")
        with patch.object(nightly.subprocess, "run") as command:
            command.return_value.returncode = 1
            for isa in randconfig.ISAS:
                self.assertEqual(nightly.compile_cell(isa, config, log), 1)
                args = command.call_args.args[0]
                self.assertIn(f"kernel-{isa}", args)
                self.assertIn(f"KCONFIG_CONFIG={config}", args)
                if isa != "riscv64":
                    self.assertIn(f"{isa.upper()}_DEFCONFIG={config}", args)

    def test_red_recorded(self):
        def compile(isa, config, log):
            text = config.read_text()
            red = "CONFIG_BROKEN=y" in text and "# CONFIG_SUPPORT is not set" in text
            log.write_text("missing SUPPORT" if red else "compiled")
            return int(red)

        # Seed 4 selects SUPPORT=n and BROKEN=y in the faulty Kconfig.
        plan = [("aarch64", 4), ("x86_64", 0)]
        with patch.object(nightly, "owner", return_value="fixture-owner"):
            rc = nightly.run(plan, self.directory, self.stop, self.generate, compile)
        self.assertEqual(rc, 1)
        with (self.directory / "randconfig-reds.tsv").open() as report:
            reds = list(csv.DictReader(report, delimiter="\t"))
        self.assertEqual(len(reds), 1)
        self.assertEqual(reds[0]["isa"], "aarch64")
        self.assertEqual(reds[0]["seed"], "4")
        self.assertIn("CONFIG_BROKEN=y", reds[0]["symbols"])
        self.assertIn("CONFIG_SUPPORT=n", reds[0]["symbols"])
        self.assertIn("fixture-owner", reds[0]["guardians"])
        self.assertTrue(Path(reds[0]["config"]).exists())
        self.assertEqual(Path(reds[0]["log"]).read_text(), "missing SUPPORT")
        self.assertTrue((self.directory / "x86_64-0.config").exists())
        # Repairing the dependency removes the actual invalid combination.
        self.kconfig.write_text(FIXTURE.replace('bool "Feature missing its dependency"',
                                              'bool "Feature missing its dependency"\n    depends on SUPPORT'))
        self.assertEqual(nightly.run(plan, self.directory, self.stop, self.generate, compile), 0)

    def test_stop(self):
        self.stop.touch()
        with patch.object(self, "generate") as generate:
            self.assertEqual(nightly.run(nightly.cells(1, 1), self.directory, self.stop, generate), 1)
            generate.assert_not_called()

    def test_stop_between_cells(self):
        def compile(isa, config, log):
            self.stop.touch()
            return 0

        self.assertEqual(nightly.run(nightly.cells(1, 1), self.directory, self.stop,
                                     self.generate, compile), 1)
        self.assertEqual(len(list(self.directory.glob("riscv64-*.config"))), 1)
        self.assertFalse(list(self.directory.glob("aarch64-*.config")))

    def test_security_route(self):
        config = self.directory / "security.config"
        changed = self.generate(self.base, 6, config)
        self.assertIn("SECURITY_HARDENED", changed)
        with patch.object(nightly, "owner", return_value="fixture-owner"):
            self.assertEqual(nightly.guardians(changed), "fixture-owner,security-core")


if __name__ == "__main__":
    unittest.main()
