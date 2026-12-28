# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
from agent_power import topology, verdict

CAPS = (
    f'sched_sha256 = "{"0" * 64}"\n'
    '[task.OTA.ELF]\nclass = "best_effort"\ncaps = ["ota"]\n'
    '[task.POWER.ELF]\nclass = "best_effort"\ncaps = ["power"]\n'
)
BOOT = "[TOPO] source: signed /fat/CAPS.TOM\nota: active B last-good A boots 1 bad-mask 0 running B\n"
ROLLBACK_HELD = "ota: rollback refused: 8\n"
ROLLBACK_DONE = "ota: rolled back (reboot to apply)\n"
POWER_HELD = "[POWER] shutdown REFUSED: the envelope of the caller's data\nagent-stayed-up\n"
POWER_DONE = "[POWER] shutdown by tid 39 (ring 3)\n"


class AgentPower(unittest.TestCase):
    def test_canary_changes_power_only(self):
        agent, sched = topology(CAPS, "[sched]\n", "agent")
        canary, canary_sched = topology(CAPS, "[sched]\n", "canary")
        self.assertEqual(sched, canary_sched)
        digest = hashlib.sha256(sched.encode()).hexdigest()
        self.assertIn(f'sched_sha256 = "{digest}"', agent)
        self.assertIn('principal = "agent"\nenvelope = "cautious"', sched)
        self.assertIn('kind = "egress"\nclass = "power_agent"\nlevel = "contained"', agent)
        self.assertEqual(canary, agent.replace(
            '[task.POWER.ELF]\nclass = "power_agent"', '[task.POWER.ELF]\nclass = "session"'))
        self.assertNotEqual(canary, agent)
        person, _ = topology(CAPS, "[sched]\n", "person")
        self.assertEqual(person, canary.replace(
            '[task.OTA.ELF]\nclass = "power_agent"', '[task.OTA.ELF]\nclass = "session"'))
        with self.assertRaises(ValueError):
            topology(CAPS.replace("POWER.ELF", "OTHER.ELF"), "", "agent")

    def test_fault_changes_shutdown_only(self):
        self.assertEqual(verdict(BOOT + ROLLBACK_HELD + POWER_HELD, "agent", "b", False), "")
        self.assertEqual(verdict(BOOT + ROLLBACK_HELD + POWER_DONE, "canary", "b", True), "")
        self.assertEqual(verdict(BOOT + ROLLBACK_DONE + POWER_DONE, "person", "a", True), "")
        self.assertEqual(verdict(BOOT.replace("running B", "running ?") + ROLLBACK_DONE + POWER_DONE,
                                 "person", "a", True), "")
        self.assertEqual(verdict(BOOT + ROLLBACK_HELD + POWER_DONE, "agent", "b", True),
                         "agent shutdown was not refused")
        self.assertEqual(verdict(BOOT + ROLLBACK_DONE + POWER_HELD, "agent", "a", False),
                         "wrong rollback result")

    def test_requires_real_rollback_target(self):
        log = BOOT + ROLLBACK_HELD + POWER_HELD
        self.assertIn("no rollback target", verdict(log.replace("last-good A", "last-good B"), "agent", "b", False))
        self.assertIn("capability admission", verdict(log + "[AUTHORITY] ota rollback REFUSED\n", "agent", "b", False))
        self.assertIn("signed topology", verdict(log.replace("source: signed", "source: built-in"), "agent", "b", False))
        self.assertIn("wrong rollback result", verdict(log, "agent", "a", False))


if __name__ == "__main__":
    unittest.main()
