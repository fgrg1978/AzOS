# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import atexit
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import gate_rows

BASE = "CONFIG_ARCH_RISCV64=y\nCONFIG_DRV_RTC_PLACEMENT_KERNEL=y\nCONFIG_RTC_RING3_WAIT_S=5\n"


BASH_TMP = tempfile.mkdtemp()
atexit.register(shutil.rmtree, BASH_TMP, True)


def bash(script, *args, **kw):
    """Runs a script under bash with a temp dir of its own: here-documents need a writable TMPDIR."""
    return subprocess.run(["bash", "-c", script, "test", *map(str, args)], env=dict(os.environ, TMPDIR=BASH_TMP), **kw)


def function(name):
    return gate_rows.functions(gate_rows.azos_tools.gate_text())[name][2]


class Rtc3ConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        (self.work / "base.config").write_text(BASE)

    def rtc3_config(self, base, wait):
        out = self.work / "out.config"
        run = bash(function("rtc3_config") + '\nrtc3_config "$@"', self.work / base, out, wait, cwd=gate_rows.ROOT, timeout=60)
        return run.returncode, out.read_text().splitlines() if out.exists() else None

    def test_builds_the_ring3_config_with_the_driver_image(self):
        rc, lines = self.rtc3_config("base.config", 17)
        self.assertEqual(rc, 0)
        for line in ("CONFIG_DRV_RTC_PLACEMENT_RING3=y", "CONFIG_RTC_RING3_WAIT_S=17", "CONFIG_USERSPACE_RTCDRV=y"):
            self.assertIn(line, lines)
        self.assertNotIn("CONFIG_DRV_RTC_PLACEMENT_KERNEL=y", lines)
        self.assertNotIn("CONFIG_RTC_RING3_WAIT_S=5", lines)
        self.assertFalse((self.work / "out.config.old").exists())

    def test_missing_base_is_refused(self):
        rc, lines = self.rtc3_config("missing.config", 30)
        self.assertEqual(rc, 1)
        self.assertIsNone(lines)

    def test_selects_the_driver_when_the_image_is_optional(self):
        (self.work / "embedded.config").write_text(BASE + "CONFIG_HWCLASS_EMBEDDED=y\nCONFIG_DRV_RTC=y\n"
                                                  "CONFIG_INSPECT=y\n# CONFIG_USERSPACE_RTCDRV is not set\n")
        rc, lines = self.rtc3_config("embedded.config", 5)
        self.assertEqual(rc, 0)
        self.assertIn("CONFIG_USERSPACE_RTCDRV=y", lines)


@unittest.skipUnless(shutil.which("mkfs.fat") and shutil.which("mdel"), "needs mkfs.fat and mtools")
class Rtc3AbsentDiskTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.disk = self.work / "disk.img"
        self.disk.write_bytes(bytes(8 << 20))
        subprocess.run(["mkfs.fat", "-F", "12", str(self.disk)], check=True, stdout=subprocess.DEVNULL)

    def without_driver(self, setup=""):
        return bash(setup + function("rtc3_without_driver") + '\nrtc3_without_driver "$1"', self.disk).returncode

    def listing(self):
        return subprocess.run(["mdir", "-b", "-i", str(self.disk), "::"], check=True, stdout=subprocess.PIPE, text=True).stdout

    def test_the_driver_image_is_taken_off_the_volume(self):
        (self.work / "x").write_text("elf")
        for name in ("RTCDRV.ELF", "RNGDRV.ELF"):
            subprocess.run(["mcopy", "-i", str(self.disk), str(self.work / "x"), f"::{name}"], check=True)
        self.assertEqual(self.without_driver(), 0)
        self.assertNotIn("RTCDRV.ELF", self.listing())
        self.assertIn("RNGDRV.ELF", self.listing())

    def test_a_volume_without_the_driver_is_refused(self):
        self.assertNotEqual(self.without_driver(), 0)

    def test_failed_directory_checks_are_refused(self):
        for failure in ("mdir() { return 1; }\n", "grep() { return 2; }\n"):
            with self.subTest(failure=failure):
                subprocess.run(["mcopy", "-i", str(self.disk), __file__, "::RTCDRV.ELF"], check=True)
                self.assertNotEqual(self.without_driver(failure), 0)

    def test_a_driver_left_on_the_volume_is_refused(self):
        subprocess.run(["mcopy", "-i", str(self.disk), __file__, "::RTCDRV.ELF"], check=True)
        self.assertNotEqual(self.without_driver("mdel() { return 0; }\n"), 0)


class Rtc3RowTests(unittest.TestCase):
    def test_absent_verdict_requires_the_manager_and_the_configured_fallback(self):
        judge = function("rtc3_manager_saw_absence") + "\n" + function("rtc3_verdict") + '\nrtc3_verdict "$1" absent 5'
        manager = "[compmgr] unstartable RTCDRV.ELF tid=0 code=0 attempt=0\n"
        timeout = "[RTC] ring 3: no answer from the driver in 5 s (Bus)"
        fallback = timeout + ": the wall clock stays unset\n"
        for content, passes in ((fallback, False), (manager + timeout, False),
                                (manager + fallback.replace("5 s", "2 s"), False), (manager + fallback, True)):
            with self.subTest(content=content), tempfile.NamedTemporaryFile(mode="w") as log:
                log.write(content)
                log.flush()
                reason = bash(judge, log.name, check=True, stdout=subprocess.PIPE).stdout
                self.assertEqual(reason == b"", passes, reason)

    def test_rows_of_one_isa_do_not_share_their_config(self):
        setup = r'''
CI_LOG_DIR=$1 PRIMARY_DIR=$1 AARCH64_DIR=$1
bad() { :; }
rtc3_config() { printf '%s\n' "$2" >>"$CI_LOG_DIR/paths"; return 1; }
rtc3_row "$2" "$2 ring-3 RTC" fed
rtc3_row "$2" "$2 ring-3 RTC, driver absent" absent
'''
        row = function("rtc3_row")
        for isa in ("rv", "a64"):
            with self.subTest(isa=isa), tempfile.TemporaryDirectory() as work:
                bash(row + setup, work, isa, check=True, stdout=subprocess.DEVNULL)
                self.assertEqual(len(set((Path(work) / "paths").read_text().splitlines())), 2)

    def test_both_guests_have_cpu_entropy_and_the_absent_row_drops_the_driver(self):
        body = function("rtc3_row")
        # tools/gate/qemu_rv.py adds the Zkr hart unless the row passes --no-zkr or a -cpu without it.
        self.assertIn('"$QEMU_RV" -machine virt', body)
        self.assertNotRegex(body, r"--no-zkr|zkr=off")
        self.assertIn('"$QEMU_A64" --tcg', body)
        self.assertIn('rtc3_without_driver "$disk"', body)


if __name__ == "__main__":
    unittest.main()
