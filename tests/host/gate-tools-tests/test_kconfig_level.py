#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of tools/build/kconfig_level.py: a SECURITY level changed by hand moves what follows it, in the menu and in
the file, and leaves what a person set. tools/lint/kconfig_posture.py holds every preset, level and ISA to it.
Run: python3 tests/host/gate-tools-tests/test_kconfig_level.py"""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO / "tools/build"), str(REPO / "tools/lib")]
import azos_tools  # noqa: E402,F401
import kconfig_level as kl  # noqa: E402

DESKTOP = ("CONFIG_PRESET_DESKTOP=y", "CONFIG_ARCH_X86_64=y")
ROBOT_DEV = ("CONFIG_PRESET_ROBOT=y", "CONFIG_ARCH_AARCH64=y", "CONFIG_BUILD_TYPE_DEV=y")
# What a desktop has under a General set by hand: the first six are Hardened's, the last three its preset's own.
GENERAL_DESKTOP = {"FW_MEM_VET": "n", "SEC_LOG": "n", "AUDIT": "n", "RECEIPT_PROVENANCE": "n", "IRQ_INTX_SHARE": "y", "KASLR_PROBE": "y",
                   "PKG_TLS13_ONLY": "y", "EXEC_REMOVABLE_REHASH": "y", "USB_MSC_MEDIUM_CHANGE": "y"}


class LevelMoves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from kconfiglib import Kconfig
        cls.cwd = os.getcwd()
        os.chdir(REPO)
        cls.kconf = Kconfig("Kconfig", warn_to_stderr=False)

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.cwd)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / ".config"

    def scratch(self, *lines):
        self.path.with_suffix(".s").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.kconf.load_config(str(self.path.with_suffix(".s")))
        return kl.values(self.kconf)

    def full(self, *lines):
        """What `make defconfig` leaves: a line for every option."""
        self.scratch(*lines)
        self.kconf.write_config(str(self.path))
        return self.path.read_text(encoding="utf-8")

    def older(self, *lines):
        """The same file as a tree that did not write the level down left it."""
        text = self.full(*lines)
        self.path.write_text("".join(ln for ln in text.splitlines(True) if "SECURITY_LEVEL_SAVED" not in ln), encoding="utf-8")

    def edit(self, *lines):
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    def tool(self, *args):
        r = subprocess.run([sys.executable, "tools/build/kconfig_level.py", *args, str(self.path)], cwd=REPO, capture_output=True, text=True)
        return r.returncode, r.stdout, r.stderr

    def loaded(self):
        self.kconf.load_config(str(self.path))
        return kl.values(self.kconf)

    def test_smt_follows_level(self):
        from kconfig_posture import Expander, ISAS
        ex = Expander(REPO, self.dir.name, monitor=True)
        for isa in ISAS:
            for preset in ("GENERIC", "DESKTOP"):
                for level, expected in (("GENERAL", "n"), ("HARDENED", "y"), ("SEPARATION_STATIC", "n"), ("CONFIDENTIAL", "y")):
                    with self.subTest(isa=isa, preset=preset, level=level):
                        settings = (f"ARCH_{isa}=y", f"PRESET_{preset}=y", f"SECURITY_{level}=y")
                        ex.load(*settings)
                        self.assertEqual(ex.value("SECURITY_" + level), "y")
                        self.assertEqual(ex.value("SCHED_CORE"), expected)
                        ex.load(*settings, "SCHED_CORE=n")
                        self.assertEqual(ex.value("SECURITY_WEAKER_SCHED_CORE"), expected)

    def test_the_line_changed_in_the_file_gives_the_level_from_the_start(self):
        want = self.scratch(*ROBOT_DEV, "CONFIG_SECURITY_HARDENED=y")
        self.full(*ROBOT_DEV)
        self.edit("CONFIG_SECURITY_HARDENED=y")
        self.assertNotEqual(self.loaded(), want, "an expanded .config alone moves nothing")
        rc, out, err = self.tool()
        self.assertEqual((rc, err), (0, ""))
        self.assertRegex(out, r"SECURITY GENERAL -> HARDENED: \d\d options")
        self.assertEqual(self.loaded(), want)
        self.assertEqual(self.tool()[:2], (0, ""), "it moves once")

    def test_a_desktop_set_to_general_keeps_what_its_preset_gives(self):
        self.full(*DESKTOP)
        self.edit("CONFIG_SECURITY_GENERAL=y")
        self.assertEqual(self.tool()[0], 0)
        got = self.loaded()
        self.assertEqual({n: got[n] for n in GENERAL_DESKTOP}, GENERAL_DESKTOP)
        self.assertEqual((got["SECURITY_WEAKER_PRESET_LEVEL"], got["DMA_MASTER_NEEDS_IOMMU"]), ("y", "y"))

    def test_what_a_person_set_stays_and_a_weaker_one_is_named(self):
        hand = ("# CONFIG_FW_MEM_VET is not set", "CONFIG_SEC_LOG_SEAL_S=30")
        self.full(*DESKTOP, *hand)
        self.edit("CONFIG_SECURITY_SEPARATION_STATIC=y")
        rc, out, _ = self.tool()
        self.assertEqual(rc, 0)
        self.assertIn("weaker than the level, kept as set by hand: FW_MEM_VET\n", out)
        got = self.loaded()
        self.assertEqual((got["FW_MEM_VET"], got["SEC_LOG_SEAL_S"]), ("n", "30"))
        self.assertEqual(got, self.scratch(*DESKTOP, *hand, "CONFIG_SECURITY_SEPARATION_STATIC=y"))

    def test_a_protection_off_by_hand_is_named_under_general(self):
        off = {"SYSCALL_VDSO_ONLY": "CONFIG_SYSCALL_VDSO_ONLY=n", "KASLR_NEVER": "CONFIG_KASLR_NEVER=y",
               "ELF_REFUSE_EXEC_HEADERS": "CONFIG_ELF_REFUSE_EXEC_HEADERS=n", "A64_MIT_BHB_NEVER": "CONFIG_A64_MIT_BHB_NEVER=y"}
        self.assertEqual({s for s, v in self.scratch(*ROBOT_DEV).items() if s.startswith(kl.WEAKER) and v == "y"}, set())
        got = self.scratch(*ROBOT_DEV, *off.values())
        self.assertEqual(got["SECURITY_GENERAL"], "y")
        self.assertEqual({s for s, v in got.items() if s.startswith(kl.WEAKER) and v == "y"}, {kl.WEAKER + s for s in off})

    def test_linux_is_named_from_the_static_level_up(self):
        for arch in ("RISCV64", "AARCH64", "X86_64"):
            for level, told in (("GENERAL", False), ("HARDENED", False), ("SEPARATION_STATIC", True)):
                for linux in (True, False):
                    got = self.scratch("CONFIG_PRESET_ROBOT=y", f"CONFIG_ARCH_{arch}=y", f"CONFIG_SECURITY_{level}=y",
                                       f"CONFIG_PERSONALITY_LINUX={'y' if linux else 'n'}")
                    self.assertEqual((got[f"SECURITY_{level}"], got["PERSONALITY_LINUX"]), ("y", "y" if linux else "n"))
                    want = {"PERSONALITY_LINUX": told and linux, "RV_MISALIGNED_KILL": told and linux and arch == "RISCV64"}
                    self.assertEqual({n: got[kl.WEAKER + n] == "y" for n in want}, want, (arch, level, linux))

    def test_ssh_admin_tools_start_off_at_the_static_level(self):
        server = ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_AARCH64=y")
        static, by_hand = "CONFIG_SECURITY_SEPARATION_STATIC=y", "CONFIG_SSHD_ADMIN_TOOLS=y"
        for lines, want in (((), "y"), ((static,), "n"), ((static, by_hand), "y")):
            got = self.scratch(*server, *lines)
            self.assertEqual((got["SSHD"], got["SSHD_ADMIN_TOOLS"]), ("y", want), lines)

    def test_ssh_admin_passphrase_follows_the_level(self):
        name = "SSHD_ADMIN_PASSPHRASE"
        # General makes no first user, so its server preset leaves SSH to whoever builds.
        server = ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_AARCH64=y", "CONFIG_SSHD=y")
        general, key_alone = "CONFIG_SECURITY_GENERAL=y", f"CONFIG_{name}=n"
        for lines, want, weaker in (((), "y", "n"), ((general,), "n", "n"), ((general, f"CONFIG_{name}=y"), "y", "n"), ((key_alone,), "n", "y")):
            got = self.scratch(*server, *lines)
            self.assertEqual((got["SSHD_ADMIN_TOOLS"], got[name], got[kl.WEAKER + name]), ("y", want, weaker), lines)

    def test_ssh_package_removal_comes_with_the_tools(self):
        server = ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_AARCH64=y")
        off, no_tools = "CONFIG_SSHD_ADMIN_PKG_REMOVE=n", "CONFIG_SSHD_ADMIN_TOOLS=n"
        for lines, want in (((), "y"), ((off,), "n"), ((no_tools,), "n"), (("CONFIG_SECURITY_SEPARATION_STATIC=y",), "n")):
            self.assertEqual(self.scratch(*server, *lines)["SSHD_ADMIN_PKG_REMOVE"], want, lines)

    def test_ssh_package_admission_starts_off_and_is_named(self):
        name = "SSHD_ADMIN_PKG_ADMIT"
        server = ("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_AARCH64=y", "CONFIG_SSHD=y")
        for level in ("GENERAL", "HARDENED", "SEPARATION_STATIC"):
            lines = (*server, f"CONFIG_SECURITY_{level}=y", "CONFIG_SSHD_ADMIN_TOOLS=y")
            for more, want in (((), "n"), ((f"CONFIG_{name}=y",), "y")):
                got = self.scratch(*lines, *more)
                self.assertEqual((got[name], got[kl.WEAKER + name]), (want, want), (level, more))

    def test_the_server_preset_has_ssh_on_every_isa_and_lets_it_go(self):
        for isa in ("RISCV64", "AARCH64", "X86_64"):
            for build in ("DEV", "RELEASE"):
                server = ("CONFIG_PRESET_SERVER=y", f"CONFIG_ARCH_{isa}=y", f"CONFIG_BUILD_TYPE_{build}=y")
                with self.subTest(isa=isa, build=build):
                    got = self.scratch(*server)
                    self.assertEqual({n: got[n] for n in ("SSHD", "USERSPACE_SSHD", "CONSOLE_FIRST_USER")},
                                     {"SSHD": "y", "USERSPACE_SSHD": "y", "CONSOLE_FIRST_USER": "y"})
                    off = self.scratch(*server, "CONFIG_SSHD=n")
                    self.assertEqual({n for n, v in off.items() if n.startswith(("SSHD", kl.WEAKER + "SSHD")) and v == "y"}, set())

    def test_login_sound_follows_use_and_level(self):
        sound, told = "CONSOLE_LOGIN_SOUND", kl.WEAKER + "CONSOLE_LOGIN_SOUND"
        static, on, off = "CONFIG_SECURITY_SEPARATION_STATIC=y", f"CONFIG_{sound}=y", f"CONFIG_{sound}=n"
        for isa in ("RISCV64", "AARCH64", "X86_64"):
            desktop = ("CONFIG_PRESET_DESKTOP=y", f"CONFIG_ARCH_{isa}=y")
            for lines, want in (((), ("y", "n")), ((off,), ("n", "n")), ((static,), ("n", "n")), ((static, on), ("y", "y"))):
                got = self.scratch(*desktop, *lines)
                self.assertEqual((got["CONSOLE_LOCKDOWN"], got[sound], got[told]), ("y", *want), (isa, lines))
        self.assertEqual(self.scratch("CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_AARCH64=y", on)[sound], "n", "no server plays")

    def test_an_option_the_level_does_not_offer_is_refused_and_the_file_kept(self):
        self.full(*ROBOT_DEV, "CONFIG_DMA_RING3_WITHOUT_IOMMU=y")
        self.edit("CONFIG_SECURITY_HARDENED=y")
        before = self.path.read_bytes()
        rc, _, err = self.tool()
        self.assertEqual(rc, 1)
        self.assertIn("CONFIG_DMA_RING3_WITHOUT_IOMMU=y is refused under HARDENED", err)
        self.assertEqual(self.path.read_bytes(), before)

    def test_a_build_stops_on_an_edited_level(self):
        self.full(*ROBOT_DEV)
        self.assertEqual(self.tool("--check")[0], 0)
        self.edit("CONFIG_SECURITY_HARDENED=y")
        before = self.path.read_bytes()
        rc, _, err = self.tool("--check")
        self.assertEqual((rc, self.path.read_bytes()), (1, before))
        self.assertIn("run make olddefconfig", err)

    def test_an_older_file_whose_level_was_edited_stops_and_says_how_to_go_on(self):
        hand = "CONFIG_SEC_LOG_SEAL_S=30"
        for asked in ("SEPARATION_STATIC", "GENERAL"):
            for args in ((), ("--check",)):
                self.older(*DESKTOP, hand)
                self.edit(f"CONFIG_SECURITY_{asked}=y")
                before = self.path.read_bytes()
                rc, out, err = self.tool(*args)
                self.assertEqual((rc, out, self.path.read_bytes()), (1, "", before), (asked, args))
                self.assertIn(f"asks for the SECURITY level {asked} and its options are those of HARDENED", err)
            self.edit('CONFIG_SECURITY_LEVEL_SAVED="HARDENED"')
            self.assertEqual(self.tool()[0], 0)
            self.assertEqual(self.loaded(), self.scratch(*DESKTOP, hand, f"CONFIG_SECURITY_{asked}=y"))
        self.older(*DESKTOP)
        self.edit("CONFIG_SECURITY_GENERAL=y", 'CONFIG_SECURITY_LEVEL_SAVED="GENERAL"')
        self.assertEqual(self.tool(), (0, "", ""), "kept as they are when the person says so")

    def test_a_file_nobody_edited_goes_on(self):
        for lines in (DESKTOP, ROBOT_DEV, (*ROBOT_DEV, "CONFIG_SECURITY_HARDENED=y"), (*DESKTOP, "# CONFIG_FW_MEM_VET is not set")):
            for write in (self.full, self.older):
                write(*lines)
                before = self.path.read_bytes()
                self.assertEqual((self.tool(), self.tool("--check"), self.path.read_bytes()), ((0, "", ""), (0, "", ""), before), lines)
        for path in sorted((REPO / "config/defconfigs").glob("*.config")):
            self.assertFalse(kl.unmarked(path.read_text(encoding="utf-8")), path.name)

    def test_the_menu_does_not_open_on_an_older_file_whose_level_was_edited(self):
        import menuconfig

        self.older(*DESKTOP)
        self.edit("CONFIG_SECURITY_GENERAL=y")
        opened = []
        with mock.patch.dict(os.environ, KCONFIG_CONFIG=str(self.path)), mock.patch.object(menuconfig, "menuconfig", opened.append), \
                mock.patch.object(menuconfig, "_needs_save", menuconfig._needs_save), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual((kl.menu(), opened), (1, []))
        self.assertIn("its options are those of HARDENED", err.getvalue())

    def test_a_list_of_asks_is_left_alone(self):
        text = "\n".join((*ROBOT_DEV, "CONFIG_SECURITY_GENERAL=y", "CONFIG_SECURITY_HARDENED=y")) + "\n"
        self.path.write_text(text, encoding="utf-8")
        self.assertEqual((self.tool()[0], self.tool("--check")[0], self.path.read_text(encoding="utf-8")), (0, 0, text))

    def test_the_level_says_which_isa_leaves_the_page_tables_open(self):
        said = {}
        presets = [s.name for s in self.kconf.syms["PRESET_GENERIC"].choice.syms]
        for isa in ("RISCV64", "AARCH64", "X86_64"):
            for preset in presets:
                for level in kl.LEVELS[:3]:
                    got = self.scratch(f"CONFIG_ARCH_{isa}=y", f"CONFIG_{preset}=y", f"CONFIG_SECURITY_{level}=y")
                    gaps = kl.gaps(self.kconf)
                    where = (isa, preset, level)
                    self.assertEqual(len(gaps), got["PT_PROTECTION_GAP"] == "y", where)
                    self.assertEqual(bool(gaps), level != "GENERAL" and got["PT_PROTECTION"] == "n", where)
                    said[where] = gaps
        self.assertIn("no riscv64 CPU has a key", said["RISCV64", "PRESET_GATEWAY", "HARDENED"][0])
        self.assertIn("the hypervisor (HV) excludes", said["AARCH64", "PRESET_SERVER", "HARDENED"][0])
        self.assertIn("X86_PKS", said["X86_64", "PRESET_INDUSTRIAL", "SEPARATION_STATIC"][0])
        self.assertEqual(said["AARCH64", "PRESET_GATEWAY", "HARDENED"], [])
        self.scratch("CONFIG_ARCH_AARCH64=y", "CONFIG_BOARD_RPI5=y", "CONFIG_PRESET_ROBOT=y")
        self.assertIn("Raspberry Pi 5", kl.gaps(self.kconf)[0], "a released robot is Hardened, and its CPU has no key")
        self.full("CONFIG_ARCH_RISCV64=y", "CONFIG_PRESET_GATEWAY=y")
        self.assertRegex(self.tool("--gaps")[1], r"^\[CONFIG\] missing at this SECURITY level: write-protected kernel page tables: no riscv64 ")

    def test_in_the_menu_the_options_move_with_the_level(self):
        import menuconfig

        hand = "CONFIG_SEC_LOG_SEAL_S=30"
        seen = {}

        def session(kconf):
            """menuconfig up to the first key, a level chosen, and the file saved."""
            menuconfig._kconf, menuconfig._conf_filename = kconf, str(self.path)
            self.assertFalse(menuconfig._load_config(), "a file as it was written asks for no save")
            seen["loaded"] = kl.values(kconf)
            kconf.syms["SECURITY_GENERAL"].set_value(2)
            kconf.write_config(str(self.path))

        self.full(*DESKTOP, hand)
        want = self.loaded()
        saved = menuconfig.menuconfig, menuconfig._needs_save, os.environ.get("KCONFIG_CONFIG")
        argv, sys.argv = sys.argv, ["kconfig_level.py"]  # the library reads the Kconfig's name from it
        os.environ["KCONFIG_CONFIG"] = str(self.path)
        menuconfig.menuconfig = session
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                kl.menu()
        finally:
            sys.argv = argv
            menuconfig.menuconfig, menuconfig._needs_save = saved[:2]
            os.environ.pop("KCONFIG_CONFIG") if saved[2] is None else os.environ.update(KCONFIG_CONFIG=saved[2])
        self.assertEqual(seen["loaded"], want, "loading changes no value")
        self.assertEqual(self.loaded(), self.scratch(*DESKTOP, hand, "CONFIG_SECURITY_GENERAL=y"))


if __name__ == "__main__":
    unittest.main()
