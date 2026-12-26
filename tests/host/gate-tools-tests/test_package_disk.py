#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The disk of a system with a package volume (Kconfig PKG_VOLUME), as `make build` puts it together.
Run: python3 tests/host/gate-tools-tests/test_package_disk.py"""

import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/image"))
import azos_records  # noqa: E402

GUID = "0a1b2c3d-1111-2222-3333-444455556666"
SECTOR, TAIL, FAT_SECTORS = 512, azos_records.TAIL_SECTORS, 4096


def system_volume(path):
    """What the disk tool asks of the system volume: a FAT32 boot sector with its size, and the records tail."""
    data = bytearray((FAT_SECTORS + TAIL) * SECTOR)
    struct.pack_into("<I", data, 32, FAT_SECTORS)
    data[82:90], data[510:512] = b"FAT32   ", b"\x55\xaa"
    data[-TAIL * SECTOR:] = b"R" * (TAIL * SECTOR)
    path.write_bytes(data)
    return bytes(data)


def partitions(disk):
    """GUID (text) -> (type, the partition's bytes)."""
    out = {}
    for i in range(128):
        e = disk[2 * SECTOR + 128 * i:][:128]
        first, last = struct.unpack_from("<QQ", e, 32)
        if any(e[:16]):
            out[str(uuid.UUID(bytes_le=e[16:32]))] = (e[:16], disk[first * SECTOR:(last + 1) * SECTOR])
    return out


class PackageDisk(unittest.TestCase):
    def make(self, work, *goals, on=True, isa="CONFIG_ARCH_AARCH64=y"):
        cfg = work / "system.config"
        cfg.write_text(isa + "\n"
                       + (f'CONFIG_PKG_VOLUME=y\nCONFIG_PKG_VOLUME_PARTITION="{GUID}"\nCONFIG_PKG_VOLUME_MIB=8\n' if on else ""))
        env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MAKELEVEL")}
        env.update(AZOS_OUT=str(work / "out"), CARGO_NET_OFFLINE="true")
        (work / "out/build").mkdir(parents=True, exist_ok=True)
        r = subprocess.run(["make", "-s", *goals, f"KCONFIG_CONFIG={cfg}", f"SYSTEM_KCONFIG={cfg}",
                            f"SYSTEM_VOLUME={work / 'system.img'}"], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_disk_holds_the_volume_the_topology_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            system = system_volume(work / "system.img")
            source = work / "source.rows"
            source.write_text("tftp=10.0.2.2\nfile=A.PKG\n")
            self.make(work, "system-disk", f"PKG_SOURCE={source}")
            disk = Path(self.make(work, "print-QEMU_MEDIUM")).read_bytes()
            parts = partitions(disk)
            self.assertEqual(len(parts), 3)
            self.assertEqual(parts[GUID][1][:8], b"AZVOLUME")
            volume = work / "volume.img"
            volume.write_bytes(parts[GUID][1])
            self.assertEqual(volume.stat().st_size, 8 << 20)
            listed = subprocess.run([sys.executable, "tools/image/mkazvol.py", "verify", str(volume)], cwd=ROOT,
                                    capture_output=True, text=True, check=True).stdout
            self.assertRegex(listed, r"(?m)^/SOURCE\.CFG\t")
            records = [body for kind, body in parts.values() if kind == azos_records.RECORDS_GUID]
            self.assertEqual(records, [system[-TAIL * SECTOR:]])
            self.assertIn(system[:FAT_SECTORS * SECTOR], [body for _, body in parts.values()])

    def test_disk_a_firmware_boots_holds_it_too(self):
        efi = "CONFIG_ARCH_X86_64=y\nCONFIG_X86_BOOT_EFI=y"
        with tempfile.TemporaryDirectory() as tmp:
            for on in (True, False):
                plan = self.make(Path(tmp), "-n", "efi-disk", on=on, isa=efi)
                self.assertRegex(plan, r"make_parted_disk\.py --gpt --esp ")
                self.assertEqual(f"--packages {GUID} " in plan and "mkazvol.py create" in plan, on)

    def test_without_the_option_the_system_volume_is_booted_as_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertEqual(self.make(work, "print-QEMU_MEDIUM", on=False), str(work / "system.img"))


SYSTEM = (ROOT / "mk/system.mk").read_text()
DEV = ("PKG_VOLUME", "BUILD_TYPE_DEV", "BOARD_QEMU", "TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN")


def signed(*options):
    """Does the system volume of this configuration carry the signed topology? The rules of mk/system.mk, by themselves."""
    rules = re.findall(r"^topo_(?:required|packages|signed) = .*$", SYSTEM, re.M)
    with tempfile.TemporaryDirectory() as d:
        config = Path(d, "a.config")
        config.write_text("".join(f"CONFIG_{o}=y\n" for o in options))
        Path(d, "Makefile").write_text("\n".join(rules) + f"\nall:\n\t@echo '[$(call topo_signed,{config})]'\n")
        env = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MAKELEVEL")}
        said = subprocess.run(["make", "-s", "-C", d], env=env, capture_output=True, text=True, check=True)
    return "[y]" in said.stdout.splitlines()


class PackageSigner(unittest.TestCase):
    """Packages are admitted against a signed topology only, so the disk that has their volume needs one."""

    def test_a_development_disk_with_packages_has_the_signed_set(self):
        self.assertTrue(signed(*DEV))
        self.assertIn("\t$(if $(call topo_signed,$(SYSTEM_KCONFIG_$(SYS_ISA))),$(call topo_bind,", SYSTEM)
        self.assertIn("$(if $(call topo_signed,$(SYSTEM_KCONFIG_$(1))),$(call topo_image_hashes,$(1))", SYSTEM)

    def test_no_other_disk_has_one_for_its_packages(self):
        for without in DEV:
            self.assertFalse(signed(*(o for o in DEV if o != without)), "without " + without)
        self.assertTrue(signed("TOPOLOGY_SOURCE_SIGNED_REQUIRED"))


if __name__ == "__main__":
    unittest.main()
