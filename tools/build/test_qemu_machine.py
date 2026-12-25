#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`make qemu` takes its machine from the configuration (mk/vars.mk QEMU_SYSTEM_<isa>).

Each preset is expanded with `make defconfig` and the command line printed with
`make print-QEMU_SYSTEM_<isa> SYSTEM_KCONFIG=<it>` or `make -n -o build qemu`;
nothing is built or booted.
"""
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = str(azos_tools.ROOT)


def machine(td, isa, preset, extra=(), cell=None):
    cfg = os.path.join(td, f"{isa}-{preset}.config")
    env = dict(os.environ, KCONFIG_CONFIG=cfg, AZOS_OUT=td)
    made = subprocess.run(["make", "-s", f"defconfig-{cell}" if cell else "defconfig", f"ARCH={isa}", f"PRESET={preset}"], cwd=ROOT, env=env,
                          capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert made.returncode == 0, made.stderr[-400:]
    if extra:
        with open(cfg, "a", encoding="utf-8") as fh:
            fh.write("".join(f"{line}\n" for line in extra))
    out = subprocess.run(["make", "-s", f"print-QEMU_SYSTEM_{isa}", f"SYSTEM_KCONFIG={cfg}", f"KCONFIG_ISA={isa}", "QEMU_ACCEL=tcg", "OVMF_CODE=code.fd", "OVMF_VARS=vars.fd"],
                         cwd=ROOT, env=dict(os.environ, AZOS_OUT=td), capture_output=True, text=True)
    assert out.returncode == 0, out.stderr[-400:]
    with open(cfg, encoding="utf-8") as fh:
        conf = dict(re.findall(r"^CONFIG_(\w+)=(.*)$", fh.read(), re.M))
    return out.stdout, conf


def qemu_command(td, isa, preset, *overrides):
    cfg = os.path.join(td, f"{isa}-{preset}.config")
    # Treat build as already done so even recursive make recipes cannot run.
    out = subprocess.run(["make", "-n", "-o", "build", "qemu", f"SYSTEM_KCONFIG={cfg}", "QEMU_ACCEL=tcg", *overrides],
                         cwd=ROOT, env=dict(os.environ, AZOS_OUT=td, KCONFIG_CONFIG=cfg),
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr[-400:]
    lines = [shlex.split(line) for line in out.stdout.splitlines() if line.startswith(f"qemu-system-{isa} ")]
    assert len(lines) == 1, out.stdout
    return lines[0]


class QemuMachine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_smp_and_ram_follow_the_configuration(self):
        for isa in ("riscv64", "aarch64", "x86_64"):
            for preset in ("desktop", "server", "generic"):
                line, conf = machine(self.td.name, isa, preset)
                self.assertIn(f" -smp {conf['QEMU_SMP']} ", line, f"{isa} {preset}")
                self.assertIn(f" -m {conf['RAM_SIZE']}M ", line, f"{isa} {preset}")

    def test_desktop_and_server_have_a_nic_with_the_ssh_forward_and_the_rest_none(self):
        for isa in ("riscv64", "aarch64", "x86_64"):
            for preset, nic in (("desktop", True), ("server", True), ("generic", False)):
                line, _ = machine(self.td.name, isa, preset)
                self.assertEqual("-device virtio-net-device,netdev=net0" in line, nic, f"{isa} {preset}")
                self.assertEqual("hostfwd=tcp:127.0.0.1:2222-:22" in line, nic, f"{isa} {preset}")

    def test_a_framebuffer_source_opens_a_display_and_none_stays_headless(self):
        line, conf = machine(self.td.name, "riscv64", "desktop")
        self.assertEqual(conf.get("DRV_DISPLAY_RAMFB"), "y")
        self.assertIn("-device ramfb", line)
        self.assertNotIn("-nographic", line)
        for isa in ("aarch64", "x86_64"):
            with self.subTest(isa=isa):
                line, conf = machine(self.td.name, isa, "desktop")
                self.assertEqual((conf.get("FB_GENERIC"), conf.get("COMPOSITOR")), ("y", "y"))
                self.assertIn("-device virtio-gpu-device -device virtio-keyboard-device -device virtio-mouse-device", line)
                self.assertIn("-global virtio-mmio.force-legacy=false", line)
                self.assertNotIn("-nographic", line)
        line, _ = machine(self.td.name, "x86_64", "generic")
        self.assertIn("-nographic", line)
        self.assertNotIn("virtio-gpu", line)
        line, _ = machine(self.td.name, "aarch64", "generic")
        self.assertIn("-nographic", line)
        self.assertNotIn("virtio-gpu", line)

    def test_the_ssh_host_port_is_overridable(self):
        cfg = os.path.join(self.td.name, "riscv64-desktop.config")
        machine(self.td.name, "riscv64", "desktop")
        out = subprocess.run(["make", "-s", "print-QEMU_SYSTEM_riscv64", f"SYSTEM_KCONFIG={cfg}", "QEMU_SSH_PORT=2299"],
                             cwd=ROOT, env=dict(os.environ, AZOS_OUT=self.td.name), capture_output=True, text=True)
        self.assertIn("hostfwd=tcp:127.0.0.1:2299-:22", out.stdout)

    def test_full_smp_forwards_are_local(self):
        machine(self.td.name, "riscv64", "generic")
        cfg = os.path.join(self.td.name, "riscv64-generic.config")
        disk = os.path.join(self.td.name, "build", "disk.img")
        for target in ("qemu-full-smp", "qemu-full-smp-rvv"):
            with self.subTest(target=target):
                out = subprocess.run(["make", "-n", "-o", "build", "-o", "build-rvv",
                                      "-o", "userspace", "-o", disk, target], cwd=ROOT,
                                     env=dict(os.environ, KCONFIG_CONFIG=cfg, AZOS_OUT=self.td.name),
                                     capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn("hostfwd=udp:127.0.0.1:5555-:5555", out.stdout)
                self.assertIn("hostfwd=tcp:127.0.0.1:8080-:8080", out.stdout)

    def test_x86_efi_desktop_and_server_use_q35_pflash_and_nvme(self):
        for preset, cell in (("desktop", "desktop-desktop-x86_64-dev+qemu+gui"),
                             ("server", "server-server-x86_64-dev+qemu")):
            with self.subTest(preset=preset):
                line, conf = machine(self.td.name, "x86_64", preset, cell=cell + "+efi+pci")
                self.assertEqual(conf.get("X86_BOOT_EFI"), "y")
                args = shlex.split(line)
                self.assertEqual(args[args.index("-M") + 1], "q35")
                self.assertNotIn("-kernel", args)
                self.assertIn("if=pflash,format=raw,unit=0,readonly=on,file=code.fd", args)
                self.assertTrue(any(a.startswith("if=pflash,format=raw,unit=1,file=") for a in args))
                self.assertFalse(any("fat:" in a for a in args), "the firmware and the kernel read one disk")
                self.assertTrue(any(a.startswith("file=") and a.endswith("id=efi-nvme") for a in args))
                self.assertIn("nvme,serial=azos-efi,drive=efi-nvme,bootindex=1", args)
                self.assertIn("virtio-net-pci,disable-legacy=on,netdev=net0", args)
                self.assertNotIn("virtio-net-device,netdev=net0", args)

    def test_x86_efi_without_nvme_refuses(self):
        machine(self.td.name, "x86_64", "desktop", cell="desktop-desktop-x86_64-dev+qemu+gui+efi+pci")
        cfg = os.path.join(self.td.name, "x86_64-desktop.config")
        with open(cfg, encoding="utf-8") as fh:
            on = fh.read()
        self.assertIn("CONFIG_DRV_NVME=y\n", on)
        for text, value in ((on, "y"), (on.replace("CONFIG_DRV_NVME=y\n", "# CONFIG_DRV_NVME is not set\n"), "")):
            with self.subTest(nvme=value):
                with open(cfg, "w", encoding="utf-8") as fh:
                    fh.write(text)
                out = subprocess.run(["make", "-n", "-o", "build", "qemu", f"SYSTEM_KCONFIG={cfg}", "QEMU_ACCEL=tcg"],
                                     cwd=ROOT, env=dict(os.environ, AZOS_OUT=self.td.name, KCONFIG_CONFIG=cfg),
                                     capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stderr[-400:])
                self.assertIn(f'test "{value}" = y || {{ echo "[EFI] the system volume is on NVMe', out.stdout)

    def test_x86_efi_rows_fail_when_firmware_is_missing(self):
        with tempfile.TemporaryDirectory() as td:
            # The row's make query is the only external command it may reach.
            fake_make = os.path.join(td, "make")
            with open(fake_make, "w", encoding="utf-8") as fh:
                fh.write('#!/bin/sh\ncase "$*" in\n'
                         '*print-OVMF_CODE*) echo "$ROW_DIR/code.fd";;\n'
                         '*print-OVMF_VARS*) echo "$ROW_DIR/vars.fd";;\n'
                         '*) exit 42;;\nesac\n')
            os.chmod(fake_make, 0o755)
            shell = r'''source "$REPO_ROOT/tools/gate/rows/arch-x86_64.sh"
                bad() { echo FAIL; }
                ok() { echo PASS; }
                skip_row() { echo SKIP; }
                par() {
                    case "$*" in
                        *x86_efi_preset_row*) shift 2; "$@" ;;
                    esac
                }
                gate_rows_x86_pc_haswell
            '''
            run = subprocess.run(["bash", "-c", shell], cwd=ROOT, capture_output=True, text=True,
                                 env=dict(os.environ, ROW_DIR=td, REPO_ROOT=ROOT,
                                          PATH=td + os.pathsep + os.environ["PATH"]))
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.count("FAIL"), 5, run.stdout)
            self.assertEqual(run.stdout.count("missing required firmware: OVMF_CODE, OVMF_VARS"), 5)
            self.assertNotIn("SKIP", run.stdout)
            self.assertNotIn("PASS", run.stdout)

    def test_riscv_boots_a_zkr_hart_unless_unslid(self):
        for preset, required in (("iot_hmi", True), ("generic", False)):
            with self.subTest(preset=preset):
                _, conf = machine(self.td.name, "riscv64", preset)
                self.assertEqual(conf.get("KASLR_REQUIRE") == "y", required)
                args = qemu_command(self.td.name, "riscv64", preset)
                self.assertEqual(args.count("-cpu"), 1)
                self.assertEqual(args[args.index("-cpu") + 1], "rv64,zkr=on")
                self.assertNotIn("-cpu", qemu_command(self.td.name, "riscv64", preset, "QEMU_RISCV64_UNSLID=1"))

    def test_riscv_keeps_the_selected_cpu_properties(self):
        for preset in ("iot_hmi", "generic"):
            machine(self.td.name, "riscv64", preset)
            for selection in ("QEMU_FLAGS=-machine virt -cpu rv64,h=true,zkr=off,v=true",
                              "QEMU_RISCV64_CPU=rv64,h=true,zkr=off,v=true"):
                with self.subTest(preset=preset, selection=selection):
                    args = qemu_command(self.td.name, "riscv64", preset, selection)
                    self.assertEqual(args.count("-cpu"), 1)
                    self.assertEqual(args[args.index("-cpu") + 1], "rv64,h=true,v=true,zkr=on")
                    args = qemu_command(self.td.name, "riscv64", preset, selection, "QEMU_RISCV64_UNSLID=1")
                    self.assertEqual(args[args.index("-cpu") + 1], "rv64,h=true,zkr=off,v=true")

    def system(self, isa, preset, *make_vars):
        cfg = os.path.join(self.td.name, f"{isa}-{preset}.config")
        out = subprocess.run(["make", "-s", f"print-QEMU_SYSTEM_{isa}", f"SYSTEM_KCONFIG={cfg}", f"KCONFIG_ISA={isa}",
                              "QEMU_ACCEL=tcg", *make_vars],
                             cwd=ROOT, env=dict(os.environ, AZOS_OUT=self.td.name), capture_output=True, text=True)
        return out.returncode, shlex.split(out.stdout), out.stderr

    def test_a_pci_disk_brings_the_iommu_of_each_isa(self):
        unit = {"riscv64": ["-device", "riscv-iommu-pci"], "aarch64": ["iommu=smmuv3"],
                "x86_64": ["-device", "amd-iommu,dma-remap=on"]}
        disk = {"nvme": "nvme,serial=azos-disk,drive=hd0", "sata": "ide-hd,drive=hd0,bus=sata.0"}
        for isa in ("riscv64", "aarch64", "x86_64"):
            _, conf = machine(self.td.name, isa, "desktop")
            self.assertEqual((conf.get("DRV_NVME"), conf.get("DRV_AHCI"), conf.get("DMA_MASTER_NEEDS_IOMMU")), ("y", "y", "y"), isa)
            rc, plain, err = self.system(isa, "desktop")
            self.assertEqual(rc, 0, err)
            self.assertIn("virtio-blk-device,drive=hd0", plain)
            self.assertFalse(any("iommu" in a for a in plain), f"{isa}: {plain}")
            for kind, dev in disk.items():
                with self.subTest(isa=isa, disk=kind):
                    rc, args, err = self.system(isa, "desktop", f"QEMU_DISK={kind}")
                    self.assertEqual(rc, 0, err)
                    self.assertIn(dev, args)
                    self.assertNotIn("virtio-blk-device,drive=hd0", args)
                    if isa == "aarch64":
                        self.assertTrue(args[args.index("-M") + 1].endswith(",iommu=smmuv3"), args)
                    else:
                        at = args.index(unit[isa][1])
                        self.assertEqual(args[at - 1], "-device")
                        self.assertLess(at, args.index(dev), "the unit comes before the disk on the bus")
                    if isa == "x86_64":
                        self.assertEqual(args[args.index("-M") + 1], "q35")
                        self.assertIn("virtio-net-pci,disable-legacy=on,netdev=net0", args)
                        self.assertNotIn("virtio-net-device,netdev=net0", args)
                    rc, bare, err = self.system(isa, "desktop", f"QEMU_DISK={kind}", "QEMU_IOMMU=off")
                    self.assertEqual(rc, 0, err)
                    self.assertIn(dev, bare)
                    self.assertFalse(any("iommu" in a for a in bare), f"{isa}: {bare}")
        rc, _, err = self.system("riscv64", "desktop", "QEMU_DISK=scsi")
        self.assertNotEqual(rc, 0)
        self.assertIn("QEMU_DISK is one of virtio nvme sata", err)

    def test_other_isas_keep_their_cpu_models(self):
        for isa, cpu in (("aarch64", "max,pauth=on"), ("x86_64", "max")):
            with self.subTest(isa=isa):
                _, conf = machine(self.td.name, isa, "iot_hmi")
                self.assertEqual(conf.get("KASLR_REQUIRE"), "y")
                args = qemu_command(self.td.name, isa, "iot_hmi")
                self.assertEqual(args.count("-cpu"), 1)
                self.assertEqual(args[args.index("-cpu") + 1], cpu)


if __name__ == "__main__":
    unittest.main()
