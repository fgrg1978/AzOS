# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
"""Link small kernel-shaped objects with the production scripts and pinned LLVM."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/lint"))
from elf_page_perms import coverage_findings, mixed_pages

def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, **kwargs)


def llvm_bin():
    sysroot = run("rustc", "--print", "sysroot", stdout=subprocess.PIPE).stdout.strip()
    version = run("rustc", "-vV", stdout=subprocess.PIPE).stdout
    host = re.search(r"^host: (.+)$", version, re.M)[1]
    return Path(sysroot) / "lib/rustlib" / host / "bin"


X86_BOOT = "arch/x86_64/boot"
PVH = f"{X86_BOOT}/linker-x86_64.ld"
LIMINE = f"{X86_BOOT}/linker-x86_64-limine.ld"
RV_BOOT = "arch/riscv/boot"
RV = f"{RV_BOOT}/linker.ld"
FLEET = f"{RV_BOOT}/linker-fleet.ld"


class KernelLinker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.llvm = llvm_bin()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out_root = Path(temp.name)

    def link(self, script, *, registry=False, pie=True, mixed_dynamic=False, unpadded=None, image_max=32 << 20):
        x86 = script in (PVH, LIMINE)
        assembly = """
.section .text.boot,"ax"
.globl _start
_start: nop
.section .rodata,"a"
.quad 1
.section .azos_keys,"a"
.space 24
.section .data.ro_after_init,"aw"
.quad 1
.data
.rept 1001
.quad _start
.endr
"""
        if registry:
            assembly += '.section azos_ktest,"aw"\n.p2align 3\n.quad _start, 1, _start, 0\n'
        if script == LIMINE:
            assembly += ".globl _limine_start\n.set _limine_start, _start\n"
        if x86:
            fragment = (ROOT / X86_BOOT / "boot-pa-x86_64.ld").read_text()
            for symbol in re.findall(r"ABSOLUTE\((\w+) - KERNEL_VA_OFFSET_LITERAL", fragment):
                if not symbol.startswith("_"):
                    assembly += f".globl {symbol}\n.set {symbol}, _start\n"
            assembly += ".globl _kernel_va_offset_check\n.set _kernel_va_offset_check, 0xffffffff80000000\n"
            assembly += f".globl _x86_image_max_check\n.set _x86_image_max_check, {image_max}\n"

        lines = [line.replace('"', r'\22') for line in assembly.splitlines() if line]
        ir = "".join(f'module asm "{line}"\n' for line in lines)
        triple = "x86_64-unknown-none" if x86 else "riscv64-unknown-none"
        obj = self.out_root / "fixture.o"
        run(self.llvm / "llc", f"-mtriple={triple}", "-filetype=obj", "-o", obj, "-", input=ir)
        (self.out_root / "azos_ram.ld").write_text("AZOS_DRAM_BASE = 0x80000000; AZOS_RAM_BYTES = 0x10000000;\n")

        if mixed_dynamic:
            # Put the writable table back among the read-only ones.
            source = (ROOT / script).read_text()
            dynamic = re.search(r"^ +\.dynamic\s*:.*\n", source, re.M)[0]
            dynstr = re.search(r"^ +\.dynstr\s*:.*\n", source, re.M)[0]
            source = source.replace(dynamic, "").replace(dynstr, dynamic + dynstr)
            script = self.out_root / "mixed.ld"
            script.write_text(source)
        if unpadded:
            source = (ROOT / script).read_text()
            rule = re.search(rf"^    {re.escape(unpadded)} .*?\}}\n", source, re.M | re.S)[0]
            bare = re.sub(r" *\. = ALIGN\(\w+\);(?=\s*\}\n$)", "", rule)
            self.assertNotEqual(rule, bare)
            script = self.out_root / "unpadded.ld"
            script.write_text(source.replace(rule, bare))
        elf = self.out_root / "fixture.elf"
        flags = ["-pie", "--no-dynamic-linker", "-znotext", "-znorelro"] if pie else []
        try:
            run(self.llvm / "rust-lld", "-flavor", "gnu", *flags, "-L", self.out_root,
                "-T", script, obj, "-o", elf, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as why:
            raise AssertionError(why.stderr) from why
        return elf

    def test_x86_registry_pages_and_bounds(self):
        for script in (PVH, LIMINE):
            for registry in (False, True):
                with self.subTest(script=script, registry=registry):
                    elf = self.link(script, registry=registry, pie=(script == PVH))
                    self.assertEqual(mixed_pages(elf.read_bytes()), [])
                    output = run(self.llvm / "llvm-nm", elf, stdout=subprocess.PIPE).stdout
                    symbols = dict((name, int(addr, 16)) for addr, name in re.findall(
                        r"^([0-9a-f]+) \w (\w+)$", output, re.M))
                    start = symbols["__start_azos_ktest"]
                    stop = symbols["__stop_azos_ktest"]
                    self.assertEqual(stop - start, 32 if registry else 0)
                    if registry:
                        self.assertEqual(start % 4096, 0)
                    self.assertLessEqual(symbols["_rodata_start"], start)
                    self.assertLessEqual(stop, symbols["_rodata_end"])

    def test_x86_read_only_range_is_all_in_the_file(self):
        for script in (PVH, LIMINE):
            for registry in (False, True):
                with self.subTest(script=script, registry=registry):
                    elf = self.link(script, registry=registry, pie=(script == PVH))
                    self.assertEqual(coverage_findings(elf.read_bytes()), [])

    def test_x86_image_past_its_limit_fails(self):
        for script in (PVH, LIMINE):
            with self.subTest(script=script), self.assertRaisesRegex(AssertionError, "X86_IMAGE_MAX_MIB"):
                self.link(script, image_max=4096)

    def test_x86_a_section_without_its_padding_is_named(self):
        for script, sections in ((PVH, (".text", ".eh_frame", ".dynstr")), (LIMINE, (".text", ".azos_patch"))):
            for section in sections:
                with self.subTest(script=script, section=section):
                    elf = self.link(script, registry=True, pie=(script == PVH), unpadded=section)
                    self.assertNotEqual(coverage_findings(elf.read_bytes()), [])

    def test_x86_dynamic_table_is_sealed_with_ro_after_init(self):
        elf = self.link(PVH)
        symbols = run(self.llvm / "llvm-nm", elf, stdout=subprocess.PIPE).stdout
        bounds = {name: int(addr, 16) for addr, name in re.findall(r"^([0-9a-f]+) \w (\w+)$", symbols, re.M)}
        dynamic = bounds["_DYNAMIC"]
        self.assertLessEqual(bounds["__ro_after_init_start"], dynamic)
        self.assertLess(dynamic, bounds["__ro_after_init_end"])

    def test_riscv_pie_pages(self):
        for script in (RV, FLEET):
            with self.subTest(script=script):
                self.assertEqual(mixed_pages(self.link(script).read_bytes()), [])

    def test_x86_image_gate_rejects_the_old_dynamic_layout(self):
        # Supply the linked artifact to the real image recipe, bypassing only
        # its builds. Its relocation lint still sees 1001 real relocations.
        dest = self.out_root / "target" / "x86_64-unknown-none" / "release" / "kernel"
        dest.parent.mkdir(parents=True)
        make = self.out_root / "make"
        make.write_text("#!/bin/sh\nexit 0\n")
        make.chmod(0o755)
        env = dict(os.environ, PATH=f"{self.out_root}{os.pathsep}{os.environ['PATH']}",
                   AZOS_OUT=str(self.out_root), CARGO="true")
        for mixed in (False, True):
            with self.subTest(mixed=mixed):
                self.link(PVH, mixed_dynamic=mixed).replace(dest)
                result = subprocess.run(
                    ["bash", "tools/image/kaslr_image.sh", "x86_64", "slid", self.out_root],
                    cwd=ROOT, env=env, text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, int(mixed), result.stderr)
                if mixed:
                    self.assertIn("mapped R+RW", result.stderr)
                else:
                    self.assertEqual(result.stdout.strip(), str(dest))

    def test_cargo_tracks_linker_sources(self):
        build = self.out_root / "kernel-build"
        run("rustc", ROOT / "kernel/build.rs", "-o", build)
        cfg = self.out_root / "test.config"
        cfg.write_text("CONFIG_RAM_SIZE=128\n")
        env = dict(os.environ, CARGO_CFG_TARGET_OS="none", OUT_DIR=str(self.out_root),
                   KCONFIG_CONFIG=str(cfg), CARGO_MANIFEST_DIR=str(ROOT / "kernel"))
        scripts = {
            "x86_64": [PVH, LIMINE, f"{X86_BOOT}/boot-pa-x86_64.ld"],
            "riscv64": [RV, FLEET, f"{RV_BOOT}/linker-embedded.ld",
                        f"{RV_BOOT}/reloc-riscv64.ld", f"{RV_BOOT}/image-header-riscv64.ld"],
            "aarch64": ["arch/aarch64/boot/linker-aarch64.ld"],
        }
        for isa, paths in scripts.items():
            with self.subTest(isa=isa):
                result = run(build, env=dict(env, CARGO_CFG_TARGET_ARCH=isa), stdout=subprocess.PIPE)
                for path in ["kernel/linker-common.ld", *paths]:
                    self.assertIn(f"cargo:rerun-if-changed={ROOT / path}", result.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
