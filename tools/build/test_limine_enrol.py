#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the x86_64 boot image tools/gate/netboot/stage_x86.sh stages, the one
`make x86-pc-esp` puts on the ESP: limine.conf pins the kernel (and the module) with their
BLAKE2B and the BLAKE2B of limine.conf itself is enrolled in BOOTX64.EFI.

Limine's host tool is a test double (it compiles from a limine.c of this test and writes the hash
into a slot of a fixture BOOTX64.EFI), so the test shows what the script hands the tool and what
it pins, not that Limine's loader refuses a mismatch; the QEMU netboot rows run the real loader.

  1. the chain: the enrolled hash is the BLAKE2B of limine.conf, which pins the BLAKE2B of the
     kernel; the kernel, the licence and the rest of the loader are copied byte for byte;
  2. a module is pinned by its own BLAKE2B and the enrolled hash covers that line;
  3. --tamper kernel breaks the pin only, --tamper config breaks the enrolled hash only;
  4. bad arguments and a Limine directory with files missing are refused;
  5. --image holds the same four files (mkfs.fat and mtools are required, not skipped); the
     kernel of that case is 8 MiB because the script's smallest image, 8192 KiB, is refused by
     mkfs.fat 4.2 as a FAT16 volume.

Mutants (STAGE_X86_MUTANT=enroll|pin|module): the staging script loses the enrolment, the kernel
pin or the module pin; the checks that name it must fail.

    python3 tools/build/test_limine_enrol.py      (exit 0 = all pass)
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

STAGE = os.path.join(azos_tools.ROOT, "tools/gate/netboot/stage_x86.sh")
SLOT = b"AZOS_TEST_ENROLLED_CONFIG_HASH="
EFI = b"MZ\x00fixture loader\n" + SLOT + b"0" * 128 + b"\ntail of the loader\n"
KERNEL = b"\x7fELF" + bytes(range(256)) * 40
MODULE = b"ucode image\n" * 50

LIMINE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    const char *slot = "AZOS_TEST_ENROLLED_CONFIG_HASH=";
    if (argc != 5 || strcmp(argv[1], "enroll-config") || strcmp(argv[2], "--quiet") || strlen(argv[4]) != 128) return 2;
    FILE *f = fopen(argv[3], "r+b");
    if (!f) return 3;
    static char buf[1 << 16];
    size_t n = fread(buf, 1, sizeof buf, f);
    char *at = memmem(buf, n, slot, strlen(slot));
    if (!at) return 4;
    fseek(f, (long)(at - buf) + (long)strlen(slot), SEEK_SET);
    fwrite(argv[4], 1, 128, f);
    return fclose(f) ? 5 : 0;
}
"""

fails = []


def check(ok, what):
    if not ok:
        fails.append(what)
        print("FAIL", what)


def b2(data):
    return hashlib.blake2b(data).hexdigest()


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data, mode="wb"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(data)
    return path


def mutated_script(work, mutant):
    text = read(STAGE).decode()
    edits = {
        "enroll": ('"$tool" enroll-config --quiet "$out/BOOTX64.EFI" "$(b2 "$out/limine.conf")" >/dev/null\n', ""),
        "pin": ("boot():/boot/kernel.elf#%s", "boot():/boot/kernel.elf%s"),
        "module": ("module_path: boot():/%s#%s", "module_path: boot():/%s%s"),
    }
    old, new = edits[mutant]
    assert old in text, f"the mutant `{mutant}` found nothing to change in stage_x86.sh"
    return write(os.path.join(work, "mutant", "stage_x86.sh"), text.replace(old, new).encode())


def stage(script, work, limine, name, *args, kernel=None):
    out = os.path.join(work, name)
    kernel = kernel or write(os.path.join(work, "kernel.elf"), KERNEL)
    env = dict(os.environ, AZOS_OUT=os.path.join(work, "azos-out"), LIMINE_DIR=limine)
    run = subprocess.run(["bash", script, kernel, out, *args], env=env, capture_output=True, text=True)
    return run, out


def conf_pin(conf, key):
    m = re.search(rf"^\s+{key}: boot\(\):/(\S+)#([0-9a-f]{{128}})$", conf, re.M)
    return (m.group(1), m.group(2)) if m else (None, None)


def enrolled(efi):
    m = re.search(re.escape(SLOT) + rb"([0-9a-f]{128})", efi)
    return m.group(1).decode() if m else None


def limine_dir(work, drop=None):
    d = os.path.join(work, "limine")
    files = {"BOOTX64.EFI": EFI, "LICENSE": b"Limine licence text\n", "limine.c": LIMINE_C.encode()}
    for name, data in files.items():
        if name != drop:
            write(os.path.join(d, name), data)
    return d


def test_chain(script, work, limine):
    run, out = stage(script, work, limine, "plain")
    check(run.returncode == 0, f"stage_x86.sh failed: {run.stderr.strip()[:200]}")
    conf = read(os.path.join(out, "limine.conf"))
    efi = read(os.path.join(out, "BOOTX64.EFI"))
    kernel = read(os.path.join(out, "boot/kernel.elf"))
    check(enrolled(efi) == b2(conf), "BOOTX64.EFI does not carry the BLAKE2B of limine.conf")
    check(conf_pin(conf.decode(), "path") == ("boot/kernel.elf", b2(kernel)), "limine.conf does not pin the kernel's BLAKE2B")
    check(kernel == KERNEL, "the staged kernel is not the one given")
    check(read(os.path.join(out, "LIMINE.TXT")) == b"Limine licence text\n", "LIMINE.TXT is not Limine's licence")
    check(enrolled(efi) is not None and efi.replace(enrolled(efi).encode(), b"0" * 128) == EFI,
          "BOOTX64.EFI differs from the loader outside the hash slot")
    check(b"protocol: limine" in conf and b"timeout: 0" in conf, "limine.conf lost its entry")
    run2, out2 = stage(script, work, limine, "again")
    check(read(os.path.join(out2, "BOOTX64.EFI")) == efi, "staging twice gives different loaders")


def test_module(script, work, limine):
    module = write(os.path.join(work, "UCODE.BIN"), MODULE)
    run, out = stage(script, work, limine, "module", "--module", module)
    check(run.returncode == 0, f"stage_x86.sh --module failed: {run.stderr.strip()[:200]}")
    conf = read(os.path.join(out, "limine.conf"))
    check(conf_pin(conf.decode(), "module_path") == ("UCODE.BIN", b2(MODULE)), "limine.conf does not pin the module's BLAKE2B")
    check(read(os.path.join(out, "UCODE.BIN")) == MODULE, "the module is not staged under its own name")
    check(enrolled(read(os.path.join(out, "BOOTX64.EFI"))) == b2(conf), "the enrolled hash does not cover the module line")


def test_tamper(script, work, limine):
    run, out = stage(script, work, limine, "tk", "--tamper", "kernel")
    conf, efi, kernel = (read(os.path.join(out, p)) for p in ("limine.conf", "BOOTX64.EFI", "boot/kernel.elf"))
    check(run.returncode == 0 and kernel != KERNEL, "--tamper kernel left the kernel as it was")
    check(conf_pin(conf.decode(), "path")[1] != b2(kernel), "--tamper kernel: the pin still matches the kernel")
    check(enrolled(efi) == b2(conf), "--tamper kernel changed the configuration hash too")
    run, out = stage(script, work, limine, "tc", "--tamper", "config")
    conf, efi, kernel = (read(os.path.join(out, p)) for p in ("limine.conf", "BOOTX64.EFI", "boot/kernel.elf"))
    check(run.returncode == 0 and b"comment: tampered" in conf, "--tamper config left the configuration as it was")
    check(enrolled(efi) != b2(conf), "--tamper config: the enrolled hash still matches the configuration")
    check(conf_pin(conf.decode(), "path")[1] == b2(kernel), "--tamper config changed the kernel pin too")


def test_refusals(script, work, limine):
    run, _ = stage(script, work, limine, "bad", "--tamper", "everything")
    check(run.returncode == 2, "an unknown --tamper value is not refused with 2")
    run, _ = stage(script, work, limine, "nokernel", kernel=os.path.join(work, "absent.elf"))
    check(run.returncode == 1, "a missing kernel is not refused with 1")
    for gone in ("BOOTX64.EFI", "limine.c", "LICENSE"):
        run, _ = stage(script, work, limine_dir(os.path.join(work, "no-" + gone), drop=gone), "nolimine-" + gone)
        check(run.returncode == 1 and gone in run.stderr, f"a Limine directory without {gone} is not refused")


def test_image(script, work, limine):
    if not all(shutil.which(t) for t in ("mkfs.fat", "mcopy", "mmd")):
        check(False, "--image: mkfs.fat and mtools are not on PATH (the gate's volume rows need them too)")
        return
    img = os.path.join(work, "esp.img")
    big = write(os.path.join(work, "big.elf"), KERNEL + bytes(8 << 20))
    run, out = stage(script, work, limine, "img", "--image", img, kernel=big)
    check(run.returncode == 0 and os.path.exists(img), f"stage_x86.sh --image failed: {run.stderr.strip()[:200]}")
    for inside, outside in (("EFI/BOOT/BOOTX64.EFI", "BOOTX64.EFI"), ("limine.conf", "limine.conf"),
                            ("LIMINE.TXT", "LIMINE.TXT"), ("boot/kernel.elf", "boot/kernel.elf")):
        got = subprocess.run(["mcopy", "-i", img, "::" + inside, "-"], capture_output=True)
        check(got.returncode == 0 and got.stdout == read(os.path.join(out, outside)), f"the image's {inside} is not the staged {outside}")


def main():
    mutant = os.environ.get("STAGE_X86_MUTANT", "")
    with tempfile.TemporaryDirectory() as work:
        script = mutated_script(work, mutant) if mutant else STAGE
        limine = limine_dir(work)
        for test in (test_chain, test_module, test_tamper, test_refusals, test_image):
            test(script, work, limine)
    print(f"test_limine_enrol: {len(fails)} failure(s)" + (f" (mutant {mutant})" if mutant else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
