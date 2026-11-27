#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""az_module.py: build a native driver module (`.az`) and sign it.

    az_module.py MOD [--isa riscv64|aarch64|x86_64|all] [--out DIR]
                     [--key tools/keys/test_module_priv.bin] [--epoch N]

MOD names the driver crate whose module glue is `crates/drivers/MOD/az`. For
each ISA the glue is built once for both rings (the kernel's target of that
ISA: no FP or SIMD state, no red zone; code relative to itself and its data;
landing pads at every function on aarch64 and x86_64; the strictest defences
any kernel of the ISA is built with; fat LTO into one codegen unit), the one
object of its staticlib that is not `compiler_builtins` is taken out and
checked to name no FP or SIMD register, its note's hardening byte is set to
the defences it was built with, and the result is the
`RSIG` of kind `module` (tools/sign/sigalg.py) followed by the binding record
and that object: `DIR/ISA/NAME.AZ`, where NAME is MOD upper-cased (an 8.3 stem). The kernel is
not rebuilt and does not change: the signature is what admits the module
(Documentation/design/az-modules.md).

The binding record names, for each slot of the host's module window, where the
text goes and the SHA-256 of the text once relocated there; the kernel makes
nothing else executable. It is computed by `az_bind`
(tests/host/azmod-tests, the same placement and relocation a host loads with)
for the window and page size of KCONFIG_CONFIG (AZ_MODULE_WINDOW_BASE,
AZ_MODULE_WINDOW_SIZE, and PAGE_SHIFT for that configuration's ISA), else the
Kconfig defaults; `--window-base`, `--window-size` and `--page-shift` override.

The key is a module key: the TEST one by default (tools/sign/gen_test_key.py).
A key of another role (the update, topology or root key, test or fleet) and
the fleet's module key are refused: the fleet signs through its release flow.

Cargo runs with CARGO_TARGET_DIR (default: the output root's, tools/lib/out_dir.py).
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import out_dir  # noqa: E402
import sigalg  # noqa: E402

ROOT = Path(azos_tools.ROOT)
# The kernel's targets: a module may run in ring 0 (Kconfig placement `d`),
# where no FP or SIMD register may be touched, and a soft-float object runs in
# ring 3 as it is (the kit and class exports pass integers only).
TARGETS = {
    "riscv64": "riscv64imac-unknown-none-elf",
    "aarch64": "aarch64-unknown-none-softfloat",
    "x86_64": "x86_64-unknown-none",
}
# azos_drvkit::az::hardening: the note's byte 10.
LANDING_PADS, RETURN_SIGNED, INDIRECT_THUNK = 1 << 0, 1 << 1, 1 << 2
# Position-independent text (the bound digest then holds wherever the slot is,
# ring 3 or the kernel's pool), and every defence a kernel of the ISA may be
# built with (tools/build/kconfig_to_cargo.py), so one object runs under any
# of them: landing pads (bti c, endbr64), signed returns, and indirect
# branches through the object's own retpoline, the kernel's thunk being
# out of a ring-3 module's reach.
FLAGS = {
    "riscv64": ["-C", "relocation-model=static"],
    "aarch64": ["-C", "relocation-model=static", "-Z", "branch-protection=bti,pac-ret"],
    "x86_64": ["-C", "relocation-model=pie", "-Z", "plt=yes", "-Z", "cf-protection=branch", "-C", "jump-tables=no",
               "-Z", "retpoline"],
}


def hardening_of(flags):
    """The note's hardening bits for code built with rustc `flags`: the one
    reading of flags as defences, also applied to the kernel's
    (tools/build/test_kconfig_to_cargo.py)."""
    bits = 0
    for f in flags:
        if f.startswith("branch-protection="):
            modes = f.split("=", 1)[1].split(",")
            bits |= (LANDING_PADS if "bti" in modes else 0) | (RETURN_SIGNED if "pac-ret" in modes else 0)
        elif f == "cf-protection=branch":
            bits |= LANDING_PADS
        elif f == "retpoline":
            bits |= INDIRECT_THUNK
    return bits


BUILD = {isa: (f, hardening_of(f)) for isa, f in FLAGS.items()}
ELF_MACHINE = {"riscv64": 243, "aarch64": 183, "x86_64": 62}
# Kconfig's defaults of AZ_MODULE_WINDOW_BASE, AZ_MODULE_WINDOW_SIZE and PAGE_SHIFT.
WINDOW_DEFAULT = (0x0400_0000, 0x0200_0000, 12)
CONFIG_ISA = {"CONFIG_ARCH_RISCV64": "riscv64", "CONFIG_ARCH_AARCH64": "aarch64", "CONFIG_ARCH_X86_64": "x86_64"}


def window_of(isa, a):
    """(base, size, page) of the module window a host of `isa` places modules in."""
    base, size, shift = WINDOW_DEFAULT
    cfg = os.environ.get("KCONFIG_CONFIG")
    vals = {}
    if cfg and Path(cfg).is_file():
        for line in Path(cfg).read_text().splitlines():
            k, _, v = line.partition("=")
            vals[k.strip()] = v.strip()
        base = int(vals.get("CONFIG_AZ_MODULE_WINDOW_BASE", hex(base)), 0)
        size = int(vals.get("CONFIG_AZ_MODULE_WINDOW_SIZE", hex(size)), 0)
        if any(vals.get(k) == "y" and v == isa for k, v in CONFIG_ISA.items()):
            shift = int(vals.get("CONFIG_PAGE_SHIFT", shift))
    base = a.window_base if a.window_base is not None else base
    size = a.window_size if a.window_size is not None else size
    shift = a.page_shift if a.page_shift is not None else shift
    return base, size, 1 << shift


def binding(isa, obj, name, window, work):
    """The binding record of `obj` for `window`, from `az_bind`."""
    work.mkdir(parents=True, exist_ok=True)
    o = work / "bind-input.obj"
    o.write_bytes(obj)
    tests = ROOT / "tests/host/azmod-tests"
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(out_dir.out_root(), "target", "az_bind"))
    env.pop("RUSTFLAGS", None)
    cmd = ["cargo", "run", "--release", "--quiet", "--bin", "az_bind", "--no-default-features", "--", isa, str(o), name, hex(window[0]), hex(window[1]), str(window[2])]
    done = subprocess.run(cmd, capture_output=True, text=True, cwd=tests, env=env)
    if done.returncode != 0:
        sys.exit(f"az_module: az_bind failed: {done.stderr.strip()}")
    return bytes.fromhex(done.stdout.strip())


def channel():
    return subprocess.run(["sh", str(ROOT / "tools/lib/rust_channel.sh")], capture_output=True, text=True,
                          check=True, cwd=ROOT).stdout.strip()


def llvm_ar(ch):
    sysroot = subprocess.run(["rustc", f"+{ch}", "--print", "sysroot"], capture_output=True, text=True,
                             check=True).stdout.strip()
    host = subprocess.run(["rustc", f"+{ch}", "-vV"], capture_output=True, text=True, check=True).stdout
    triple = next(line.split()[1] for line in host.splitlines() if line.startswith("host:"))
    ar = Path(sysroot) / "lib/rustlib" / triple / "bin/llvm-ar"
    if not ar.is_file():
        sys.exit(f"az_module: {ar} missing: install the llvm-tools-preview component")
    return ar


def build(crate, isa, ch, target_dir):
    cmd = ["cargo", f"+{ch}", "rustc", "--release",
           "-Zbuild-std=core", "-Zbuild-std-features=compiler-builtins-mem",
           "--manifest-path", str(crate / "Cargo.toml"), "--lib", "--crate-type", "staticlib",
           "--target", TARGETS[isa]]
    # Every crate of the object (core included), or fat LTO refuses to merge
    # modules built with different flags.
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_ENCODED_RUSTFLAGS="\x1f".join(BUILD[isa][0]))
    env.pop("RUSTFLAGS", None)
    subprocess.run(cmd, check=True, env=env)
    lib = target_dir / TARGETS[isa] / "release" / f"lib{crate_lib_name(crate)}.a"
    if not lib.is_file():
        sys.exit(f"az_module: {lib} was not built")
    return lib


def crate_lib_name(crate):
    for line in (crate / "Cargo.toml").read_text().splitlines():
        if line.strip().startswith("name") and "azos_" in line:
            return line.split("=", 1)[1].strip().strip('"')
    sys.exit(f"az_module: no [lib] name in {crate}/Cargo.toml")


def one_object(ar, lib, work):
    members = subprocess.run([str(ar), "t", str(lib)], capture_output=True, text=True, check=True).stdout.split()
    mine = [m for m in members if m.endswith(".o") and "compiler_builtins" not in m]
    if len(mine) != 1:
        sys.exit(f"az_module: {lib} holds {len(mine)} objects of its own, want 1 (fat LTO, one codegen unit)")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    subprocess.run([str(ar), "x", str(lib), mine[0]], check=True, cwd=work)
    return (work / mine[0]).read_bytes()


FP_REGS = {
    "aarch64": re.compile(r"\t.*\b([qvdsbh][0-9]{1,2}|fpcr|fpsr)\b"),
    "x86_64": re.compile(r"%[xyz]mm[0-9]|%mm[0-7]|%st\("),
}


INDIRECT = re.compile(r"\b(call|jmp)q?\s+\*")
INSN = re.compile(r"^\s*[0-9a-f]+:\s*(\S.*)$")


def fp_free(isa, path, ch):
    """The object names no FP or SIMD register: what ring 0 requires. And
    when it claims INDIRECT_THUNK, no indirect call or jump is left."""
    if isa not in FP_REGS:
        return
    dis = subprocess.run([str(llvm_ar(ch).with_name("llvm-objdump")), "-d", "--no-show-raw-insn", str(path)],
                         capture_output=True, text=True, check=True).stdout
    insns = [m.group(1) for m in map(INSN.match, dis.splitlines()) if m]
    bad = [i for i in insns if FP_REGS[isa].search(i)]
    if bad:
        sys.exit(f"az_module: the {isa} object uses an FP or SIMD register: {bad[0]}")
    bad = [i for i in insns if BUILD[isa][1] & INDIRECT_THUNK and INDIRECT.search(i)]
    if bad:
        sys.exit(f"az_module: the {isa} object claims retpolines but branches indirectly: {bad[0]}")


def declare_hardening(obj, bits):
    """`obj` with its note's hardening byte set to `bits`; the build left it 0."""
    rd = lambda at, n: int.from_bytes(obj[at:at + n], "little")
    shoff, shentsize, shnum, shstrndx = rd(0x28, 8), rd(0x3A, 2), rd(0x3C, 2), rd(0x3E, 2)
    sh = lambda i, field, n: rd(shoff + i * shentsize + field, n)
    names = sh(shstrndx, 0x18, 8)
    found = [i for i in range(shnum)
             if obj[names + sh(i, 0, 4):].split(b"\0", 1)[0] == b".note.azos.module"]
    if len(found) != 1:
        sys.exit("az_module: the object has no single .note.azos.module (az_note!)")
    note = sh(found[0], 0x18, 8)
    desc = note + ((12 + rd(note, 4) + 3) & ~3)
    if obj[desc + 10] != 0 or obj[desc + 11] != 0:
        sys.exit("az_module: the note's hardening byte was not left zero")
    out = bytearray(obj)
    out[desc + 10] = bits
    return bytes(out)


def check_object(obj, isa):
    if obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        sys.exit("az_module: not an ELF64 little-endian object")
    if int.from_bytes(obj[16:18], "little") != 1:
        sys.exit("az_module: not ET_REL")
    if int.from_bytes(obj[18:20], "little") != ELF_MACHINE[isa]:
        sys.exit(f"az_module: e_machine is not {isa}'s")


# Public halves the tool never signs with: other roles' keys and the fleet's own module key.
NOT_MODULE_KEYS = ("prod_pub.bin", "module_pub.bin", "root_pub.bin", "test_pub.bin", "dev_pub.bin", "test_root_pub.bin")


def refuse_key(key):
    if key.name in ("prod_priv.bin", "module_priv.bin"):
        sys.exit("az_module: a fleet key signs only through the release flow")
    if not key.is_file():
        sys.exit(f"az_module: no key {key} (tools/sign/gen_test_key.py makes test_module_priv.bin)")
    public = sigalg.signer(key).public
    for name in NOT_MODULE_KEYS:
        other = ROOT / "tools/keys" / name
        if other.is_file() and other.read_bytes() == public:
            sys.exit(f"az_module: {key} is the private half of tools/keys/{name}, not a test module key")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mod")
    ap.add_argument("--isa", default="all", choices=["all", *TARGETS])
    ap.add_argument("--out", default=os.path.join(out_dir.out_root(), "az"))
    ap.add_argument("--key", default=str(ROOT / "tools/keys/test_module_priv.bin"))
    ap.add_argument("--epoch", type=int, default=0, help="the module's rollback epoch (RSIG fw_version)")
    ap.add_argument("--window-base", type=lambda v: int(v, 0), help="the host's module window base")
    ap.add_argument("--window-size", type=lambda v: int(v, 0), help="the host's module window size")
    ap.add_argument("--page-shift", type=int, help="log2 of the host's page size")
    a = ap.parse_args()
    refuse_key(Path(a.key))
    crate = ROOT / "crates/drivers" / a.mod / "az"
    if not (crate / "Cargo.toml").is_file():
        sys.exit(f"az_module: no module glue at {crate}")
    name = a.mod.upper().replace("-", "")[:8] + ".AZ"
    out = Path(a.out)
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR") or out_dir.target_dir())
    ch = channel()
    ar = llvm_ar(ch)
    signer = sigalg.signer(Path(a.key))
    for isa in (TARGETS if a.isa == "all" else [a.isa]):
        work = out / "work" / isa
        obj = one_object(ar, build(crate, isa, ch, target_dir), work)
        check_object(obj, isa)
        raw = work / "fp-check.obj"
        raw.write_bytes(obj)
        fp_free(isa, raw, ch)
        obj = declare_hardening(obj, BUILD[isa][1])
        dest = out / isa / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = binding(isa, obj, name[:-len(".AZ")], window_of(isa, a), out / "work" / isa) + obj
        data = sigalg.rsig(signer, payload, a.epoch, kind="module") + payload
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(dest)
        print(f"az_module: {dest} ({len(obj)} bytes of object, sha256 {hashlib.sha256(obj).hexdigest()[:16]})")


if __name__ == "__main__":
    main()
