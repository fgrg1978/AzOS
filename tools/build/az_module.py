#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""az_module.py: build a native driver module (`.az`) and sign it.

    az_module.py MOD [--isa riscv64|aarch64|x86_64|all] [--out DIR]
                     [--key tools/keys/test_module_priv.bin] [--epoch N]

MOD names the driver crate whose module glue is `crates/drivers/MOD/az`. For
each ISA the glue is built for ring 3 (the SDK target of that ISA, static
relocation model, fat LTO into one codegen unit), the one object of its
staticlib that is not `compiler_builtins` is taken out, and the result is the
`RSIG` of kind `module` (tools/sign/sigalg.py) followed by that object:
`DIR/ISA/NAME.AZ`, where NAME is MOD upper-cased (an 8.3 stem). The kernel is
not rebuilt and does not change: the signature is what admits the module
(Documentation/design/az-modules.md).

The key is a module key: the TEST one by default (tools/sign/gen_test_key.py).
A key of another role (the update, topology or root key, test or fleet) and
the fleet's module key are refused: the fleet signs through its release flow.

Cargo runs with CARGO_TARGET_DIR (default: the output root's, tools/lib/out_dir.py).
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import out_dir  # noqa: E402
import sigalg  # noqa: E402

ROOT = Path(azos_tools.ROOT)
TARGETS = {
    "riscv64": "riscv64imac-unknown-azos",
    "aarch64": "aarch64-unknown-azos",
    "x86_64": "x86_64-unknown-azos",
}
ELF_MACHINE = {"riscv64": 243, "aarch64": 183, "x86_64": 62}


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
    spec = ROOT / "sdk/targets" / f"{TARGETS[isa]}.json"
    flags = ["-C", "relocation-model=static"]
    cmd = ["cargo", f"+{ch}", "rustc", "--release", "-Zjson-target-spec",
           "-Zbuild-std=core", "-Zbuild-std-features=compiler-builtins-mem",
           "--manifest-path", str(crate / "Cargo.toml"), "--lib", "--crate-type", "staticlib",
           "--target", str(spec), "--", *flags]
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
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
        obj = one_object(ar, build(crate, isa, ch, target_dir), out / "work" / isa)
        check_object(obj, isa)
        dest = out / isa / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = sigalg.rsig(signer, obj, a.epoch, kind="module") + obj
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(dest)
        print(f"az_module: {dest} ({len(obj)} bytes of object, sha256 {hashlib.sha256(obj).hexdigest()[:16]})")


if __name__ == "__main__":
    main()
