#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""sdk_build.py: build the native SDK of one ISA.

    sdk_build.py --isa riscv64 --kconfig $AZOS_OUT/build/qemu-dev.config --out $AZOS_OUT/sdk/riscv64

The SDK is a sysroot for `<isa>-unknown-azos`: `core`, `alloc`, `std`,
`panic_abort` and their dependencies, built with -Zbuild-std from the port in
sdk/std and crates/core/stdrt, under the target in sdk/targets. A std program is
then built against it (`sdk_cargo.py --sdk <out>`) and compiles only its own
crates. `<out>/key` names what the sysroot was built from: the toolchain, the
port layer, the target and the Kconfig values that change its bytes
(sdk_cargo.py sdk_key). std's own dependencies come from the vendor tree
(third_party/vendor, offline and locked), as they do for every std program that has
dependencies of its own. Run with the same key it builds nothing; with another,
it rebuilds.
"""
import argparse
import contextlib
import fcntl
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import sdk_cargo  # noqa: E402

ROOT = sdk_cargo.ROOT
DRIVER = "sdk/driver/Cargo.toml"


def sysroot_lib(sdk_dir, target, name="sysroot"):
    return os.path.join(sdk_dir, name, "lib", "rustlib", target, "lib")


def current(sdk_dir, key):
    try:
        with open(os.path.join(sdk_dir, "key"), encoding="utf-8") as f:
            return f.read().strip() == key
    except OSError:
        return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--isa", required=True, choices=sorted(sdk_cargo.TARGETS))
    ap.add_argument("--kconfig", required=True)
    ap.add_argument("--out", required=True, help="the SDK directory")
    ap.add_argument("--shared", action="store_true", help="its programs share its libraries (Kconfig SHARED_SYSIMAGE)")
    a = ap.parse_args()
    OUT_DIR = os.path.abspath(a.out)
    kconfig = os.path.join(ROOT, a.kconfig)
    target = sdk_cargo.target_of(a.isa, kconfig)
    key = sdk_cargo.sdk_key(a.isa, kconfig, a.shared)
    if up_to_date(OUT_DIR, key, a.isa):
        return
    os.makedirs(OUT_DIR, exist_ok=True)
    # Two makes of one ISA (the gate's rows) must not assemble one sysroot at once: the second
    # waits for the first and finds the SDK current.
    with turn(OUT_DIR):
        if not up_to_date(OUT_DIR, key, a.isa):
            build(a, OUT_DIR, key, target)


@contextlib.contextmanager
def turn(out_dir):
    """The one builder of `out_dir`. The system gives the turn back when its holder dies, however it dies."""
    with open(os.path.join(out_dir, "turn"), "w", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def up_to_date(out_dir, key, isa):
    if not current(out_dir, key):
        return False
    # make orders the SDK's key file after its sources by mtime: say it is still current.
    os.utime(os.path.join(out_dir, "key"))
    print(f"[SDK] {isa}: up to date ({key[:12]})")
    return True


def build(a, out_root, key, target):
    try:
        os.remove(os.path.join(out_root, "key"))
    except FileNotFoundError:
        pass
    # The sysroot is every library of the target dir, so the dir holds this build's only: a library
    # an earlier key left (another vendor pin, another knob) would be a second candidate for std.
    shutil.rmtree(os.path.join(out_root, "target"), ignore_errors=True)
    cmd = [sys.executable, "tools/build/sdk_cargo.py", "--isa", a.isa, "--kconfig", a.kconfig,
           "--vendored", *(["--shared"] if a.shared else []), "--target-dir", os.path.join(out_root, "target"),
           "--", "build", "--release", "--manifest-path", DRIVER]
    subprocess.run(cmd, cwd=ROOT, check=True)

    deps = os.path.join(out_root, "target", target, "release", "deps")
    new = os.path.join(out_root, "sysroot.new")
    shutil.rmtree(new, ignore_errors=True)
    lib = sysroot_lib(out_root, target, "sysroot.new")
    os.makedirs(lib)
    for name in sorted(os.listdir(deps)):
        if name.endswith(".rlib") and not name.startswith("libazos_sdk_driver"):
            shutil.copy2(os.path.join(deps, name), lib)
    # rustc finds rust-lld, the linker the targets name, under the sysroot it is given.
    host = subprocess.run(["rustc", "-vV"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    host = [ln.split()[1] for ln in host.splitlines() if ln.startswith("host:")][0]
    real = subprocess.run(["rustc", "--print", "sysroot"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    os.symlink(os.path.join(real, "lib", "rustlib", host), os.path.join(new, "lib", "rustlib", host))
    old = os.path.join(out_root, "sysroot")
    shutil.rmtree(old, ignore_errors=True)
    os.rename(new, old)
    with open(os.path.join(out_root, "key"), "w", encoding="utf-8") as f:
        f.write(key + "\n")
    print(f"[SDK] {a.isa}: built {len(os.listdir(sysroot_lib(out_root, target)))} libraries ({key[:12]})")


if __name__ == "__main__":
    main()
