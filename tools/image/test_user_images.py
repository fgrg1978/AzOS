#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""test_user_images.py: the ring-3 images follow the .config.

    python3 tools/image/test_user_images.py        (exit 0 = all pass)

Kconfig USERSPACE_<NAME> decides which programs the build makes, which the
digest tables bind and which the system volume carries (mk/vars.mk, mk/system.mk).
Each case writes a configuration, asks make what it would run (`make -n`: no
cargo, no QEMU) and compares the images on the command lines with the images
the configuration enables, taken from the configuration and from the program
metadata, not from the Makefile:

  1. an image off in the configuration is on no table (three ISAs) and no
     system volume (three ISAs, nor the signed variant of it);
     one on is on both;
  2. the table that lists nothing is written, not refused;
  3. the selection stamp keeps its mtime while the selection is the same and
     changes with it, so the tables and volumes follow Kconfig and not only the
     ELFs' timestamps;
  4. an out dir named in TABLE_KCONFIG_OUT binds the programs of the second
     configuration too (the gate's robot kernels beside its generic ones), on the
     tables and on no volume; any other out dir binds its own configuration's;
  5. the x86_64 table binds the programs of X86_64_KCONFIG too, whichever ISA the
     configuration is of; no other table does, and it has a stamp of its own;
  6. the x86_64 system volume carries the programs of X86_64_KCONFIG (the gate's volumes:
     tests/host/gate-tools-tests/test_x86_volume.py).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
FAILS = []
DEFCONFIG = "config/defconfigs/robot-sbc-riscv64-dev+qemu+linux+gui.config"
TABLES = {
    "riscv64": "image_hashes.rs",
    "aarch64": "image_hashes_aarch64.rs",
    "x86_64": "image_hashes_x86_64.rs",
}
VOLUMES = {
    "riscv64": "disk-system.img",
    "aarch64": "disk-aarch64-system.img",
    "x86_64": "disk-x86_64-system.img",
}
# What SYSTEM_VOLUME names when the configuration enforces secure
# boot (mk/vars.mk): the system volume plus a file or two, so the images on it
# are the selection's as well.
DERIVED = {
    "riscv64": ["disk-system-signed.img"],
    "aarch64": ["disk-aarch64-system-signed.img"],
    "x86_64": ["disk-x86_64-system-signed.img"],
}


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kw)


def catalogue():
    """Every program image the tree builds, from the program metadata and the ports' Kconfig."""
    out = run([sys.executable, "tools/build/gen_userspace_kconfig.py", "--all-on"]).stdout
    with open(os.path.join(ROOT, "third_party/ports/Kconfig"), encoding="utf-8") as f:
        ports = re.findall(r"^config USERSPACE_([A-Z0-9_]+)$", f.read(), re.M)
    return sorted({*re.findall(r"CONFIG_USERSPACE_([A-Z0-9_]+)=y", out), *ports})


def write_config(path, on, off):
    """The development robot configuration, expanded, with `on` and `off` as asked."""
    shutil.copy(os.path.join(ROOT, DEFCONFIG), path)
    env = dict(os.environ, KCONFIG_CONFIG=path)
    r = subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"olddefconfig failed: {r.stderr}")
    names = set(on) | set(off)
    with open(path, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines()
                 if not any(re.fullmatch(rf"(# )?CONFIG_USERSPACE_{n}(=y| is not set)", ln) for n in names)]
    lines += [f"CONFIG_USERSPACE_{n}=y" for n in sorted(on)]
    lines += [f"# CONFIG_USERSPACE_{n} is not set" for n in sorted(off)]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def enabled(config, images):
    with open(config, encoding="utf-8") as f:
        on = set(re.findall(r"^CONFIG_USERSPACE_([A-Z0-9_]+)=y$", f.read(), re.M))
    return sorted(n for n in images if n in on)


def make_n(config, out, *goals, **also):
    env = dict(os.environ, KCONFIG_CONFIG=config, AZOS_OUT=out)
    for name in ("MAKEFLAGS", "TABLE_KCONFIG_OUT", "TABLE_KCONFIG_ALSO"):
        env.pop(name, None)
    env.update(also)
    r = subprocess.run(["make", "-n", *goals], cwd=ROOT, env=env, capture_output=True, text=True)
    return r.stdout, r.stderr, r.returncode


def table_images(out, goal):
    """The images the table recipe hashes: the NAME= of its image_hashes.py line."""
    names = None
    for ln in out.splitlines():
        m = re.search(r"userspace/image_hashes\.py (?!--)\S+ ?(.*)$", ln)
        if m and goal in ln:
            names = sorted(re.findall(r"([A-Z0-9_]+)\.ELF=", m.group(1)))
    return names


def volume_images(out):
    return sorted(set(re.findall(r"mcopy -i \S+ \S+ ::([A-Z0-9_]+)\.ELF", out)))


def main():
    images = catalogue()
    check(len(images) > 40 and "SH" in images and "HELLO" in images, f"the metadata lists the programs ({len(images)})")
    tmp = tempfile.mkdtemp(prefix="user-images-")
    try:
        out = os.path.join(tmp, "out")
        cfg = os.path.join(tmp, "dev.config")
        # SSHD: a service with a prompt, on in this profile; HELLO and ABITEST: test programs, off in it.
        write_config(cfg, on=["HELLO", "ABITEST"], off=["SSHD"])
        want = enabled(cfg, images)
        check("HELLO" in want and "SSHD" not in want, "the configuration enables HELLO and not SSHD")
        for isa, table in TABLES.items():
            goal = f"{out}/build/{table}"
            stdout, stderr, rc = make_n(cfg, out, goal)
            got = table_images(stdout, goal)
            check(rc == 0 and got is not None, f"{isa}: make -n {table} plans the table ({stderr.strip()[:80]})")
            check(got == want, f"{isa}: the table hashes exactly the enabled images (extra {sorted(set(got or []) - set(want))}, missing {sorted(set(want) - set(got or []))})")
            check("SSHD" not in (got or []) and "HELLO" in (got or []), f"{isa}: SSHD is off the table, HELLO is on it")
        for isa, vol in VOLUMES.items():
            stdout, stderr, rc = make_n(cfg, out, f"{out}/build/{vol}")
            got = volume_images(stdout)
            check(rc == 0, f"{isa}: make -n {vol} plans the volume ({stderr.strip()[:80]})")
            check(got == want, f"{isa}: the system volume carries exactly the enabled images (extra {sorted(set(got) - set(want))}, missing {sorted(set(want) - set(got))})")
            check("SSHD" not in got and "HELLO" in got, f"{isa}: SSHD is off the volume, HELLO is on it")
        for isa, vols in DERIVED.items():
            for vol in vols:
                stdout, stderr, rc = make_n(cfg, out, f"{out}/build/{vol}")
                got = volume_images(stdout)
                check(rc == 0 and got == want, f"{isa}: {vol} carries exactly the enabled images (extra {sorted(set(got) - set(want))}, missing {sorted(set(want) - set(got))}; {stderr.strip()[:80]})")

        # A second configuration in the same out dir: SSHD is on in it alone.
        second = os.path.join(tmp, "second.config")
        write_config(second, on=["SSHD"], off=["HELLO"])
        both = sorted(set(want) | set(enabled(second, images)))
        check("SSHD" in both and "HELLO" in both, "the two configurations differ in SSHD and HELLO")
        for named, bound in ((out, both), (out + "-other", want)):
            also = {"TABLE_KCONFIG_OUT": named, "TABLE_KCONFIG_ALSO": second}
            for isa, table in TABLES.items():
                goal = f"{out}/build/{table}"
                got = table_images(make_n(cfg, out, goal, **also)[0], goal)
                check(got == bound, f"{isa}: the table of {'this' if named == out else 'another'} out dir binds {len(bound)} images (got {len(got or [])})")
            for isa, vol in VOLUMES.items():
                got = volume_images(make_n(cfg, out, f"{out}/build/{vol}", **also)[0])
                check(got == want, f"{isa}: the volume carries the first configuration's images alone")

        # The x86_64 kernel's own configuration, beside the riscv64 one: ACPID exists there alone.
        cell = os.path.join(tmp, "cell.config")
        with open(cell, "w", encoding="utf-8") as f:
            f.write("CONFIG_ARCH_X86_64=y\nCONFIG_USERSPACE_ACPID=y\n")
        check("ACPID" in images and "ACPID" not in want, "ACPID is a program of the x86_64 configuration alone")
        for isa, table in TABLES.items():
            goal = f"{out}/build/{table}"
            got = table_images(make_n(cfg, out, goal, X86_64_KCONFIG=cell)[0], goal)
            check(got == (sorted(want + ["ACPID"]) if isa == "x86_64" else want), f"{isa}: the table beside an x86_64 configuration of its own")
        got = volume_images(make_n(cfg, out, f"{out}/build/{VOLUMES['x86_64']}", X86_64_KCONFIG=cell)[0])
        check(got == ["ACPID"], f"x86_64: the system volume carries the images of the kernel's configuration alone (got {len(got)})")

        # Nothing enabled but what the profile forces: the smallest table, written as it is.
        empty = os.path.join(tmp, "none.config")
        with open(empty, "w", encoding="utf-8") as f:
            f.write("CONFIG_ARCH_RISCV64=y\n")
        goal = f"{out}/build/image_hashes.rs"
        stdout, _, rc = make_n(empty, out, goal)
        check(rc == 0 and table_images(stdout, goal) == [], "a configuration that enables no image plans an empty table")
        stub = os.path.join(tmp, "table.rs")
        r = run([sys.executable, "userspace/image_hashes.py", stub])
        check(r.returncode == 0 and "IMAGE_SHA256: &[(&str, [u8; 32])] = &[\n];" in open(stub, encoding="utf-8").read(),
              "image_hashes.py writes an empty table for no image")

        # The stamp follows the selection.
        stamp = f"{out}/build/user-images.on"
        env = dict(os.environ, KCONFIG_CONFIG=cfg, AZOS_OUT=out)
        env.pop("MAKEFLAGS", None)
        mk = lambda: subprocess.run(["make", "-s", stamp], cwd=ROOT, env=env, capture_output=True, text=True)
        own = f"{out}/build/x86_64/user-images.on"
        subprocess.run(["make", "-s", own], cwd=ROOT, env=dict(env, X86_64_KCONFIG=cell), capture_output=True, text=True)
        r1 = mk()
        check("ACPID.ELF" in open(own, encoding="utf-8").read().split() and "ACPID.ELF" not in open(stamp, encoding="utf-8").read().split(),
              "the x86_64 table's stamp names its own programs, the shared stamp does not")
        m1 = os.stat(stamp).st_mtime_ns
        time.sleep(0.05)
        r2 = mk()
        m2 = os.stat(stamp).st_mtime_ns
        check(r1.returncode == 0 and r2.returncode == 0 and m1 == m2, "an unchanged selection leaves the stamp alone")
        write_config(cfg, on=["HELLO", "ABITEST", "SSHD"], off=[])
        mk()
        text = open(stamp, encoding="utf-8").read().split()
        check(os.stat(stamp).st_mtime_ns != m2 and "SSHD.ELF" in text, "a changed selection rewrites the stamp")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(FAILS)} failed" if FAILS else "all pass")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
