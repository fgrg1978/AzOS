#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of tools/build/gen_userspace_kconfig.py through kconfiglib, on a copy
of the Kconfig tree and of the program metadata under userspace/:

  1. the real tree: the images the board volume carries by default are the
     ones the topology declares (those of `make board-elfs`), the console
     program is the native shell on edge and none on embedded; a small board
     (HWCLASS_EMBEDDED) builds only the images its topology starts (DECISD
     with the decision records) and the ones its config names;
  2. a new program is offered in the console choice only when it opts in and
     its image is enabled on the target ISA;
  3. deleted again: olddefconfig drops its symbols and the console program
     falls back to the default (native sh on edge);
  4. a bad metadata line removes the generated file, so the next parse fails
     instead of reading a stale menu; a file of another tree that cannot be
     rewritten is refused with its reason;
  5. every console program the choice offers has its effect: its image in
     CONSOLE_PATH, its argv in CONSOLE_ARGS, and
     the choice offers the fixed choices and the declared console images;
  6. every USERLAND choice has its effect on PERSONALITY_LINUX
     and the console program, per preset default, ISA and build type.

    python3 tools/build/test_gen_userspace_kconfig.py      (exit 0 = all pass)
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

REPO = azos_tools.ROOT
BOARD_DEFAULT = {
    "GPIODRV", "CONFIG", "OTA",
    "MLSRV", "NAMESD", "POWER", "SH", "TERMD", "TOOLBOX", "COREUTIL", "TRACECTL", "DECISD", "LOGD", "WHY", "PKGD", "AZPKG", "RPCSRV",
    "COMPMGR", "AUDIOD",
}
# FLIGHT, BEHAVIOR, REFLEX, COMPCLI: the robot domain's (`depends = "USE_ROBOT"`), so
# a preset other than robot has neither the image nor its topology row.
ROBOT_ONLY = {"FLIGHT", "BEHAVIOR", "REFLEX", "COMPCLI"}
# BUZZDRV, INADRV: their hardware is board I/O (`depends = "BOARD_IO"`), which
# this preset leaves out.
# AUDIOD: the audio server's row is in the topology where Kconfig AUDIOD is y
# (needs DRV_VIRTIO_SND; n on embedded, robot and industrial), and its image
# default is that symbol (`default = "AUDIOD"` in its metadata).
# The component manager supervises every ring-3 row. SSHD is on only in
# the server preset, so its image is off here too.
ALWAYS = {"COMPMGR"}
ALWAYS_EMBEDDED = ALWAYS
FAILS = []


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def copy_tree(dst):
    shutil.copy(os.path.join(REPO, "Kconfig"), dst)
    shutil.copytree(os.path.join(REPO, "config"), os.path.join(dst, "config"),
                    ignore=shutil.ignore_patterns("Kconfig.userspace*"))
    gen = "tools/build/gen_userspace_kconfig.py"
    os.makedirs(os.path.dirname(os.path.join(dst, gen)))
    shutil.copy(os.path.join(REPO, gen), os.path.join(dst, gen))
    src = os.path.join(REPO, "userspace")
    for cls in sorted(os.listdir(src)):
        cdir = os.path.join(src, cls)
        if not os.path.isdir(cdir):
            continue
        for prog in sorted(os.listdir(cdir)):
            pdir = os.path.join(cdir, prog)
            if not os.path.isdir(pdir):
                continue
            out = os.path.join(dst, "userspace", cls, prog)
            os.makedirs(out)
            for f in os.listdir(pdir):
                if f in ("Cargo.toml", "azos.toml") or f.endswith((".c", ".S")):
                    shutil.copy(os.path.join(pdir, f), out)
    # The topic Kconfigs live alongside their subsystems; copy the sources
    # outside config/ as well so the isolated tree can expand its presets.
    with open(os.path.join(REPO, "config", "Kconfig")) as f:
        sources = re.findall(r'^source "([^"]+)"', f.read(), re.MULTILINE)
    for rel in sources:
        if not rel.startswith("config/"):
            out = os.path.join(dst, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy(os.path.join(REPO, rel), out)


def olddefconfig(root, cfg):
    env = dict(os.environ, KCONFIG_CONFIG=cfg)
    r = subprocess.run([sys.executable, "-m", "olddefconfig", "Kconfig"], cwd=root, env=env,
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def values(cfg):
    out = {}
    with open(cfg, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("CONFIG_") and "=" in line:
                k, v = line.split("=", 1)
                out[k[7:]] = v
    return out


def defconfig(root, name, cfg):
    shutil.copy(os.path.join(root, "config", "defconfigs", name + ".config"), cfg)
    rc, log = olddefconfig(root, cfg)
    return rc, log, values(cfg)


def main():
    tmp = tempfile.mkdtemp(prefix="gen-uskc-")
    try:
        copy_tree(tmp)
        cfg = os.path.join(tmp, "t.config")

        # 1. The real tree.
        rc, log, v = defconfig(tmp, "generic-sbc-riscv64-dev", cfg)
        check(rc == 0, "edge defconfig expands")
        on = {k[len("USERSPACE_"):] for k, x in v.items()
              if k.startswith("USERSPACE_") and x == "y"} - {"TOPOLOGY_ROWS"}
        check(on == BOARD_DEFAULT, f"edge: board images by default = topology rows ({sorted(on ^ BOARD_DEFAULT)} differ)")
        check(v.get("CONSOLE_PROGRAM_SH") == "y" and v.get("CONSOLE_PATH") == '"/fat/TERMD.ELF"'
              , "edge: console = native shell session (TERMD.ELF)")
        rc, log, v = defconfig(tmp, "robot-sbc-riscv64-dev+qemu+linux+gui", cfg)
        rob = {k[len("USERSPACE_"):] for k, x in v.items() if k.startswith("USERSPACE_") and x == "y"}
        check(ROBOT_ONLY <= rob, f"robot: the robot-only images are on by default ({sorted(ROBOT_ONLY - rob)} missing)")
        rc, log, v = defconfig(tmp, "generic-embedded-riscv64+board-generic", cfg)
        check(v.get("CONSOLE_PROGRAM_NONE") == "y"
              and v.get("CONSOLE_PATH") == '""', "embedded: console = none")
        on = {k[len("USERSPACE_"):] for k, x in v.items() if k.startswith("USERSPACE_") and x == "y"}
        check(v.get("DECISION_REFUSALS_DURABLE") == "y" and "SSHD" not in v and on == {"DECISD"} | ALWAYS_EMBEDDED,
              f"embedded: only the started row's image is built by default, no SSHD ({sorted(on)})")
        # Discriminates: the started image follows its start condition, and a
        # named image is built whatever the topology starts.
        # (A saved .config pins what it holds as the user's choice, so the
        # values under test are rewritten, not appended.)
        with open(cfg) as f:
            kept = [ln for ln in f if "DECISION_REFUSALS_DURABLE" not in ln and "USERSPACE_DECISD" not in ln]
        with open(cfg, "w") as f:
            f.writelines(kept)
            f.write("# CONFIG_DECISION_REFUSALS_DURABLE is not set\n# CONFIG_DECISION_RECORDS_DEV is not set\n"
                    "CONFIG_USERSPACE_TOOLBOX=y\n")
        rc, log = olddefconfig(tmp, cfg)
        v2 = values(cfg)
        on = {k[len("USERSPACE_"):] for k, x in v2.items() if k.startswith("USERSPACE_") and x == "y"}
        check(rc == 0 and on == {"TOOLBOX"} | ALWAYS_EMBEDDED,
              f"embedded: no decision records -> DECISD n; a named image is built ({sorted(on)})")

        # 2. Add a program directory.
        dummy = os.path.join(tmp, "userspace", "tests", "dummyprg")
        os.makedirs(dummy)
        with open(os.path.join(dummy, "Cargo.toml"), "w") as f:
            f.write('[package]\nname = "dummyprg"\ndescription = "A test program."\n')
        rc, log, v = defconfig(tmp, "generic-sbc-riscv64-dev", cfg)
        gen = open(os.path.join(tmp, "config", "Kconfig.userspace")).read()
        check("config USERSPACE_DUMMYPRG" in gen and "config CONSOLE_PROGRAM_DUMMYPRG" not in gen,
              "added dir: USERSPACE_DUMMYPRG is generated, and it is not offered as a console program")
        check("# CONFIG_USERSPACE_DUMMYPRG is not set" in open(cfg).read(), "added dir: default n")
        with open(cfg, "a") as f:
            f.write("CONFIG_USERSPACE_DUMMYPRG=y\nCONFIG_CONSOLE_PROGRAM_DUMMYPRG=y\n")
        rc, log = olddefconfig(tmp, cfg)
        v = values(cfg)
        check(rc == 0 and v.get("USERSPACE_DUMMYPRG") == "y" and "CONSOLE_PROGRAM_DUMMYPRG" not in v
              and v.get("CONSOLE_PROGRAM_SH") == "y" and v.get("CONSOLE_PATH") == '"/fat/TERMD.ELF"',
              "added dir: naming it as the console program is dropped, native sh stays")

        with open(os.path.join(dummy, "Cargo.toml"), "a") as f:
            f.write('\n[package.metadata.azos]\nconsole = "DUMMYPRG.ELF"\ndepends = "ARCH_X86_64"\n')
        for arch, enabled, wanted in (("X86_64", False, False), ("RISCV64", True, False), ("X86_64", True, True)):
            with open(cfg, "w") as f:
                f.write(f"CONFIG_ARCH_{arch}=y\nCONFIG_BUILD_TYPE_DEV=y\nCONFIG_CONSOLE_PROGRAM_DUMMYPRG=y\n")
                if enabled:
                    f.write("CONFIG_USERSPACE_DUMMYPRG=y\n")
            rc, log = olddefconfig(tmp, cfg)
            v = values(cfg)
            path = '"/fat/DUMMYPRG.ELF"' if wanted else '"/fat/TERMD.ELF"'
            check(rc == 0 and (v.get("CONSOLE_PROGRAM_DUMMYPRG") == "y") == wanted and v.get("CONSOLE_PATH") == path,
                  f"declared console image: {arch}, volume selection {enabled}, resolves to {path}")

        # 3. Delete the selected program.
        shutil.rmtree(dummy)
        rc, log = olddefconfig(tmp, cfg)
        v = values(cfg)
        gen = open(os.path.join(tmp, "config", "Kconfig.userspace")).read()
        text = open(cfg).read()
        check("DUMMYPRG" not in gen and "DUMMYPRG" not in text,
              "deleted dir: its symbols leave the menu and the .config")
        check(rc == 0 and v.get("CONSOLE_PROGRAM_SH") == "y" and v.get("CONSOLE_PATH") == '"/fat/TERMD.ELF"',
              "deleted dir: the console program falls back to native sh")

        # 4. A bad metadata line: no stale menu.
        bad = os.path.join(tmp, "userspace", "tests", "badprg")
        os.makedirs(bad)
        with open(os.path.join(bad, "azos.toml"), "w") as f:
            f.write('[azos]\nimages = ["not-8.3-name.elf"]\n')
        rc, log = olddefconfig(tmp, cfg)
        check(rc != 0 and not os.path.exists(os.path.join(tmp, "config", "Kconfig.userspace")),
              "bad metadata: generated file removed, olddefconfig fails")
        for image in ("ABSENT.ELF", "NONE.ELF"):
            with open(os.path.join(bad, "azos.toml"), "w") as f:
                f.write(f'[azos]\nimages = ["NONE.ELF"]\nconsole = "{image}"\n')
            rc, log = olddefconfig(tmp, cfg)
            check(rc != 0 and "console must name a non-reserved image" in log
                  and not os.path.exists(os.path.join(tmp, "config", "Kconfig.userspace")),
                  f"bad console metadata: {image} is refused (missing or reserved)")

        # 5. Every console program has its effect.
        shutil.rmtree(bad)
        olddefconfig(tmp, cfg)
        config = os.path.join(tmp, "config")
        made = os.path.join(config, "Kconfig.userspace")
        current = open(made).read()
        for text, want in ((current, 0), ("# another tree's\n", 1)):
            with open(made, "w") as f:
                f.write(text)
            os.chmod(config, 0o555)
            try:
                r = subprocess.run([sys.executable, os.path.join(tmp, "tools/build/gen_userspace_kconfig.py")],
                                   capture_output=True, text=True)
            finally:
                os.chmod(config, 0o755)
            check(r.returncode == want and "Traceback" not in r.stderr and ("of another tree" in r.stderr) == bool(want),
                  f"a tree that cannot be written: {'the stale file is refused' if want else 'a current file is enough'}")
        with open(made, "w") as f:
            f.write(current)
        gen = open(os.path.join(tmp, "config", "Kconfig.userspace")).read()
        choice = gen[gen.index("choice CONSOLE_PROGRAM"):gen.index("endchoice")]
        members = set(re.findall(r"^config CONSOLE_PROGRAM_(\w+)$", choice, re.M))
        check({"SH", "NONE", "HELLO"} <= members,
              f"the choice includes the two fixed members and HELLO ({sorted(members)})")
        cases = (
            ("SH", "generic-sbc-riscv64-dev+qemu+linux+gui", '"/fat/TERMD.ELF"', '""'),
            ("NONE", "generic-sbc-riscv64-dev+qemu+linux+gui", '""', '""'),
        )
        for member, defc, path, args in cases:
            rc, log, v = defconfig(tmp, defc, cfg)
            with open(cfg) as f:
                kept = [ln for ln in f if not ln.startswith("CONFIG_CONSOLE_PROGRAM_")
                        and not ln.startswith("# CONFIG_CONSOLE_PROGRAM_")]
            with open(cfg, "w") as f:
                f.writelines(kept)
                f.write("CONFIG_PERSONALITY_LINUX=y\n"
                        f"CONFIG_CONSOLE_PROGRAM_{member}=y\n")
            rc, log = olddefconfig(tmp, cfg)
            v = values(cfg)
            check(rc == 0 and v.get(f"CONSOLE_PROGRAM_{member}") == "y" and v.get("CONSOLE_PATH") == path
                  and v.get("CONSOLE_ARGS") == args,
                  f"{member}: CONSOLE_PATH {path}, CONSOLE_ARGS {args}")
        # 6. --all-on names every image (the lines the gate appends to ask for all).
        r = subprocess.run([sys.executable, os.path.join(tmp, "tools/build/gen_userspace_kconfig.py"), "--root", tmp, "--all-on"],
                           capture_output=True, text=True)
        lines = r.stdout.split()
        # The symbols the manifests name in `depends`, read here by their own
        # text, not through the generator.
        want_deps = set()
        for dirpath, _, files in os.walk(os.path.join(tmp, "userspace")):
            for f in files:
                if f in ("Cargo.toml", "azos.toml"):
                    with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                        text = fh.read()
                        want_deps |= set(re.findall(r'^depends\s*=\s*"([A-Z0-9_]+)"\s*$', text, re.M))
                        want_deps |= set(re.findall(r'"[A-Z0-9_]+\.ELF:\s*([A-Z0-9_]+)"', text))
        got_deps = {ln[len("CONFIG_"):-2] for ln in lines if not ln.startswith("CONFIG_USERSPACE_")}
        check(r.returncode == 0 and "CONFIG_USERSPACE_SH=y" in lines and "CONFIG_USERSPACE_HELLO=y" in lines
              and all(re.fullmatch(r"CONFIG_[A-Z0-9_]+=y", ln) for ln in lines)
              and want_deps and got_deps == want_deps,
              "--all-on: CONFIG_USERSPACE_<STEM>=y for every image and exactly the symbols their `depends` name, nothing else")
        # `image_depends` limits one image of a directory that builds several.
        outk = os.path.join(tmp, "kc.out")
        subprocess.run([sys.executable, os.path.join(tmp, "tools/build/gen_userspace_kconfig.py"), "--root", tmp, "--out", outk],
                       capture_output=True, text=True)
        with open(outk, encoding="utf-8") as fh:
            gen = fh.read()
        def block(sym):
            i = gen.find(f"config USERSPACE_{sym}\n")
            return gen[i:gen.find("\nconfig ", i + 1)] if i >= 0 else ""
        check("depends on USE_ROBOT" in block("FLIGHT") and "depends on" not in block("CONFIG"),
              "image_depends: FLIGHT.ELF depends on USE_ROBOT, CONFIG.ELF of the same directory does not")
        check("    bool\n    default USERSPACE_SDKTEST && FS_SUBDIR_CAPS\n    help" in block("SDKDIR")
              and "FS_SUBDIR_CAPS" not in block("SDKTEST"),
              "image_follows: SDKDIR.ELF has no prompt and follows SDKTEST with subdirectory caps, SDKTEST.ELF does not")
        for subdir, want in (("y", "y"), ("n", None)):
            shutil.copy(os.path.join(tmp, "config", "defconfigs", "generic-sbc-riscv64-dev+qemu+linux+gui.config"), cfg)
            with open(cfg, "a") as f:
                f.write("CONFIG_USERSPACE_SDKTEST=y\nCONFIG_FS_SUBDIR_CAPS=%s\n" % subdir)
            rc, log = olddefconfig(tmp, cfg)
            v = values(cfg)
            check(rc == 0 and v.get("USERSPACE_SDKDIR") == want,
                  "image_follows: SDKTEST=y FS_SUBDIR_CAPS=%s -> USERSPACE_SDKDIR %s" % (subdir, want or "n"))
        rc, log, v = defconfig(tmp, "generic-sbc-riscv64-dev+qemu+linux+gui", cfg)
        with open(cfg, "a") as f:
            f.write(r.stdout)
        rc, log = olddefconfig(tmp, cfg)
        v = values(cfg)
        # The ring-3 virtio-rng driver is the other placement of a device the
        # kernel drives by default, and needs INSPECT and DMA_RING3_WITHOUT_IOMMU
        # (a kernel-trust choice): a board that does not take that choice leaves
        # the member and its image off. Naming the pair keeps the check from
        # passing on a program that went off for another reason.
        placed_apart = {"DRV_VIRTIO_RNG_PLACEMENT_RING3", "USERSPACE_RNGDRV"}
        # The reference auditor reads the sealed security log (AUDIT needs
        # SEC_LOG, which the security posture implies): a board of the general
        # posture leaves it and its image off.
        placed_apart |= {"AUDIT", "USERSPACE_AUDREF"}
        # The ACPI service needs firmware tables this board does not have.
        placed_apart |= {"X86_ACPI_SERVICE", "USERSPACE_ACPID"}
        off = {ln[len("CONFIG_"):-2] for ln in lines if v.get(ln[len("CONFIG_"):-2]) != "y"}
        # No `.config` of a non-robot preset can turn the robot domain's programs on.
        placed_apart |= {"USERSPACE_" + s for s in ROBOT_ONLY} | {"USE_ROBOT"}
        check(rc == 0 and off == placed_apart,
              f"--all-on lines survive olddefconfig on a large board: every program is on but the ring-3 rng placement and the reference auditor ({sorted(off)})")

        # 6. USERLAND: each member changes what the image is built from.
        def userland(lines):
            with open(cfg, "w") as f:
                f.write("".join(l + "\n" for l in lines))
            rc, log = olddefconfig(tmp, cfg)
            return rc, values(cfg)

        def member(v):
            return [m for m in ("NATIVE", "BOTH") if v.get(f"USERLAND_{m}") == "y"]

        for preset, want in (("GENERIC", "NATIVE"), ("ROBOT", "NATIVE"), ("INDUSTRIAL", "NATIVE"),
                             ("AUTOMOTIVE", "NATIVE"), ("FIRMWARE", "NATIVE"), ("IOT_HMI", "NATIVE"),
                             ("WEARABLE", "NATIVE"), ("GATEWAY", "NATIVE"), ("MICROVM", "NATIVE"),
                             ("DESKTOP", "NATIVE"), ("SERVER", "NATIVE")):
            rc, v = userland([f"CONFIG_PRESET_{preset}=y", "CONFIG_ARCH_AARCH64=y", "CONFIG_BUILD_TYPE_DEV=y"])
            check(rc == 0 and member(v) == [want], f"USERLAND default of {preset} is {want} ({member(v)})")
        base = ["CONFIG_PRESET_GENERIC=y", "CONFIG_BUILD_TYPE_DEV=y"]
        for arch in ("RISCV64", "AARCH64", "X86_64"):
            isa = [f"CONFIG_ARCH_{arch}=y"]
            rc, v = userland(base + isa + ["CONFIG_USERLAND_NATIVE=y"])
            check(rc == 0 and v.get("PERSONALITY_LINUX") is None and v.get("PERSONALITY_LINUX_RUNTIME") is None
                  and v.get("CONSOLE_PROGRAM_SH") == "y",
                  f"{arch} native: no Linux personality, native console")
            rc, v = userland(base + isa + ["CONFIG_USERLAND_NATIVE=y", "CONFIG_USERSPACE_HELLO=y",
                                           "CONFIG_CONSOLE_PROGRAM_HELLO=y"])
            check(rc == 0 and v.get("CONSOLE_PROGRAM_HELLO") == "y" and v.get("USERSPACE_HELLO") == "y"
                  and v.get("CONSOLE_PATH") == '"/fat/HELLO.ELF"' and v.get("CONSOLE_ARGS") == '""',
                  f"{arch} HELLO: selected native image is on the volume with its own path and no extra arguments")
            rc, v = userland(base + isa + ["CONFIG_USERLAND_BOTH=y"])
            check(rc == 0 and v.get("PERSONALITY_LINUX") == "y" and v.get("CONSOLE_PROGRAM_SH") == "y",
                  f"{arch} both: personality on, native console")
        rc, v = userland(["CONFIG_PRESET_GENERIC=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_USERLAND_BOTH=y"])
        check(rc == 0 and v.get("PERSONALITY_LINUX") == "y", "both in a release build: personality on")
        rc, v = userland(["CONFIG_PRESET_GENERIC=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_HWCLASS_EMBEDDED=y",
                          "CONFIG_USERLAND_BOTH=y"])
        check(rc == 0 and member(v) == ["NATIVE"] and v.get("PERSONALITY_LINUX") is None,
              "a small board is not offered both")
        rc, v = userland(base + ["CONFIG_ARCH_RISCV64=y", "CONFIG_USERLAND_NATIVE=y", "CONFIG_PERSONALITY_LINUX=y"])
        check(rc == 0 and v.get("PERSONALITY_LINUX") == "y" and member(v) == ["NATIVE"],
              "a value set by hand wins over the choice")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
