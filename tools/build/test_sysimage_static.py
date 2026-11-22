#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test that the component manager is never a client of the sealed
system image (Kconfig SHARED_SYSIMAGE), so recovery runs without SYSIMG.ELF:

  1. with the option on and SYSIMAGE_STATIC empty, the Makefile builds
     COMPMGR.ELF on the static link on every ISA (it is among
     SYSIMG_STATIC_PATHS, the targets whose SYSIMG_CLIENT is cleared);
  2. the image tool keeps COMPMGR.ELF static whatever --static names
     (tools/build/sysimage_link.py ALWAYS_STATIC).

    python3 tools/build/test_sysimage_static.py      (exit 0 = all pass)
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
fails = []

with tempfile.TemporaryDirectory() as tmp:
    cfg = os.path.join(tmp, "sysimage.config")
    with open(os.path.join(ROOT, "config/defconfigs/generic-sbc-riscv64-dev+qemu+linux+gui.config")) as f:
        base = f.read()
    with open(cfg, "w") as f:
        f.write(base + "\nCONFIG_SHARED_SYSIMAGE=y\n")
    subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=dict(os.environ, KCONFIG_CONFIG=cfg),
                   capture_output=True, check=True)
    r = subprocess.run(["make", "-pn", "-f", "Makefile", "-q", "--no-print-directory", "help"], cwd=ROOT,
                       env=dict(os.environ, KCONFIG_CONFIG=cfg, AZOS_OUT=os.path.join(tmp, "out")),
                       capture_output=True, text=True)
    line = next((l for l in r.stdout.splitlines() if l.startswith("SYSIMG_STATIC_PATHS :=")), "")
    for elf in ("/compmgr.elf", "/aarch64/compmgr.elf", "/x86_64/compmgr.elf"):
        if not any(w.endswith(elf) and (elf.count("/") > 1 or "/aarch64/" not in w and "/x86_64/" not in w)
                   for w in line.split()[2:]):
            fails.append(f"1: {elf.lstrip('/')} is not on the static link ({line[:120]!r})")

spec = importlib.util.spec_from_file_location("sysimage_link", os.path.join(ROOT, "tools/build/sysimage_link.py"))
link = importlib.util.module_from_spec(spec)
spec.loader.exec_module(link)
if "COMPMGR.ELF" not in link.ALWAYS_STATIC:
    fails.append("2: the image tool may pack COMPMGR.ELF")

for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
