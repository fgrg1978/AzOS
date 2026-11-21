#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test that a native module host's window is its own Kconfig name, and
that its defaults are the format constants every signed binding holds:

  1. with the Linux personality off and AZ_MODULES on, the configuration
     carries AZ_MODULE_WINDOW_* at 0x04000000 / 0x02000000;
  2. `az_module.window_of` reads AZ_MODULE_WINDOW_* and ignores LX_*;
  3. no native-host source (the .az host, azmod, relobj) reads an
     LX_MODULE_WINDOW_* name;
  4. the lx name stays, following the az one by default.

    python3 tools/build/test_az_module_window.py      (exit 0 = all pass)
"""

import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = Path(azos_tools.ROOT)
BASE, SIZE = 0x0400_0000, 0x0200_0000
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def olddefconfig(lines):
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config"
        cfg.write_text("".join(l + "\n" for l in lines))
        env = dict(os.environ, KCONFIG_CONFIG=str(cfg))
        r = subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout + r.stderr)
            return None
        return dict(l.split("=", 1) for l in cfg.read_text().splitlines() if "=" in l)


def window(cfg_lines):
    import importlib.util
    spec = importlib.util.spec_from_file_location("az_module", ROOT / "tools/build/az_module.py")
    az_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(az_module)
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config"
        cfg.write_text("".join(l + "\n" for l in cfg_lines))
        old = os.environ.get("KCONFIG_CONFIG")
        os.environ["KCONFIG_CONFIG"] = str(cfg)
        try:
            a = types.SimpleNamespace(window_base=None, window_size=None, page_shift=None)
            return az_module.window_of("aarch64", a)
        finally:
            if old is None:
                del os.environ["KCONFIG_CONFIG"]
            else:
                os.environ["KCONFIG_CONFIG"] = old


got = olddefconfig(["CONFIG_FOREIGN_DRIVERS_LX=n", "CONFIG_AZ_MODULES=y"])
check(got is not None, "olddefconfig with the Linux personality off and AZ_MODULES on")
if got is not None:
    check(got.get("CONFIG_AZ_MODULES") == "y" and got.get("CONFIG_FOREIGN_DRIVERS_LX") in (None, "n"), "no-lx AZ_MODULES kept")
    check((int(got["CONFIG_AZ_MODULE_WINDOW_BASE"], 0), int(got["CONFIG_AZ_MODULE_WINDOW_SIZE"], 0)) == (BASE, SIZE),
          "AZ_MODULE_WINDOW_* defaults are the format constants")
    check((int(got["CONFIG_LX_MODULE_WINDOW_BASE"], 0), int(got["CONFIG_LX_MODULE_WINDOW_SIZE"], 0)) == (BASE, SIZE),
          "LX_MODULE_WINDOW_* alias follows the az names")

moved = olddefconfig(["CONFIG_AZ_MODULES=y", "CONFIG_AZ_MODULE_WINDOW_BASE=0x6000000"])
check(moved is not None and moved["CONFIG_LX_MODULE_WINDOW_BASE"] == "0x6000000", "the lx alias tracks a moved az base")

check(window([]) == (BASE, SIZE, 4096), "no configuration: the format constants")
check(window(["CONFIG_AZ_MODULE_WINDOW_BASE=0x6000000"])[0] == 0x6000000, "az_module reads AZ_MODULE_WINDOW_BASE")
check(window(["CONFIG_LX_MODULE_WINDOW_BASE=0x6000000", "CONFIG_LX_MODULE_WINDOW_SIZE=0x100000"]) == (BASE, SIZE, 4096),
      "az_module ignores LX_MODULE_WINDOW_*")

native = ["tools/build/az_module.py", "userspace/drivers/ina_drv/src/az.rs"]
native += [str(p.relative_to(ROOT)) for d in ("crates/core/relobj/src", "crates/core/azmod/src")
           for p in sorted((ROOT / d).glob("*.rs"))]
for rel in native:
    check("LX_MODULE_WINDOW" not in (ROOT / rel).read_text(), f"{rel} reads no LX_ window name")
src = (ROOT / "crates/core/syscall/src/module_window.rs").read_text()
live = [l for l in src.splitlines() if "azos_limits::LX_MODULE_WINDOW" in l]
check(not live, "module_window.rs: AZ_WINDOW reads no azos_limits LX_ name")

sys.exit(1 if fails else 0)
