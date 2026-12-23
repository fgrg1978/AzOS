#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The input server's focus hold has a non-zero default wherever a compositor runs.

Every program the toolbox starts can take the focus from the holder, and the hold
(INPUTD_FOCUS_HOLD_MS) is the only brake on it. Kconfig expands each cell below the
way `olddefconfig` does and the value of INPUTD_FOCUS_HOLD_MS is read back:

  * every committed defconfig that sets COMPOSITOR, and the desktop preset with the
    gui overlay: above 0;
  * the iot_hmi and wearable presets with the input server: above 0;
  * the generic gui cell with COMPOSITOR forced off: 0 (the one case that keeps it).

A cell whose input server did not come out on is a failure, not a pass. `--self-test`
plants the missing desktop default in a copy of the Kconfig file (a tree of links to this one) and
the check must go red.

    python3 tools/gate/rows/hmi.d/focus_hold_default.py [--self-test]
"""

import glob
import os
import re
import sys
import tempfile

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../.."))
sys.path.insert(0, os.path.join(REPO, "tools/lib"))
import azos_tools  # noqa: E402,F401  (tools/build and the vendored kconfiglib)
import gen_defconfigs  # noqa: E402

KCONFIG_FILE = "userspace/services/compositor/Kconfig.display"
DESKTOP_DEFAULT = "    default 2000 if COMPOSITOR\n"
INPUTD_ON = "CONFIG_DRV_VIRTIO_INPUT=y\nCONFIG_CAP_SLOT_EXT=y\nCONFIG_INPUTD=y\n"


def cells():
    """(tag, config text, whether the hold must be above 0)."""
    out = []
    for path in sorted(glob.glob(os.path.join(REPO, "config/defconfigs/*.config"))):
        text = open(path, encoding="utf-8").read()
        if re.search(r"^CONFIG_COMPOSITOR=y$", text, re.M):
            out.append((os.path.basename(path), text, True))
    gui = "desktop-sbc-riscv64-dev+qemu+linux+gui"
    out.append((gui, gen_defconfigs.assemble(gui), True))
    for preset in ("IOT_HMI", "WEARABLE"):
        out.append((f"PRESET_{preset}", f"CONFIG_PRESET_{preset}=y\nCONFIG_ARCH_RISCV64=y\n{INPUTD_ON}", True))
    generic = "generic-sbc-riscv64-dev+qemu+linux+gui"
    out.append((generic + " without COMPOSITOR", gen_defconfigs.assemble(generic) + "\n# CONFIG_COMPOSITOR is not set\n", False))
    return out


def expand(srctree, text):
    os.environ["srctree"] = srctree
    from kconfiglib import Kconfig
    kconf = Kconfig("Kconfig", warn_to_stderr=False)
    with tempfile.TemporaryDirectory() as td:
        cfg = os.path.join(td, "x.config")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(text)
        kconf.load_config(cfg)
    return kconf.syms["INPUTD"].str_value, kconf.syms["INPUTD_FOCUS_HOLD_MS"].str_value


def violations(srctree):
    bad = []
    for tag, text, nonzero in cells():
        inputd, hold = expand(srctree, text)
        if inputd != "y":
            bad.append(f"{tag}: the input server is off, so the cell proves nothing")
        elif nonzero and hold in ("", "0"):
            bad.append(f"{tag}: INPUTD_FOCUS_HOLD_MS defaults to {hold or 'nothing'} with a compositor")
        elif not nonzero and hold != "0":
            bad.append(f"{tag}: INPUTD_FOCUS_HOLD_MS is {hold} with no compositor, wanted 0")
    return bad


def link_tree(root, dst, relpath, edit):
    """Fill `dst` with links to `root`, except `relpath`, which is a copy passed through `edit`."""
    parts = relpath.split("/")
    src = root
    for part in parts[:-1]:
        for name in os.listdir(src):
            if name != part:
                os.symlink(os.path.join(src, name), os.path.join(dst, name))
        src, dst = os.path.join(src, part), os.path.join(dst, part)
        os.mkdir(dst)
    for name in os.listdir(src):
        if name != parts[-1]:
            os.symlink(os.path.join(src, name), os.path.join(dst, name))
    old = open(os.path.join(src, parts[-1]), encoding="utf-8").read()
    new = edit(old)
    if new == old:
        raise SystemExit(f"self-test: the canary found nothing to change in {relpath}")
    with open(os.path.join(dst, parts[-1]), "w", encoding="utf-8") as fh:
        fh.write(new)


def self_test():
    with tempfile.TemporaryDirectory(prefix="focus-hold-") as tree:
        link_tree(REPO, tree, KCONFIG_FILE, lambda s: s.replace(DESKTOP_DEFAULT, ""))
        bad = violations(tree)
    hits = [b for b in bad if "with a compositor" in b]
    if not hits or len(hits) != len(bad):
        print("FAIL canary: the missing desktop default was not caught as expected:", bad)
        return 1
    print(f"PASS canary: the missing desktop default fails {len(hits)} compositor cell(s)")
    return 0


def main():
    os.chdir(REPO)
    if "--self-test" in sys.argv[1:] and self_test():
        return 1
    bad = violations(REPO)
    for b in bad:
        print("FAIL " + b)
    if not bad:
        print(f"PASS the focus hold: above 0 in {sum(1 for c in cells() if c[2])} cell(s), 0 without a compositor")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
