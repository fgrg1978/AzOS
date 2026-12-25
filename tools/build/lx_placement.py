#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""lx_placement.py -- where each Linux driver module can run, read from the built .ko.

    python3 tools/build/lx_placement.py [--kbuild DIR]
    python3 tools/build/lx_placement.py --self-test [--ignore-dma]   (--ignore-dma must fail)

DIR holds <isa>/*.ko (default $AZOS_OUT/build/lx/kbuild, Kbuild's output). Run
it after every bump of the Linux pin: a driver that starts to use DMA, or a
symbol the layer lacks, changes its line. One line per module but lxbase.ko,
`<isa>/<module><TAB>place<TAB>firmware<TAB>why`:

  env:lx   a leaf of the lx environment: every symbol it and what it depends on
           import is a host-ABI symbol or an export of lxbase.ko or of those
  guest    a device given to a guest that runs its own driver: the module, or
           one it depends on, imports a DMA or bus-master symbol, or matches a
           PCI or virtio device (Documentation/lx-limits.md, drop rule 2)
  review   neither is shown: a symbol nobody exports, a dependency not built.
           Never read as env:lx

`firmware` lists the files the module's MODULE_FIRMWARE names, or `-`. The
table proposes. What a server may import is still HOST_ABI and lxbase.ko's
exports, and what a device is given is the signed topology's.

Exit 0 when every module has a place, 3 when one is review, 1 on an error (no
module, an object with no symbol table).
"""

import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../lib"))
import azos_tools  # noqa: E402,F401  (every tools/ module directory on sys.path)
import lx_license_lint  # noqa: E402  (the .ko symbol readers)
import lx_limits  # noqa: E402  (which symbols mean DMA)
import lx_module_map  # noqa: E402  (the .modinfo reader)
import out_dir  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
BASE = "lxbase"
BUS_MASTER_ALIAS = re.compile(r"^(?:pci|virtio):")


class PlacementError(Exception):
    pass


def key(name):
    """A module's name as `depends=` and its file both give it: `-` reads `_`."""
    return name.replace("-", "_")


class Module:
    def __init__(self, path):
        self.file = os.path.basename(path)
        self.name = key(self.file[:-len(".ko")])
        with open(path, "rb") as f:
            data = f.read()
        try:
            info = lx_module_map.modinfo(data)
        except lx_module_map.MapError as e:
            raise PlacementError(f"{path}: {e}")
        if not lx_license_lint.elf_symbols(data):
            raise PlacementError(f"{path}: no symbol table, so what it imports is unknown")
        self.imports = {s.decode() for s in lx_license_lint.ko_imports(data)}
        self.exports = {s.decode() for s in lx_license_lint.ko_exports(data)}
        self.depends = [key(d) for v in info.get("depends", []) for d in v.split(",") if d]
        self.firmware = sorted(set(info.get("firmware", [])))
        self.masters = sorted(a for a in info.get("alias", []) if BUS_MASTER_ALIAS.match(a))


def closure(mod, mods):
    """`mod` and everything it depends on, and the names that were not built."""
    need, absent, todo = {}, set(), [mod.name]
    while todo:
        n = todo.pop()
        if n in need:
            continue
        if n not in mods:
            absent.add(n)
            continue
        need[n] = mods[n]
        todo += mods[n].depends
    return list(need.values()), sorted(absent)


def place(mod, mods, abi, ignore_dma=False):
    """(place, why) of `mod` among the built modules `mods` (by name)."""
    need, absent = closure(mod, mods)
    if not ignore_dma:
        for m in sorted(need, key=lambda m: (m is not mod, m.name)):
            of = "" if m is mod else f" (of {m.file})"
            dma = sorted(s for s in m.imports if lx_limits.DMA_SYMBOL.search(s))
            if dma:
                return "guest", f"imports {dma[0]}{of}"
            if m.masters:
                return "guest", f"matches a bus master, {m.masters[0]}{of}"
    if absent:
        return "review", f"depends on {absent[0]}, which is not built"
    known = abi | mods[BASE].exports
    for m in need:
        known |= m.exports
    missing = sorted({s for m in need for s in m.imports} - known)
    if missing:
        return "review", f"{len(missing)} symbol(s) nobody exports: {' '.join(missing[:8])}"
    return "env:lx", "every import is exported"


def rows(kbuild, abi, ignore_dma=False):
    out = []
    for isa in lx_license_lint.KO_ISAS:
        d = os.path.join(kbuild, isa)
        files = sorted(f for f in os.listdir(d) if f.endswith(".ko")) if os.path.isdir(d) else []
        if not files:
            continue
        mods = {m.name: m for m in (Module(os.path.join(d, f)) for f in files)}
        if BASE not in mods:
            raise PlacementError(f"{d}: no {BASE}.ko")
        for m in mods.values():
            if m.name != BASE:
                where, why = place(m, mods, abi, ignore_dma)
                out.append((f"{isa}/{m.file}", where, ",".join(m.firmware) or "-", why))
    if not out:
        raise PlacementError(f"{kbuild}: no module (tools/build/lx_kbuild/run.sh builds them)")
    return out


def self_test(ignore_dma=False):
    if not __debug__:
        raise PlacementError("the self-test is made of assertions: run it without -O")
    elf = lx_module_map._elf
    built = {
        "lxbase.ko": elf(b"depends=\0", ["lxh_alloc"], ["kfree", "i2c_transfer"]),
        "sensor.ko": elf(b"alias=of:N*T*Cv,s\0depends=safe-buf\0", ["i2c_transfer", "i2c_get_dma_safe_msg_buf", "kfree"]),
        "safe-buf.ko": elf(b"depends=\0", [], ["i2c_get_dma_safe_msg_buf"]),
        "touch.ko": elf(b"firmware=v/touch.bin\0depends=lxbase\0", ["i2c_transfer"]),
        "master.ko": elf(b"depends=lxbase\0", ["dma_alloc_coherent", "kfree"]),
        "nic.ko": elf(b"alias=pci:v00008086d00001234sv*\0depends=lxbase\0", ["kfree"]),
        "ring-lib.ko": elf(b"depends=\0", ["dma_map_page_attrs"], ["ring_add"]),
        "ring_user.ko": elf(b"depends=ring-lib\0", ["ring_add"]),
        "panel.ko": elf(b"depends=lxbase\0", ["drm_panel_add", "kfree"]),
        "orphan.ko": elf(b"depends=v4l2-async\0", ["kfree"]),
    }
    want = {"sensor.ko": ("env:lx", "-"), "safe-buf.ko": ("env:lx", "-"), "touch.ko": ("env:lx", "v/touch.bin"),
            "master.ko": ("guest", "-"), "nic.ko": ("guest", "-"), "ring-lib.ko": ("guest", "-"),
            "ring_user.ko": ("guest", "-"), "panel.ko": ("review", "-"), "orphan.ko": ("review", "-")}
    abi = {"lxh_alloc"}
    with tempfile.TemporaryDirectory() as d:
        isa = os.path.join(d, "riscv64")
        os.makedirs(isa)

        def write(files):
            for n in os.listdir(isa):
                os.remove(os.path.join(isa, n))
            for n, data in files.items():
                with open(os.path.join(isa, n), "wb") as f:
                    f.write(data)

        write(built)
        got = {r[0]: r for r in rows(d, abi, ignore_dma)}
        assert set(got) == {"riscv64/" + n for n in want}, sorted(got)
        for n, w in want.items():
            r = got["riscv64/" + n]
            assert r[1:3] == w, f"{n}: {r}, want {w}"
        assert "drm_panel_add" in got["riscv64/panel.ko"][3] and "v4l2_async" in got["riscv64/orphan.ko"][3]
        for what, files in (("a tree with no module", {}), ("a set with no base", {"touch.ko": built["touch.ko"]}),
                            ("a file that is not an object", {**built, "bad.ko": b"text"}),
                            ("a stripped module", {**built, "bare.ko": elf(b"depends=\0")})):
            write(files)
            try:
                rows(d, abi)
            except PlacementError:
                continue
            raise AssertionError(f"{what} was placed")
    print("lx_placement: self-test ok (leaf, leaf with firmware, DMA, bus master, DMA of a dependency, "
          "unknown symbol, absent dependency)")


def main(argv):
    try:
        if "--self-test" in argv:
            self_test("--ignore-dma" in argv)
            return 0
        if len(argv) not in (1, 3) or (len(argv) == 3 and argv[1] != "--kbuild"):
            print(__doc__.split("\n\n")[1], file=sys.stderr)
            return 2
        kbuild = argv[2] if len(argv) == 3 else os.path.join(out_dir.out_root(), "build", "lx", "kbuild")
        table = rows(kbuild, {s.decode() for s in lx_license_lint.host_abi(REPO)})
    except (PlacementError, AssertionError, OSError) as e:
        print(f"lx_placement: {e}", file=sys.stderr)
        return 1
    for r in table:
        print("\t".join(r))
    return 3 if any(r[1] == "review" for r in table) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
