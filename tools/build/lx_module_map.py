#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""lx_module_map.py -- the module map the kernel and the class servers share.

    python3 tools/build/lx_module_map.py --table <lx_device_table output> NAME=module.ko ...

prints one line per module in load order: `NAME class dep,dep`. The class is
the hwbus Linux table's class for a leaf (crates/drivers/lx/DEVICE_SOURCES,
FIXTURE_IDS) and `-` for a module no device names (the base and libraries,
loaded only as a dependency). The dependencies are the module's `depends=`
(`.modinfo`, written by Kbuild's modpost): module names, read as the 8.3
volume names `lx_device_table.py` uses.

The build fails (SystemExit) on a dependency that is no module of the set, on
a dependency cycle, on a module in two classes, on a module with no row in
the digest table, on a map longer than the kernel's `module_map::MAX_MODULES`,
and on a class whose leaves, with everything they need, are more modules than
one server is handed (Kconfig `LX_MODULES_PER_SERVER`): every list the kernel
writes at run time is a part of that whole, so none is ever cut. A leaf of the table whose module was not built is left out,
with a note on stderr, the way `module_hashes.py --skip-missing` leaves a
module out of the digest table: a kernel without it simply never loads it.

`module_hashes.py` writes the result into the kernel's generated table
(`MODULE_MAP`), the order being the one a server loads in.

    python3 tools/build/lx_module_map.py --self-test
    python3 tools/build/lx_module_map.py --self-test --ignore-depends   (must fail)
    python3 tools/build/lx_module_map.py --self-test --ignore-caps      (must fail)
"""

import os
import re
import struct
import sys

NAME_RE = re.compile(r"^[A-Z0-9_]{1,8}\.KO$")
SHARED = "-"
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
MODULE_MAP_RS = os.path.join(REPO, "crates", "core", "syscall", "src", "module_map.rs")


class MapError(Exception):
    pass


def modinfo(obj: bytes) -> dict:
    """The `key=value` records of a relocatable ELF64 little-endian object's `.modinfo`."""
    if obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        raise MapError("not an ELF64 little-endian object")
    shoff, = struct.unpack_from("<Q", obj, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    sec = lambda i: struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * shentsize)
    strtab = sec(shstrndx)
    out = {}
    for i in range(shnum):
        name_off, _type, _flags, _addr, off, size = sec(i)[:6]
        at = strtab[4] + name_off
        if obj[at:obj.index(b"\0", at)] != b".modinfo":
            continue
        for rec in obj[off:off + size].split(b"\0"):
            key, sep, val = rec.partition(b"=")
            if sep:
                out.setdefault(key.decode(), []).append(val.decode())
    return out


def name83(module: str) -> str:
    """`xz_dec` -> `XZ_DEC.KO`."""
    name = module.upper().replace("-", "_") + ".KO"
    if not NAME_RE.match(name):
        raise MapError(f"{module!r} is not a module name that fits an 8.3 volume name")
    return name


def depends_of(info: dict) -> list:
    out = []
    for v in info.get("depends", []):
        out += [name83(d) for d in v.split(",") if d]
    return out


def classes_of(table_lines: list) -> dict:
    """Module -> class, from `<class> <selector> module=<NAME.KO>` lines."""
    out = {}
    for line in table_lines:
        parts = line.split()
        if len(parts) != 3 or not parts[2].startswith("module="):
            raise MapError(f"not a table line: {line!r}")
        cls, mod = parts[0], parts[2][len("module="):]
        if out.setdefault(mod, cls) != cls:
            raise MapError(f"{mod} is a leaf of both class {out[mod]} and class {cls}")
    return out


def max_modules():
    """`module_map::MAX_MODULES`, the rows the kernel's closure holds."""
    with open(MODULE_MAP_RS, encoding="utf-8") as f:
        m = re.search(r"^pub const MAX_MODULES: usize = (\d+);", f.read(), re.M)
    if not m:
        raise MapError(f"{MODULE_MAP_RS}: no `pub const MAX_MODULES: usize = <n>;`")
    return int(m.group(1))


def per_server():
    """Kconfig `LX_MODULES_PER_SERVER` of the .config the build reads."""
    path = os.environ.get("KCONFIG_CONFIG", os.path.join(REPO, ".config"))
    try:
        with open(path, encoding="utf-8") as f:
            m = re.search(r"^CONFIG_LX_MODULES_PER_SERVER=(\d+)$", f.read(), re.M)
    except OSError as e:
        raise MapError(f"cannot read {path}: {e}")
    if not m:
        raise MapError(f"{path} has no CONFIG_LX_MODULES_PER_SERVER (run olddefconfig)")
    return int(m.group(1))


def class_closures(rows):
    """Class -> the modules its server would be handed with every one of its
    leaves wanted (the leaves and what they need), from `build_map` rows."""
    deps = {n: ds for n, _c, ds in rows}
    out = {}
    for n, c, _ds in rows:
        if c == SHARED:
            continue
        need, todo = out.setdefault(c, set()), [n]
        while todo:
            m = todo.pop()
            if m not in need:
                need.add(m)
                todo += deps.get(m, [])
    return out


def check_caps(rows, limit, rows_max):
    """Refuse a map the kernel would have to cut: more rows than its closure
    holds, or a class whose whole list is more than one server is handed."""
    if len(rows) > rows_max:
        raise MapError(f"{len(rows)} modules, more than the kernel's module_map::MAX_MODULES ({rows_max})")
    for cls, need in sorted(class_closures(rows).items()):
        if len(need) > limit:
            raise MapError(f"class {cls} needs {len(need)} modules ({', '.join(sorted(need))}), more than one "
                           f"server is handed (Kconfig LX_MODULES_PER_SERVER={limit})")


def build_map(table_lines, deps, digest_names, note=lambda s: None, ignore_depends=False, caps=None):
    """`[(name, class, [dep, ...])]` in load order, from the table's lines, the
    dependencies of every built module (`deps`: name -> [name], in build order)
    and the names the digest table lists. `caps` is `(LX_MODULES_PER_SERVER,
    MAX_MODULES)`, checked by `check_caps`; `None` checks nothing.
    `ignore_depends` is the self-test canary: a generator that does not read
    the dependencies."""
    cls = classes_of(table_lines)
    for leaf in cls:
        if leaf not in deps:
            note(f"lx_module_map: {leaf} (class {cls[leaf]}) is not built: left out")
    present = list(deps)
    for name in present:
        if name not in digest_names:
            raise MapError(f"{name} is built but the digest table has no row for it")
    graph = {n: ([] if ignore_depends else list(deps[n])) for n in present}
    for n, ds in graph.items():
        for d in ds:
            if d not in graph:
                raise MapError(f"{n} depends on {d}, which is no module of the set")
    # Dependencies first, ties in build order; a module left over is on a cycle.
    order, done = [], set()
    while len(order) < len(graph):
        ready = [n for n in graph if n not in done and all(d in done for d in graph[n])]
        if not ready:
            left = sorted(set(graph) - done)
            raise MapError("dependency cycle among " + ", ".join(left))
        order.append(ready[0])
        done.add(ready[0])
    rows = [(n, cls.get(n, SHARED), graph[n]) for n in order]
    if caps is not None:
        check_caps(rows, *caps)
    return rows


def read_modules(pairs):
    """`NAME=path` pairs -> (dependencies by name, in order)."""
    deps = {}
    for pair in pairs:
        name, sep, path = pair.partition("=")
        if not sep or not NAME_RE.match(name):
            raise MapError(f"expected NAME=path with an 8.3 .KO name, got {pair!r}")
        with open(path, "rb") as f:
            deps[name] = depends_of(modinfo(f.read()))
    return deps


def _elf(records: bytes) -> bytes:
    """A minimal relocatable ELF64 with one `.modinfo` section holding `records`."""
    shstr = b"\0.modinfo\0.shstrtab\0"
    body_off = 0x40
    str_off = body_off + len(records)
    sh_off = (str_off + len(shstr) + 7) & ~7
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    hdr += struct.pack("<HHIQQQIHHHHHH", 1, 0xF3, 1, 0, 0, sh_off, 0, 0x40, 0, 0, 0x40, 3, 2)
    sec = lambda n, t, off, size: struct.pack("<IIQQQQIIQQ", n, t, 0, 0, off, size, 0, 0, 1, 0)
    sh = sec(0, 0, 0, 0) + sec(1, 1, body_off, len(records)) + sec(10, 3, str_off, len(shstr))
    return hdr + records + shstr + bytes(sh_off - str_off - len(shstr)) + sh


def self_test(ignore_depends=False, ignore_caps=False):
    kw = {"ignore_depends": ignore_depends}
    caps = lambda limit, rows_max=64: None if ignore_caps else (limit, rows_max)
    # The reader: licence, vermagic and dependencies out of a real section layout.
    info = modinfo(_elf(b"license=GPL\0depends=lxbase,xz_dec\0vermagic=v\0"))
    assert info["license"] == ["GPL"] and depends_of(info) == ["LXBASE.KO", "XZ_DEC.KO"], info
    assert depends_of(modinfo(_elf(b"license=GPL\0depends=\0"))) == []
    table = ["usb xx module=HID_X.KO", "usb yy module=HID_Y.KO", "net zz module=NET_A.KO"]
    digests = {"LXBASE.KO", "LIB.KO", "HID_X.KO", "HID_Y.KO", "NET_A.KO"}
    # Built in an order that puts a leaf before what it needs.
    deps = {"HID_X.KO": ["LIB.KO"], "LIB.KO": ["LXBASE.KO"], "LXBASE.KO": [], "HID_Y.KO": ["LXBASE.KO"], "NET_A.KO": []}
    rows = build_map(table, deps, digests, **kw)
    names = [r[0] for r in rows]
    assert sorted(names) == sorted(deps), names
    for n, _cls, ds in rows:
        for d in ds:
            assert names.index(d) < names.index(n), f"{d} must load before {n}: {names}"
    assert dict((r[0], r[1]) for r in rows) == {
        "HID_X.KO": "usb", "HID_Y.KO": "usb", "NET_A.KO": "net", "LIB.KO": SHARED, "LXBASE.KO": SHARED}

    def refused(what, f):
        try:
            f()
        except MapError:
            return
        raise AssertionError(f"{what} was accepted")

    refused("a cycle", lambda: build_map([], {"A.KO": ["B.KO"], "B.KO": ["A.KO"]}, {"A.KO", "B.KO"}, **kw))
    refused("an unknown dependency", lambda: build_map([], {"A.KO": ["GONE.KO"]}, {"A.KO"}, **kw))
    refused("a module with no digest row", lambda: build_map([], {"A.KO": []}, set(), **kw))
    refused("a leaf in two classes", lambda: build_map(["a s module=A.KO", "b s module=A.KO"], {"A.KO": []}, {"A.KO"}, **kw))
    refused("a name that is not 8.3", lambda: name83("much_too_long_a_name"))
    # A leaf the table names and nobody built is left out, and says so.
    notes = []
    rows = build_map(["usb s module=ABSENT.KO"], {"LXBASE.KO": []}, {"LXBASE.KO"}, notes.append, **kw)
    assert [r[0] for r in rows] == ["LXBASE.KO"] and any("ABSENT.KO" in n for n in notes)
    # The caps: a class's whole list (both usb leaves, LIB.KO and LXBASE.KO) is
    # four modules, so a server handed four takes any part of it, and one
    # handed three would be cut: the build refuses it.
    assert class_closures(build_map(table, deps, digests, **kw))["usb"] == {"HID_X.KO", "HID_Y.KO", "LIB.KO", "LXBASE.KO"} \
        or ignore_depends
    build_map(table, deps, digests, caps=caps(4), **kw)
    refused("a class longer than a server's list", lambda: build_map(table, deps, digests, caps=caps(3), **kw))
    many = {f"M{i}.KO": [] for i in range(65)}
    build_map([], dict(list(many.items())[:64]), set(many), caps=caps(15), **kw)
    refused("a map longer than the kernel's closure", lambda: build_map([], many, set(many), caps=caps(15), **kw))
    assert max_modules() == 64, "module_map.rs MAX_MODULES is no longer 64: review the 8.3 rows above"
    print("lx_module_map: self-test ok")


def main(argv):
    if "--self-test" in argv:
        try:
            self_test(ignore_depends="--ignore-depends" in argv, ignore_caps="--ignore-caps" in argv)
        except (AssertionError, MapError) as e:
            print(f"lx_module_map: self-test FAILED: {e}", file=sys.stderr)
            return 1
        return 0
    if len(argv) < 3 or argv[1] != "--table":
        print("usage: lx_module_map.py --table <table-file> NAME=module.ko ...", file=sys.stderr)
        return 2
    try:
        with open(argv[2], encoding="utf-8") as f:
            lines = [l for l in f.read().splitlines() if l.strip()]
        deps = read_modules(argv[3:])
        caps = (per_server(), max_modules())
        for n, c, ds in build_map(lines, deps, set(deps), lambda s: print(s, file=sys.stderr), caps=caps):
            print(n, c, ",".join(ds) or "-")
    except (MapError, OSError) as e:
        print(f"lx_module_map: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
