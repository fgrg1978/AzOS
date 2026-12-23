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
a dependency cycle, on a module in two classes, on a leaf that needs another
class's leaf (it would make that leaf loadable by the wrong server), on a
module that imports a symbol another module of the set exports while its
`depends=` does not name that module (modpost wrote no edge: it was built
without that module's exports), on a module with no row in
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
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lint"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import limits_split  # noqa: E402
import lx_license_lint  # noqa: E402  (the .ko symbol readers K3 uses)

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


def per_server(path=None):
    """Kconfig `LX_MODULES_PER_SERVER` as the crates compile it: a .config that hides the option has its default."""
    path = path or os.environ.get("KCONFIG_CONFIG", os.path.join(REPO, ".config"))
    try:
        lines, _decl, _files = limits_split.resolve(REPO, path)
    except (OSError, limits_split.SplitError) as e:
        raise MapError(f"cannot read {path}: {e}")
    m = re.fullmatch(r"CONFIG_LX_MODULES_PER_SERVER=(\d+)", lines.get("LX_MODULES_PER_SERVER", ""))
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


def check_classes(rows):
    """A leaf may need shared modules and leaves of its own class only."""
    cls = {n: c for n, c, _ds in rows}
    for c, need in sorted(class_closures(rows).items()):
        other = sorted(m for m in need if cls[m] not in (SHARED, c))
        if other:
            raise MapError(f"a leaf of class {c} needs {other[0]}, a leaf of class {cls[other[0]]}: a leaf may "
                           "depend only on shared modules and on leaves of its own class")


def check_imports(deps, symbols):
    """Every import another module of the set exports is a `depends=` edge."""
    owners = {}
    for n, (_imports, exports) in symbols.items():
        for sym in exports:
            owners.setdefault(sym, set()).add(n)
    for n, (imports, _exports) in sorted(symbols.items()):
        for sym in sorted(imports):
            froms = owners.get(sym, set()) - {n}
            if froms and not froms & set(deps.get(n, [])):
                y = sorted(froms)[0]
                raise MapError(f"{n} imports {sym.decode()} from {y}, but its depends= does not name {y}: modpost "
                               f"did not see {y}'s exports (build {n} with {y}'s Module.symvers in KBUILD_EXTRA_SYMBOLS)")


def check_caps(rows, limit, rows_max):
    """Refuse a map the kernel would have to cut: more rows than its closure
    holds, or a class whose whole list is more than one server is handed."""
    if len(rows) > rows_max:
        raise MapError(f"{len(rows)} modules, more than the kernel's module_map::MAX_MODULES ({rows_max})")
    for cls, need in sorted(class_closures(rows).items()):
        if len(need) > limit:
            raise MapError(f"class {cls} needs {len(need)} modules ({', '.join(sorted(need))}), more than one "
                           f"server is handed (Kconfig LX_MODULES_PER_SERVER={limit})")


def build_map(table_lines, deps, digest_names, note=lambda s: None, ignore_depends=False, caps=None, symbols=None):
    """`[(name, class, [dep, ...])]` in load order, from the table's lines, the
    dependencies of every built module (`deps`: name -> [name], in build order)
    and the names the digest table lists. `caps` is `(LX_MODULES_PER_SERVER,
    MAX_MODULES)`, checked by `check_caps`; `None` checks nothing. `symbols`
    (name -> (imports, exports), `read_symbols`) checks the dependencies
    against what each module imports.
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
    check_classes(rows)
    if symbols is not None and not ignore_depends:
        check_imports(deps, symbols)
    if caps is not None:
        check_caps(rows, *caps)
    return rows


def read_symbols(pairs):
    """`NAME=path` pairs -> name -> (imported symbols, exported symbols)."""
    out = {}
    for pair in pairs:
        name, _, path = pair.partition("=")
        with open(path, "rb") as f:
            data = f.read()
        out[name] = (lx_license_lint.ko_imports(data), lx_license_lint.ko_exports(data))
    return out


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


def _elf(records: bytes, imports=(), exports=()) -> bytes:
    """A minimal relocatable ELF64 with one `.modinfo` section holding `records`
    and a `.symtab` that imports `imports` and exports `exports` (each as its
    `__ksymtab_<name>` symbol, the way Kbuild's module writes it)."""
    shstr = b"\0.modinfo\0.shstrtab\0.symtab\0.strtab\0"
    names = [s.encode() for s in imports] + [b"__ksymtab_" + s.encode() for s in exports]
    strtab = b"\0" + b"".join(n + b"\0" for n in names)
    syms, at = bytes(24), 1
    for i, n in enumerate(names):
        syms += struct.pack("<IBBHQQ", at, 0x10, 0, 0 if i < len(imports) else 1, 0, 0)
        at += len(n) + 1
    body_off = 0x40
    str_off = body_off + len(records)
    sym_off = (str_off + len(shstr) + 7) & ~7
    strtab_off = sym_off + len(syms)
    sh_off = (strtab_off + len(strtab) + 7) & ~7
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    hdr += struct.pack("<HHIQQQIHHHHHH", 1, 0xF3, 1, 0, 0, sh_off, 0, 0x40, 0, 0, 0x40, 5, 2)
    sec = lambda n, t, off, size, link=0, ent=0: struct.pack("<IIQQQQIIQQ", n, t, 0, 0, off, size, link, 0, 1, ent)
    sh = (sec(0, 0, 0, 0) + sec(1, 1, body_off, len(records)) + sec(10, 3, str_off, len(shstr))
          + sec(20, 2, sym_off, len(syms), 4, 24) + sec(28, 3, strtab_off, len(strtab)))
    body = records + shstr
    body += bytes(sym_off - str_off - len(shstr)) + syms + strtab
    return hdr + body + bytes(sh_off - strtab_off - len(strtab)) + sh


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
    # A leaf that needs another class's leaf, directly or through a library,
    # would make that leaf loadable by the wrong server.
    cross = ["usb s module=HID_X.KO", "net t module=NET_A.KO"]
    refused("a leaf that needs another class's leaf",
            lambda: build_map(cross, {"NET_A.KO": [], "HID_X.KO": ["NET_A.KO"]}, {"HID_X.KO", "NET_A.KO"}))
    refused("a leaf that needs another class's leaf through a library",
            lambda: build_map(cross, {"NET_A.KO": [], "LIB.KO": ["NET_A.KO"], "HID_X.KO": ["LIB.KO"]},
                              {"HID_X.KO", "NET_A.KO", "LIB.KO"}))
    # A leaf over another leaf of its class: ordered after it, and its depends=
    # must say so. One built without the other's exports has no such edge, and
    # the build says which import gave it away.
    with_dep = modinfo(_elf(b"depends=hid_y\0", imports=["hid_core_x"]))
    assert depends_of(with_dep) == ["HID_Y.KO"]
    rows = build_map(table, {"HID_Y.KO": [], "HID_X.KO": ["HID_Y.KO"]}, {"HID_X.KO", "HID_Y.KO"},
                     symbols={"HID_Y.KO": (set(), {b"hid_core_x"}), "HID_X.KO": ({b"hid_core_x"}, set())}, **kw)
    assert [r[0] for r in rows] == ["HID_Y.KO", "HID_X.KO"], rows
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        for name, obj in (("HID_Y.KO", _elf(b"depends=\0", exports=["hid_core_x"])),
                          ("HID_X.KO", _elf(b"depends=\0", imports=["hid_core_x", "lxh_alloc"]))):
            with open(os.path.join(d, name), "wb") as f:
                f.write(obj)
        pairs = [f"{n}={os.path.join(d, n)}" for n in ("HID_Y.KO", "HID_X.KO")]
        syms = read_symbols(pairs)
        assert syms["HID_X.KO"] == ({b"hid_core_x", b"lxh_alloc"}, set()) and syms["HID_Y.KO"] == (set(), {b"hid_core_x"}), syms
        refused("a leaf whose import from another leaf has no depends= edge",
                lambda: build_map(table, read_modules(pairs), {"HID_X.KO", "HID_Y.KO"}, symbols=syms, **kw))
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
    with tempfile.TemporaryDirectory() as d:
        for text, want in (("# CONFIG_FOREIGN_DRIVERS_LX is not set\n", 8), ("CONFIG_LX_MODULES_PER_SERVER=3\n", 3)):
            cfg = os.path.join(d, "c")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write(text)
            assert per_server(cfg) == want, f"modules per server of {text!r}"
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
        syms = read_symbols(argv[3:])
        for n, c, ds in build_map(lines, deps, set(deps), lambda s: print(s, file=sys.stderr), caps=caps, symbols=syms):
            print(n, c, ",".join(ds) or "-")
    except (MapError, OSError) as e:
        print(f"lx_module_map: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
