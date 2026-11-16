#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Write the kernel's module digest table.

    python3 tools/build/module_hashes.py $AZOS_OUT/build/module_hashes.rs LXTEST.KO=$AZOS_OUT/build/lx/lxtest-riscv64.ko ...

`crates/core/syscall/src/module_ops.rs` `include!`s the output under the
`lx-loader` feature: `DOMAIN_MODULE_VERIFY` hashes the bytes a server hands it
and grants a one-shot execute token only for a digest listed here, under the
name the server asked for. The table lives in the kernel image, which is the
secure-boot-signed artefact, so changing the module set is a kernel rebuild.

With `--postreloc <riscv64|aarch64> <server.elf>` before the pairs, the table
also carries `MODULE_POSTRELOC`: per module, the address and page-rounded
length of its text in the module window and the SHA-256 of that text after
relocation and the ring-3 rewrite (`tests/host/lx-loader-tests` `postreloc`,
which runs the loader the server links with the server's own symbol addresses
and its placement order, the order of `MODULE_MAP`: dependencies first).
Kconfig `LX_MODULE_POSTRELOC_DIGEST` makes `DOMAIN_MODULE_MAP_X` compare
against it. With Kconfig `LX_MODULE_MAP_PER_ID` every module sits at the fixed
slot the whole set gave it (`MODULE_SLOTS`), so its digest holds for any
subset a server loads. Without the flag the table is empty.

The table also carries `MODULE_MAP` (tools/build/lx_module_map.py): per module its
class (the hwbus Linux table's) and its `depends=`, dependencies first. The
kernel builds the list a class server loads from it, and, with Kconfig
`LX_MODULE_MAP_PER_ID`, judges `DOMAIN_MODULE_VERIFY` by it.

The file is rewritten only when its contents change (same rule as
userspace/image_hashes.py), so a `make` that rebuilt nothing does not make
cargo recompile the kernel. With `--check`, exits non-zero unless every
NAME=path has the digest the table lists (a gate row's pre-boot check).
"""

import hashlib
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import azos_tools  # noqa: E402
import driver_envs  # noqa: E402
import out_dir  # noqa: E402

import lx_device_table  # noqa: E402
import lx_module_map  # noqa: E402

REPO = azos_tools.ROOT
HOST_ABI = os.path.join(REPO, driver_envs.row(REPO, "lx")["host_abi"])
REPO_PATH = lx_device_table.Path(REPO).resolve()

NAME_RE = re.compile(r"^[A-Z0-9_]{1,8}\.KO$")


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).digest()


def parse_pairs(pairs):
    rows, seen = [], set()
    skip_missing = False
    for pair in pairs:
        # Pairs after `--skip-missing` whose file does not exist are left
        # out of the table: the Kbuild modules exist only when
        # `make lx-kbuild` could run, and a kernel without them must still
        # build (and then refuses them, which is the right answer).
        if pair == "--skip-missing":
            skip_missing = True
            continue
        if skip_missing and not os.path.exists(pair.partition("=")[2]):
            continue
        name, sep, path = pair.partition("=")
        if not sep or not name or not path:
            sys.exit(f"module_hashes.py: expected NAME=path, got {pair!r}")
        # FAT32 8.3: the server opens the module under this exact name.
        if not NAME_RE.match(name):
            sys.exit(f"module_hashes.py: {name!r} is not an 8.3 .KO name")
        if name in seen:
            sys.exit(f"module_hashes.py: {name} is listed twice")
        seen.add(name)
        rows.append((name, path))
    return rows


def per_id():
    """Is Kconfig `LX_MODULE_MAP_PER_ID` on in the .config the build reads?"""
    path = os.environ.get("KCONFIG_CONFIG", os.path.join(REPO, ".config"))
    try:
        with open(path, encoding="utf-8") as f:
            return "CONFIG_LX_MODULE_MAP_PER_ID=y" in f.read().splitlines()
    except OSError:
        return False


def postreloc(isa, server, rows, slots):
    """`(name, text address, text bytes, data address, data bytes, sha256 hex or None)`
    per module, from the host loader. With `slots` each module is at the slot the
    whole set gave it, else the next free place.

    Run from the tests directory, as the host suites are, so the repository's
    cross-compilation target does not apply; its own target directory keeps the
    host build out of the kernel's."""
    cmd = ["cargo", "run", "--release", "--quiet", "--offline", "--bin", "postreloc", "--"]
    cmd += (["--slots"] if slots else []) + [isa, server, HOST_ABI] + [f"{n}={os.path.abspath(p)}" for n, p in rows]
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(out_dir.out_root(), "target", "postreloc"))
    done = subprocess.run(cmd, capture_output=True, text=True, env=env,
                          cwd=os.path.join(REPO, "tests/host/lx-loader-tests"))
    if done.returncode:
        sys.exit(f"module_hashes.py: postreloc failed: {done.stderr.strip()}")
    return [(f[0], int(f[1]), int(f[2]), int(f[3]), int(f[4]), None if f[5] == "-" else f[5])
            for f in (l.split() for l in done.stdout.splitlines())]


def slot_lines(placed, on):
    """The rows of `MODULE_SLOTS`: the fixed slots with Kconfig `LX_MODULE_MAP_PER_ID`, none without."""
    return [f'    ("{n}", {a:#x}, {sz:#x}, {db:#x}, {dl:#x}),' for n, a, sz, db, dl, _ in placed] if on else []


def self_test():
    import tempfile
    placed = [("A.KO", 0x4000000, 0x1000, 0x4001000, 0x1000, "00" * 32), ("B.KO", 0x4003000, 0, 0x4003000, 0x2000, None)]
    assert len(slot_lines(placed, True)) == 2 and 'B.KO", 0x4003000, 0x0, 0x4003000, 0x2000' in slot_lines(placed, True)[1]
    assert slot_lines(placed, False) == [], "slots written with the option off"
    with tempfile.TemporaryDirectory() as d:
        for text, want in (("CONFIG_LX_MODULE_MAP_PER_ID=y\n", True), ("# CONFIG_LX_MODULE_MAP_PER_ID is not set\n", False), ("", False)):
            cfg = os.path.join(d, "c")
            with open(cfg, "w", encoding="utf-8") as f:
                f.write(text)
            os.environ["KCONFIG_CONFIG"] = cfg
            assert per_id() is want, text
    print("module_hashes: self-test ok")


def module_map(rows):
    """The dependency-ordered `(name, class, deps)` of the modules in `rows`."""
    try:
        table = lx_device_table.generate(REPO_PATH)
        deps = lx_module_map.read_modules([f"{n}={p}" for n, p in rows])
        caps = (lx_module_map.per_server(), lx_module_map.max_modules())
        syms = lx_module_map.read_symbols([f"{n}={p}" for n, p in rows])
        return lx_module_map.build_map(table, deps, set(deps), lambda m: print(m, file=sys.stderr), caps=caps, symbols=syms)
    except (lx_device_table.TableError, lx_module_map.MapError, OSError) as e:
        sys.exit(f"module_hashes.py: {e}")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return
    if len(argv) >= 2 and argv[1] == "--check":
        if len(argv) < 4:
            sys.exit("usage: module_hashes.py --check <table.rs> NAME=path ...")
        text = open(argv[2], encoding="utf-8").read()
        table = {m.group(1): bytes(int(b, 16) for b in m.group(2).split(","))
                 for m in re.finditer(r'\("([A-Z0-9_]+\.KO)", \[([^\]]*)\]\)', text)}
        bad = 0
        for name, path in parse_pairs(argv[3:]):
            if table.get(name) != digest(path):
                print(f"module_hashes.py: {name} ({path}) does not match {argv[2]}")
                bad += 1
        sys.exit(1 if bad else 0)
    if len(argv) < 2:
        sys.exit("usage: module_hashes.py <out.rs> NAME=path ...")
    out = argv[1]
    argv = list(argv)
    reloc = None
    if len(argv) > 4 and argv[2] == "--postreloc":
        reloc = (argv[3], argv[4])
        del argv[2:5]
    lines = [
        "// Generated by tools/build/module_hashes.py from the modules the Makefile builds.",
        "// Do not edit: `make " + out + "` rewrites it.",
        "",
        "/// `(8.3 name on the boot volume, SHA-256 of the module file)`.",
        "pub const MODULE_SHA256: &[(&str, [u8; 32])] = &[",
    ]
    for name, path in parse_pairs(argv[2:]):
        body = ", ".join(f"0x{b:02x}" for b in digest(path))
        lines.append(f"    // {path}")
        lines.append(f'    ("{name}", [{body}]),')
    lines.append("];")
    lines += [
        "",
        "/// `(8.3 name, text address, page-rounded text bytes, SHA-256 of those bytes",
        "/// after relocation and rewrite)`, in `module_postreloc::Row` shape.",
        "pub const MODULE_POSTRELOC: &[(&str, u64, u64, [u8; 32])] = &[",
    ]
    mapped = module_map(parse_pairs(argv[2:]))
    paths = dict(parse_pairs(argv[2:]))
    ordered = [(n, paths[n]) for n, _, _ in mapped]
    placed = postreloc(reloc[0], os.path.abspath(reloc[1]), ordered, per_id()) if reloc else []
    for name, addr, size, _db, _dl, hexd in placed:
        if hexd is not None:
            body = ", ".join(f"0x{hexd[i:i + 2]}" for i in range(0, 64, 2))
            lines.append(f'    ("{name}", {addr:#x}, {size:#x}, [{body}]),')
    lines.append("];")
    lines += [
        "",
        "/// `(8.3 name, class (\"-\": no device names it), dependencies)`, dependencies first:",
        "/// the order a class server loads in (`module_map::Row`).",
        "pub const MODULE_MAP: &[(&str, &str, &[&str])] = &[",
    ]
    for name, cls, deps in mapped:
        lines.append(f'    ("{name}", "{cls}", &[{", ".join(chr(34) + d + chr(34) for d in deps)}]),')
    lines.append("];")
    lines += [
        "",
        "/// `(8.3 name, text address, page-rounded text bytes, data address, page-rounded data",
        "/// bytes)`: each module's fixed slot of the module window, in `module_map` order.",
        "/// Empty without Kconfig `LX_MODULE_MAP_PER_ID` (the modules take the next free place).",
        "pub const MODULE_SLOTS: &[(&str, u64, u64, u64, u64)] = &[",
    ]
    lines += slot_lines(placed, per_id())
    lines.append("];")
    text = "\n".join(lines) + "\n"
    if os.path.exists(out) and open(out, encoding="utf-8").read() == text:
        return
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, out)


if __name__ == "__main__":
    main(sys.argv)
