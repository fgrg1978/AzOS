#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every `azos_limits::SYMBOL` the source reads is defined in every gate cell.

crates/core/limits/build.rs emits a const for each symbol the cell's `.config`
writes, and fills in what kconfiglib leaves out when something hides it
(tools/build/limits_split.py `resolve`): a bool as n, and an int, hex or
string with an unconditional literal default as that default. A
symbol a `depends on`, an `if` block or a `visible if` menu hides in a cell and
that has no such default (its defaults are all conditional, or an expression)
is absent from that cell's crate. Code that reads it compiles in the cells
where it is on and fails where it is off, and only the cell that hides it
finds out; a `cfg` that hides the read too only postpones that.

The cells are the ones `make check` type-checks (mk/lints.mk): generic, robot
and microvm on riscv64, aarch64 and x86_64. A read is a path
`azos_limits::NAME`, a `use azos_limits::{..}` list, or `alias::NAME` after
`use azos_limits as alias`, in crates/, kernel/ and userspace/, outside
comments. NAME must be a Kconfig symbol (or a `_BYTES` const derived from
one); a const build.rs derives on its own is not checked.

A crate whose Cargo.toml takes `azos_limits` from a group crate
(`package = "azos_limits_<group>"`, crates/core/limits/<group>) sees only
that group and the groups below it: each NAME it reads must be in one of
them (tools/build/limits_split.py `group_of`), in every cfg, not only in the
ones a cell compiles.

    python3 tools/lint/limits_presence_lint.py              lint the tree (exit 1 on a finding)
    python3 tools/lint/limits_presence_lint.py --self-test  the canary: hidden symbols without a
                                                  literal default must turn it red
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
SCAN = ("crates", "kernel", "userspace")
ISAS = ("riscv64", "aarch64", "x86_64")
PRESETS = ("generic", "robot", "microvm")
OVERLAYS = {"microvm": "qemu"}
# crates/core/azos-config/src/lib.rs `byte_expanded_key`: derived const -> source symbol.
DERIVED = {
    "KERNEL_HEAP_SIZE_BYTES": "KERNEL_HEAP_SIZE",
    "USER_STACK_SIZE_BYTES": "USER_STACK_SIZE_KB",
    "USER_STACK_MAX_BYTES": "USER_STACK_MAX_KB",
    "KERNEL_STACK_SIZE_BYTES": "KERNEL_STACK_SIZE_KB",
    "INTERRUPT_STACK_SIZE_BYTES": "INTERRUPT_STACK_SIZE_KB",
    "SECONDARY_STACK_SIZE_BYTES": "SECONDARY_STACK_SIZE_KB",
    "OTA_MAX_IMAGE_SIZE_BYTES": "OTA_MAX_IMAGE_SIZE_MB",
}
PATH_RE = re.compile(r"\bazos_limits::([A-Z][A-Z0-9_]*)\b")
LIST_RE = re.compile(r"\buse\s+azos_limits::\{([^}]*)\}")
ALIAS_RE = re.compile(r"\buse\s+azos_limits\s+as\s+([a-z_][a-z0-9_]*)\s*;")
COMMENT_RE = re.compile(r"^\s*//")


def cells(root):
    for isa in ISAS:
        for preset in PRESETS:
            overlays = OVERLAYS.get(preset, "qemu+linux+gui")
            yield f"{isa}:{preset}", os.path.join(root, "config/defconfigs", f"{preset}-sbc-{isa}-dev+{overlays}.config")


def reads(root):
    """{NAME: [(rel, line)]} for every azos_limits const the scanned source names."""
    out = {}
    for top in SCAN:
        for d, subs, names in os.walk(os.path.join(root, top)):
            subs[:] = [s for s in subs if s not in ("target", ".git", "third_party")]
            for n in names:
                if not n.endswith(".rs"):
                    continue
                p = os.path.join(d, n)
                rel = os.path.relpath(p, root)
                try:
                    lines = open(p, encoding="utf-8").read().splitlines()
                except (OSError, UnicodeDecodeError):
                    continue
                aliases = [m.group(1) for ln in lines for m in ALIAS_RE.finditer(ln)]
                alias_re = re.compile(r"\b(?:%s)::([A-Z][A-Z0-9_]*)\b" % "|".join(aliases)) if aliases else None
                for k, ln in enumerate(lines, 1):
                    if COMMENT_RE.match(ln):
                        continue
                    found = [m.group(1) for m in PATH_RE.finditer(ln)]
                    for m in LIST_RE.finditer(ln):
                        found += [w.strip().split(" as ")[0].strip() for w in m.group(1).split(",")]
                    if alias_re:
                        found += [m.group(1) for m in alias_re.finditer(ln)]
                    for name in found:
                        if re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
                            out.setdefault(name, []).append((rel, k))
    return out


def filled(sym, kconfiglib):
    """Would build.rs define `sym` when kconfiglib leaves it out of the .config?"""
    if sym.orig_type == kconfiglib.BOOL:
        return True
    # As the line reader does: a `default` with no condition whose value is a
    # literal of the type (kconfiglib parses an unquoted number as an undefined symbol).
    literal = {kconfiglib.INT: r"[0-9]+", kconfiglib.HEX: r"0[xX][0-9a-fA-F]+|[0-9]+"}.get(sym.orig_type)
    for node in sym.nodes:
        for value, cond in node.orig_defaults:
            if cond is not sym.kconfig.y:
                continue
            if sym.orig_type == kconfiglib.STRING and value.is_constant and value.name not in ("n", "m", "y"):
                return True
            if literal and not value.nodes and re.fullmatch(literal, value.name):
                return True
    return False


def why(sym, kconfiglib):
    return f"a hidden {kconfiglib.TYPE_TO_STR[sym.orig_type]} with no unconditional literal default"


def lint(root, kconfig="Kconfig", cell_list=None):
    from kconfiglib import Kconfig
    import kconfiglib
    here = os.getcwd()
    os.chdir(root)
    try:
        kconf = Kconfig(kconfig, warn=False, warn_to_stderr=False)
        used = reads(root)
        wanted = {}
        for name in used:
            src = DERIVED.get(name, name)
            if src in kconf.syms and kconf.syms[src].nodes:
                wanted[name] = kconf.syms[src]
        findings = []
        for cell, path in (cell_list if cell_list is not None else cells(root)):
            kconf.load_config(path, replace=True)
            for name, sym in sorted(wanted.items()):
                if sym.config_string or filled(sym, kconfiglib):
                    continue
                rel, line = used[name][0]
                more = f" (and {len(used[name]) - 1} more)" if len(used[name]) > 1 else ""
                findings.append(f"{rel}:{line}: azos_limits::{name} is absent from the {cell} cell: "
                                f"{sym.name} is {why(sym, kconfiglib)}{more}")
        return findings
    finally:
        os.chdir(here)


VIEW_RE = re.compile(r'^\s*azos_limits\s*=\s*\{[^}\n]*\bpackage\s*=\s*"(azos_limits_[a-z_]+)"', re.M)


def group_crates(root):
    """{package: groups it reaches} of the crates under crates/core/limits/."""
    base = os.path.join(root, "crates/core/limits")
    own, deps = {}, {}
    for d in sorted(os.listdir(base)):
        toml = os.path.join(base, d, "Cargo.toml")
        if not os.path.isfile(toml):
            continue
        t = open(toml, encoding="utf-8").read()
        name = re.search(r'^name\s*=\s*"([^"]+)"', t, re.M).group(1)
        deps[name] = re.findall(r"^(azos_limits_[a-z_]+)\s*=", t, re.M)
        # crates/core/limits/group_build.rs builds the group the package is named after.
        own[name] = {name[len("azos_limits_"):]} if re.search(r'^build\s*=\s*"../group_build.rs"', t, re.M) else set()

    def reach(n):
        return own[n].union(*(reach(x) for x in deps[n]))
    return {n: reach(n) for n in own}


def group_lint(root):
    """Reads of a crate on a group crate that its groups do not hold."""
    sys.path.insert(0, os.path.join(root, "tools/build"))
    try:
        import limits_split
    finally:
        sys.path.pop(0)
    syms, _ = limits_split.read_tree(root)
    decl = {}
    for s in syms:
        decl.setdefault(s.name, s.file)
    reach = group_crates(root)
    crates = {}
    for top in SCAN:
        for d, subs, names in os.walk(os.path.join(root, top)):
            subs[:] = [s for s in subs if s not in ("target", ".git", "third_party")]
            if "Cargo.toml" in names:
                m = VIEW_RE.search(open(os.path.join(d, "Cargo.toml"), encoding="utf-8").read())
                crates[os.path.relpath(d, root)] = m.group(1) if m else None
    findings = []
    for name, sites in sorted(reads(root).items()):
        group = limits_split.group_of(DERIVED.get(name, name), decl)
        for rel, line in sites:
            d = os.path.dirname(rel)
            while d and d not in crates:
                d = os.path.dirname(d)
            pkg = crates.get(d)
            if pkg and group not in reach.get(pkg, set()):
                findings.append(f"{rel}:{line}: azos_limits::{name} is in the `{group}` group, which "
                                f"{pkg} ({d}/Cargo.toml) does not reach ({', '.join(sorted(reach.get(pkg, ())))})")
    return findings


def group_self_test(fails):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(text)
        put("Kconfig", 'source "config/subsys/Kconfig.net"\nsource "config/subsys/Kconfig.drivers"\n'
                       'config CORE_X\n    int "c"\n')
        put("config/subsys/Kconfig.net", 'config NET_X\n    int "n"\n')
        put("config/subsys/Kconfig.drivers", 'config DRV_X\n    int "d"\n')
        put("crates/core/limits/core/Cargo.toml", 'name = "azos_limits_core"\nbuild = "../group_build.rs"\n')
        put("crates/core/limits/net/Cargo.toml", 'name = "azos_limits_net"\nbuild = "../group_build.rs"\n'
                                                 'azos_limits_core = { path = "../core" }\n')
        put("crates/n/Cargo.toml", 'azos_limits = { package = "azos_limits_net", path = "../core/limits/net" }\n')
        put("crates/n/src/lib.rs", "const A: usize = azos_limits::NET_X + azos_limits::CORE_X;\n")
        put("crates/f/Cargo.toml", 'azos_limits = { workspace = true }\n')
        put("crates/f/src/lib.rs", "const A: usize = azos_limits::DRV_X;\n")
        if group_lint(d):
            fails.append(f"reads within a crate's groups, or through the facade, are reported: {group_lint(d)}")
        put("crates/n/src/more.rs", "\n#[cfg(feature = \"x\")]\nconst B: usize = azos_limits::DRV_X;\n")
        got = group_lint(d)
        if not any("crates/n/src/more.rs:3" in f and "`drivers`" in f for f in got):
            fails.append(f"a net crate's read of a drivers symbol is not reported: {got}")


def self_test():
    import tempfile
    fails = []
    group_self_test(fails)
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(text)
        put("Kconfig", "config ON\n    bool \"on\"\n"
                       "config FLAG\n    bool \"flag\"\n    depends on ON\n"
                       "config WINDOW\n    int \"window\"\n    default 600\n    depends on ON\n"
                       "config WINDOW_KB\n    int \"window kb\"\n    default 8\n    depends on ON\n"
                       "config SLOTS\n    int \"slots\"\n    default 4 if FLAG\n    default 2\n    depends on ON\n"
                       "config ONLY_IF\n    int \"only if\"\n    default 9 if FLAG\n    depends on ON\n"
                       "config NAME\n    string \"name\"\n    default \"x\"\n    depends on ON\n"
                       "config BASE\n    hex \"base\"\n    default 0xFEC00000\n    depends on ON\n"
                       "config PLACE\n    string \"place\"\n    default \"a\" if FLAG\n    depends on ON\n"
                       "config FROM\n    hex \"from\"\n    default BASE\n    depends on ON\n")
        put("off.config", "# CONFIG_ON is not set\n")
        put("on.config", "CONFIG_ON=y\n")
        cl = [("t:off", os.path.join(d, "off.config")), ("t:on", os.path.join(d, "on.config"))]
        put("crates/a/src/lib.rs", "// azos_limits::NAME in a comment\n"
                                   "const A: bool = azos_limits::FLAG;\nconst B: u32 = azos_limits::WINDOW;\n"
                                   "use azos_limits::{SLOTS, ON};\nconst NOT: u32 = azos_limits::KHEAP_DERIVED;\n")
        if lint(d, cell_list=cl):
            fails.append(f"a tree whose reads are all defined is reported: {lint(d, cell_list=cl)}")
        put("crates/a/src/more.rs", "const N: &str = azos_limits::NAME;\nconst B: usize = azos_limits::BASE;\n")
        if lint(d, cell_list=cl):
            fails.append(f"a hidden string or hex with a literal default is reported: {lint(d, cell_list=cl)}")
        put("crates/b/src/lib.rs", "use azos_limits as cfg;\nconst C: &str = cfg::PLACE;\n")
        got = lint(d, cell_list=cl)
        if not any("crates/b/src/lib.rs:2" in f and "PLACE" in f and "t:off" in f for f in got):
            fails.append(f"a hidden string with a conditional default, read through an alias, is not reported: {got}")
        if any("t:on" in f for f in got):
            fails.append(f"a cell where the string is written is reported: {got}")
        put("crates/b/src/lib.rs", "")
        put("kernel/src/x.rs", "let n = azos_limits::ONLY_IF;\nlet b = azos_limits::FROM;\n")
        got = lint(d, cell_list=cl)
        if not any("kernel/src/x.rs:1" in f and "ONLY_IF" in f for f in got):
            fails.append(f"a hidden int without a literal default is not reported: {got}")
        if not any("kernel/src/x.rs:2" in f and "FROM" in f for f in got):
            fails.append(f"a hidden hex whose default is an expression is not reported: {got}")
        put("kernel/src/x.rs", "")
        put("kernel/src/y.rs", "use azos_limits::{WINDOW_KB as W};\n")
        if lint(d, cell_list=cl):
            fails.append(f"a renamed import of a filled int is reported: {lint(d, cell_list=cl)}")
    if fails:
        print("limits_presence_lint self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("limits_presence_lint self-test ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    found = lint(ROOT) + group_lint(ROOT)
    for f in found:
        print(f)
    print("limits_presence_lint: " + (f"{len(found)} finding(s)" if found else "ok"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
