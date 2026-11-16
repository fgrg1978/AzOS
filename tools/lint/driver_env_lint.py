#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""driver_env_lint.py: a foreign driver environment is its crates and one row.

Each row of FOREIGN_DRIVER_ENVS (crates/core/personality/src/driver_env.rs,
read through tools/lib/driver_envs.py) must

  R1  name the files the tools read: its host ABI list and device list
      (files), its emul and server crates (a Cargo.toml each);
  R2  be listed in the table behind `foreign-drivers-<name>`, a feature
      crates/core/personality/Cargo.toml declares;
  R3  have its Kconfig symbol FOREIGN_DRIVERS_<NAME> in the menu
      "Foreign driver environments" (config/axes/Kconfig.personality);
  R4  take a licence the licence lints know.

and no code outside the row reads what the row holds:

  R5  no Rust names azos_limits::<NAME>_MODULE_WINDOW_BASE, _SIZE,
      <NAME>_MODULE_TOKENS or <NAME>_MODULES_PER_SERVER, and no Rust or
      Python string names the row's host ABI path, except the files in
      LX_WIRED (each with why);
  R6  no kernel code (crates/, kernel/) names a row (driver_env::<ROW>) but
      through FOREIGN_DRIVER_ENVS, except the files in KERNEL_NAMES_ROW.

Usage: driver_env_lint.py [--self-test]
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import driver_envs  # noqa: E402
from arch_cfg_lint import strip_rust  # noqa: E402

REPO = azos_tools.ROOT
CARGO = "crates/core/personality/Cargo.toml"
KCONFIG = "config/axes/Kconfig.personality"
MENU = re.compile(r'^menu "Foreign driver environments"\n(.*?)^endmenu', re.M | re.S)
LICENCES = {"Gpl2Only": "tools/lint/lx_license_lint.py"}
SCAN = ("crates", "kernel", "userspace", "tests", "tools", "arch")
SKIP_DIRS = {"target", "third_party", ".git", "node_modules"}

# Files that read an lx fact the row holds, and why they stay wired to lx.
LX_WIRED = {
    driver_envs.ROWS: "the row itself",
    "userspace/services/compmgr/src/tree.rs": "the class servers' argument block (LX_MODULES_PER_SERVER)",
    "userspace/services/compmgr/src/main.rs": "the class servers' argument block (LX_MODULES_PER_SERVER)",
    "tests/host/compmgr-tests/src/lib.rs": "the class servers' argument block (LX_MODULES_PER_SERVER)",
    "tests/host/syscall-tests/src/module_window_tests.rs": "asserts the row's window is Kconfig's",
    "crates/core/syscall/src/module_window.rs": "the native .az module host's window (no foreign row)",
    "crates/core/syscall/src/module_ops.rs": "the native .az module hosts' token share (no foreign row)",
    "userspace/drivers/ina_drv/src/az.rs": "a native .az module host places in that window",
    "tools/lint/driver_env_lint.py": "this lint",
}

# Kernel files that name a row, and why.
KERNEL_NAMES_ROW = {
    driver_envs.ROWS: "the row itself",
    "crates/core/syscall/src/module_ops.rs": "the digest, map and slot tables generated into the kernel are lx's",
}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def row_errors(repo, rows):
    errs = []
    cargo = read(os.path.join(repo, CARGO))
    menu = MENU.search(read(os.path.join(repo, KCONFIG)))
    for name, r in sorted(rows.items()):
        where = f"{driver_envs.ROWS}: row {name}"
        for field, kind in (("host_abi", "file"), ("device_sources", "file"), ("emul", "crate"), ("server_crate", "crate")):
            p = r.get(field, "")
            ok = os.path.isfile(os.path.join(repo, p)) if kind == "file" else os.path.isfile(os.path.join(repo, p, "Cargo.toml"))
            if not p or not ok:
                errs.append(f"R1 {where}: {field} {p!r} is not a {kind} of the tree")
        feature = f"foreign-drivers-{name}"
        if r.get("feature") != feature:
            errs.append(f"R2 {where}: not listed in FOREIGN_DRIVER_ENVS behind feature {feature!r}")
        if not re.search(rf"^{re.escape(feature)}\s*=", cargo, re.M):
            errs.append(f"R2 {CARGO}: no feature {feature}")
        sym = "FOREIGN_DRIVERS_" + name.upper()
        if not menu or not re.search(rf"^config {sym}\n", menu.group(1), re.M):
            errs.append(f"R3 {KCONFIG}: no config {sym} in the menu \"Foreign driver environments\"")
        if r.get("licence") not in LICENCES:
            errs.append(f"R4 {where}: licence {r.get('licence')!r} has no licence lint")
    return errs


def code_files(repo):
    for top in SCAN:
        for dirpath, dirs, names in os.walk(os.path.join(repo, top)):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in names:
                if n.endswith((".rs", ".py")):
                    yield os.path.relpath(os.path.join(dirpath, n), repo)


def drop_comments(src, rust):
    mark = "//" if rust else "#"
    return "\n".join("" if l.lstrip().startswith(mark) else l for l in src.split("\n"))


def wired_errors(repo, rows, wired):
    idents, paths = [], []
    for name in rows:
        p = name.upper()
        idents += [f"{p}_MODULE_WINDOW_BASE", f"{p}_MODULE_WINDOW_SIZE", f"{p}_MODULE_TOKENS", f"{p}_MODULES_PER_SERVER"]
        paths.append(rows[name]["host_abi"])
    ident = re.compile(r"\bazos_limits::(" + "|".join(map(re.escape, idents)) + r")\b") if idents else None
    joined = [re.escape(p).replace("/", r"[\"'/,\s]+") for p in paths]
    path = re.compile(r"[\"'][^\"'\n]*(" + "|".join(joined) + r")") if paths else None
    errs = []
    for rel in code_files(repo):
        if rel in wired:
            continue
        src = read(os.path.join(repo, rel))
        rust = rel.endswith(".rs")
        if ident and rust:
            for m in ident.finditer(strip_rust(src)):
                errs.append(f"R5 {rel}: names azos_limits::{m.group(1)}; read the environment's row")
        if path:
            for m in path.finditer(drop_comments(src, rust)):
                errs.append(f"R5 {rel}: names the host ABI path {m.group(1)!r}; read the row's host_abi")
    return errs


def named_errors(repo, rows, allowed):
    named = re.compile(r"\bdriver_env::(" + "|".join(re.escape(r["const"]) for r in rows.values()) + r")\b")
    errs = []
    for rel in code_files(repo):
        if rel in allowed or not rel.endswith(".rs") or not rel.startswith(("crates/", "kernel/")):
            continue
        for m in named.finditer(strip_rust(read(os.path.join(repo, rel)))):
            errs.append(f"R6 {rel}: names driver_env::{m.group(1)}; reach the rows through FOREIGN_DRIVER_ENVS")
    return errs


def check(repo, wired=None, named=None):
    rows = driver_envs.rows(repo)
    if not rows:
        return [f"{driver_envs.ROWS}: no ForeignDriverEnv row"]
    return (row_errors(repo, rows) + wired_errors(repo, rows, LX_WIRED if wired is None else wired)
            + named_errors(repo, rows, KERNEL_NAMES_ROW if named is None else named))


SECOND = '''
#[cfg(feature = "foreign-drivers-zz")]
pub const ZZ: ForeignDriverEnv = ForeignDriverEnv {
    name: "zz",
    module_format: ModuleFormat::ElfRel,
    host_abi: "crates/drivers/zz/HOST_ABI",
    device_sources: "crates/drivers/zz/DEVICE_SOURCES",
    emul: "crates/drivers/zz/emul",
    server_crate: "userspace/services/zzsrv",
    server: "ZZSRV.ELF",
    window: ModuleWindow { base: azos_limits::ZZ_MODULE_WINDOW_BASE, size: azos_limits::ZZ_MODULE_WINDOW_SIZE },
    tokens: azos_limits::ZZ_MODULE_TOKENS,
    modules_per_server: azos_limits::ZZ_MODULES_PER_SERVER,
    licence: Licence::Gpl2Only,
};
'''


def self_test():
    """A second environment passes with its crates and its row alone; each rule
    bites on a mutation of that fixture."""
    failures = []
    with tempfile.TemporaryDirectory() as t:
        def put(rel, text):
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            with open(os.path.join(t, rel), "w", encoding="utf-8") as f:
                f.write(text)

        rows = read(os.path.join(REPO, driver_envs.ROWS))
        two = rows.replace("/// The environments this build serves.", SECOND + "\n/// The environments this build serves.")
        two = two.replace("    &LX,\n", '    &LX,\n    #[cfg(feature = "foreign-drivers-zz")]\n    &ZZ,\n')
        cargo = read(os.path.join(REPO, CARGO)) + 'foreign-drivers-zz = ["dep:azos_limits"]\n'
        kconf = read(os.path.join(REPO, KCONFIG)).replace(
            'menu "Foreign driver environments"\n',
            'menu "Foreign driver environments"\n\nconfig FOREIGN_DRIVERS_ZZ\n    bool "zz"\n')
        files = {driver_envs.ROWS: two, CARGO: cargo, KCONFIG: kconf}
        for env in ("lx", "zz"):
            files[f"crates/drivers/{env}/HOST_ABI"] = "memcpy\n"
            files[f"crates/drivers/{env}/DEVICE_SOURCES"] = "# none\n"
            files[f"crates/drivers/{env}/emul/Cargo.toml"] = "[package]\n"
        files["userspace/services/lxsrv/Cargo.toml"] = "[package]\n"
        files["userspace/services/zzsrv/Cargo.toml"] = "[package]\n"
        files["userspace/services/zzsrv/src/main.rs"] = "const ENV: &ForeignDriverEnv = &azos_personality::driver_env::ZZ;\n"
        for rel, text in files.items():
            put(rel, text)
        base = check(t, wired={driver_envs.ROWS}, named={driver_envs.ROWS})
        if base:
            failures.append(f"a second row with its crates was refused: {base}")
        if sorted(driver_envs.rows(t)) != ["lx", "zz"]:
            failures.append("the reader did not see both rows")

        def bites(rule, mutate, restore):
            mutate()
            if not any(e.startswith(rule) for e in check(t, wired={driver_envs.ROWS}, named={driver_envs.ROWS})):
                failures.append(f"rule {rule} did not bite")
            restore()

        abi = os.path.join(t, "crates/drivers/zz/HOST_ABI")
        bites("R1", lambda: os.remove(abi), lambda: put("crates/drivers/zz/HOST_ABI", "memcpy\n"))
        bites("R2", lambda: put(driver_envs.ROWS, two.replace('#[cfg(feature = "foreign-drivers-zz")]\n    &ZZ,\n', "")),
              lambda: put(driver_envs.ROWS, two))
        bites("R3", lambda: put(KCONFIG, kconf.replace("config FOREIGN_DRIVERS_ZZ\n", "config OTHER_ZZ\n")),
              lambda: put(KCONFIG, kconf))
        bites("R4", lambda: put(driver_envs.ROWS, two.replace("licence: Licence::Gpl2Only,\n};", "licence: Licence::Bsd2,\n};")),
              lambda: put(driver_envs.ROWS, two))
        srv = "userspace/services/zzsrv/src/main.rs"
        bites("R5", lambda: put(srv, "const B: usize = azos_limits::ZZ_MODULE_WINDOW_BASE;\n"),
              lambda: put(srv, files[srv]))
        bites("R5", lambda: put(srv, 'let p = "crates/drivers/zz/HOST_ABI";\n'), lambda: put(srv, files[srv]))
        bites("R6", lambda: put("kernel/src/x.rs", "let e = &azos_personality::driver_env::ZZ;\n"),
              lambda: os.remove(os.path.join(t, "kernel/src/x.rs")))
        bites("R5", lambda: put("tools/x.py", 'P = os.path.join(REPO, "crates", "drivers", "zz", "HOST_ABI")\n'),
              lambda: os.remove(os.path.join(t, "tools/x.py")))
    return failures


def main(argv):
    if "--self-test" in argv:
        f = self_test()
        for x in f:
            print("driver_env_lint self-test:", x)
        print("driver_env_lint self-test:", "FAIL" if f else "a second row passes alone; every rule bites (R1-R6)")
        return 1 if f else 0
    errs = check(REPO)
    for e in errs:
        print("driver_env_lint:", e)
    if not errs:
        print(f"driver_env_lint: {len(driver_envs.rows(REPO))} foreign driver environment row(s) whole; "
              f"no listed fact (window, counts, host ABI path) read outside them ({len(LX_WIRED) - 2} lx-wired "
              f"file(s)); kernel code names a row only in {len(KERNEL_NAMES_ROW) - 1} listed file(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
