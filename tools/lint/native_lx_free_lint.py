#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: no native crate reaches a crate of the Linux layer (crates/drivers/lx/).

The Linux personality compiles out completely, so the native module path (the
relocatable-object loader, the .az host, the kernel with az-kernel) may not
depend on a crate the Linux layer owns. From each root in ROOTS every path
dependency is followed through every [dependencies], [build-dependencies] and
[target.*] table, optional ones included (all features at once), and through
`workspace = true` entries; none may resolve under crates/drivers/lx/.

  python3 tools/lint/native_lx_free_lint.py              check (a gate lint)
  python3 tools/lint/native_lx_free_lint.py --self-test  the lint's own canaries
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from dep_direction_lint import dep_table  # noqa: E402
from host_cfg_features import manifest_entries  # noqa: E402

ROOTS = ("kernel", "crates/core/relobj", "crates/core/azmod", "crates/drivers/kit", "userspace/drivers/ina_drv")
LX = "crates/drivers/lx/"
PATH = re.compile(r'\bpath\s*=\s*"([^"]+)"')
WS = re.compile(r"\bworkspace\s*=\s*true")


def deps_of(root, rel, ws):
    """The crate dirs (relative to root) that crate `rel` names as path dependencies."""
    dotted = {}
    for table, key, value in manifest_entries(os.path.join(root, rel, "Cargo.toml")):
        edge, dep = dep_table(table)
        if not edge:
            continue
        if dep:
            dotted.setdefault(dep, []).append(key + " = " + value)
        else:
            dotted.setdefault(key, []).append(value)
    out = []
    for key, parts in dotted.items():
        value = " ".join(parts)
        if WS.search(value):
            target = ws.get(key)
        else:
            m = PATH.search(value)
            target = os.path.normpath(os.path.join(rel, m.group(1))) if m else None
        if target:
            out.append(target)
    return out


def workspace_paths(root):
    """{dependency key: crate dir} of the root manifest's [workspace.dependencies]."""
    ws = {}
    top = os.path.join(root, "Cargo.toml")
    if not os.path.exists(top):
        return ws
    for table, key, value in manifest_entries(top):
        m = PATH.search(value)
        if table == "workspace.dependencies" and m:
            ws[key] = os.path.normpath(m.group(1))
    return ws


def check(root, roots=ROOTS):
    """Every chain from a root to a crate under crates/drivers/lx/, as text."""
    ws = workspace_paths(root)
    errs = []
    for start in roots:
        if not os.path.exists(os.path.join(root, start, "Cargo.toml")):
            errs.append(f"{start}: no Cargo.toml (update ROOTS)")
            continue
        seen = {start: None}
        todo = [start]
        while todo:
            cur = todo.pop()
            if (cur + "/").startswith(LX):
                chain, at = [], cur
                while at:
                    chain.append(at)
                    at = seen[at]
                errs.append(" -> ".join(reversed(chain)))
                continue
            if not os.path.exists(os.path.join(root, cur, "Cargo.toml")):
                continue
            for nxt in deps_of(root, cur, ws):
                if nxt not in seen:
                    seen[nxt] = cur
                    todo.append(nxt)
    return errs


def self_test():
    bad = []

    def expect(what, cond):
        if not cond:
            bad.append(what)

    with tempfile.TemporaryDirectory() as d:
        def w(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

        w("Cargo.toml", '[workspace]\nmembers = ["kernel"]\n[workspace.dependencies]\n'
                        'azos_mid = { path = "crates/core/mid" }\n')
        w("kernel/Cargo.toml", '[package]\nname = "k"\n[dependencies]\nazos_mid = { workspace = true }\n')
        w("crates/core/mid/Cargo.toml", '[package]\nname = "azos_mid"\n[dependencies]\n'
                                       'azos_leaf = { path = "../leaf" }\n')
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n')
        w("crates/drivers/lx/loader/Cargo.toml", '[package]\nname = "azos_lx_loader"\n')
        roots = ("kernel",)
        expect("a clean tree passes", check(d, roots) == [])
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n'
                                        "[target.'cfg(target_os = \"none\")'.dependencies]\n"
                                        'azos_lx_loader = { path = "../../drivers/lx/loader", optional = true }\n')
        errs = check(d, roots)
        expect("canary: an optional target dependency two hops down is caught",
               errs == ["kernel -> crates/core/mid -> crates/core/leaf -> crates/drivers/lx/loader"])
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n[dependencies.lx]\n'
                                        'package = "lx_emul"\npath = "../../drivers/lx/emul"\n')
        w("crates/drivers/lx/emul/Cargo.toml", '[package]\nname = "lx_emul"\n')
        expect("canary: a dotted dependency table is caught", len(check(d, roots)) == 1)
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n')
        w("Cargo.toml", '[workspace]\n[workspace.dependencies]\nazos_mid = { path = "crates/drivers/lx/emul" }\n')
        expect("canary: a workspace dependency is followed", len(check(d, roots)) == 1)
        expect("canary: a missing root fails", check(d, ("nowhere",)) != [])
    for b in bad:
        print("native_lx_free_lint self-test: FAIL " + b)
    if not bad:
        print("native_lx_free_lint self-test: ok")
    return 1 if bad else 0


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    errs = check(azos_tools.ROOT)
    for e in errs:
        print("native_lx_free_lint: a native crate reaches the Linux layer: " + e)
    if errs:
        return 1
    print(f"native_lx_free_lint: {len(ROOTS)} native roots, none reaches {LX}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
