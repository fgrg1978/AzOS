#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Generate the Make prerequisites of the ring-3 Cargo builds."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
from azos_tools import ROOT

RULES = Path("mk/userspace.mk")
OUTPUT = Path("mk/userspace-deps.mk")
CALL = re.compile(r"\$\(call cargo_elf_deps,(\$\([A-Z0-9_]+\))(?:/(\$\(1\)))?\)")

ELF_RULE = re.compile(r"(?m)^(\$\([A-Z0-9_]+_ELF(?:_[A-Z0-9_]+)?\)):[ \t]*(.*)\n((?:\t[^\n]*\n)+)")

def variables(root, makefile):
    text = (root / "mk/vars.mk").read_text() + "\n" + makefile
    return dict(re.findall(r"^([A-Z][A-Z0-9_]*)[ \t]*:?=[ \t]*([\w./ -]+)$", text, re.M))


def manifests(root, makefile):
    values = variables(root, makefile)
    result = set()
    for variable, port in CALL.findall(makefile.replace("$$", "$")):
        path = values[variable[2:-1]].strip()
        if port:
            result.update(f"{path}/{p}" for p in values["PORTS_NAMES"].split())
        else:
            result.add(path)
    return sorted(result)


def cargo_rules(text):
    flattened = text.replace("\\\n", " ")
    for match in ELF_RULE.finditer(flattened):
        target, deps, recipe = match.groups()
        var = re.search(r"\bcd (\$\(\w+_DIR\)) .*\$\((?:USPACE_BUILD|MLSRV_\w+_BUILD)\)", recipe)
        if not var:
            cargo = re.search(r"\$\((PKGD|TLSPROBE|RPCQUIC|SSHD)_CARGO\)", recipe)
            if cargo:
                yield target, deps, f"$({cargo[1]}_DIR)"
                continue
            var = re.search(r"--manifest-path (\$\(\w+_DIR\))/Cargo.toml", recipe)
        if var:
            yield target, deps, var[1]


def validate_rules(makefile):
    for target, deps, var in cargo_rules(makefile):
        if f"$(call cargo_elf_deps,{var})" not in deps:
            raise ValueError(f"{target}: missing Cargo ELF prerequisites for {var}")
    if "define port_rule" in makefile and "$$(call cargo_elf_deps,$$(PORTS_DIR)/$(1))" not in makefile:
        raise ValueError("port_rule: missing Cargo ELF prerequisites")


def package_inputs(root, manifest, targets):
    """Use wildcards to notice new files in existing source directories."""
    parent = manifest.parent
    primary = [t for t in targets if not set(t["kind"]) & {"test", "example", "bench"}]
    files = {manifest, parent / "Cargo.lock", *(Path(t["src_path"]) for t in primary)}
    directories = {parent / "src", *(Path(t["src_path"]).parent for t in primary
                                     if "custom-build" not in t["kind"])}
    patterns = set()
    for directory in directories:
        if directory != parent and directory.is_relative_to(parent):
            for folder, subdirs, names in os.walk(directory):
                subdirs[:] = [d for d in subdirs if not d.startswith(".")]
                patterns.add(Path(folder).relative_to(root) / "*.rs")
                files.update(Path(folder) / n for n in names if not n.endswith(".rs") and not n.startswith("."))
    return {p.relative_to(root).as_posix() for p in files if p.is_relative_to(root) and p.is_file()} | {p.as_posix() for p in patterns}


def closure(root, directory):
    manifest = root / directory / "Cargo.toml"
    cmd = ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
           "--all-features", "--manifest-path", str(manifest)]
    vendored = directory.startswith("third_party/ports/") or Path(directory).name in {
        "pkgd", "tls-probe", "rpcquic", "sshd",
    }
    if vendored:
        cmd += ["--config", 'source.crates-io.replace-with="azos-vendor"',
                "--config", f'source.azos-vendor.directory="{root / "third_party/vendor"}"']
    proc = subprocess.run(cmd, cwd=manifest.parent, capture_output=True, text=True)
    if proc.returncode:
        raise ValueError(f"{directory}: cargo metadata failed\n{proc.stderr.rstrip()}")
    meta = json.loads(proc.stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n["deps"] for n in meta["resolve"]["nodes"]}
    entry, = [p["id"] for p in packages.values() if Path(p["manifest_path"]) == manifest]
    todo, seen = [entry], set()
    inputs = {"Cargo.toml", "rust-toolchain.toml"}
    for ancestor in (manifest.parent, *list(manifest.parents)[1:]):
        if not ancestor.is_relative_to(root):
            break
        config = ancestor / ".cargo/config.toml"
        if config.is_file():
            inputs.add(config.relative_to(root).as_posix())
    workspace_lock = Path(meta["workspace_root"]) / "Cargo.lock"
    if workspace_lock.is_relative_to(root) and workspace_lock.is_file():
        inputs.add(workspace_lock.relative_to(root).as_posix())
    while todo:
        package = todo.pop()
        if package in seen:
            continue
        seen.add(package)
        p = packages[package]
        path = Path(p["manifest_path"])
        if p["source"] is None and path.is_relative_to(root):
            inputs.update(package_inputs(root, path, p["targets"]))
        todo.extend(d["pkg"] for d in nodes[package]
                    if any(k["kind"] != "dev" for k in d["dep_kinds"]))
    return inputs


def generate(root, directories):
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip(directories, pool.map(lambda path: closure(root, path), directories)))


def render(graph):
    lines = ["# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only",
             "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez",
             "# Generated by tools/build/gen_elf_deps.py."]
    for directory, paths in sorted(graph.items()):
        paths = sorted(p for p in paths if not any(c.isspace() for c in p))
        lines.append(f"\nCARGO_ELF_DEPS_{directory} := $(wildcard \\")
        lines.extend(f"    {' '.join(paths[i:i + 4])} \\" for i in range(0, len(paths), 4))
        lines.append(")")
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the generated include is stale")
    args = parser.parse_args()
    root = Path(ROOT).resolve()
    output = root / OUTPUT
    try:
        makefile = (root / RULES).read_text()
        validate_rules(makefile)
        directories = manifests(root, makefile)
        if not directories:
            raise ValueError("no Cargo ELF rules found")
        result = render(generate(root, directories))
        if args.check:
            if output.read_text() != result:
                raise ValueError(f"{OUTPUT} is stale; run python3 tools/build/gen_elf_deps.py")
        elif not output.exists() or output.read_text() != result:
            output.write_text(result)
    except (OSError, ValueError, KeyError) as error:
        print(f"gen_elf_deps: {error}", file=sys.stderr)
        return 1
    print(f"gen_elf_deps: {len(directories)} Cargo roots")
    return 0


if __name__ == "__main__":
    sys.exit(main())
