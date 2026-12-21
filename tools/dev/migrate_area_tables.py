#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Split lint baselines and migrate Cargo ELF prerequisites in the current tree.

Install the lint readers and dependency generator before running this script.
Run with CARGO_NET_OFFLINE=true; MAKE can select GNU Make. A second run verifies
the layout and updates the generated graph for the current manifests.
"""

import argparse
from collections import Counter, defaultdict
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(TOOLS, "..", part) for part in ("lint", "build")]
import api_surface
import area_tables
import gen_elf_deps as elf

LINT = Path("tools/lint")
MAINTAINERS = Path("MAINTAINERS.tsv")
ATTRS = Path(".gitattributes")
LEGACY_SOURCE_LISTS = {"LIBSYS_SRC", "SRV_SRC", "TLS_LIB_SRC", "FAMTOOLS_SRC"}



def lines(text):
    return [l for l in text.splitlines(keepends=True) if l.strip() and not l.startswith("#")]


def hook_areas(root, features):
    matches = defaultdict(set)
    quoted = re.compile(r'feature\s*=\s*"([^"]+)"')
    for base in ("kernel", "arch", "crates"):
        for path in sorted((root / base).glob("**/src/**/*.rs")):
            for name in set(quoted.findall(path.read_text(encoding="utf-8", errors="replace"))) & features:
                matches[name].add(path.relative_to(root).as_posix())
    owner = area_tables.owners(root, {"kernel/Cargo.toml"} | set().union(*matches.values()))
    result = {}
    for feature in features:
        areas = {owner[p] for p in matches[feature]}
        result[feature] = next(iter(areas)) if len(areas) == 1 else owner["kernel/Cargo.toml"]
    return result


def migrate_tables(root):
    for name in area_tables.TABLES:
        path = root / LINT / ("api" if name == "REASONS.tsv" else "") / name
        if not path.is_file():
            if not area_tables.shards(path):
                raise ValueError(f"{path}: missing baseline")
            list(area_tables.lines(path))
            continue
        text = path.read_text()
        rows = lines(text)
        header = "".join(l for l in text.splitlines(keepends=True) if l.startswith("#") or not l.strip())
        hooks = hook_areas(root, {row.split("\t")[0] for row in rows}) if name == "compile_time_hooks.tsv" else None
        parts = area_tables.partition(root, name, rows, hooks=hooks, crates=api_surface.CRATES)
        existing = area_tables.shards(path)
        if existing and Counter(lines("".join(area_tables.lines(path)))) != Counter(rows):
            raise ValueError(f"{path}: legacy and per-area rows disagree")
        if not existing:
            area_tables.write_shards(root, name, header, parts)
        if Counter(lines("".join(area_tables.lines(path)))) != Counter(rows):
            raise ValueError(f"{name}: merged rows changed")
        path.unlink()
        print(f"{name}: {len(rows)} rows identical across {len(parts)} areas")
    sources = {f"{crate}/src/lib.rs" for crate in api_surface.CRATES.values()}
    owners = area_tables.owners(root, sources)
    for name, crate in api_surface.CRATES.items():
        src = root / LINT / "api" / f"{name}.tsv"
        if not src.is_file():
            if len(area_tables.shards(src)) != 1:
                raise ValueError(f"{name}: expected one snapshot")
            continue
        dest = root / area_tables.AREAS / owners[f"{crate}/src/lib.rs"] / src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        body = src.read_bytes()
        if dest.exists() and dest.read_bytes() != body:
            raise ValueError(f"both {src} and a differing {dest} exist")
        dest.write_bytes(body)
        if dest.read_bytes() != body:
            raise ValueError(f"{name}: API snapshot changed")
        src.unlink()
        print(f"{src.name}: API snapshot byte-identical")
    directory = root / LINT / "api"
    if directory.is_dir() and not any(directory.iterdir()):
        directory.rmdir()

    path = root / MAINTAINERS
    text = path.read_text().replace("tools/lint/api/arch_api.tsv\tarch-hal\n", "")
    for area in sorted(p.name for p in (root / area_tables.AREAS).iterdir() if p.is_dir()):
        row = f"tools/lint/areas/{area}/**\t{area}\n"
        if row not in text:
            text += row
    if text != path.read_text():
        path.write_text(text)
    path = root / ATTRS
    before = path.read_text()
    after = before.replace("tools/lint/compile_time_hooks.tsv merge=hookrows",
                           "tools/lint/areas/*/compile_time_hooks.tsv merge=hookrows")
    if after != before:
        path.write_text(after)


def make(root, args, stdin=""):
    cmd = [os.environ.get("MAKE", shutil.which("gmake") or "make"), "-n", "-rR",
           "TOPOLOGY_PUBKEY_PATH=", "TOPOLOGY_PRIVKEY_PATH=", "BUILDQ=0"]
    return subprocess.run(cmd + args, cwd=root, input=stdin, text=True, capture_output=True, check=True).stdout


def database(root, config):
    text = make(root, ["-p", "-f", "Makefile", "-f", "-", f"KCONFIG_CONFIG={config}",
                       "area-tables-proof"], "area-tables-proof: ;\n")
    files = text.split("# Files\n", 1)[1].split("# files hash-table stats:", 1)[0]
    rules, explicit = {}, set()
    for entry in files.split("\n\n"):
        match = re.search(r"(?m)^([^#\s][^:\n]*):(?: |$)([^\n]*)", entry)
        if match:
            name, deps = match.groups()
            rules[name] = set(deps.split()) - {"|"}
            if "#  recipe to execute" in entry:
                explicit.add(name)
    explicit.update(rules[".PHONY"])
    return explicit, rules


def tokens(expression):
    result = []
    end = depth = 0
    for i, char in enumerate(expression):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char.isspace() and depth == 0:
            if expression[end:i]:
                result.append(expression[end:i])
            end = i + 1
    if expression[end:]:
        result.append(expression[end:])
    return result


def source_terms(expression, definitions):
    for term in tokens(expression):
        name = term[2:-1] if re.fullmatch(r"\$\(\w+\)", term) else ""
        if name.endswith(("_SRC", "_DEPS")) and name in definitions:
            yield from source_terms(definitions[name], definitions)
        elif not term.startswith("$(call cargo_elf_deps,"):
            yield term


def prune_source_lists(text, candidates, refs):
    header = r"(?m)^{name}[ \t]*:?=(?:[^\n]*\\\n)*[^\n]*\n"
    while True:
        before = text
        for name in sorted(candidates):
            if f"$({name})" not in text and f"$({name})" not in refs:
                text = re.sub(header.format(name=name), "", text)
        if text == before:
            return text


def make_rule(target, terms):
    header = f"{target}:"
    rows = []
    for term in terms:
        if len(header) + 1 + len(term) > 112:
            rows.append(header + " \\")
            header = "    " + term
        else:
            header += " " + term
    return "\n".join(rows + [header])


def migrate_make(root):
    path = root / elf.RULES
    old = path.read_text()
    vars_path = root / "mk/vars.mk"
    old_vars = vars_path.read_text()
    other_makefiles = [p for p in (root / "mk").glob("*.mk") if p not in (path, vars_path)]
    refs = "\n".join(p.read_text() for p in [root / "Makefile", *sorted(other_makefiles)])
    old_cargo_rules = list(elf.cargo_rules(old))
    names = {var[2:-5] + "_SRC" for _, _, var in old_cargo_rules} | LEGACY_SOURCE_LISTS
    names.update(re.findall(r"(?m)^([A-Z0-9_]+_LIB_SRC)[ \t]*:?=", old_vars))
    if "include mk/userspace-deps.mk" in old and all(
        f"$(call cargo_elf_deps,{var})" in deps for _, deps, var in old_cargo_rules
    ):
        graph = elf.generate(root, elf.manifests(root, old))
        emit(root / elf.OUTPUT, elf.render(graph))
        emit(vars_path, prune_source_lists(old_vars, names, old + refs))
        print(f"Make: already migrated, {len(graph)} Cargo roots")
        return
    configs = sorted((root / "config/defconfigs").glob("generic-sbc-*-dev+qemu+linux+gui.config"))
    baseline = {config: database(root, config) for config in configs}
    if len(configs) != 3:
        raise ValueError("the Make proof needs one preset per ISA")
    raw = old.replace("\\\n", " ")
    raw_vars = old_vars.replace("\\\n", " ")
    assignment = r"(?m)^(\w+)[ \t]*:?=[ \t]*([^#\n]*)"
    definitions = dict(re.findall(assignment, raw_vars + "\n" + raw))
    candidates = {target: (var, list(dict.fromkeys(source_terms(deps, definitions))))
                  for target, deps, var in old_cargo_rules}
    terms = sorted({term for _, parts in candidates.values() for term in parts})
    queries = "".join(f"$(info ELF-PROOF-{i}: {term})\n" for i, term in enumerate(terms))
    values = defaultdict(set)
    for config in configs:
        data = make(root, ["-f", "Makefile", "-f", "-", f"KCONFIG_CONFIG={config}",
                           "area-tables-proof"], queries + "area-tables-proof: ;\n")
        for i, value in re.findall(r"(?m)^ELF-PROOF-(\d+): *(.*)$", data):
            values[terms[int(i)]].update(value.split())
    new = old
    if "include mk/userspace-deps.mk" not in new:
        new = new.replace("\nLX_CC ?=", "\ninclude mk/userspace-deps.mk\n"
                          "cargo_elf_deps = $(or $(CARGO_ELF_DEPS_$(1)),$(error Run tools/build/gen_elf_deps.py for $(1))) mk/userspace-deps.mk\n\nLX_CC ?=", 1)
        port = "$$(PORTS_SRC) $(6) $$(SDK_KEY_$(2))"
        if new.count(port) != 1 or new == old:
            raise ValueError("userspace Make rules changed shape")
        new = new.replace(port, "$$(call cargo_elf_deps,$$(PORTS_DIR)/$(1)) " + port)
    variables = elf.variables(root, old)
    directories = {variables[var[2:-1]].strip() for var, _ in candidates.values()}
    directories.update(elf.manifests(root, new))
    graph = elf.generate(root, sorted(directories))
    for target, (var, parts) in candidates.items():
        paths = graph[variables[var[2:-1]].strip()]
        covered = {p.relative_to(root).as_posix() for pattern in paths for p in root.glob(pattern)}
        remaining = [term for term in parts if not values[term] or values[term] - covered]
        rule = make_rule(target, [f"$(call cargo_elf_deps,{var})", *remaining])
        header = rf"(?m)^{re.escape(target)}:(?:[^\n]*\\\n)*[^\n]*"
        new, count = re.subn(header, lambda _: rule, new)
        if count != 1:
            raise ValueError(f"expected exactly one rule for {target}, found {count}")
    candidates = {name for name in definitions if name.endswith(("_SRC", "_DEPS"))}
    new = prune_source_lists(new, candidates, old_vars + refs)
    new_vars = prune_source_lists(old_vars, names, new + refs)
    new = re.sub(r"(?m)^# The inference service \(MLSRV\.ELF, userspace/services/infsrv\).*?^# Kconfig IDL",
                 "# Kconfig IDL", new, flags=re.S)
    output = root / elf.OUTPUT
    previous = output.read_text() if output.exists() else None
    emit(output, elf.render(graph))
    try:
        emit(path, new)
        emit(vars_path, new_vars)
        for config, (targets, rules) in baseline.items():
            after, current = database(root, config)
            if targets != after:
                raise ValueError(f"{config.name}: Make target set changed {sorted(targets ^ after)}")
            elfs = sorted(target for target in targets if target.endswith(".elf"))
            for target in elfs:
                missing = rules[target] - current[target]
                if missing:
                    raise ValueError(f"{target}: lost prerequisites {sorted(missing)}")
            print(f"{config.name}: {len(targets)} Make targets identical, "
                  f"{len(elfs)} ELF prerequisite sets are supersets")
    except (ValueError, KeyError, subprocess.CalledProcessError):
        emit(path, old)
        emit(vars_path, old_vars)
        if previous is None:
            output.unlink()
        else:
            emit(output, previous)
        raise


def emit(path, text):
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path,
                        help="unchanged checkout of the layout before the migration: prove the result "
                             "against it with tools/gate/tables_equiv.py")
    args = parser.parse_args()
    root = Path.cwd()
    try:
        migrate_make(root)
        migrate_tables(root)
        if args.base:
            return subprocess.call([sys.executable, str(root / "tools/gate/tables_equiv.py"),
                                    "--base", str(args.base), "--root", str(root)])
    except subprocess.CalledProcessError as error:
        print(error.stderr, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as error:
        print(f"migrate_area_tables: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
