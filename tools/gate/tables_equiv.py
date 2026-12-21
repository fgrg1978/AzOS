#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Prove that the per-area lint tables and the generated Make graph lose nothing.

  tables_equiv.py --base DIR [--root DIR] [--no-select] [--no-make]
  tables_equiv.py --self-test

BASE is an unchanged checkout of the layout before the migration, ROOT the migrated one.
  * every baseline table (unsafe_budget, unsafe_core, unsafe_debt, compile_time_hooks,
    test_names, mmio_accessors, api/REASONS): the data rows of the old file are the data
    rows of its per-area files as a multiset, each part carries the old header, and the
    part of an area holds only rows that area owns (MAINTAINERS.tsv);
  * every API snapshot is byte for byte one per-area file; no old file is left behind;
  * no code outside the migration still opens an old table path;
  * the lint selection of every per-area file covers what its old file selected;
  * Make, per ISA preset (`make -n -p`): the same explicit targets, the same recipes, no
    lost prerequisite; every added prerequisite is a file of the generated Cargo closure
    (mk/userspace-deps.mk) or a declared extra; a removed variable is referenced nowhere;
    the generated include is current (gen_elf_deps.py --check).
The last line printed is the verdict; the exit status is 0 only for EQUIVALENT.
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

LINT = "tools/lint"
AREAS = LINT + "/areas"
TABLES = ("unsafe_budget.tsv", "unsafe_core.tsv", "unsafe_debt.tsv", "compile_time_hooks.tsv",
          "test_names.tsv", "mmio_accessors.tsv")
REASONS = "REASONS.tsv"
PRESETS = ("riscv64", "aarch64", "x86_64")
# Prerequisites a rule gained on purpose, outside the generated closure: (target regex, what).
DECLARED_EXTRA = (
    (r"/(mcpd|sshd|zenohd)\.elf$", "kconfig"),
)
MIGRATION_FILES = ("migrate_area_tables.py", "tables_equiv.py", "test_area_tables.py", "test_tables_equiv.py")


def data_rows(text):
    return [l for l in text.splitlines() if l.strip() and not l.startswith("#")]


def header(text):
    return [l for l in text.splitlines() if l.startswith("#") or not l.strip()]


def compare_table(name, old_text, parts):
    """parts: {area: text}. Returns problems."""
    problems = []
    old = Counter(data_rows(old_text))
    new = Counter(r for t in parts.values() for r in data_rows(t))
    for r in old - new:
        problems.append(f"{name}: row lost: {r[:90]}")
    for r in new - old:
        problems.append(f"{name}: row added: {r[:90]}")
    keys = defaultdict(list)
    for area, text in parts.items():
        if header(text) != header(old_text):
            problems.append(f"{name}: header of {area} differs from the old file")
        for r in data_rows(text):
            keys[r.split("\t")[0] if name != "mmio_accessors.tsv" else r.split("\t")[1]].append(area)
    return problems


def placement(name, part_rows, owner, hook_area=None, crates=None):
    """Rows placed under an area that does not own them. part_rows: [(area, row)]."""
    bad = []
    for area, row in part_rows:
        f = row.rstrip("\n").split("\t")
        if name == "unsafe_core.tsv":
            want = f[1]
        elif name == "compile_time_hooks.tsv":
            want = hook_area(f[0])
        elif name == "REASONS.tsv":
            want = owner(f"{crates[f[0]]}/src/lib.rs")
        elif name == "unsafe_budget.tsv":
            want = owner("Cargo.toml" if f[0].startswith("@") else (Path(f[0]) / "Cargo.toml").as_posix())
        elif name == "mmio_accessors.tsv":
            want = owner(f[1])
        else:
            want = owner(f[0])
        if want != area:
            bad.append(f"{name}: {f[0][:60]} is in areas/{area} but belongs to {want}")
    return bad


FIXTURE_FILES = {"tools/lint/lint_select.py"}  # its self-test fixtures name an api/ path on purpose


def python_strings(text):
    """(line, string) of every string constant that is not a docstring."""
    import ast
    tree = ast.parse(text)
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    return [(n.lineno, n.value) for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]


def stale_readers(files):
    """files: {path: text}. Code that opens an old table path without going through area_tables."""
    legacy = re.compile(r"tools/lint/api/|tools/lint/(?:%s)\b" % "|".join(re.escape(t) for t in TABLES))
    out = []
    for path, text in sorted(files.items()):
        if (os.path.basename(path) in MIGRATION_FILES or path in FIXTURE_FILES or path.startswith(AREAS) or "area_tables" in text
                or not path.endswith((".rs", ".py", ".sh", ".mk", ".c", ".toml", ".yml"))):
            continue
        if path.endswith(".py"):
            try:
                hits = [(n, v) for n, v in python_strings(text) if legacy.search(v) and "\n" not in v]
            except SyntaxError:
                hits = []
        else:
            hits = [(n, line) for n, line in enumerate(text.splitlines(), 1)
                    if legacy.search(line) and not line.strip().startswith(("#", "//", "*"))]
        out += [f"{path}:{n}: opens an old table path: {v.strip()[:80]}" for n, v in hits]
    return out


def norm(text, root):
    root = os.path.realpath(root)
    text = text.replace(root + "/", "$ROOT/").replace(root, "$ROOT")
    return re.sub(r"\S*/azos-out/[^/\s]+", "$OUT", text)


def parse_db(text):
    """(explicit targets, {target: prereqs}, {target: recipe lines}, variable names) of `make -p`."""
    files = text.split("# Files\n", 1)[1].split("# files hash-table stats:", 1)[0]
    rules, explicit, recipes = {}, set(), {}
    for entry in files.split("\n\n"):
        m = re.search(r"(?m)^([^#\s][^:\n]*):(?: |$)([^\n]*)", entry)
        if not m:
            continue
        name, deps = m.groups()
        rules[name] = set(deps.split()) - {"|"}
        if "#  recipe to execute" in entry:
            explicit.add(name)
            recipes[name] = [l for l in entry.split("\n") if l.startswith("\t")]
    explicit.update(rules.get(".PHONY", ()))
    sec = text.split("# Variables\n", 1)[1].split("# variable set hash-table stats:", 1)[0].split("\n")
    names = {m.group(1) for i, l in enumerate(sec)
             if i and sec[i - 1].startswith("# makefile") and (m := re.match(r"^([^\s#:=][^\s:=]*) (?::|\?|\+)?= ", l))}
    return explicit, rules, recipes, names


def compare_make(label, base, new, closure, kconfig):
    """base, new: parse_db results (normalized); closure: set of repo-relative files."""
    problems, added = [], Counter()
    if base[0] != new[0]:
        problems.append(f"{label}: explicit targets differ: {sorted(base[0] ^ new[0])[:3]}")
    for t in sorted(base[0] & new[0]):
        if base[2].get(t) != new[2].get(t):
            problems.append(f"{label}: recipe of {t} differs")
        lost = base[1].get(t, set()) - new[1].get(t, set())
        if lost:
            problems.append(f"{label}: {t} lost prerequisites {sorted(lost)[:3]}")
        for dep in new[1].get(t, set()) - base[1].get(t, set()):
            if os.path.normpath(dep) in closure or dep == "mk/userspace-deps.mk":
                added["closure"] += 1
            elif dep == kconfig and any(re.search(p, t) and w == "kconfig" for p, w in DECLARED_EXTRA):
                added["declared"] += 1
            else:
                problems.append(f"{label}: {t} gained {dep}, outside the generated closure")
    return problems, added


def closure_of(root):
    text = (Path(root) / "mk/userspace-deps.mk").read_text().replace("\\\n", " ")
    found = set()
    for m in re.finditer(r"\$\(wildcard ([^)]*)\)", text):
        for pattern in m.group(1).split():
            found.update(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, pattern)))
    return {os.path.normpath(f) for f in found}


def make_db(root, isa):
    cfg = f"config/defconfigs/generic-sbc-{isa}-dev+qemu+linux+gui.config"
    cmd = [os.environ.get("MAKE", "gmake"), "-n", "-rR", "-p", "TOPOLOGY_PUBKEY_PATH=", "TOPOLOGY_PRIVKEY_PATH=",
           "BUILDQ=0", "-f", "Makefile", "-f", "-", f"KCONFIG_CONFIG={cfg}", "area-tables-proof"]
    out = subprocess.run(cmd, cwd=root, input="area-tables-proof: ;\n", text=True, capture_output=True)
    if out.returncode:
        raise SystemExit(f"tables_equiv: make failed in {root}: {out.stderr.strip()[-300:]}")
    return parse_db(norm(out.stdout, root)), cfg


def tracked(root):
    names = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.decode()
    return [n for n in names.split("\0") if n and not n.startswith("third_party/")]


def read(root, rel):
    try:
        return (Path(root) / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def untracked_inputs(root):
    out = subprocess.run(["git", "ls-files", "--others", "-z", "--", ".config", "config", "tools/keys"], cwd=root,
                         capture_output=True, check=True).stdout.decode()
    return {n for n in out.split("\0") if n}


def selection(root, path):
    out = subprocess.run([sys.executable, str(Path(root) / LINT / "lint_select.py"), "--files", path], cwd=root,
                         capture_output=True, text=True)
    return path, set(out.stdout.split("\n")) - {""} if out.returncode == 0 else {"!" + out.stderr[-120:]}


def verify(base, root, make=True, select=True):
    problems, facts = [], {}
    sys.path[:0] = [str(Path(root) / LINT), str(Path(root) / "tools/lib")]
    import maintainers_lint
    import api_surface
    rules = maintainers_lint.read_table(Path(root) / "MAINTAINERS.tsv")

    def owner(path):
        _, doubles, owners, _ = maintainers_lint.judge([path], rules)
        return owners.get(path) if not doubles else "ambiguous"

    new_files = tracked(root)
    shard_of = defaultdict(dict)
    for rel in new_files:
        m = re.fullmatch(AREAS + r"/([^/]+)/([^/]+\.tsv)", rel)
        if m:
            shard_of[m.group(2)][m.group(1)] = read(root, rel)
    rows = 0
    features = None
    for name in (*TABLES, REASONS):
        old_rel = f"{LINT}/{'api/' if name == REASONS else ''}{name}"
        old = read(base, old_rel)
        if old is None:
            problems.append(f"{old_rel}: missing in the base")
            continue
        if (Path(root) / old_rel).exists():
            problems.append(f"{old_rel}: still present")
        parts = shard_of.get(name, {})
        problems += compare_table(name, old, parts)
        rows += len(data_rows(old))
        part_rows = [(a, r) for a, t in parts.items() for r in data_rows(t)]
        hook = None
        if name == "compile_time_hooks.tsv":
            hook = hook_areas(root, owner, {r.split("\t")[0] for _, r in part_rows})
        problems += placement(name, part_rows, owner, hook and hook.get, api_surface.CRATES)
    snaps = 0
    for rel in tracked(base):
        m = re.fullmatch(LINT + r"/api/([^/]+\.tsv)", rel)
        if m and m.group(1) != REASONS:
            snaps += 1
            body = (Path(base) / rel).read_bytes()
            where = [a for a in shard_of.get(m.group(1), {}) if (Path(root) / AREAS / a / m.group(1)).read_bytes() == body]
            if len(where) != 1 or len(shard_of.get(m.group(1), {})) != 1:
                problems.append(f"{rel}: not byte-identical in exactly one area ({where})")
            if (Path(root) / rel).exists():
                problems.append(f"{rel}: still present")
    facts.update(rows=rows, areas=len({a for p in shard_of.values() for a in p}), snapshots=snaps)
    stale = stale_readers({p: t for p in new_files if (t := read(root, p)) is not None})
    problems += stale
    if select:
        wanted = {}
        paths = [f"{LINT}/{n}" for n in TABLES] + [f"{LINT}/api/{REASONS}"] + \
                [r for r in tracked(base) if re.fullmatch(LINT + r"/api/[^/]+\.tsv", r)]
        with ThreadPoolExecutor(8) as pool:
            old_sel = dict(pool.map(lambda p: selection(base, p), paths))
            new_paths = {}
            for p in paths:
                n = os.path.basename(p)
                new_paths[p] = [f"{AREAS}/{a}/{n}" for a in shard_of.get(n, {})]
            flat = sorted({q for qs in new_paths.values() for q in qs})
            new_sel = dict(pool.map(lambda q: selection(root, q), flat))
        for p in paths:
            for q in new_paths[p]:
                lost = old_sel[p] - new_sel[q]
                if lost:
                    problems.append(f"lint selection: {q} no longer selects {sorted(lost)[:3]} (as {p} did)")
        facts["selection"] = len(flat)
    if make:
        a, b = untracked_inputs(base), untracked_inputs(root)
        if a != b:
            problems.append("untracked make inputs differ (the base must carry the same): only in base %s, "
                            "only in root %s" % (sorted(a - b), sorted(b - a)))
        fresh = subprocess.run([sys.executable, str(Path(root) / "tools/build/gen_elf_deps.py"), "--check"], cwd=root,
                               capture_output=True, text=True)
        if fresh.returncode:
            problems.append("mk/userspace-deps.mk: " + (fresh.stderr.strip() or fresh.stdout.strip())[-160:])
        closure = closure_of(root)
        gained = Counter()
        targets = 0
        removed = set()
        for isa in PRESETS:
            (b, cfg), (n, _) = make_db(base, isa), make_db(root, isa)
            more, added = compare_make(isa, b, n, closure, cfg)
            problems += more
            gained.update(added)
            targets += len(b[0])
            removed |= b[3] - n[3]
            extra = {v for v in n[3] - b[3] if not v.startswith("CARGO_ELF_DEPS_") and v != "cargo_elf_deps"}
            problems += [f"variable added outside the generated graph: {v}" for v in sorted(extra)]
        body = "\n".join(t for p in new_files if os.path.basename(p) not in MIGRATION_FILES and (
            p.endswith((".mk", "Makefile")) or p.startswith(("tools/", "tests/")))
                         for t in [read(root, p)] if t)
        body = "\n".join(l for l in body.splitlines() if not l.lstrip().startswith("#"))
        for v in sorted(removed):
            if re.search(r"[$][({]%s[)}]|\b%s\b" % (re.escape(v), re.escape(v)), body):
                problems.append(f"variable {v} was removed but is still referenced")
        facts.update(targets=targets // len(PRESETS), removed=len(removed), gained=dict(gained))
    return problems, facts


def hook_areas(root, owner, features):
    quoted = re.compile(r'feature\s*=\s*"([^"]+)"')
    matches = defaultdict(set)
    for base in ("kernel", "arch", "crates"):
        for path in sorted((Path(root) / base).glob("**/src/**/*.rs")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for name in set(quoted.findall(text)) & features:
                matches[name].add(path.relative_to(root).as_posix())
    fallback = owner("kernel/Cargo.toml")
    result = {}
    for feature in features:
        areas = {owner(p) for p in matches[feature]}
        result[feature] = next(iter(areas)) if len(areas) == 1 else fallback
    return result


def verdict(problems, facts):
    if problems:
        return "tables-equivalence: NOT EQUIVALENT: %d problems; first: %s (compared: %s rows, %s areas, %s snapshots)" % (
            len(problems), problems[0], facts.get("rows"), facts.get("areas"), facts.get("snapshots"))
    got = facts.get("gained", {})
    return ("tables-equivalence: EQUIVALENT: %d table rows in %d areas, %d API snapshots byte-identical, "
            "lint selection kept for %s files, %s explicit make targets x3 ISAs with no lost prerequisite "
            "(%s added: all in the generated closure or declared), %s variables removed unreferenced" %
            (facts["rows"], facts["areas"], facts["snapshots"], facts.get("selection", "n/a"),
             facts.get("targets", "n/a"), "+".join(f"{v} {k}" for k, v in sorted(got.items())) or "none",
             facts.get("removed", "n/a")))


DB = """# Files

.PHONY: all

all: a.elf

a.elf: src/a.rs $(x) lib.rs
#  recipe to execute (from 'mk/x.mk', line 3):
\tcc -o a.elf

b.elf: src/b.rs
#  recipe to execute (from 'mk/x.mk', line 9):
\tcc -o b.elf

# files hash-table stats:
# Variables

# makefile (from 'mk/x.mk', line 1)
KEEP = 1
# makefile (from 'mk/x.mk', line 2)
LIB_SRC = lib.rs
# variable set hash-table stats:
"""


def self_test():
    old = "# h\n\na\t1\nb\t2\n"
    assert not compare_table("test_names.tsv", old, {"x": "# h\n\na\t1\n", "y": "# h\n\nb\t2\n"})
    assert any("row lost" in p for p in compare_table("test_names.tsv", old, {"x": "# h\n\na\t1\n"}))
    assert any("row added" in p for p in compare_table("test_names.tsv", old, {"x": old, "y": "# h\n\nc\t3\n"}))
    assert any("row lost" in p for p in compare_table("test_names.tsv", old, {"x": "# h\n\na\t1\nb\t3\n"}))
    assert any("header" in p for p in compare_table("test_names.tsv", old, {"x": "# other\n\na\t1\nb\t2\n"}))
    assert not compare_table("t.tsv", "a\t1\na\t1\n", {"x": "a\t1\n", "y": "a\t1\n"})
    assert compare_table("t.tsv", "a\t1\na\t1\n", {"x": "a\t1\n"})
    owner = {"a/src/x.rs": "A", "b/src/x.rs": "B"}.get
    assert not placement("test_names.tsv", [("A", "a/src/x.rs\t1")], owner)
    assert placement("test_names.tsv", [("B", "a/src/x.rs\t1")], owner)
    assert placement("mmio_accessors.tsv", [("B", "3\ta/src/x.rs\tr")], owner)
    assert placement("unsafe_core.tsv", [("B", "a/src/x.rs\tA\thw")], owner)
    assert not placement("unsafe_core.tsv", [("A", "a/src/x.rs\tA\thw")], owner)
    assert stale_readers({"kernel/build.rs": 'let p = root.join("tools/lint/compile_time_hooks.tsv");'})
    assert stale_readers({"t.py": 'open("tools/lint/api/idl.tsv")'})
    assert not stale_readers({"kernel/build.rs": "/// the list in tools/lint/compile_time_hooks.tsv"})
    assert not stale_readers({"t.py": '"""the list in tools/lint/unsafe_core.tsv"""\nx = 1\n'})
    assert not stale_readers({"tools/lint/lint_select.py": 'x = "tools/lint/api/x.tsv"'})
    assert not stale_readers({"x.py": 'import area_tables\nopen("tools/lint/unsafe_core.tsv")'})
    assert not stale_readers({"x/migrate_area_tables.py": 'x = "tools/lint/unsafe_core.tsv"'})
    assert stale_readers({"tools/dev/other.py": 'x = "tools/lint/unsafe_core.tsv"'})
    base = parse_db(DB)
    assert base[0] == {"all", "a.elf", "b.elf"} and base[3] == {"KEEP", "LIB_SRC"}
    same, _ = compare_make("t", base, parse_db(DB), set(), "")
    assert not same
    wide = parse_db(DB.replace("lib.rs\n", "lib.rs cargo/Cargo.toml\n", 1))
    ok, added = compare_make("t", base, wide, {"cargo/Cargo.toml"}, "")
    assert not ok and added["closure"] == 1
    bad, _ = compare_make("t", base, wide, set(), "")
    assert any("outside the generated closure" in p for p in bad)
    kconfig, got = compare_make("t", parse_db(DB.replace("a.elf:", "m/mcpd.elf:")), parse_db(
        DB.replace("a.elf: src/a.rs", "m/mcpd.elf: src/a.rs cfg").replace("a.elf:", "m/mcpd.elf:")), set(), "cfg")
    assert not kconfig and got["declared"] == 1
    other, _ = compare_make("t", base, parse_db(DB.replace("a.elf: src/a.rs", "a.elf: src/a.rs cfg")), set(), "cfg")
    assert any("gained cfg" in p for p in other)
    lost, _ = compare_make("t", base, parse_db(DB.replace("src/a.rs ", "")), set(), "")
    assert any("lost prerequisites" in p for p in lost)
    recipe, _ = compare_make("t", base, parse_db(DB.replace("cc -o a.elf", "cc -o c.elf")), set(), "")
    assert any("recipe of a.elf" in p for p in recipe)
    gone, _ = compare_make("t", base, parse_db(DB.replace("b.elf: src/b.rs\n#  recipe to execute (from 'mk/x.mk', line 9):"
                                                         "\n\tcc -o b.elf\n", "")), set(), "")
    assert any("explicit targets differ" in p for p in gone)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "mk").mkdir()
        Path(tmp, "c").mkdir()
        Path(tmp, "c/a.rs").touch()
        Path(tmp, "mk/userspace-deps.mk").write_text("D := $(wildcard \\\n    c/*.rs nothing/*.rs \\\n)\n")
        assert closure_of(tmp) == {"c/a.rs"}
    print("tables_equiv self-test ok")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", type=Path, help="unchanged checkout of the layout before the migration")
    parser.add_argument("--root", type=Path, default=Path(azos_tools.ROOT))
    parser.add_argument("--no-select", action="store_true")
    parser.add_argument("--no-make", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.base:
        parser.error("--base is required")
    problems, facts = verify(args.base.resolve(), args.root.resolve(), not args.no_make, not args.no_select)
    for p in problems[:30]:
        print("  " + p)
    print(verdict(problems, facts))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
