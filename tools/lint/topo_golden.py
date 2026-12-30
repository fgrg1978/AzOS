#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""topo_golden.py: the built-in topology as bytes, one digest per gate build.

`topo_emit` (tests/host/topology-tests/src/bin/topo_emit.rs) writes the
topology a kernel builds into its image as CAPS.TOM and SCHED.TOM. This tool
emits both for every kernel build the gate makes, hashes them, and compares the
digests with tools/lint/topo_golden.tsv. A change to how the built-in topology is
declared (tools/.../builder.rs) that does not change what it declares leaves
every digest as it was; a lost or gained capability, row, budget or priority
changes one. The check is the equivalence proof for such a change: the
features are build-time, so no host test can hold the old and the new
declaration at once.

The rows. For each ISA and each kernel build the gate makes (the literal
feature lists of its `kbuild`, `a64_kbuild`, `x86_kbuild` calls and of
`X86_64_SELECT=`; a list that names a shell variable is skipped, and counted), the
configuration cell the gate picks (`generic`, `robot`, `linux`, `linux robot`,
by the same feature lists as `ci_robot_feats` and `ci_lx_feats`), the selection
applied with tools/build/kconfig_to_cargo.py, and the `azos_topology` features the
kernel's features turn on (tools/lint/check_neverallow.topology_features). Beside
them, every `azos_topology` feature the builder tests, alone, on the generic cell
of each ISA. The riscv64 and aarch64 cells carry the gate's extra Kconfig lines
(BOOT_SELFTESTS, BOARD_IO, every userspace image); x86_64 builds from the
defconfig alone, as `make x86_64` does.

Rows whose ISA, topology features and Kconfig values the topology reads agree
(check_neverallow.limits_read_by_topology, the same assumption its checker
makes) are emitted once.

    python3 tools/lint/topo_golden.py --list [--only SUBSTR]
    python3 tools/lint/topo_golden.py --update [--only SUBSTR] [--dump DIR]
    python3 tools/lint/topo_golden.py --check  [--only SUBSTR] [--dump DIR]
    python3 tools/lint/topo_golden.py --self-test

--update writes the table, --check compares and exits 1 on any difference (a
row added, removed or changed). A row that did not emit, a gate build the
configuration refuses, an ISA with no row and an --only that names none are errors in
both, and --update then leaves the table as it was: a broken build says nothing
about a topology. --dump keeps the
emitted files, one directory per emission, to diff two checkouts byte by byte.
Both build topo_emit with cargo: run them through tools/build/build_slot.sh, after
`make ARCH=<isa> check-inputs` of each ISA. The rows' budgets come from the image
tables it writes, so compare two checkouts on the same tables.
"""

import glob
import hashlib
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import check_neverallow as cn  # noqa: E402
from out_dir import out_root  # noqa: E402

ROOT = cn.ROOT
TABLE = os.path.join(ROOT, "tools/lint/topo_golden.tsv")
WORK = os.path.join(out_root(), "build", "topo-golden")
TARGET = os.path.join(out_root(), "target", "topo-golden")
HEADER = "isa\tcell\tselect\tfeatures\tcaps_sha256\tcaps_bytes\tsched_sha256\tsched_bytes"
UNBUILDABLE = "unbuildable"

ISAS = ("riscv64", "aarch64", "x86_64")
DEFC_SUFFIX = {"riscv64": "RV", "aarch64": "A64", "x86_64": "X86"}
CALL_ISA = {"kbuild": "riscv64", "a64_kbuild": "aarch64", "x86_kbuild": "x86_64"}
CALL_RE = re.compile(r'(?<![\w-])(kbuild|a64_kbuild|x86_kbuild)[ \t]+"([^"]*)"')
SELECT_RE = re.compile(r'X86_64_SELECT="([^"]*)"')
DEFC_RE = re.compile(r"^GATE_((?:LX_)?(?:ROBOT_)?)DEFC_(RV|A64|X86)=(\S+)$", re.M)
EXTRA_LINES = "CONFIG_BOOT_SELFTESTS=y\nCONFIG_BOARD_IO=y\n"
TOPOLOGY_SRC = os.path.join(ROOT, "crates", "core", "topology")


def split_tokens(text):
    """`(tokens, partial)`: the literal feature names of a gate string, and whether it also named a shell variable."""
    toks = re.split(r"[,\s]+", text.strip())
    toks = [t for t in toks if t]
    literal = [t for t in toks if not re.search(r"[$`(){}]", t)]
    return literal, len(literal) != len(toks)


def gate_selections():
    """`({(isa, select string)}, skipped)`: every literal kernel build of the gate."""
    found, skipped = set(), 0
    for path in azos_tools.gate_sources(ROOT):
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            text = fh.read()
        hits = [(CALL_ISA[m.group(1)], m.group(2)) for m in CALL_RE.finditer(text)]
        hits += [("x86_64", m.group(1)) for m in SELECT_RE.finditer(text)]
        for isa, raw in hits:
            toks, partial = split_tokens(raw)
            if partial:
                skipped += 1
                continue
            found.add((isa, ",".join(sorted(set(toks)))))
    return found, skipped


def gate_cells():
    """`{(isa, cell): defconfig name}` from the gate's own constants."""
    with open(os.path.join(ROOT, "tools/gate/ci/ci_check.sh.in"), encoding="utf-8") as fh:
        text = fh.read()
    by_suffix = {m.group(2) + ":" + m.group(1): m.group(3) for m in DEFC_RE.finditer(text)}
    cells = {}
    for isa in ISAS:
        for prefix in ("", "ROBOT_", "LX_", "LX_ROBOT_"):
            name = by_suffix.get(DEFC_SUFFIX[isa] + ":" + prefix)
            if name:
                cells[(isa, prefix.lower().rstrip("_") or "generic")] = name
    return cells


def cell_of(select_tokens, robot, linux):
    """The gate's cell for a selection: `ci_robot_feats` and `ci_lx_feats`."""
    r = any(t in robot for t in select_tokens)
    x = any(t in linux for t in select_tokens)
    return "lx_robot" if r and x else "robot" if r else "lx" if x else "generic"


def builder_features():
    """The `azos_topology` features the builder tests, as the crate declares them."""
    declared = set()
    in_features = False
    with open(os.path.join(TOPOLOGY_SRC, "Cargo.toml"), encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("["):
                in_features = line.strip() == "[features]"
            elif in_features:
                m = re.match(r"([A-Za-z0-9_-]+)\s*=", line)
                if m:
                    declared.add(m.group(1))
    named = set()
    for path in [os.path.join(TOPOLOGY_SRC, "src", "builder.rs")] + sorted(
            glob.glob(os.path.join(TOPOLOGY_SRC, "src", "builder", "*.rs"))):
        with open(path, encoding="utf-8") as fh:
            named.update(re.findall(r'feature = "([a-z0-9-]+)"', fh.read()))
    return sorted(named & declared)


def digest_row(isa, cell, select, features, caps, sched):
    """One table row from the emitted bytes (None for a build that failed)."""
    if caps is None:
        return (isa, cell, select, ",".join(features), UNBUILDABLE, "0", UNBUILDABLE, "0")
    return (isa, cell, select, ",".join(features), hashlib.sha256(caps).hexdigest(), str(len(caps)),
            hashlib.sha256(sched).hexdigest(), str(len(sched)))


def row_key(row):
    return row[:3]


def diff_rows(golden, now):
    """The differences between two tables (lists of rows), one line each."""
    g = {row_key(r): r for r in golden}
    n = {row_key(r): r for r in now}
    out = []
    for k in sorted(g.keys() - n.keys()):
        out.append(f"row gone: {'/'.join(k)}")
    for k in sorted(n.keys() - g.keys()):
        out.append(f"row new: {'/'.join(k)}")
    for k in sorted(g.keys() & n.keys()):
        a, b = g[k], n[k]
        if a[3] != b[3]:
            out.append(f"{'/'.join(k)}: topology features {a[3]} -> {b[3]}")
        if a[4:] != b[4:]:
            what = [name for name, x, y in (("CAPS.TOM", a[4:6], b[4:6]), ("SCHED.TOM", a[6:8], b[6:8])) if x != y]
            out.append(f"{'/'.join(k)}: {' and '.join(what)} differ (bytes {a[5]}/{a[7]} -> {b[5]}/{b[7]})")
    return out


def holes(rows, refused, only):
    """What a table of `rows` would leave out, one line each."""
    out = [f"{line} (not a row)" for line in refused]
    out += [f"{'/'.join(row_key(r))} did not emit" for r in rows if r[4] == UNBUILDABLE]
    if only:
        return out + ([] if rows else [f"--only {only} names no row"])
    return out + [f"{isa} has no row" for isa in ISAS if isa not in {r[0] for r in rows}]


def read_table(path):
    with open(path, encoding="utf-8") as fh:
        lines = [line.rstrip("\n") for line in fh if line.strip() and not line.startswith("#")]
    if not lines or lines[0] != HEADER:
        raise SystemExit(f"topo_golden: {path}: the header line is not `{HEADER}`")
    rows = [tuple(line.split("\t")) for line in lines[1:]]
    bad = [r for r in rows if len(r) != 8]
    if bad:
        raise SystemExit(f"topo_golden: {path}: a row has {len(bad[0])} fields, not 8: {bad[0][:3]}")
    return rows


def write_table(path, rows):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n")
        fh.write("# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n")
        fh.write("# Digests of the built-in topology (CAPS.TOM, SCHED.TOM) per gate build, written by\n")
        fh.write("# tools/lint/topo_golden.py --update. A change to them is a change of authority.\n")
        fh.write(HEADER + "\n")
        for r in sorted(rows):
            fh.write("\t".join(r) + "\n")


class Matrix:
    """The rows of the table, the configuration each is emitted under, and the emissions they share."""

    def __init__(self, only):
        os.chdir(ROOT)
        from kconfiglib import Kconfig
        self.kconf = Kconfig("Kconfig", warn_to_stderr=False)
        import gate_rows
        self.robot = set(gate_rows.robot_features())
        self.linux = set(gate_rows.linux_features())
        self.only = only
        self.cells = gate_cells()
        self.configs = {}
        self.rows = []
        self.names = set()
        self.refused = []
        self.skipped = 0
        self.table = cn.kernel_table()
        self.limit_names = cn.limits_read_by_topology()
        os.makedirs(os.path.join(WORK, "cells"), exist_ok=True)
        os.makedirs(os.path.join(WORK, "sel"), exist_ok=True)

    def cell_config(self, isa, cell):
        k = (isa, cell)
        if k not in self.configs:
            text = open(os.path.join(ROOT, "config", "defconfigs", self.cells[k] + ".config"), encoding="utf-8").read()
            if isa != "x86_64":
                extra = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/gen_userspace_kconfig.py"),
                                        "--all-on"], capture_output=True, text=True, check=True).stdout
                text += "\n" + EXTRA_LINES + extra
            path = os.path.join(WORK, "cells", f"{isa}-{cell}.config")
            cfg, _ = cn.expand(self.kconf, text, path)
            self.configs[k] = (path, cfg)
        return self.configs[k]

    def add(self, isa, cell, select, features, cfg_path, cfg):
        if (self.only and self.only not in f"{isa}/{cell}/{select}") or (isa, cell, select) in self.names:
            return
        self.names.add((isa, cell, select))
        key = (isa, tuple(features), tuple((n, cfg.get("CONFIG_" + n, "n")) for n in self.limit_names))
        self.rows.append((isa, cell, select, features, cfg_path, key))

    def refuse(self, isa, cell, select, reason):
        if not self.only or self.only in f"{isa}/{cell}/{select}":
            self.refused.append(f"{isa}/{cell}/{select}: {reason}")

    def add_gate(self, isa, select):
        toks = [t for t in select.split(",") if t]
        cell = cell_of(toks, self.robot, self.linux)
        if (isa, cell) not in self.cells:
            self.refuse(isa, cell, select, "the gate names no defconfig for the cell")
            return
        base, _ = self.cell_config(isa, cell)
        name = re.sub(r"[^A-Za-z0-9_.+-]", "_", f"{isa}-{cell}-{select or 'plain'}")[:150]
        sel_path = os.path.join(WORK, "sel", name + ".config")
        cmd = [sys.executable, os.path.join(ROOT, "tools/build/kconfig_to_cargo.py")]
        cmd += ["--select", select, "--out", sel_path, base] if toks else [base]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            self.refuse(isa, cell, select, (r.stderr.strip().splitlines() or ["no message"])[-1][:140])
            return
        m = re.search(r"--features (\S+)", r.stdout)
        kernel = m.group(1).split(",") if m else []
        import kconfig_to_cargo as k2c
        path = sel_path if toks else base
        self.add(isa, cell, select, sorted(set(cn.topology_features(kernel, self.table) + ["dev-key"])),
                 path, k2c.read_dot_config(path))

    def add_single(self, isa, feature):
        cell = cell_of([feature], self.robot, self.linux)
        if (isa, cell) not in self.cells:
            cell = "generic"
        path, cfg = self.cell_config(isa, cell)
        self.add(isa, cell, "topology:" + feature, sorted({feature, "dev-key"}), path, cfg)

    def build(self):
        gate, self.skipped = gate_selections()
        for isa in ISAS:
            if (isa, "generic") not in self.cells:
                raise SystemExit(f"topo_golden: no generic defconfig for {isa} in tools/gate/ci/ci_check.sh.in")
            self.add_gate(isa, "")
        for isa, select in sorted(gate):
            self.add_gate(isa, select)
        for isa in ISAS:
            for feature in builder_features():
                self.add_single(isa, feature)
        return self


def why(stderr):
    """The line of a failed build that names the cause: a build script's panic, an error, or the last one."""
    lines = [line.strip() for line in stderr.splitlines() if line.strip()] or ["no output"]
    panics = [lines[i + 1] for i, line in enumerate(lines[:-1]) if "panicked at" in line]
    errors = [line for line in lines if line.startswith("error") and "could not compile" not in line]
    return (panics + errors + lines[-1:])[0][:200]


def emit(isa, features, cfg_path, dump):
    """`(caps, sched)` bytes of the topology under this configuration, or None when topo_emit does not build or exits 1."""
    host = os.path.join(ROOT, "tests", "host", "topology-tests")
    feats = " ".join(["emit-target-" + isa] + [f if f == "dev-key" else "azos_topology/" + f for f in features])
    env = dict(os.environ, KCONFIG_CONFIG=os.path.abspath(cfg_path), CARGO_TARGET_DIR=os.path.join(TARGET, isa),
               AZOS_OUT=out_root())
    out = os.path.join(WORK, "emit", hashlib.sha1((isa + feats + cfg_path).encode()).hexdigest()[:12])
    os.makedirs(out, exist_ok=True)
    caps, sched = os.path.join(out, "CAPS.TOM"), os.path.join(out, "SCHED.TOM")
    for f in (caps, sched):
        if os.path.exists(f):
            os.unlink(f)
    r = subprocess.run([cn.cargo(), "run", "-q", "--release", "--bin", "topo_emit", "--features", feats, "--",
                        caps, sched, "--counter", "1"], cwd=host, env=env, capture_output=True, text=True)
    if r.returncode or not (os.path.isfile(caps) and os.path.isfile(sched)):
        print(f"topo_golden: {isa} [{feats}] did not emit (rc {r.returncode}): "
              f"{why(r.stderr)}", file=sys.stderr)
        return None
    with open(caps, "rb") as a, open(sched, "rb") as b:
        data = (a.read(), b.read())
    if dump:
        d = os.path.join(dump, f"{isa}-{hashlib.sha1((feats + cfg_path).encode()).hexdigest()[:10]}")
        os.makedirs(d, exist_ok=True)
        for name, blob in zip(("CAPS.TOM", "SCHED.TOM"), data):
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(blob)
        with open(os.path.join(d, "features"), "w", encoding="utf-8") as fh:
            fh.write(feats + "\n")
    return data


def table_of(matrix, dump):
    emitted, rows = {}, []
    for isa, cell, select, features, cfg_path, key in matrix.rows:
        if key not in emitted:
            emitted[key] = emit(isa, features, cfg_path, dump)
        blobs = emitted[key]
        rows.append(digest_row(isa, cell, select, features, *(blobs if blobs else (None, None))))
    return rows


def self_test():
    """The comparison and the gate-string reading, without a build."""
    base = digest_row("riscv64", "generic", "qemu", ["a", "dev-key"], b"caps", b"sched")
    assert diff_rows([base], [base]) == []
    lost = digest_row("riscv64", "generic", "qemu", ["a", "dev-key"], b"cap", b"sched")
    out = diff_rows([base], [lost])
    assert len(out) == 1 and "CAPS.TOM differ" in out[0] and "SCHED" not in out[0], out
    sched = digest_row("riscv64", "generic", "qemu", ["a", "dev-key"], b"caps", b"sched2")
    assert "SCHED.TOM differ" in diff_rows([base], [sched])[0]
    both = digest_row("riscv64", "generic", "qemu", ["a", "dev-key"], b"x", b"y")
    assert "CAPS.TOM and SCHED.TOM" in diff_rows([base], [both])[0]
    other = digest_row("aarch64", "generic", "qemu", ["a", "dev-key"], b"caps", b"sched")
    assert diff_rows([base], [other]) == ["row gone: riscv64/generic/qemu", "row new: aarch64/generic/qemu"]
    moved = digest_row("riscv64", "generic", "qemu", ["b", "dev-key"], b"caps", b"sched")
    assert "topology features" in diff_rows([base], [moved])[0]
    assert split_tokens("qemu,a-b c") == (["qemu", "a-b", "c"], False)
    assert split_tokens("qemu,$extra") == (["qemu"], True)
    assert split_tokens("") == ([], False)
    assert cell_of(["x"], {"x"}, set()) == "robot" and cell_of(["x"], {"x"}, {"x"}) == "lx_robot"
    assert cell_of(["y"], {"x"}, set()) == "generic"
    m = CALL_RE.findall('kbuild "qemu,foo"; a64_kbuild "bar"; x86_kbuild ""; my_kbuild "no"; foo-kbuild "no"')
    assert m == [("kbuild", "qemu,foo"), ("a64_kbuild", "bar"), ("x86_kbuild", "")], m
    assert SELECT_RE.findall('make x86_64 X86_64_SELECT="a,b" X86_64_SELECT=c') == ["a,b"]
    print("topo_golden: self-test ok")
    return 0


def main():
    argv = sys.argv[1:]
    if "--self-test" in argv:
        return self_test()
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    dump = argv[argv.index("--dump") + 1] if "--dump" in argv else None
    if not ({"--list", "--update", "--check"} & set(argv)):
        print(__doc__)
        return 2
    matrix = Matrix(only).build()
    print(f"topo_golden: {matrix.skipped} gate strings name a shell variable and are not rows")
    emissions = len({r[5] for r in matrix.rows})
    if "--list" in argv:
        for isa, cell, select, features, _, _ in matrix.rows:
            print(f"{isa}/{cell}/{select or 'plain'}: {','.join(features)}")
        for line in matrix.refused:
            print(f"topo_golden: FAIL {line} (not a row)")
        print(f"topo_golden: {len(matrix.rows)} rows, {emissions} emissions")
        return 1 if matrix.refused else 0
    return settle(table_of(matrix, dump), matrix.refused, "--update" in argv, only, TABLE)


def settle(rows, refused, update, only, table):
    """Write `rows` to `table`, or hold them to it: the exit code. `refused`: the gate builds that are not among them."""
    name = os.path.relpath(table, ROOT)
    lost = holes(rows, refused, only)
    if lost:
        for line in lost:
            print(f"topo_golden: FAIL {line}")
        print(f"topo_golden: {len(lost)} missing: {name} is not {'written' if update else 'compared'}")
        return 1
    if update:
        if only:
            keep = [r for r in read_table(table) if only not in "/".join(row_key(r))] if os.path.exists(table) else []
            rows = keep + rows
        write_table(table, rows)
        print(f"topo_golden: {len(rows)} rows written to {name}")
        return 0
    if not os.path.exists(table):
        print(f"topo_golden: FAIL {name} does not exist: run --update on the checkout whose topology is the reference")
        return 1
    golden = read_table(table)
    if only:
        golden = [r for r in golden if only in "/".join(row_key(r))]
    diffs = diff_rows(golden, rows)
    for line in diffs:
        print(f"topo_golden: FAIL {line}")
    if diffs:
        return 1
    print(f"topo_golden: ok ({len(rows)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
