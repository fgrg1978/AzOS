# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Per-domain constraints: what each preset says about update, energy, assurance, trust, fault, connectivity, override, recovery, floor.
Also the page-table protection coverage of every (domain, ISA) and what the pool needs at the server ceilings.

domain_constraints.tsv gives every domain one value per column from a closed
vocabulary, and each value names the Kconfig defaults it requires. The lint
fails a domain missing from the table or in it twice, a value outside the
vocabulary, a vocabulary value no domain uses, a symbol that does not exist,
and a domain whose preset yields a value other than the one its row requires.
Profiles P1..P11 no domain serves are listed as a note.

`ptprot` rows say, per domain and ISA, whether PT_PROTECTION is on with a hardware key (`key`), absent because the
ISA has no key (`none-isa`), absent because the hypervisor excludes it (`none-hv`) or not asked (`off`). The lint fails a
cell that disagrees with the defaults, and a Hardened domain left at `off`. `ptboard` rows give the same per board.

Called by tools/lint/domain_scope_lint.py (the gate's `domain matrix` lint).
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "domain_constraints.tsv")
COLUMNS = ("update", "energy", "assurance", "trust", "fault", "connectivity", "override", "recovery", "floor")
PROFILES = [f"P{i}" for i in range(1, 12)]
ISAS = ("riscv64", "aarch64", "x86_64")
KEY_ISAS = {"aarch64": "A64_POE", "x86_64": "X86_PKS"}
PT_VALUES = ("key", "none-isa", "none-hv", "off")
BOARD_VALUES = ("none-isa", "none-cpu", "by-cpu")
LEVELS = {"riscv64": 3, "aarch64": 4, "x86_64": 5}
PT_SYMBOLS = ("PT_PROTECTION", "HV", "SECURITY_HARDENED", "PT_POOL_PAGES", "PT_POOL_MARGIN",
              "KERNEL_STACK_SIZE_KB", "MAX_TASKS", "NR_CPUS", "PAGE_SHIFT", "RAM_SIZE")


def load(path=DATA):
    """(vocab {(column, value): [(symbol, value)]}, domains {name: (profiles, {column: value})})."""
    vocab, domains = {}, {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            row = line.rstrip("\n").split("\t")
            if row[0] == "vocab" and len(row) == 5 and row[1] in COLUMNS:
                need = [] if row[3] == "-" else [tuple(p.split("=", 1)) for p in row[3].split(",")]
                if any(len(p) != 2 for p in need):
                    raise SystemExit(f"domain_constraints: {path}:{n}: requires wants SYMBOL=value")
                vocab[(row[1], row[2])] = need
            elif row[0] in ("ptprot", "ptboard", "ptram"):
                continue
            elif row[0] == "domain" and len(row) == 3 + len(COLUMNS):
                if row[1] in domains:
                    raise SystemExit(f"domain_constraints: {path}:{n}: {row[1]} twice")
                domains[row[1]] = (row[2].split(","), dict(zip(COLUMNS, row[3:])))
            else:
                raise SystemExit(f"domain_constraints: {path}:{n}: unknown row shape")
    return vocab, domains


def load_ptprot(path=DATA):
    """({domain: {isa: value}}, [(board symbol, isa, coverage, why)])."""
    table, boards = {}, []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            row = line.rstrip("\n").split("\t")
            if row[0] == "ptprot" and len(row) == 2 + len(ISAS):
                if row[1] in table:
                    raise SystemExit(f"domain_constraints: {path}:{n}: ptprot {row[1]} twice")
                table[row[1]] = dict(zip(ISAS, row[2:]))
            elif row[0] == "ptboard" and len(row) == 5:
                boards.append(tuple(row[1:]))
            elif row[0] in ("ptprot", "ptboard"):
                raise SystemExit(f"domain_constraints: {path}:{n}: unknown {row[0]} row shape")
    return table, boards


def load_ptram(scale=(), path=DATA, server="server"):
    """{domain: (MiB, why)}: the most RAM a machine of the domain is built for, which its default pool must map.

    The server's is the RAM target of the scale table, not a row of its own."""
    out = {server: (t, "RAM_SIZE target of the scale table") for name, _, t, *_ in scale if name == "RAM_SIZE" and t}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            row = line.rstrip("\n").split("\t")
            if row[0] != "ptram":
                continue
            if row[1] == server and out:
                raise SystemExit(f"domain_constraints: {path}:{n}: the server's RAM target is the scale table's")
            if len(row) != 4 or not row[2].isdigit() or int(row[2]) == 0:
                raise SystemExit(f"domain_constraints: {path}:{n}: want ptram<TAB>domain<TAB>MiB<TAB>why")
            if row[1] in out:
                raise SystemExit(f"domain_constraints: {path}:{n}: ptram {row[1]} twice")
            out[row[1]] = (int(row[2]), row[3])
    return out


def lint(domain_names, values, vocab, domains):
    """`values` is {domain: {symbol: value}} of the defaults each preset yields."""
    errors = []
    for d in domain_names:
        if d not in domains:
            errors.append(f"{d}: domain without a row in domain_constraints.tsv")
    for d in domains:
        if d not in domain_names:
            errors.append(f"{d}: row of a domain that does not exist")
    used = set()
    for d, (profiles, cols) in sorted(domains.items()):
        for p in profiles:
            if p not in PROFILES:
                errors.append(f"{d}: unknown profile {p}")
        for col in COLUMNS:
            value = cols[col]
            used.add((col, value))
            if (col, value) not in vocab:
                errors.append(f"{d}: {col} `{value}` is not in the vocabulary")
                continue
            for sym, want in vocab[(col, value)]:
                if d in values and sym not in values[d]:
                    errors.append(f"{col} `{value}`: symbol {sym} does not exist")
                elif d in values and values[d][sym] != want:
                    errors.append(f"{d}: {col} `{value}` needs {sym}={want}, its preset yields {values[d][sym]}")
    for key in sorted(set(vocab) - used):
        errors.append(f"{key[0]} `{key[1]}`: vocabulary value no domain uses")
    return errors


def lint_ptprot(domain_names, cfg, table):
    """`cfg` is {(domain, isa): {symbol: value}} of the defaults each preset yields on each ISA."""
    errors = []
    for d in domain_names:
        if d not in table:
            errors.append(f"{d}: domain without a ptprot row in domain_constraints.tsv")
    errors += [f"{d}: ptprot row of a domain that does not exist" for d in table if d not in domain_names]
    for d, cells in sorted(table.items()):
        for isa, value in cells.items():
            if value not in PT_VALUES:
                errors.append(f"{d} {isa}: ptprot `{value}` is not one of {', '.join(PT_VALUES)}")
                continue
            got = cfg.get((d, isa))
            if got is None:
                continue
            on, hv, hardened = got["PT_PROTECTION"] == "y", got["HV"] == "y", got["SECURITY_HARDENED"] == "y"
            if value == "key" and not on:
                errors.append(f"{d} {isa}: ptprot `key` but its preset yields PT_PROTECTION=n")
            elif value == "key" and isa not in KEY_ISAS:
                errors.append(f"{d} {isa}: ptprot `key` on an ISA with no supervisor key")
            elif value == "none-isa" and (on or isa in KEY_ISAS):
                errors.append(f"{d} {isa}: ptprot `none-isa` but "
                              + ("the ISA has a key" if isa in KEY_ISAS else "its preset yields PT_PROTECTION=y"))
            elif value == "none-hv" and (on or not hv or isa not in KEY_ISAS):
                errors.append(f"{d} {isa}: ptprot `none-hv` needs a key ISA, HV=y and PT_PROTECTION=n; its preset yields "
                              f"PT_PROTECTION={got['PT_PROTECTION']} HV={got['HV']}")
            elif value == "off" and (on or hardened):
                errors.append(f"{d} {isa}: ptprot `off` but its preset "
                              + ("is Hardened and says nothing about the page tables" if hardened else "yields PT_PROTECTION=y"))
    return errors


def lint_boards(kconf, boards):
    errors = []
    for symbol, isa, coverage, _ in boards:
        sym = kconf.syms.get(symbol)
        if sym is None:
            errors.append(f"ptboard {symbol}: board that does not exist")
        if isa not in ISAS or coverage not in BOARD_VALUES:
            errors.append(f"ptboard {symbol}: want an ISA of {'/'.join(ISAS)} and a coverage of {'/'.join(BOARD_VALUES)}")
        elif coverage == "none-isa" and isa in KEY_ISAS:
            errors.append(f"ptboard {symbol}: `none-isa` on {isa}, whose ISA has a key")
    return errors


def table_pages(ram, page, levels):
    """Pages of the direct map's tables; the twin of azos_mm::ptpool::pages_for without its margin."""
    entries = page // 8
    span, pages = page * entries, 1
    for _ in range(1, levels - 1):
        span *= entries
        pages += -(-ram // span) + 1
    return pages


def stack_tables(tasks, cpus, stack, page):
    """The twin of azos_mm::kstack::TABLES."""
    slots = tasks + cpus * 2 + (32 + 2 * cpus) + 1
    stride = 2 * (1 << (stack - 1).bit_length())
    window = max(1 << 30, 1 << (slots * stride - 1).bit_length())
    l0 = page * (page // 8)
    return -(-slots * stride // l0) + -(-window // (l0 * l0 // page))


def pool_need(ram, isa, cfg, tasks=None, cpus=None):
    page = 1 << int(cfg["PAGE_SHIFT"])
    return (table_pages(ram, page, LEVELS[isa])
            + stack_tables(tasks or int(cfg["MAX_TASKS"]), cpus or int(cfg["NR_CPUS"]), int(cfg["KERNEL_STACK_SIZE_KB"]) * 1024, page)
            + int(cfg["PT_POOL_MARGIN"]))


def pool_reach(isa, cfg):
    """Most RAM, in GiB, the preset's default pool maps (0 when the stack window alone does not fit)."""
    lo, hi = 0, 1 << 20
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pool_need(mid << 30, isa, cfg) <= int(cfg["PT_POOL_PAGES"]):
            lo = mid
        else:
            hi = mid - 1
    return lo


def lint_pool(cfg, scale, ram, server="server"):
    """The pool must hold the server's ceilings. Every other cell that builds the pool must map its domain's RAM target."""
    errors = []
    target = {name: t for name, _, t, *_ in scale}
    srv_ram, tasks, cpus, pages = (target.get(n) for n in ("RAM_SIZE", "MAX_TASKS", "NR_CPUS", "PT_POOL_PAGES"))
    if None in (srv_ram, tasks, cpus, pages):
        return ["PT_POOL_PAGES, RAM_SIZE, MAX_TASKS and NR_CPUS need a numeric target in domain_scope_scale.tsv"]
    known = {d for d, _ in cfg}
    errors += [f"{d}: ptram row of a domain that does not exist" for d in sorted(set(ram) - known)]
    for (d, isa), c in sorted(cfg.items()):
        if c["PT_PROTECTION"] != "y":
            continue
        if d == server:
            need = pool_need(srv_ram << 20, isa, c, tasks, cpus)
            if need > pages:
                errors.append(f"{isa}: the server ceilings need {need} pool pages, the PT_POOL_PAGES target is {pages}")
            want = srv_ram
        elif d in ram:
            want = ram[d][0]
        else:
            errors.append(f"{d} {isa}: PT_PROTECTION=y builds the pool and the domain has no ptram row (its RAM target)")
            continue
        own = pool_need(want << 20, isa, c)
        if own > int(c["PT_POOL_PAGES"]):
            errors.append(f"{d} {isa}: the default pool of {c['PT_POOL_PAGES']} pages cannot map {want >> 10} GiB "
                          f"(needs {own}); the boot would refuse a machine of that size")
    return errors


def pt_inputs(kconf, domains, config_values):
    """{(domain, isa): {symbol: value}} for every domain, the three ISAs apart, from the preset alone."""
    out = {}
    for isa in ISAS:
        for d, preset, _ in domains:
            out[(d, isa)] = config_values(kconf, [f"ARCH_{isa.upper()}", preset], PT_SYMBOLS)
    return out


def unserved(domains):
    served = {p for profiles, _ in domains.values() for p in profiles}
    return [p for p in PROFILES if p not in served]


def render(domains):
    names = list(domains)
    o = ["## Constraints", "",
         "What each domain says about the constraints that decide its defaults",
         "(`tools/lint/domain_constraints.tsv`). Each value names the Kconfig defaults it needs, and the lint",
         "fails a preset that stops yielding them.", "",
         "| Domain | Profiles | " + " | ".join(COLUMNS) + " |", "|---|---|" + "---|" * len(COLUMNS)]
    for d in names:
        profiles, cols = domains[d]
        o.append(f"| {d} | {', '.join(profiles)} | " + " | ".join(cols[c] for c in COLUMNS) + " |")
    missing = unserved(domains)
    if missing:
        o += ["", f"Profiles with no preset of their own: {', '.join(missing)}."]
    return o + [""]


def render_pt(table, boards, cfg, ram=None):
    names = list(table)
    o = ["## Page-table protection", "",
         "Whether the kernel's page-table pool is write-protected by a hardware key (`PT_PROTECTION`), per domain",
         "and ISA (`ptprot` rows of `tools/lint/domain_constraints.tsv`): `key` the preset builds it and the CPU",
         "protects the tables when it has the key, `none-isa` the ISA has no key, `none-hv` the hypervisor",
         "excludes the key, `off` not asked. Where there is no key the boot records it. The key exists on x86_64 CPUs with",
         "PKS (Sapphire Rapids and later Xeon) and aarch64 CPUs with FEAT_S1POE (Armv8.9). This is bug hardening, not a",
         "boundary: user roots and DMA are not covered.", "",
         "| Domain | " + " | ".join(ISAS) + " |", "|---|" + "---|" * len(ISAS)]
    o += [f"| {d} | " + " | ".join(table[d][i] for i in ISAS) + " |" for d in names]
    o += ["", "Per board (the hardware key, whatever the preset):", "",
          "| Board | ISA | Coverage | Why |", "|---|---|---|---|"]
    o += [f"| {b} | {isa} | {cov} | {why} |" for b, isa, cov, why in boards]
    ram = ram or {}
    o += ["", "Most RAM the default pool maps where the preset builds it (GiB; the boot refuses a bigger machine, with or without a key),",
          "against the RAM the domain is built for (`ptram` rows; the server's is the RAM target of the scale table):", "",
          "| Domain | " + " | ".join(ISAS) + " | Target (GiB) | Why |", "|---|" + "---|" * (len(ISAS) + 2)]
    for d in names:
        cells = [str(pool_reach(i, cfg[(d, i)])) if cfg[(d, i)]["PT_PROTECTION"] == "y" else "-" for i in ISAS]
        mib, why = ram.get(d, (None, "-"))
        o.append(f"| {d} | " + " | ".join(cells) + f" | {'-' if mib is None else mib >> 10} | {why} |")
    return o + [""]


def self_test():
    vocab = {(c, "m"): [] for c in COLUMNS if c != "update"}
    vocab.update({("update", "a"): [("X", "y")], ("update", "b"): []})

    def row(update):
        return (["P1"], {c: update if c == "update" else "m" for c in COLUMNS})

    ok = {"d": row("a"), "e": row("b")}
    values = {"d": {"X": "y"}, "e": {"X": "n"}}
    cases = (
        ((["d", "e"], values, vocab, ok), None),
        ((["d", "e"], {**values, "d": {"X": "n"}}, vocab, ok), "d: update `a` needs X=y"),
        ((["d", "e"], values, vocab, {"d": ok["d"]}), "e: domain without a row"),
        ((["d", "e"], values, vocab, {**ok, "z": row("a")}), "z: row of a domain that does not exist"),
        ((["d", "e"], values, vocab, {**ok, "e": row("zz")}), "update `zz` is not in the vocabulary"),
        ((["d", "e"], values, vocab, {**ok, "e": row("a")}), "update `b`: vocabulary value no domain uses"),
        ((["d", "e"], values, {**vocab, ("update", "a"): [("NOPE", "y")]}, ok), "symbol NOPE does not exist"),
    )
    bad = []
    for args, expected in cases:
        got = lint(*args)
        if expected is None and got or expected and not any(expected in e for e in got):
            bad.append(f"constraints: expected {expected!r}, got {got}")
    if unserved({"d": (["P1", "P2"], row("a")[1])})[:1] != ["P3"]:
        bad.append("constraints: unserved profiles wrong")
    return bad + self_test_pt()


def self_test_pt():
    bad = []
    cell = lambda pt, hv="n", hard="y": {"PT_PROTECTION": pt, "HV": hv, "SECURITY_HARDENED": hard}
    ok = {"d": {"riscv64": "none-isa", "aarch64": "none-hv", "x86_64": "key"}}
    cfg = {("d", "riscv64"): cell("n"), ("d", "aarch64"): cell("n", "y"), ("d", "x86_64"): cell("y")}
    cases = (
        (ok, cfg, None),
        ({"d": {**ok["d"], "x86_64": "none-isa"}}, cfg, "`none-isa` but the ISA has a key"),
        ({"d": {**ok["d"], "riscv64": "key"}}, cfg, "`key` but its preset yields PT_PROTECTION=n"),
        (ok, {**cfg, ("d", "x86_64"): cell("n")}, "`key` but its preset yields PT_PROTECTION=n"),
        (ok, {**cfg, ("d", "aarch64"): cell("n", "n")}, "`none-hv` needs a key ISA, HV=y"),
        (ok, {**cfg, ("d", "aarch64"): cell("y", "y")}, "`none-hv` needs a key ISA, HV=y"),
        ({"d": {**ok["d"], "riscv64": "off"}}, cfg, "is Hardened and says nothing"),
        ({"d": {**ok["d"], "riscv64": "off"}}, {**cfg, ("d", "riscv64"): cell("n", hard="n")}, None),
        ({"d": {**ok["d"], "riscv64": "off"}}, {**cfg, ("d", "riscv64"): cell("y", hard="n")}, "`off` but its preset yields PT_PROTECTION=y"),
        ({"d": {**ok["d"], "riscv64": "maybe"}}, cfg, "is not one of"),
        ({}, cfg, "domain without a ptprot row"),
    )
    for table, values, expected in cases:
        got = lint_ptprot(["d"], values, table)
        if expected is None and got or expected and not any(expected in e for e in got):
            bad.append(f"ptprot: expected {expected!r}, got {got}")
    gib = 1 << 30
    if (table_pages(gib, 4096, 3), table_pages(64 * gib, 4096, 3), table_pages(gib, 4096, 4)) != (3, 66, 5):
        bad.append("pool: the table count differs from the cases of tests/host/mm-tests/src/pt_funnel.rs")
    cfgp = {"PAGE_SHIFT": "12", "NR_CPUS": "64", "MAX_TASKS": "4096", "KERNEL_STACK_SIZE_KB": "32", "PT_POOL_MARGIN": "64",
            "PT_PROTECTION": "y", "PT_POOL_PAGES": "512"}
    scale = [("RAM_SIZE", "mm", 4 << 20, "gap", "t", "t"), ("MAX_TASKS", "s", 65536, "gap", "t", "t"),
             ("NR_CPUS", "s", 1024, "gap", "t", "t"), ("PT_POOL_PAGES", "mm", 8192, "ok", "t", "t")]
    if pool_reach("x86_64", cfgp) >= 512 or pool_reach("x86_64", {**cfgp, "PT_POOL_PAGES": "8192"}) < 4096:
        bad.append("pool: the reach of a pool does not follow its size")
    for pool, want in (("512", "cannot map 4096 GiB"), ("8192", None)):
        got = lint_pool({("server", "x86_64"): {**cfgp, "PT_POOL_PAGES": pool}}, scale, {})
        if want is None and got or want and not any(want in e for e in got):
            bad.append(f"pool: a default of {pool} pages gave {got}")
    if not any("target is" in e for e in lint_pool({("server", "x86_64"): {**cfgp, "PT_POOL_PAGES": "8192"}},
                                                    scale[:3] + [("PT_POOL_PAGES", "mm", 1024, "ok", "t", "t")], {})):
        bad.append("pool: a target below the ceilings' need passed")
    desk = {("desktop", "x86_64"): {**cfgp, "MAX_TASKS": "1024"}}
    for pool, ram, want in (("512", {"desktop": (512 << 10, "t")}, "cannot map 512 GiB"),
                            ("8192", {"desktop": (512 << 10, "t")}, None),
                            ("8192", {}, "no ptram row"),
                            ("8192", {"desktop": (1 << 10, "t"), "ghost": (1 << 10, "t")}, "ghost: ptram row of a domain")):
        got = lint_pool({k: {**v, "PT_POOL_PAGES": pool} for k, v in desk.items()}, scale, ram)
        if want is None and got or want and not any(want in e for e in got):
            bad.append(f"pool: a {pool}-page desktop with {ram} gave {got}")
    if lint_pool({("desktop", "x86_64"): {**desk[("desktop", "x86_64")], "PT_PROTECTION": "n"}}, scale, {}):
        bad.append("pool: a cell without PT_PROTECTION was judged")
    return bad
