#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The domain matrix: which Kconfig options exist in which domain, generated.

A domain is a PRESET (the USE axis is derived from it one to one) with the
HWCLASS that preset yields. For every user-visible bool / tristate option and
choice, and for every domain:

    AVAILABLE  the option's dependencies can be satisfied under that domain
    DEFAULT    its value in the config the domain's preset alone yields
    FORBIDDEN  its dependencies exclude the domain (not available)

AVAILABLE is a reachability analysis over the dependency graph, not a SAT
solve: each symbol is taken to be independently switchable, the PRESET and
HWCLASS choices are fixed to the domain, and every other axis, the ISA, the
board and the extensions stay free. It therefore never reports an option as
forbidden that some configuration can enable, and may report one as available
that no single configuration enables together with another.

The output is deterministic. Documentation/domain-matrix.md is this script's
output and nothing else; edit the Kconfig fragments and regenerate.

    python3 tools/build/gen_domain_matrix.py             write the matrix
    python3 tools/build/gen_domain_matrix.py --check     exit 1 when the committed
                                                   matrix is stale (a gate row,
                                                   tools/gate/gate_tier.sh n0)
    python3 tools/build/gen_domain_matrix.py --self-test
                                                   canaries on a synthetic tree
"""

import argparse
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import domain_constraints  # noqa: E402
import domain_scope_limits as limits  # noqa: E402
import gen_feature_matrix as fm  # noqa: E402

ROOT = azos_tools.ROOT
OUT = os.path.join("Documentation", "domain-matrix.md")
REGEN = "python3 tools/build/gen_domain_matrix.py"

N, Y, NY = frozenset([0]), frozenset([1]), frozenset([0, 1])
ON, AVAIL, NO = "●", "○", "—"


def domain_name(sym_name):
    return sym_name[len("PRESET_"):].lower().replace("_", "-")


def solve(kconf, fixed):
    """{symbol: set of values 0/1 it can take} with the symbols in `fixed`
    ({name: N or Y}) held. Least fixed point: a value is added when a prompt,
    a default, a select or an imply can produce it under the values reachable
    so far, so a dependency chain through a promptless symbol is followed."""
    from kconfiglib import AND, BOOL, NOT, OR, Choice, Symbol, TRISTATE

    syms = [s for s in kconf.unique_defined_syms if s.type in (BOOL, TRISTATE)]
    poss = {s: fixed.get(s.name, N) for s in syms}

    def ev(e):
        if e is kconf.y:
            return Y
        if e is kconf.n:
            return N
        if isinstance(e, Symbol):
            return poss.get(e, N) if e.type in (BOOL, TRISTATE) else NY
        if isinstance(e, Choice):
            return NY if any(n.prompt and 1 in ev(n.prompt[1]) for n in e.nodes) else N
        op = e[0]
        if op == NOT:
            return frozenset(1 - x for x in ev(e[1]))
        if op == AND:
            return frozenset(x & y for x in ev(e[1]) for y in ev(e[2]))
        if op == OR:
            return frozenset(x | y for x in ev(e[1]) for y in ev(e[2]))
        return NY

    free = [s for s in syms if s.name not in fixed]
    changed = True
    while changed:
        changed = False
        for s in free:
            new = set(poss[s])
            if any(n.prompt and 1 in ev(n.prompt[1]) for n in s.nodes):
                new.add(1)
            for val, cond in s.defaults:
                c = ev(cond)
                if 1 in c:
                    new |= ev(val)
                    if c == Y:
                        break
            if 1 in ev(s.rev_dep):
                new.add(1)
            if 1 in ev(s.weak_rev_dep) and 1 in ev(s.direct_dep):
                new.add(1)
            if new != poss[s]:
                poss[s] = frozenset(new)
                changed = True
    return poss, ev


def sym_available(sym, poss, ev):
    """Whether `sym` (any type) can be present in the domain `poss` was solved for."""
    from kconfiglib import BOOL, TRISTATE

    if sym.type in (BOOL, TRISTATE):
        return 1 in poss[sym]
    prompts = [n.prompt[1] for n in sym.nodes if n.prompt]
    if prompts:
        return any(1 in ev(c) for c in prompts)
    return 1 in ev(sym.direct_dep)


def choice_available(choice, ev):
    return any(n.prompt and 1 in ev(n.prompt[1]) for n in choice.nodes)


def domain_fixed(kconf, preset):
    """The symbols held for a domain: its PRESET member on, the others off, and
    the HWCLASS member that preset yields on, the others off."""
    import kconfiglib

    pre = kconf.syms["PRESET_GENERIC"].choice
    hw = kconf.syms["HWCLASS_SBC"].choice
    with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
        f.write(f"CONFIG_{preset}=y\n")
        path = f.name
    try:
        kconf.load_config(path)
    finally:
        os.unlink(path)
    hwsel = hw.selection.name
    fixed = {s.name: (Y if s.name == preset else N) for s in pre.syms}
    fixed.update({s.name: (Y if s.name == hwsel else N) for s in hw.syms})
    return fixed, hwsel


def analyse(root, pins=None):
    """The whole model for the Kconfig tree under `root`.

    Returns (domains, rows) where domains is [(name, preset symbol, hwclass
    symbol)] and rows is [(group, kind, name, prompt, {domain: (available,
    default)})]; group is (file, menu path). `pins`, {domain: {symbol name:
    N}}, forces symbols off in a domain (the scope lint uses it to find root
    causes). Returns also the kconf and, per domain, (availability by item id, defaults
    by item id, reachable values by symbol, the evaluator)."""
    import kconfiglib
    from kconfiglib import Choice

    cwd = os.getcwd()
    saved = {k: os.environ.pop(k, None) for k in ("srctree", "KCONFIG_CONFIG")}
    os.chdir(root)
    try:
        kconf = kconfiglib.Kconfig("Kconfig", warn_to_stderr=False)
        groups = fm.collect(kconf)
        axes = set()
        for anchor in ("PRESET_GENERIC", "HWCLASS_SBC"):
            ch = kconf.syms[anchor].choice
            axes.add(id(ch))
            axes.update(id(s) for s in ch.syms)
        groups = {g: [r for r in items if id(r[1]) not in axes] for g, items in groups.items()}
        presets = [s.name for s in kconf.syms["PRESET_GENERIC"].choice.syms]
        domains, per = [], {}
        for p in presets:
            fixed, hwsel = domain_fixed(kconf, p)
            dname = domain_name(p)
            defaults = {id(s): s.str_value for s in kconf.unique_defined_syms}
            defaults.update({id(it): fm.value_of(it)
                             for rows in groups.values() for _, it, _ in rows})
            fixed_pins = dict(fixed)
            fixed_pins.update((pins or {}).get(dname, {}))
            poss, ev = solve(kconf, fixed_pins)
            avail = {}
            for rows in groups.values():
                for _, it, _ in rows:
                    if isinstance(it, Choice):
                        avail[id(it)] = choice_available(it, ev)
                    else:
                        avail[id(it)] = 1 in poss[it]
            domains.append((dname, p, hwsel))
            per[dname] = (avail, defaults, poss, ev)
        rows = []
        for (fn, menus), items in groups.items():
            for key, it, prompt in items:
                cells = {}
                for dname, _, _ in domains:
                    avail, defaults = per[dname][:2]
                    cells[dname] = (avail[id(it)], defaults[id(it)])
                prefix = ""
                if isinstance(it, Choice):
                    prefix = fm.common_prefix([s.name for s in it.syms])
                rows.append(((fn, menus), key, it, prompt, cells, prefix))
        return domains, rows, kconf, per
    finally:
        os.chdir(cwd)
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


def cell(avail, value, prefix, is_choice):
    if not avail:
        return NO
    if is_choice:
        sel = value[len(prefix):] if value.startswith(prefix) else value
        return f"{ON} {sel}" if value != "n" else AVAIL
    return ON if value in ("y", "m") else AVAIL


def render(root, tables=None):
    from kconfiglib import Choice

    tables = tables or (limits.load_axes(), limits.load_scale())
    domains, rows, kconf, per = analyse(root)
    names = [d[0] for d in domains]
    # The defaults of a domain must be reachable in it; a violation is a
    # fault in the analysis, not in the tree.
    for g, key, it, prompt, cells, prefix in rows:
        for d, (a, v) in cells.items():
            if not a and v not in ("n", ""):
                raise SystemExit(f"gen_domain_matrix: {getattr(it, 'name', prompt)} is "
                                 f"{v} by default in {d} but its dependencies say unavailable")

    def is_ch(it):
        return isinstance(it, Choice)

    n_rows = len(rows)
    stats = {d: [0, 0, 0] for d in names}  # available, default on, forbidden
    only = {d: [] for d in names}          # available in exactly this domain
    only_on = {d: [] for d in names}       # default-on in exactly this domain
    for g, key, it, prompt, cells, prefix in rows:
        label = ("choice " if is_ch(it) else "") + (it.name or prompt)
        av = [d for d in names if cells[d][0]]
        on = [d for d in names if cells[d][0] and (cells[d][1] not in ("n", ""))]
        for d in names:
            a, v = cells[d]
            if not a:
                stats[d][2] += 1
            else:
                stats[d][0] += 1
                if v not in ("n", ""):
                    stats[d][1] += 1
        if len(av) == 1:
            only[av[0]].append(label)
        if len(on) == 1 and len(av) > 1:
            only_on[on[0]].append(label)

    o = [
        "<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->",
        "<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->",
        f"<!-- Generated by {REGEN}; edit the Kconfig fragments, not this file. -->",
        "# Domain matrix",
        "",
        "Which options exist in which domain, and which of them a domain turns on.",
        "",
        "## Rules",
        "",
        "- Every feature is configurable in Kconfig: it has its own symbol, and a build",
        "  that does not ask for it does not contain it.",
        "- Nothing is on generically. A preset turns a feature on only with",
        "  `default y if <preset>` and a stated reason.",
        "- A domain-specific feature exists only in its domain. For example the e-stop and",
        "  its whole family (the e-stop ingress, the AZES frames, the UART bridge, the",
        "  dead-man, the actuation and motor control, flight) exist only in the robot",
        "  domain. `tools/lint/domain_scope_lint.py` checks the families listed in",
        "  `tools/lint/domain_scope.tsv` against this analysis.",
        "- A default names the domains that get a feature (`default y if USE_DESKTOP`), never",
        "  the ones that do not (`default y if !USE_ROBOT`): a domain added later would get it.",
        "  A `default y` that no preset turns on, on any ISA, is listed as opt-in in",
        "  `domain_scope.tsv` or the lint fails (`tools/lint/domain_scope_defaults.py`).",
        "- A numeric limit belongs to one axis: a per-program ceiling follows `USE_*`, machine",
        "  capacity `HWCLASS_*` and the RAM size, a timing bound `RT_*`",
        "  (`tools/lint/domain_scope_limits.tsv`).",
        "",
        "## How to read it",
        "",
        "A domain is a preset, which derives the USE axis one to one, together with the",
        "hardware class that preset yields. Every user-visible switch (a bool or tristate",
        "with a prompt) and every choice is one row, grouped by the Kconfig file and menu",
        "that define it; the PRESET and HWCLASS choices themselves are the domains.",
        "",
        "| Mark | Meaning |",
        "|---|---|",
        f"| {ON} | on by default in the domain (the value the preset alone yields) |",
        f"| {AVAIL} | available, off by default: its dependencies can be satisfied in the domain |",
        f"| {NO} | not available: its dependencies exclude the domain |",
        "",
        "For a choice the cell is the default member (the prefix its members share is",
        f"dropped), or {AVAIL} when no member is selected.",
        "",
        "An option is available when it can take the value `y` in the domain: its prompt",
        "is visible, or a default, a `select` or an `imply` gives it `y`. A hidden option",
        "whose default is `y` is therefore on by default there, though no one can switch it.",
        "",
        "Availability is a reachability analysis over the dependency graph. The preset and",
        "the hardware class are fixed to the domain; the ISA, the board, the extensions and",
        "every other axis stay free, and each option is taken as switchable on its own, so",
        f"{NO} is exact (no configuration enables it in the domain) while {AVAIL} may include",
        "an option that excludes another one. The default is what Kconfig yields for a",
        "`.config` that sets the preset alone (the default ISA, riscv64).",
        "",
        f"The file is generated by `{REGEN}`, which `--check` compares against the",
        "Kconfig tree. The per-defconfig view is [os-feature-matrix.md](os-feature-matrix.md);",
        "how options and presets work is in [config.md](config.md).",
        "",
        "## Domains",
        "",
        "| Domain | Preset | Hardware class |",
        "|---|---|---|",
    ]
    for d, p, hw in domains:
        o.append(f"| {d} | {p} | {hw} |")
    o += ["", f"Options and choices: {n_rows}. Domains: {len(domains)}.", "",
          "## Summary per domain", "",
          "| Domain | Available | On by default | Not available | Only here |",
          "|---|---|---|---|---|"]
    for d in names:
        a, on, no = stats[d]
        o.append(f"| {d} | {a} | {on} | {no} | {len(only[d])} |")
    o += ["", "### Domain-specific features", "",
          "Available in exactly one domain:", ""]
    any_only = False
    for d in names:
        if only[d]:
            any_only = True
            o.append(f"- {d} ({len(only[d])}): " + ", ".join(f"`{x}`" if " " not in x else fm.esc(x)
                                                         for x in sorted(only[d])))
    if not any_only:
        o.append("- none")
    o += ["", "On by default in exactly one domain, available in others:", ""]
    any_on = False
    for d in names:
        if only_on[d]:
            any_on = True
            o.append(f"- {d} ({len(only_on[d])}): " + ", ".join(f"`{x}`" if " " not in x else fm.esc(x)
                                                           for x in sorted(only_on[d])))
    if not any_on:
        o.append("- none")
    o.append("")
    o += render_limits(kconf, domains, *tables)
    if tables[0]:
        o += domain_constraints.render(domain_constraints.load()[1])
        o += domain_constraints.render_pt(*domain_constraints.load_ptprot(),
                                          domain_constraints.pt_inputs(kconf, domains, config_values),
                                          domain_constraints.load_ptram(tables[1]))

    by_group = {}
    for g, key, it, prompt, cells, prefix in rows:
        by_group.setdefault(g, []).append((key, it, prompt, cells, prefix))
    for fn in sorted({g[0] for g in by_group}):
        o += [f"## {fn}", ""]
        for menus in sorted(m for (f, m) in by_group if f == fn):
            if menus:
                o += ["### " + " / ".join(fm.esc(m) for m in menus), ""]
            o.append("| Symbol | Prompt | " + " | ".join(names) + " |")
            o.append("|---|---|" + "---|" * len(names))
            for key, it, prompt, cells, prefix in sorted(by_group[(fn, menus)], key=lambda r: r[0]):
                name = ("choice " + (f"`{it.name}`" if it.name else "")).strip() if is_ch(it) \
                    else f"`{it.name}`"
                cs = [cell(*cells[d], prefix, is_ch(it)) for d in names]
                o.append(f"| {name} | {fm.esc(prompt)} | " + " | ".join(cs) + " |")
            o.append("")
    while o and o[-1] == "":
        o.pop()
    return "\n".join(o) + "\n"


def config_values(kconf, lines, names):
    """{symbol: value} of `names` in the config that sets `lines` (CONFIG_X=y) alone."""
    with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
        f.write("".join(f"CONFIG_{x}=y\n" for x in lines))
        path = f.name
    try:
        kconf.load_config(path)
    finally:
        os.unlink(path)
    return {n: kconf.syms[n].str_value for n in names}


def render_limits(kconf, domains, axes, scale):
    """Markdown of the limits section: server ceilings, per-domain defaults, board differences."""
    if not axes:
        return []
    names = sorted(axes)
    isas = [s.name for s in kconf.syms["ARCH_RISCV64"].choice.syms]
    short = [i[len("ARCH_"):].lower() for i in isas]
    values = {(d, i): config_values(kconf, [i, p], names + [s[0] for s in scale])
              for d, p, _ in domains for i in isas}
    o = ["## Limits", "",
         "Every numeric limit of `config/limits/Kconfig.limits` with its axis and the value each",
         "domain's preset yields. A cell with three values is riscv64 / aarch64 / x86_64 where the",
         "ISA changes it. Axis: program = `USE_*`, machine = `HWCLASS_*` and the RAM size, timing = `RT_*`",
         "(`tools/lint/domain_scope_limits.tsv`).", "",
         "### Server ceilings", "",
         "Ceilings that have to move together for a large machine (`tools/lint/domain_scope_scale.tsv`).",
         "A target is the range maximum a server build must be able to configure; `gap` means the range",
         "does not reach it yet.", "",
         "| Symbol | Area | Server default (riscv64) | Range max | Target | Status | Basis |", "|---|---|---|---|---|---|---|"]
    for name, area, target, status, basis, _ in scale:
        sym = kconf.syms[name]
        shown = values[("server", isas[0])][name] if ("server", isas[0]) in values else "-"
        o.append(f"| `{name}` | {area} | {shown} | {limits.range_max(sym)} | "
                 f"{'open' if target is None else target} | {status} | {basis} |")
    names_d = [d for d, _, _ in domains]
    o += ["", "### Defaults per domain", "",
          "| Symbol | Axis | " + " | ".join(names_d) + " |", "|---|---|" + "---|" * len(names_d)]
    for n in names:
        cells = []
        for d in names_d:
            vs = [values[(d, i)][n] for i in isas]
            cells.append(vs[0] if len(set(vs)) == 1 else "/".join(vs))
        o.append(f"| `{n}` | {axes[n]} | " + " | ".join(cells) + " |")
    o += ["", f"Columns of the ISA variants: {' / '.join(short)}.", "", "### Board differences", "",
          "Limits whose default differs from the QEMU board of the same ISA, for the generic preset.", "",
          "| Board | ISA | Symbol | QEMU | Board |", "|---|---|---|---|---|"]
    boards = [b.name for b in kconf.syms["BOARD_QEMU"].choice.syms if b.name != "BOARD_QEMU"]
    watched = names + [s[0] for s in scale]
    for b in boards:
        for i, isa in zip(short, isas):
            got = config_values(kconf, [isa, "PRESET_GENERIC", b], watched + [b])
            if got.pop(b) != "y":
                continue
            base = config_values(kconf, [isa, "PRESET_GENERIC"], watched)
            for n in sorted(set(watched)):
                if got[n] != base[n]:
                    o.append(f"| {b} | {i} | `{n}` | {base[n]} | {got[n]} |")
    return o + [""]


def check(text, path, quiet=False):
    """0 when `path` holds exactly `text`; else 1 with the first difference."""
    say = (lambda *_: None) if quiet else print
    shown = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
    try:
        with open(path, encoding="utf-8") as f:
            have = f.read()
    except OSError:
        say(f"gen_domain_matrix: {shown} is missing; run {REGEN}")
        return 1
    if have == text:
        return 0
    a, b = have.split("\n"), text.split("\n")
    for i, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            say(f"gen_domain_matrix: {shown} is stale at line {i}; run {REGEN}")
            say(f"  committed: {x[:140]}")
            say(f"  generated: {y[:140]}")
            return 1
    say(f"gen_domain_matrix: {shown} is stale ({len(a)} vs {len(b)} lines); run {REGEN}")
    return 1


SELF_KCONFIG = '''mainmenu "T"
choice
\tprompt "Preset"
\tdefault PRESET_GENERIC
config PRESET_GENERIC
\tbool "Generic"
config PRESET_ROBOT
\tbool "Robot"
config PRESET_SERVER
\tbool "Server"
endchoice
choice
\tprompt "HW"
\tdefault HWCLASS_SERVER if PRESET_SERVER
\tdefault HWCLASS_SBC
config HWCLASS_SBC
\tbool "SBC"
config HWCLASS_SERVER
\tbool "Server class"
endchoice
config USE_ROBOT
\tdef_bool PRESET_ROBOT
config ESTOP
\tbool "E-stop"
\tdepends on USE_ROBOT
\tdefault y
config COMMON
\tbool "Common"
config ONLY_SERVER
\tbool "Server only"
\tdepends on HWCLASS_SERVER
config ROBOT_ON
\tbool "On in the robot preset"
\tdefault y if PRESET_ROBOT
config USE_X
\tbool "Moved"
\tdepends on PRESET_ROBOT
'''


LIMITS_KCONFIG = '''choice
\tprompt "ISA"
\tdefault ARCH_RISCV64
config ARCH_RISCV64
\tbool "rv"
config ARCH_AARCH64
\tbool "a64"
endchoice
choice
\tprompt "Board"
\tdefault BOARD_QEMU
config BOARD_QEMU
\tbool "q"
config BOARD_PI
\tbool "pi"
\tdepends on ARCH_AARCH64
endchoice
config CONNS
\tint "conns"
\trange 1 100
\tdefault 64 if HWCLASS_SERVER
\tdefault 16 if BOARD_PI
\tdefault 8
config MEM
\tint "mem"
\tdefault 1 if ARCH_AARCH64
\tdefault 2
'''


def self_test():
    bad = []

    def expect(cond, what):
        if not cond:
            bad.append(what)

    def table(text):
        out = {}
        for ln in text.split("\n"):
            if ln.startswith("| `"):
                p = ln.split("|")
                out[p[1].strip().strip("`")] = [c.strip() for c in p[3:-1]]
        return out

    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(SELF_KCONFIG)
        text = render(d, ({}, []))
        t = table(text)  # columns: generic robot server
        expect(t.get("ESTOP") == [NO, ON, NO], f"ESTOP {t.get('ESTOP')}")
        expect(t.get("COMMON") == [AVAIL] * 3, f"COMMON {t.get('COMMON')}")
        expect(t.get("ONLY_SERVER") == [NO, NO, AVAIL], f"ONLY_SERVER {t.get('ONLY_SERVER')}")
        expect(t.get("ROBOT_ON") == [AVAIL, ON, AVAIL], f"ROBOT_ON {t.get('ROBOT_ON')}")
        expect("- robot (2): `ESTOP`, `USE_X`" in text, "domain-specific list")
        expect("| server | PRESET_SERVER | HWCLASS_SERVER |" in text, "representative hwclass")
        expect(text == render(d, ({}, [])), "two renders differ")
        out = os.path.join(d, "m.md")
        expect(check(text, out, quiet=True) == 1, "a missing file passed --check")
        with open(out, "w") as f:
            f.write(text)
        expect(check(text, out, quiet=True) == 0, "an identical file failed --check")
        # Canary: an option moves to another domain; the committed file is stale.
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(SELF_KCONFIG.replace("\tdepends on USE_ROBOT\n", "\tdepends on PRESET_SERVER\n"))
        moved = render(d, ({}, []))
        expect(table(moved).get("ESTOP") == [NO, NO, ON], f"moved ESTOP {table(moved).get('ESTOP')}")
        expect(check(moved, out, quiet=True) == 1, "an option moved to another domain passed --check")
        # Canary: a default changes without a dependency change.
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(SELF_KCONFIG.replace("default y if PRESET_ROBOT", "default y if PRESET_SERVER"))
        expect(check(render(d, ({}, [])), out, quiet=True) == 1, "a changed default passed --check")
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(SELF_KCONFIG + LIMITS_KCONFIG)
        import kconfiglib
        kconf = kconfiglib.Kconfig(os.path.join(d, "Kconfig"), warn_to_stderr=False)
        doms = [("generic", "PRESET_GENERIC", "HWCLASS_SBC"), ("server", "PRESET_SERVER", "HWCLASS_SERVER")]
        axes = {"CONNS": "machine", "MEM": "program"}
        text = "\n".join(render_limits(kconf, doms, axes, [("CONNS", "net", 200, "gap", "owner", "t")]))
        expect("| `CONNS` | net | 64 | 100 | 200 | gap | owner |" in text, "server ceiling row")
        expect("| `CONNS` | machine | 8 | 64 |" in text, "per-domain defaults")
        expect("| `MEM` | program | 2/1 | 2/1 |" in text, "an ISA that changes a default")
        expect("| BOARD_PI | aarch64 | `CONNS` | 8 | 16 |" in text, "a board difference")
        expect("BOARD_QEMU |" not in text.split("### Board differences")[1], "the baseline board listed")
    for b in bad:
        print("gen_domain_matrix self-test FAIL:", b)
    if not bad:
        print("gen_domain_matrix self-test ok")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when the committed matrix is stale")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    text = render(ROOT)
    out = os.path.join(ROOT, OUT)
    if args.check:
        return check(text, out)
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
