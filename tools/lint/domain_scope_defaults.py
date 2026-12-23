# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Default checks of the domain model that read the Kconfig tree.

allow-list defaults: a bool or tristate whose `default y` is guarded by a
negated USE_* / PRESET_* symbol, or follows a `default n if <USE_* /
PRESET_* guard>` with no USE_* / PRESET_* symbol in its own condition, is on
in every domain nobody
excluded, including the ones added later. The default names the domains that
get the feature instead. domain_scope_defaults_debt.tsv lists what still is
written the other way; a row the tree no longer carries is an error.

default-dead: a symbol with a `default y` that is off in every preset on every
ISA (the board axis stays at its default) is a protection or feature no domain
reaches. The `optin` rows of domain_scope.tsv say which are opt-in on purpose;
a pattern that matches no such symbol is an error.

Called by tools/lint/domain_scope_lint.py (the gate's `domain matrix` lint).
"""

import fnmatch
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEBT = os.path.join(HERE, "domain_scope_defaults_debt.tsv")
KEYS = ("USE_", "PRESET_")
KINDS = ("negated", "bare-after-n")


def load_debt(path=DEBT):
    out = set()
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            row = tuple(line.rstrip("\n").split("\t"))
            if len(row) != 3 or row[1] not in KINDS or not all(row):
                raise SystemExit(f"domain_scope_defaults: {path}:{n}: want symbol, kind ({'/'.join(KINDS)}), why")
            out.add(row[:2])
    return out


def negated_keys(expr, neg=False):
    from kconfiglib import AND, NOT, OR, Symbol

    if isinstance(expr, Symbol):
        return [expr.name] if neg and expr.name.startswith(KEYS) else []
    if isinstance(expr, tuple):
        if expr[0] == NOT:
            return negated_keys(expr[1], not neg)
        if expr[0] in (AND, OR):
            return negated_keys(expr[1], neg) + negated_keys(expr[2], neg)
    return []


def keyed(expr):
    from kconfiglib import Symbol, expr_items

    return any(isinstance(i, Symbol) and i.name.startswith(KEYS) for i in expr_items(expr))


def deny_list_defaults(kconf):
    """{(symbol, kind)} of every bool / tristate written as a deny list."""
    from kconfiglib import BOOL, TRISTATE, expr_str

    found = set()
    for sym in kconf.unique_defined_syms:
        if sym.orig_type not in (BOOL, TRISTATE):
            continue
        for node in sym.nodes:
            excluded = False
            for value, cond in node.orig_defaults:
                if expr_str(value) == "n" and keyed(cond):
                    excluded = True
                elif expr_str(value) == "y":
                    if negated_keys(cond):
                        found.add((sym.name, "negated"))
                    elif excluded and not keyed(cond):
                        found.add((sym.name, "bare-after-n"))
    return found


def lint_allow_list(kconf, debt):
    found = deny_list_defaults(kconf)
    errors = [f"{n}: default y written as a deny list ({k}); name the domains that get it"
              for n, k in sorted(found - debt)]
    errors += [f"{n}: debt row `{k}` no longer matches a default" for n, k in sorted(debt - found)]
    return errors


def on_anywhere(kconf, isa_choice, presets):
    """{symbol name} on by default under some (ISA, preset)."""
    from kconfiglib import BOOL, TRISTATE

    on = set()
    syms = [s for s in kconf.unique_defined_syms if s.orig_type in (BOOL, TRISTATE)]
    for isa in isa_choice.syms:
        for preset in presets:
            with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
                f.write(f"CONFIG_{isa.name}=y\nCONFIG_{preset}=y\n")
                path = f.name
            try:
                kconf.load_config(path)
            finally:
                os.unlink(path)
            on.update(s.name for s in syms if s.str_value in ("y", "m"))
    return on


def default_dead(kconf, isa_choice, presets):
    """Names of the symbols with a `default y` that no (ISA, preset) turns on."""
    from kconfiglib import BOOL, TRISTATE, expr_str

    on = on_anywhere(kconf, isa_choice, presets)
    return {s.name for s in kconf.unique_defined_syms
            if s.orig_type in (BOOL, TRISTATE) and s.name not in on
            and any(expr_str(v) in ("y", "m") for n in s.nodes for v, _ in n.orig_defaults)}


def lint_dead(dead, optin):
    """optin is [(family, [glob])]; a symbol matched by none is an error, a glob that matches no dead symbol too."""
    errors = []
    covered = set()
    for fam, globs in optin:
        for glob in globs:
            hits = {d for d in dead if fnmatch.fnmatchcase(d, glob)}
            covered |= hits
            if not hits:
                errors.append(f"{fam}: opt-in pattern {glob} matches no default-dead symbol")
    errors += [f"{d}: default y but off in every preset on every ISA; add the domains that get it "
               "or an `optin` row in domain_scope.tsv" for d in sorted(dead - covered)]
    return errors


def self_test():
    from kconfiglib import Kconfig

    base = """
choice
    prompt "ISA"
    default ARCH_A
config ARCH_A
    bool "A"
config ARCH_B
    bool "B"
endchoice
config PRESET_X
    bool "X"
config USE_X
    def_bool PRESET_X
config PRESET_Y
    bool "Y"
config OFF
    bool "Off"
"""
    cases = (
        ("config F\n\tbool \"F\"\n\tdefault y if USE_X\n", set()),
        ("config F\n\tbool \"F\"\n\tdefault y if !USE_X\n", {("F", "negated")}),
        ("config F\n\tbool \"F\"\n\tdefault n if USE_X\n\tdefault y\n", {("F", "bare-after-n")}),
        ("config F\n\tbool \"F\"\n\tdefault y\n", set()),
        ("config F\n\tbool \"F\"\n\tdefault n if HWCLASS_Q\n\tdefault y\n", set()),
        ("config F\n\tbool \"F\"\n\tdefault n if USE_X\n\tdefault y if ARCH_A\n", {("F", "bare-after-n")}),
        ("config F\n\tbool \"F\"\n\tdefault n if USE_X\n\tdefault y if PRESET_Y\n", set()),
    )
    bad = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "Kconfig")
        for body, want in cases:
            with open(path, "w", encoding="utf-8") as f:
                f.write(base + body)
            got = deny_list_defaults(Kconfig(path, warn_to_stderr=False))
            if got != want:
                bad.append(f"deny list: {body!r} gave {sorted(got)}, want {sorted(want)}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(base + "config F\n\tbool \"F\"\n\tdefault y if USE_X\nconfig D\n\tbool \"D\"\n"
                    "\tdepends on OFF\n\tdefault y\nconfig E\n\tbool \"E\"\n\tdefault y if ARCH_B\n")
        kconf = Kconfig(path, warn_to_stderr=False)
        dead = default_dead(kconf, kconf.syms["ARCH_A"].choice, ["PRESET_X", "PRESET_Y"])
        if dead != {"D"}:
            bad.append(f"default-dead gave {sorted(dead)}, want ['D']")
        if lint_dead(dead, []) == [] or lint_dead(dead, [("f", ["D"])]) != []:
            bad.append("an optin row did not cover a default-dead symbol")
        if not any("matches no" in e for e in lint_dead(dead, [("f", ["D", "NOSUCH"])])):
            bad.append("a stale optin pattern passed")
        if lint_allow_list(kconf, {("F", "negated")}) == []:
            bad.append("a stale debt row passed")
    return bad
