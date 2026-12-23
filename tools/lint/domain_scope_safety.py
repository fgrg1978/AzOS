#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Safety defaults name every control domain or say why not.

The control domains are robot, industrial and automotive (CONTROL_DOMAIN in
config/axes/Kconfig.use). A default, `select` or `imply` condition that names
one or two of them (PRESET_*, USE_*, EXT_ROBOT) leaves the other out; the
symbol then fails this lint unless the three are all named by its conditions
together or tools/lint/domain_scope_safety.tsv holds a row naming the symbol,
the domains it leaves out and the reason. Conditions that name only the robot
(the robot extension and its parameters) are the robot family's own
(domain_scope.tsv). A row that no longer matches a symbol, or names other
domains than the ones left out, is an error.

Called by tools/lint/domain_scope_lint.py (the gate's `domain matrix` lint).
"""

import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "domain_scope_safety.tsv")
DOMAINS = ("robot", "industrial", "automotive")
SYMBOL_DOMAIN = {"CONTROL_DOMAIN": set(DOMAINS), "EXT_ROBOT": {"robot"}}
for _d in DOMAINS:
    SYMBOL_DOMAIN["PRESET_" + _d.upper()] = {_d}
    SYMBOL_DOMAIN["USE_" + _d.upper()] = {_d}
KEYS = ("USE_", "PRESET_")


def load(path=DATA):
    out = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            row = line.rstrip("\n").split("\t")
            if len(row) != 3 or not all(row) or not set(row[1].split(",")) <= set(DOMAINS):
                raise SystemExit(f"domain_scope_safety: {path}:{n}: want symbol, left-out domains "
                                 f"({'/'.join(DOMAINS)}, comma-separated), reason, tab-separated")
            out[row[0]] = (frozenset(row[1].split(",")), row[2])
    return out


def _names(expr):
    from kconfiglib import Symbol, expr_items

    return {i.name for i in expr_items(expr) if isinstance(i, Symbol)}


def conditions(node):
    from kconfiglib import Choice

    conds = [c for _, c in node.orig_defaults] + [c for _, c in node.orig_selects]
    if not isinstance(node.item, Choice):
        conds += [c for _, c in node.orig_implies]
    return conds


def named_domains(kconf):
    """{symbol or choice name: (domains its default conditions name, True when
    every condition that names the robot has no other domain-like key)}."""
    from kconfiglib import Choice

    found = {}
    for node in kconf.node_iter():
        item = node.item
        if isinstance(item, Choice):
            name = "choice:" + (item.name or item.syms[0].name)
        elif hasattr(item, "orig_type") and item.name:
            name = item.name
        else:
            continue
        for cond in conditions(node):
            names = _names(cond)
            doms = set().union(*(SYMBOL_DOMAIN.get(n, set()) for n in names)) if names else set()
            if not doms:
                continue
            others = {n for n in names if n.startswith(KEYS) and n not in SYMBOL_DOMAIN}
            have, robot_only = found.get(name, (set(), True))
            found[name] = (have | doms, robot_only and doms == {"robot"} and not others)
    return found


def violations(kconf):
    """{name: left-out domains} for every symbol that names some control domains and not all."""
    out = {}
    for name, (doms, robot_only) in named_domains(kconf).items():
        if len(doms) == len(DOMAINS) or (doms == {"robot"} and robot_only):
            continue
        out[name] = frozenset(DOMAINS) - doms
    return out


def lint(kconf, allowed):
    errors = []
    found = violations(kconf)
    for name, left in sorted(found.items()):
        row = allowed.get(name)
        if row is None:
            errors.append(f"{name}: its defaults leave {', '.join(sorted(left))} out of the control domains; "
                          "name every domain (CONTROL_DOMAIN) or give a row in domain_scope_safety.tsv")
        elif row[0] != left:
            errors.append(f"{name}: the row leaves out {','.join(sorted(row[0]))}, the defaults leave out "
                          f"{','.join(sorted(left))}")
    errors += [f"{n}: row in domain_scope_safety.tsv, and the symbol's defaults leave no control domain out"
               for n in sorted(set(allowed) - set(found))]
    return errors


def self_test():
    from kconfiglib import Kconfig

    base = """
config PRESET_ROBOT
    bool "R"
config PRESET_INDUSTRIAL
    bool "I"
config PRESET_AUTOMOTIVE
    bool "A"
config PRESET_SERVER
    bool "S"
config USE_ROBOT
    def_bool PRESET_ROBOT
config CONTROL_DOMAIN
    def_bool PRESET_ROBOT || PRESET_INDUSTRIAL || PRESET_AUTOMOTIVE
"""
    all3 = frozenset(DOMAINS)
    cases = (
        ("default y if CONTROL_DOMAIN", {}),
        ("default y if PRESET_ROBOT || PRESET_INDUSTRIAL || PRESET_AUTOMOTIVE", {}),
        ("default y if PRESET_ROBOT || PRESET_INDUSTRIAL", {"F": frozenset({"automotive"})}),
        ("default y if PRESET_ROBOT || PRESET_INDUSTRIAL\n\tdefault y if PRESET_AUTOMOTIVE", {}),
        ("default y if PRESET_INDUSTRIAL", {"F": frozenset({"robot", "automotive"})}),
        ("default y if USE_ROBOT && PRESET_SERVER", {"F": all3 - {"robot"}}),
        ("default y if USE_ROBOT", {}),
        ("default y if PRESET_ROBOT", {}),
        ("default n if PRESET_SERVER", {}),
        ("select OTHER if PRESET_ROBOT || PRESET_INDUSTRIAL", {"F": frozenset({"automotive"})}),
    )
    bad = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "Kconfig")
        for body, want in cases:
            with open(path, "w", encoding="utf-8") as f:
                f.write(base + f"config OTHER\n\tbool \"O\"\nconfig F\n\tbool \"F\"\n\t{body}\n")
            got = violations(Kconfig(path, warn_to_stderr=False))
            if got != want:
                bad.append(f"safety defaults: {body!r} gave {got}, want {want}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(base + "config F\n\tbool \"F\"\n\tdefault y if PRESET_ROBOT || PRESET_INDUSTRIAL\n")
        kconf = Kconfig(path, warn_to_stderr=False)
        left = frozenset({"automotive"})
        if not lint(kconf, {}):
            bad.append("a default that forgets a domain passed")
        if lint(kconf, {"F": (left, "t")}):
            bad.append("a default with its row failed")
        if not lint(kconf, {"F": (frozenset({"robot"}), "t")}):
            bad.append("a row for the wrong domain passed")
        if not lint(kconf, {"F": (left, "t"), "GONE": (left, "t")}):
            bad.append("a stale row passed")
        with open(path, "w", encoding="utf-8") as f:
            f.write(base + "choice\n\tprompt \"C\"\n\tdefault C1 if PRESET_ROBOT || PRESET_INDUSTRIAL\n"
                    "config C1\n\tbool \"1\"\nconfig C2\n\tbool \"2\"\nendchoice\n")
        if violations(Kconfig(path, warn_to_stderr=False)) != {"choice:C1": left}:
            bad.append("a choice default that forgets a domain passed")
    return bad
