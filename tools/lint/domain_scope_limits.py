# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Axis check of the numeric limits of config/limits/Kconfig.limits.

Every integer or hex symbol of that file belongs to one axis, listed in
domain_scope_limits.tsv: a per-program ceiling is keyed on USE_*, machine
capacity on HWCLASS_* and the RAM size, a timing bound on RT_*. A default or
a range of the symbol that names a symbol of another axis, or a PRESET_*, is
an error, unless domain_scope_limits_debt.tsv lists that exact default; a
debt row the tree no longer carries is an error too, so the list only shrinks.

Called by tools/lint/domain_scope_lint.py (the gate's `domain matrix` lint).
"""

import os

LIMITS = "config/limits/Kconfig.limits"
HERE = os.path.dirname(os.path.abspath(__file__))
AXES = {"program": "USE_", "machine": "HWCLASS_", "timing": "RT_"}
OTHER_KEYS = ("USE_", "PRESET_", "HWCLASS_", "RT_")
MACHINE_SYMBOLS = ("RAM_SIZE", "MICRO_RAM_KIB")


def load(path, cols):
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            row = line.rstrip("\n").split("\t")
            if len(row) != cols or not all(c.strip() for c in row):
                raise SystemExit(f"domain_scope_limits: {path}:{n}: want {cols} tab-separated columns")
            out.append(tuple(row))
    return out


def load_axes(path=os.path.join(HERE, "domain_scope_limits.tsv")):
    axes = {}
    for name, axis in load(path, 2):
        if axis not in AXES:
            raise SystemExit(f"domain_scope_limits: {name}: axis {axis} is not one of {'/'.join(AXES)}")
        if name in axes:
            raise SystemExit(f"domain_scope_limits: {name} is classified twice")
        axes[name] = axis
    return axes


def load_debt(path=os.path.join(HERE, "domain_scope_limits_debt.tsv")):
    return set(load(path, 3))


def load_scale(path=os.path.join(HERE, "domain_scope_scale.tsv")):
    """[(symbol, area, target or None, status, basis, why)]: a server ceiling and what it must reach."""
    out = []
    for name, area, target, status, basis, why in load(path, 6):
        if status not in ("ok", "gap") or not (target == "open" or target.isdigit()):
            raise SystemExit(f"domain_scope_limits: {name}: want target a number or `open`, status ok or gap")
        out.append((name, area, None if target == "open" else int(target), status, basis, why))
    return out


def range_max(sym):
    highs = [int(h.str_value, 0) for _, h, _ in sym.ranges if h.str_value.lstrip("-").isalnum()]
    return max(highs) if highs else None


def lint_scale(kconf, scale):
    """A ceiling that cannot reach its target must say `gap`; a `gap` that reaches it must say `ok`."""
    from kconfiglib import HEX, INT

    errors = []
    for name, _, target, status, _, _ in scale:
        sym = kconf.syms.get(name)
        if sym is None:
            errors.append(f"{name}: scale row of a symbol that does not exist")
            continue
        if sym.orig_type not in (INT, HEX):
            errors.append(f"{name}: scale row of a symbol that is not an integer")
            continue
        top = range_max(sym)
        if target is None:
            continue
        if top is None:
            errors.append(f"{name}: scale row with a target but no numeric range")
        elif top < target and status == "ok":
            errors.append(f"{name}: range maximum {top} is below the target {target}; mark the row gap or raise the range")
        elif top >= target and status == "gap":
            errors.append(f"{name}: range maximum {top} reaches the target {target}; mark the row ok")
    return errors


def wrong_keys(refs, axis):
    own = AXES[axis]
    return sorted(r for r in refs
                  if (r.startswith(OTHER_KEYS) or r in MACHINE_SYMBOLS)
                  and not (r.startswith(own) or axis == "machine" and r in MACHINE_SYMBOLS))


def lint(kconf, axes, debt, path=LIMITS):
    from kconfiglib import HEX, INT, Symbol, expr_items, expr_str

    errors = []
    seen = set()
    used = set()
    for sym in kconf.unique_defined_syms:
        nodes = [n for n in sym.nodes if n.filename == path]
        if not nodes or sym.orig_type not in (INT, HEX):
            continue
        name = sym.name
        seen.add(name)
        if name not in axes:
            errors.append(f"{name}: missing limit classification")
            continue
        for node in nodes:
            for kind, props in (("range", node.orig_ranges), ("default", node.orig_defaults)):
                for prop in props:
                    refs = {i.name for e in prop for i in expr_items(e)
                            if isinstance(i, Symbol) and not i.is_constant}
                    wrong = wrong_keys(refs, axes[name])
                    if not wrong:
                        continue
                    row = (name, expr_str(prop[0]), expr_str(prop[1]))
                    if kind == "default" and row in debt:
                        used.add(row)
                        continue
                    errors.append(f"{node.filename}:{node.linenr}: {name} {kind} uses "
                                  f"{', '.join(wrong)} (expected {AXES[axes[name]]}*)")
    for name in sorted(axes.keys() - seen):
        errors.append(f"{name}: classified limit is missing from {path}")
    for name, value, cond in sorted(debt - used):
        errors.append(f"{name}: debt row `{value} if {cond}` no longer matches a default")
    return errors


def self_test_scale():
    import tempfile
    from kconfiglib import Kconfig

    source = 'config CPUS\n    int "Cpus"\n    range 1 64\n'
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "Kconfig")
        with open(path, "w", encoding="utf-8") as f:
            f.write(source)
        kconf = Kconfig(path, warn_to_stderr=False)
        for target, status, expected in ((64, "ok", None), (1024, "ok", "below the target"),
                                         (1024, "gap", None), (64, "gap", "reaches the target"),
                                         (None, "ok", None)):
            got = lint_scale(kconf, [("CPUS", "sched", target, status, "t", "t")])
            if expected is None and got or expected and not any(expected in e for e in got):
                errors.append(f"scale: {target} {status}: expected {expected!r}, got {got}")
        if not lint_scale(kconf, [("NOSUCH", "sched", 1, "ok", "t", "t")]):
            errors.append("scale: a row of a missing symbol passed")
    return errors


def self_test():
    import tempfile
    from kconfiglib import Kconfig

    axes = {"PROGRAM": "program", "MACHINE": "machine", "TIMING": "timing"}
    good = """
config PROGRAM
    int "Program"
    default 4 if USE_DESKTOP
config MACHINE
    int "Machine"
    default RAM_SIZE if HWCLASS_DESKTOP
config TIMING
    int "Timing"
    range 1 4 if RT_HARD
"""
    debt = {("PROGRAM", "4", "HWCLASS_DESKTOP")}
    hw = good.replace("USE_DESKTOP", "HWCLASS_DESKTOP")
    cases = (
        (good, set(), None),
        (hw, set(), "PROGRAM default uses HWCLASS_DESKTOP"),
        (good.replace("USE_DESKTOP", "PRESET_DESKTOP"), set(), "PROGRAM default uses PRESET_DESKTOP"),
        (good.replace("if HWCLASS_DESKTOP", "if HWCLASS_DESKTOP && USE_DESKTOP"), set(), "MACHINE default uses USE_DESKTOP"),
        (good.replace("if RT_HARD", "if USE_DESKTOP"), set(), "TIMING range uses USE_DESKTOP"),
        (good.replace("default 4", "default RAM_SIZE"), set(), "PROGRAM default uses RAM_SIZE"),
        (good + '\nconfig UNKNOWN\n    int "Unknown"\n', set(), "UNKNOWN: missing limit classification"),
        (hw, debt, None),
        (good, debt, "debt row `4 if HWCLASS_DESKTOP` no longer matches"),
    )
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "Kconfig")
        for source, case_debt, expected in cases:
            with open(path, "w", encoding="utf-8") as f:
                f.write(source)
            actual = lint(Kconfig(path, warn_to_stderr=False), axes, case_debt, path)
            if expected is None and actual or expected and not any(expected in e for e in actual):
                errors.append(f"limits: expected {expected!r}, got {actual}")
    return errors + self_test_scale()
