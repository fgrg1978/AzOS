#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""kconfig_cost.py -- a Kconfig help `Cost` figure is computed or it is not written.

A byte, cycle or time figure in a help paragraph that talks about `Cost` is a
hand-written number that goes stale.  The only figure allowed is a paragraph
that opens "Computed cost:" and equals what `render` makes from COST_FILE, the
table measured by tools/bench/limits_cost.py (linker symbol sizes).

  lint      (called by kconfig_lint.py) a cost paragraph with a figure and no
            "Computed cost:" opening is an error unless KNOWN_FILE lists its
            symbol; a computed paragraph that differs from `render` (or whose
            symbol has no COST_FILE row) is an error; a KNOWN_FILE symbol that
            no longer offends must leave the list.
  table     record the large steps and the base config of each arch from complete
            limits_cost.py sweep results and regenerate COST_FILE. lint checks it
            against those observations: every sweep target has a `#base` line (the
            base config's name and hash) or an `#excluded` line (why it has no rows),
            equal in both tables, and every measured symbol has exactly one
            "Computed cost:" paragraph.
  helps     rewrite each "Computed cost:" paragraph the way `render` makes it.
  unmeasured  list each excluded symbol/arch and its sweep result or the
            benchmark setting that excludes it (scope: known and sweep symbols).
  known     rewrite KNOWN_FILE from the tree (what the owners still have to fix).
  followups the KNOWN_FILE symbols grouped by file (owner: maintainers_lint.py --owner FILE).

Usage: python3 tools/lint/kconfig_cost.py lint|unmeasured|known|followups|--self-test
       python3 tools/lint/kconfig_cost.py table RESULT.json [RESULT.json ...]
       python3 tools/lint/kconfig_cost.py helps
"""
import json
import os
import re
import sys
import textwrap

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import limits_cost  # noqa: E402

ROOT = azos_tools.ROOT

COST_FILE = "tools/lint/kconfig_cost.tsv"
KNOWN_FILE = "tools/lint/kconfig_cost_known.tsv"
SWEEP_FILE = "tools/lint/areas/bench/kconfig_cost_sweep.tsv"
ARCHES = ("riscv64", "aarch64", "x86_64")
COMPUTED = "Computed cost:"
BASE_TAG = "#base\t"
EXCLUDED_TAG = "#excluded\t"

_CONFIG_RE = re.compile(r"^\s*(?:menu)?config\s+(\w+)\s*$")
_HELP_RE = re.compile(r"^(\s*)help\s*$")
_COST_RE = re.compile(r"\bCosts?\b")
_FIGURE_RE = re.compile(r"\d[\d,.]*\s*(?:B|bytes?|KiB|KB|MiB|MB|GiB|cycles?|ns|us|ms)\b")


def paragraphs(path):
    """(symbol, first line, text) of each help paragraph in one Kconfig file."""
    out, sym, indent, cur = [], None, None, None
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    def flush():
        nonlocal cur
        if cur:
            out.append((cur[0], cur[1], " ".join(cur[2].split())))
        cur = None

    for no, line in enumerate(lines, 1):
        m = _CONFIG_RE.match(line)
        if m:
            flush()
            sym, indent = m.group(1), None
            continue
        if indent is None:
            h = _HELP_RE.match(line)
            if h and sym:
                indent = len(h.group(1))
            continue
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            flush()
            indent = None
            continue
        if not line.strip():
            flush()
        elif cur is None:
            cur = (sym, no, line.strip())
        else:
            cur = (cur[0], cur[1], cur[2] + " " + line.strip())
    flush()
    return out


def read_pairs(root, filename):
    rows = {}
    with open(os.path.join(root, filename), encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            if line.strip() and not line.startswith("#"):
                sym, arch, *fields = line.rstrip("\n").split("\t")
                if (sym, arch) in rows:
                    raise ValueError(f"{filename}:{no}: duplicate {sym} {arch}")
                rows[sym, arch] = fields
    return rows


def read_cost(root):
    rows = {}
    for (sym, arch), (n,) in read_pairs(root, COST_FILE).items():
        rows.setdefault(sym, {})[arch] = int(n)
    return rows


def read_markers(root, filename):
    """({arch: (base config name, hash)}, {arch: reason}) from the `#base` and `#excluded` lines of one table."""
    bases, excluded = {}, {}
    with open(os.path.join(root, filename), encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            for tag, found, width in ((BASE_TAG, bases, 2), (EXCLUDED_TAG, excluded, 1)):
                if line.startswith(tag):
                    fields = line.rstrip("\n").split("\t")[1:]
                    if len(fields) != 1 + width or not all(fields):
                        raise ValueError(f"{filename}:{no}: `{tag.strip()}` wants an arch and {width} more field(s)")
                    if fields[0] in found:
                        raise ValueError(f"{filename}:{no}: duplicate `{tag.strip()}` for {fields[0]}")
                    found[fields[0]] = tuple(fields[1:]) if width > 1 else fields[1]
    return bases, excluded


def render(per_arch):
    figures = ", ".join(f"{per_arch[a]} B on {a}" for a in ARCHES if a in per_arch)
    return f"{COMPUTED} {figures} of RAM per unit (tools/bench/limits_cost.py)."


_SOURCE_RE = re.compile(r'^\s*r?source\s+"([^"]+)"', re.M)


def kconfig_files(root):
    """The Kconfig files under config/ and every file they `source`, wherever it lives."""
    seen, todo = set(), []
    for d, _, files in os.walk(os.path.join(root, "config")):
        todo += [os.path.join(d, f) for f in sorted(files) if f.startswith("Kconfig") and f != "Kconfig.userspace"]
    while todo:
        path = todo.pop(0)
        if path in seen:
            continue
        seen.add(path)
        yield path
        with open(path, encoding="utf-8") as fh:
            for rel in _SOURCE_RE.findall(fh.read()):
                target = os.path.normpath(os.path.join(root, rel))
                if os.path.basename(target) != "Kconfig.userspace" and os.path.isfile(target):
                    todo.append(target)


def offenders(root, cost):
    """({symbol: file} of hand-written cost figures, [errors] of computed ones,
    {symbol: [file:line]} of the computed paragraphs)."""
    hand, errors, computed = {}, [], {}
    for path in kconfig_files(root):
        rel = os.path.relpath(path, root)
        for sym, no, text in paragraphs(path):
            if text.startswith(COMPUTED):
                computed.setdefault(sym, []).append(f"{rel}:{no}")
                want = render(cost[sym]) if sym in cost else None
                if text != want:
                    errors.append(f"cost: {rel}:{no}: {sym}: the computed cost line is not what "
                                  f"{COST_FILE} renders" + (f" ({want})" if want else " (no row for it)"))
                continue
            m = _COST_RE.search(text)
            if m and _FIGURE_RE.search(text[m.start():]):
                hand.setdefault(sym, rel)
    return hand, errors, computed


def read_known(root):
    path = os.path.join(root, KNOWN_FILE)
    if not os.path.exists(path):
        return {}
    return dict(l.rstrip("\n").split("\t")[:2] for l in open(path, encoding="utf-8")
                if l.strip() and not l.startswith("#"))


def lint(root=ROOT):
    try:
        costs = read_cost(root)
    except (OSError, ValueError) as e:
        return [f"cost: {COST_FILE}: {e}"]
    hand, errors, computed = offenders(root, costs)
    for sym in sorted(costs):
        places = computed.get(sym, [])
        if len(places) != 1:
            errors.append(f"cost: {COST_FILE}: {sym} is measured and wants one `{COMPUTED}` help "
                          f"paragraph, found {len(places)}" + (f" ({', '.join(places)})" if places else ""))
    known = read_known(root)
    for sym, rel in sorted(hand.items()):
        if sym not in known:
            errors.append(f"cost: {rel}: {sym}: a hand-written cost figure; add it to {COST_FILE} "
                          f"(limits_cost.py sweep, then `kconfig_cost.py table`) and write the line "
                          f"`{COMPUTED}` as render makes it, or remove the figure")
    for sym in sorted(set(known) - set(hand)):
        errors.append(f"cost: {KNOWN_FILE} lists {sym}, which has no hand-written cost figure any more (delete the line)")
    try:
        observed = read_pairs(root, SWEEP_FILE)
        marker_errors, swept = marker_errors_and_swept(root)
        errors += marker_errors
        expected = coverage(known, observed, swept)
    except (OSError, ValueError) as e:
        errors.append(f"cost: {SWEEP_FILE}: {e}")
        return errors
    measured = {(s, a): n for s, per in costs.items() for a, n in per.items()}
    expected_costs = {key: n for key, n in expected.items() if isinstance(n, int)}
    for sym, arch in sorted(measured.keys() | expected_costs.keys()):
        actual = measured.get((sym, arch))
        if actual != expected_costs.get((sym, arch)):
            outcome = expected.get((sym, arch), "outside the cost inventory")
            errors.append(f"cost: {COST_FILE}: {sym} {arch}: sweep gives {outcome}, "
                          f"table has {actual if actual is not None else 'no row'}")
    return errors


def marker_errors_and_swept(root):
    """Each sweep target is either swept (`#base`) or left out (`#excluded`), in both tables alike."""
    found = {name: read_markers(root, name) for name in (COST_FILE, SWEEP_FILE)}
    errors = []
    for name, (bases, excluded) in found.items():
        for arch in sorted(limits_cost.BASE_CONFIG):
            if (arch in bases) == (arch in excluded):
                errors.append(f"cost: {name}: {arch} needs one `#base` line (the base config its rows were swept "
                              f"from) or one `#excluded` line (why it has no rows)")
        errors += [f"cost: {name}: a marker names {arch}, which limits_cost.py cannot sweep"
                   for arch in sorted((bases.keys() | excluded.keys()) - limits_cost.BASE_CONFIG.keys())]
    if found[COST_FILE] != found[SWEEP_FILE]:
        errors.append(f"cost: {COST_FILE} and {SWEEP_FILE} disagree on their `#base` and `#excluded` lines")
    return errors, set(found[SWEEP_FILE][0])


def write_known():
    hand, _, _ = offenders(ROOT, read_cost(ROOT))
    with open(os.path.join(ROOT, KNOWN_FILE), "w", encoding="utf-8") as f:
        f.write("# symbol\tfile: help with a hand-written cost figure; the file's owner computes or removes it\n")
        f.writelines(f"{s}\t{r}\n" for s, r in sorted(hand.items()))
    print(f"{len(hand)} symbols in {KNOWN_FILE}")


def followups():
    per = {}
    for sym, rel in read_known(ROOT).items():
        per.setdefault(rel, []).append(sym)
    for rel, syms in sorted(per.items()):
        print(f"{rel}\t{len(syms)}\t{' '.join(sorted(syms))}")


def step_cost(sym, arch, fields):
    base, value, result = fields
    if int(value) != limits_cost.distinct_steps(int(base), *limits_cost.STEPS[sym])[1]:
        raise ValueError(f"{sym} {arch}: stale large-step value {value}")
    label = f"large step {base} -> {value}"
    units = int(value) - int(base)
    if result.startswith("refused: ") and result.removeprefix("refused: ").strip():
        return f"{label} {result}"
    delta = int(result)
    if units <= 0:
        return f"{label} does not increase the option"
    if delta <= 0:
        return f"{label}: RAM symbol delta {delta} B"
    return round(delta / units)


def coverage(known, observations, swept):
    """(symbol, arch) -> bytes per unit or the reason no figure is available; SWEPT are the archs with a sweep."""
    if swept - limits_cost.BASE_CONFIG.keys():
        raise ValueError(f"swept targets limits_cost.py cannot build: {sorted(swept - limits_cost.BASE_CONFIG.keys())}")
    expected = {(s, a) for s in limits_cost.STEPS for a in swept}
    if observations.keys() != expected:
        missing = sorted(expected - observations.keys())
        extra = sorted(observations.keys() - expected)
        raise ValueError(f"large-step results: missing {missing}, unexpected {extra}")
    if limits_cost.BASE_CONFIG.keys() - set(ARCHES):
        raise ValueError("sweep target missing from ARCHES")

    outcomes = {}
    for sym in sorted(known.keys() | limits_cost.STEPS.keys()):
        for arch in ARCHES:
            if arch not in swept:
                outcome = f"no {arch} sweep recorded: run limits_cost.py sweep --arch {arch}"
            elif sym not in limits_cost.STEPS:
                outcome = f"absent from {arch} sweep results: limits_cost.py STEPS defines no step for {sym}"
            else:
                outcome = step_cost(sym, arch, observations[sym, arch])
            outcomes[sym, arch] = outcome
    return outcomes


def unmeasured(root=ROOT):
    outcomes = coverage(read_known(root), read_pairs(root, SWEEP_FILE), set(read_markers(root, SWEEP_FILE)[0]))
    return [(s, a, reason) for (s, a), reason in outcomes.items() if isinstance(reason, str)]


def write_table(results, root=ROOT):
    observations, bases = {}, {}
    for path in results:
        with open(path, encoding="utf-8") as f:
            report = json.load(f)
        arch = report["arch"]
        if arch in bases:
            raise ValueError(f"{path}: a second report for {arch}")
        bases[arch] = (report.get("base_config"), report.get("base_config_sha"))
        if not all(bases[arch]):
            raise ValueError(f"{path}: the report names no base_config and base_config_sha")
        for sym, entry in report["options"].items():
            step = entry["steps"].get("large")
            if step is None:
                continue
            if (sym, arch) in observations:
                raise ValueError(f"{path}: duplicate large step for {sym} {arch}")
            if "refused" in step:
                result = "refused: " + " ".join(step["refused"].split())
            else:
                result = str(step["ram_delta"])
            observations[sym, arch] = (str(entry["base"]), str(step["value"]), result)

    # Validate all inputs before replacing either table.
    try:
        recorded = set(read_markers(root, SWEEP_FILE)[0])
    except OSError:
        recorded = set()
    if recorded - bases.keys():
        raise ValueError(f"large-step results: missing the {sorted(recorded - bases.keys())} sweep the table records")
    outcomes = coverage({}, observations, set(bases))
    base_lines = "".join(f"{BASE_TAG}{arch}\t{name}\t{sha}\n" for arch, (name, sha) in sorted(bases.items()))
    base_lines += "".join(f"{EXCLUDED_TAG}{arch}\tno sweep result recorded: run limits_cost.py sweep --arch {arch}\n"
                          for arch in sorted(limits_cost.BASE_CONFIG.keys() - bases.keys()))
    with open(os.path.join(root, SWEEP_FILE), "w", encoding="utf-8") as f:
        f.write("# symbol\tarch\tbase\tlarge step\tRAM symbol delta in bytes or build refusal, from limits_cost.py sweep\n")
        f.write(base_lines)
        for (sym, arch), fields in sorted(observations.items()):
            print(sym, arch, *fields, sep="\t", file=f)
    with open(os.path.join(root, COST_FILE), "w", encoding="utf-8") as f:
        f.write("# symbol\tarch\tbytes of RAM per unit: written by `kconfig_cost.py table` from limits_cost.py sweeps\n")
        f.write(base_lines)
        for (sym, arch), value in sorted(outcomes.items()):
            if isinstance(value, int):
                f.write(f"{sym}\t{arch}\t{value}\n")


def write_helps(root=ROOT):
    """Rewrite every "Computed cost:" paragraph that has a COST_FILE row the way `render` makes it."""
    cost, changed = read_cost(root), 0
    for path in kconfig_files(root):
        with open(path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        for sym, no, text in sorted(paragraphs(path), key=lambda p: -p[1]):
            if not text.startswith(COMPUTED) or sym not in cost:
                continue
            end = no
            while end < len(lines) and lines[end].strip():
                end += 1
            pad = lines[no - 1][:len(lines[no - 1]) - len(lines[no - 1].lstrip())]
            new = textwrap.wrap(render(cost[sym]), width=78, initial_indent=pad, subsequent_indent=pad)
            if lines[no - 1:end] != new:
                lines[no - 1:end] = new
                changed += 1
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    return changed


def _raises(fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        return e
    return ""


def coverage_self_test():
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from unittest.mock import patch

    # Two real sweep targets with different outcomes on each ISA, and a
    # handwritten cost for a symbol the benchmark cannot vary.
    steps = {"MAX_TASKS": (65, 128), "TCP_MAX_CONNS": (9, 12)}
    with TemporaryDirectory() as directory, patch.dict(limits_cost.STEPS, steps, clear=True):
        root = Path(directory)
        (root / "tools/lint/areas/bench").mkdir(parents=True)
        (root / "config").mkdir()
        (root / "config/Kconfig.a").write_text('config OTHER\n  bool "Other"\n  help\n    Cost: 4 bytes.\n')
        (root / KNOWN_FILE).write_text("OTHER\tconfig/Kconfig.a\n")
        reports = []
        for arch in ("riscv64", "aarch64"):
            options = {
                "MAX_TASKS": {"base": "64", "steps": {"large": {"value": 128, "ram_delta": 640}}},
                "TCP_MAX_CONNS": {"base": "8", "steps": {"large": {"value": 12, "ram_delta": 0}}},
            }
            if arch == "aarch64":
                options["TCP_MAX_CONNS"]["steps"]["large"] = {"value": 12, "refused": "capacity exceeded"}
            path = root / (arch + ".json")
            path.write_text(json.dumps({"arch": arch, "options": options, "base_config": f"{arch}.config",
                                        "base_config_sha": "0123456789ab"}))
            reports.append(path)
        write_table(reports, root)
        paragraph = root / "config/Kconfig.b"
        EXCLUDED = ("no sweep result recorded: run limits_cost.py sweep --arch x86_64",)
        head = 'config MAX_TASKS\n  int "Tasks"\n  help\n    Text.\n\n'
        paragraph.write_text(head + "    Computed cost: 1 B on riscv64 of RAM per unit.\n")
        write_helps(root)
        assert paragraphs(paragraph)[-1][2] == render({"riscv64": 10, "aarch64": 10}), paragraph.read_text()
        assert not lint(root), lint(root)
        table = root / COST_FILE
        original = table.read_text()
        evidence = root / SWEEP_FILE
        base_line = f"{BASE_TAG}aarch64\taarch64.config\t0123456789ab\n"
        assert base_line in original and base_line in evidence.read_text(), "the base config did not survive the table"
        bases = {"riscv64": ("riscv64.config", "0123456789ab"), "aarch64": ("aarch64.config", "0123456789ab")}
        assert read_markers(root, COST_FILE) == read_markers(root, SWEEP_FILE) == (bases, {"x86_64": EXCLUDED[0]}), \
            read_markers(root, COST_FILE)
        paragraph.write_text(head)
        assert any("MAX_TASKS" in e and "found 0" in e for e in lint(root)), "lint accepted a deleted computed paragraph"
        paragraph.write_text(head + "    " + render({"riscv64": 10, "aarch64": 10}) + "\n\n  config MAX_TASKS\n  int \"t\"\n  help\n    "
                             + render({"riscv64": 10, "aarch64": 10}) + "\n")
        assert any("MAX_TASKS" in e and "found 2" in e for e in lint(root)), "lint accepted two computed paragraphs"
        paragraph.write_text(head + "    " + render({"riscv64": 10, "aarch64": 10}) + "\n")
        table.write_text(original.replace(base_line, ""))
        assert any("aarch64 needs one `#base`" in e for e in lint(root)), "lint accepted a table with no base line"
        excluded_line = EXCLUDED_TAG + "x86_64\t" + EXCLUDED[0] + "\n"
        table.write_text(original.replace(excluded_line, ""))
        assert any("x86_64 needs one" in e for e in lint(root)), "lint accepted an arch that is neither swept nor excluded"
        table.write_text(original.replace(excluded_line, excluded_line + base_line.replace("aarch64", "x86_64")))
        assert any("x86_64 needs one" in e for e in lint(root)), "lint accepted an arch both swept and excluded"
        table.write_text(original.replace("0123456789ab", "ba9876543210", 1))
        assert any("disagree" in e for e in lint(root)), "lint accepted two different base lines"
        table.write_text(original)
        no_base = root / "no_base.json"
        no_base.write_text(json.dumps({"arch": "riscv64", "options": {}}))
        try:
            write_table([no_base, reports[1]], root)
        except ValueError as e:
            assert "base_config" in str(e)
        else:
            raise AssertionError("a report with no base config made a table")
        assert read_cost(root) == {"MAX_TASKS": {"riscv64": 10, "aarch64": 10}}
        table.write_text(original.replace("MAX_TASKS\taarch64\t10\n", ""))
        assert any("MAX_TASKS aarch64" in e for e in lint(root)), "lint accepted a missing measured row"
        table.write_text(original + "TCP_MAX_CONNS\triscv64\t1\n")
        assert any("TCP_MAX_CONNS riscv64" in e for e in lint(root)), "lint accepted a cost for a zero delta"
        table.write_text(original + "MAX_TASKS\tx86_64\t10\n")
        assert any("MAX_TASKS x86_64" in e for e in lint(root)), "lint accepted a cost for an excluded arch"
        table.write_text(original)
        missing = {(s, a): reason for s, a, reason in unmeasured(root)}
        assert set(missing) == ({("TCP_MAX_CONNS", a) for a in ARCHES}
                                | {("OTHER", a) for a in ARCHES} | {("MAX_TASKS", "x86_64")})
        assert "0 B" in missing["TCP_MAX_CONNS", "riscv64"]
        assert "capacity exceeded" in missing["TCP_MAX_CONNS", "aarch64"]
        assert "STEPS" in missing["OTHER", "riscv64"]
        assert "no x86_64 sweep" in missing["MAX_TASKS", "x86_64"]
        complete = evidence.read_text()
        evidence.write_text(complete.replace("TCP_MAX_CONNS\triscv64\t8\t12\t0\n", "TCP_MAX_CONNS\triscv64\t8\t13\t0\n"))
        assert any("stale large-step value 13" in str(e) for e in [_raises(unmeasured, root)])
        evidence.write_text(complete.replace("MAX_TASKS\triscv64\t64\t128\t640\n", "MAX_TASKS\triscv64\t128\t128\t640\n"))
        assert any("stale large-step value 128" in str(e) for e in [_raises(unmeasured, root)]), "a step equal to its base passed"
        evidence.write_text(complete.replace("TCP_MAX_CONNS\triscv64\t8\t12\t0\n", ""))
        assert any("missing" in e and "TCP_MAX_CONNS" in e and "riscv64" in e for e in lint(root))
        evidence.write_text(complete)
        try:
            write_table(reports[:1], root)
        except ValueError as e:
            assert "missing" in str(e) and "aarch64" in str(e)
        else:
            raise AssertionError("an incomplete sweep replaced the cost tables")
        assert evidence.read_text() == complete and table.read_text() == original


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "config"))
        os.makedirs(os.path.join(d, "tools/lint"))
        good = render({"riscv64": 12, "aarch64": 16})
        head, tail = good.split(" of RAM", 1)
        tail = "of RAM" + tail
        write = lambda name, text: open(os.path.join(d, name), "w").write(text)
        write(COST_FILE, "OK\triscv64\t12\nOK\taarch64\t16\nSTALE\triscv64\t1\n")
        write("config/Kconfig.a",
              "config HAND\n\tint \"h\"\n\thelp\n\t  Does a thing.\n\n\t  Cost: 96 B of .bss\n\t  at the default.\n"
              "config NONUM\n\tbool \"n\"\n\thelp\n\t  Cost: one load per call, no RAM. Sized 4 slots.\n"
              f"config OK\n\tint \"o\"\n\thelp\n\t  Text.\n\n\t  {head}\n\t  {tail}\n"
              "config STALE\n\tint \"s\"\n\thelp\n\t  Text.\n\n\t  Computed cost: 99 B on riscv64 of RAM per unit (tools/bench/limits_cost.py).\n"
              "config NOROW\n\tint \"r\"\n\thelp\n\t  Computed cost: 1 B on riscv64 of RAM per unit (tools/bench/limits_cost.py).\n"
              "config KNOWN\n\tint \"k\"\n\thelp\n\t  Costs 4 KiB of RAM.\n"
              "config NOCOST\n\tint \"c\"\n\thelp\n\t  Holds 8 bytes per slot.\n")
        write(KNOWN_FILE, "KNOWN\tconfig/Kconfig.a\nGONE\tconfig/Kconfig.a\n")
        os.makedirs(os.path.join(d, "svc"))
        write("config/Kconfig", 'source "svc/Kconfig.far"\n')
        write("svc/Kconfig.far", "config FAR\n\tint \"f\"\n\thelp\n\t  Cost: 7 B of .bss\n")
        errs = "\n".join(lint(d))
        want = ["HAND: a hand-written", "STALE: the computed", "NOROW: the computed", "lists GONE", "FAR: a hand-written"]
        wrong = ["NONUM", "cost: config/Kconfig.a:1", " OK:", "KNOWN: a hand", "NOCOST"]
        miss = [w for w in want if w not in errs]
        bad = [w for w in wrong if w in errs]
        if miss or bad:
            print("kconfig_cost self-test FAILED: missed", miss, "flagged", bad, errs)
            return 1
    coverage_self_test()
    limits_cost.self_test()
    print("kconfig_cost self-test ok")
    return 0


def main(argv):
    cmd = argv[0] if argv else "lint"
    if cmd == "--self-test":
        return self_test()
    if cmd == "table":
        try:
            write_table(argv[1:])
        except (KeyError, OSError, ValueError) as e:
            sys.exit(f"kconfig_cost table: {e}")
    elif cmd == "helps":
        print(f"{write_helps()} computed paragraphs rewritten")
    elif cmd == "unmeasured":
        for row in unmeasured():
            print(*row, sep="\t")
    elif cmd == "known":
        write_known()
    elif cmd == "followups":
        followups()
    else:
        errors = lint()
        for e in errors:
            print("ERROR", e)
        print("kconfig_cost:", f"{len(errors)} error(s)" if errors else "ok")
        return 1 if errors else 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
