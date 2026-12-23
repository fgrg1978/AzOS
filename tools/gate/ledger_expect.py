#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The rows the executed-rows ledger must hold, from sources no row writes.

  ledger_expect.py <gate-src> <tools-dir> <tier> <skip-qemu 0|1> <skip-fuzz 0|1> < listed keys
  ledger_expect.py --self-test

The gate runs it before its first row and keeps what it prints, `key<TAB>run|opt`,
for tools/gate/ledger_check.py. The sources are the row tables (<gate-src>/rows/*.tsv),
the gate's own text (its `par -a` rows and its CI_SKIP_QEMU and CI_SKIP_FUZZ blocks),
its HOST_SUITES list and `fuzz.sh list`. The full tier expects all of them, the fast
tier its FAST_ROWS (stdin) and every always-kept row, the rows tier its CI_ROWS
(stdin). A row only an opted-out block runs is `opt`: it need not run.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
from ledger_check import read_multi, manifest_keys, MULTI

HERE = os.path.dirname(os.path.abspath(__file__))
GATE_MAIN = "tools/gate/ci_check.sh"
OPT_OUT = {"qemu": 'if [ "${CI_SKIP_QEMU:-0}" = "1" ]; then', "fuzz": 'if [ "${CI_SKIP_FUZZ:-0}" = "1" ]; then'}
LABEL_RE = re.compile(r'^(builtin\s+)?printf\s+["\']  %-26s["\']')


def gate_modules(tools):
    for sub in ("lib", "gate"):
        path = os.path.join(os.path.abspath(tools), sub)
        if path not in sys.path:
            sys.path.insert(0, path)
    import azos_tools
    import gate_rows
    return azos_tools, gate_rows


def gate_text(gate_src, tools):
    """The inventory's text of the gate copy at gate_src, and the virtual line spans of its main file."""
    azos_tools, _ = gate_modules(tools)
    with tempfile.TemporaryDirectory() as root:
        tools_dir = os.path.join(root, "tools")
        os.mkdir(tools_dir)
        os.symlink(os.path.abspath(gate_src), os.path.join(tools_dir, "gate"))
        text = azos_tools.gate_text(root)
        spans = [(a, b) for rel, a, b, _ in azos_tools.gate_line_map(root) if rel == GATE_MAIN]
    return text, spans


def opt_out_blocks(text, spans):
    """name -> (first, last) virtual lines of the gate's CI_SKIP_<name> block."""
    lines = text.splitlines()
    main = [v for a, b in spans for v in range(a, b + 1)]
    blocks = {}
    for name, opener in OPT_OUT.items():
        starts = [v for v in main if lines[v - 1] == opener]
        if len(starts) != 1:
            raise ValueError(f"the gate has {len(starts)} CI_SKIP_{name.upper()} blocks, expected one")
        end = next((v for v in main if v > starts[0] and lines[v - 1] == "fi"), None)
        if end is None:
            raise ValueError(f"the CI_SKIP_{name.upper()} block has no closing fi")
        blocks[name] = (starts[0], end)
    return blocks


def host_suites(text):
    m = re.search(r'^HOST_SUITES="([^"]*)"', text, re.M)
    if not m:
        raise ValueError("the gate assigns no HOST_SUITES")
    return m.group(1).split()


def fuzz_keys(tools):
    out = subprocess.run(["bash", os.path.join(tools, "gate", "fuzz.sh"), "list"], capture_output=True,
                         text=True, stdin=subprocess.DEVNULL, check=False)
    specs = out.stdout.split()
    if out.returncode or not specs or not all(":" in s for s in specs):
        raise ValueError("fuzz.sh list gave no `<crate>:<target>` lines: " + (out.stderr.strip() or out.stdout.strip()))
    return ["fuzz: " + s.split(":", 1)[1] for s in specs]


def expected_rows(gate_src, tools, tier, listed, skip=(), fuzz=None):
    """key -> 'run' | 'opt' for the tier; skip names the opted-out blocks ('qemu', 'fuzz')."""
    registered = manifest_keys(os.path.join(gate_src, "rows"))
    if not registered:
        raise ValueError(f"no registered rows in {gate_src}/rows/*.tsv")
    _, gate_rows = gate_modules(tools)
    text, spans = gate_text(gate_src, tools)
    blocks = opt_out_blocks(text, spans)
    fuzz = fuzz_keys(tools) if fuzz is None else fuzz
    hosts = host_suites(text)
    where, always = {}, set()
    for r in gate_rows.rows(text):
        where.setdefault(r["key"], []).append({name for name, (a, b) in blocks.items() if a < r["line"] < b})
        if "-a" in r["flags"]:
            always.add(r["key"])
    for k in fuzz:
        where.setdefault(k, []).append({"fuzz"})
    known = list(dict.fromkeys(registered + hosts + fuzz))
    if tier == "full":
        keys = known
    elif tier == "rows":
        keys = [k for k in listed if k in known]
    elif tier == "fast":
        keys = list(dict.fromkeys([k for k in listed if k in known] + [k for k in known if k in always] + hosts + fuzz))
    else:
        raise ValueError(f"unknown tier {tier}")
    return {k: "opt" if where.get(k) and all(w & set(skip) for w in where[k]) else "run" for k in keys}


def verdict_sites(joined, row_fns, name):
    """The verdicts a row function prints for sure: its top-level, unconditional label
    lines and calls of other row functions, outside a subshell or a discarded output."""
    base, n = None, 0
    for _, line in joined[1:-1]:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        base = indent if base is None else base
        if indent != base or "&&" in s or "||" in s or ">/dev/null" in s:
            continue
        if re.match(r"(if|for|while|until|case)\b", s) or re.match(r'[A-Za-z_]\w*="?\$\(', s):
            continue
        if LABEL_RE.match(s):
            n += 1
            continue
        words = [w for w in s.split() if not re.match(r"[A-Za-z_]\w*=", w)]
        if words and words[0] != name and words[0] in row_fns:
            n += 1
    return n


def grouped_rows(gate_rows, text, rows):
    """key -> verdicts its row function prints for sure, for the keys that print more than one."""
    fns = gate_rows.functions(text)
    row_fns = {r["fn"] for r in rows}
    found = {}
    for r in rows:
        if r["fn"] in fns:
            n = verdict_sites(gate_rows.joined_lines(fns[r["fn"]][2]), row_fns, r["fn"])
            if n > 1:
                found[r["key"]] = max(n, found.get(r["key"], 0))
    return found


FIXTURE_GATE = '''#!/usr/bin/env bash
HOST_SUITES="alpha-tests
         beta-tests"
for c in $HOST_SUITES; do host_job test_host "$c" "tests/host/$c"; done
par "fast row" boot_row
par "slow row" boot_row
par "plain boot" qemu_run "plain boot" "marker" 60
par -a "always row" lint_row
grouped_row() {
    qemu_run "grouped row" "first marker" 60
    out="$(qemu_run "hidden" "x" 1)"
    boot_row >/dev/null
    qemu_run "grouped row, again" "second marker" 60
}
par "grouped row" grouped_row
if [ "${CI_SKIP_QEMU:-0}" = "1" ]; then
    skip_row "env: CI_SKIP_QEMU"
else
    par "qemu row" boot_row
    par -a "qemu always row" lint_row
fi
if [ "${CI_SKIP_FUZZ:-0}" = "1" ]; then
    skip_row "env: CI_SKIP_FUZZ"
else
    for fuzz_spec in $(bash tools/gate/fuzz.sh list); do host_job fuzz_row "fuzz: ${fuzz_spec#*:}" "$fuzz_spec"; done
    host_job host_canary_row "fuzz canary row" fuzz-tests canary test_fn
fi
'''
FIXTURE_ROWS = ["fast row", "slow row", "plain boot", "always row", "grouped row", "qemu row", "qemu always row",
                "fuzz canary row"]
FIXTURE_FUZZ = ["fuzz: dtb_parse", "fuzz: elf_load"]


def fixture_gate(d, text=FIXTURE_GATE):
    src = os.path.join(d, "gate")
    os.makedirs(os.path.join(src, "rows"))
    open(os.path.join(src, "ci_check.sh"), "w").write(text)
    open(os.path.join(src, "rows", "fixture.tsv"), "w").write("".join(f"{k}\tn1\t-\n" for k in FIXTURE_ROWS))
    return src


def fixture_expectations(src, tools):
    """The fixture gate's expected rows: full, fast, CI_SKIP_QEMU and CI_SKIP_FUZZ."""
    def exp(tier, listed=(), skip=()):
        return expected_rows(src, tools, tier, list(listed), skip, FIXTURE_FUZZ)
    return exp("full"), exp("fast", ["fast row", "not a row"]), exp("full", skip=("qemu",)), exp("full", skip=("fuzz",))


def self_test():
    multi = read_multi(MULTI)
    tools = os.path.dirname(HERE)
    assert all(k.startswith("fuzz: ") for k in fuzz_keys(tools)), "fuzz.sh list names no fuzz rows"
    with tempfile.TemporaryDirectory() as d:
        src = fixture_gate(d)
        full, fast, q, f = fixture_expectations(src, tools)
        assert set(full) == set(FIXTURE_ROWS) | {"alpha-tests", "beta-tests"} | set(FIXTURE_FUZZ), full
        assert set(full.values()) == {"run"}
        assert set(fast) == {"fast row", "always row", "qemu always row", "fuzz canary row", "alpha-tests",
                             "beta-tests"} | set(FIXTURE_FUZZ), fast
        assert expected_rows(src, tools, "rows", ["slow row", "beta-tests", "a lint"], (), FIXTURE_FUZZ) == \
            {"slow row": "run", "beta-tests": "run"}
        assert q["qemu row"] == q["qemu always row"] == "opt" and q["slow row"] == q["alpha-tests"] == q["fuzz: elf_load"] == "run"
        assert f["fuzz: dtb_parse"] == f["fuzz canary row"] == "opt" and f["qemu row"] == f["beta-tests"] == "run"
        for broken, why in ((FIXTURE_GATE.replace('HOST_SUITES="', 'SUITES="'), "no HOST_SUITES"),
                            (FIXTURE_GATE.replace("CI_SKIP_QEMU:-0", "CI_NO_QEMU:-0"), "no CI_SKIP_QEMU block")):
            with tempfile.TemporaryDirectory() as d2:
                try:
                    expected_rows(fixture_gate(d2, broken), tools, "full", [], (), FIXTURE_FUZZ)
                except ValueError:
                    continue
                raise AssertionError("expect must refuse a gate with " + why)
        _, gate_rows = gate_modules(tools)
        text, _ = gate_text(src, tools)
        assert grouped_rows(gate_rows, text, gate_rows.rows(text)) == {"grouped row": 2}, \
            "two boots make a group; a subshell or a discarded output prints no verdict"

    _, gate_rows = gate_modules(tools)
    text, spans = gate_text(HERE, tools)
    rows = gate_rows.rows(text)
    short = {k: n for k, n in grouped_rows(gate_rows, text, rows).items() if multi.get(k, 1) < n}
    assert not short, "rows whose code prints more verdicts than ledger_multi.tsv allows: " + repr(short)
    expect_at = [i for i, l in enumerate(text.splitlines(), 1) if 'ledger_expect.py" "$CI_GATE_SRC"' in l]
    assert len(expect_at) == 1 and expect_at[0] < min(r["line"] for r in rows), \
        "the gate does not take its expected rows before the first row"
    opt_out_blocks(text, spans)
    src = open(os.path.join(HERE, "ci_check.sh"), encoding="utf-8").read()
    assert '"${CI_SKIP_QEMU:-0}" "${CI_SKIP_FUZZ:-0}"' in src, "the gate does not tell expect what it opted out of"
    assert 'cp "$ci_src/ledger_check.py" "$ci_src/ledger_expect.py" "$ci_src/ledger_multi.tsv" "$ci_snap/"' in src, \
        "the gate does not snapshot the ledger tools"


def main(argv):
    if argv[:1] == ["--self-test"]:
        self_test()
        print("ledger_expect self-test ok")
        return 0
    if len(argv) == 5 and argv[3] in ("0", "1") and argv[4] in ("0", "1"):
        listed = [l.strip() for l in sys.stdin.read().splitlines() if l.strip()]
        skip = [name for name, flag in (("qemu", argv[3]), ("fuzz", argv[4])) if flag == "1"]
        try:
            want = expected_rows(argv[0], argv[1], argv[2], listed, skip)
        except (OSError, ValueError) as err:
            print(f"ledger_expect: {err}", file=sys.stderr)
            return 1
        sys.stdout.write("".join(f"{k}\t{v}\n" for k, v in want.items()))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
