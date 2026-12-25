#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Executed-rows ledger: a row runs once and prints one verdict, or the gate fails.

  ledger_check.py check <ledger.tsv> <expected.tsv> [rows-dir [multi.tsv]]
  ledger_check.py --self-test

The gate appends `key<TAB>verdicts<TAB>skips` to the ledger each time a `par` row
runs; expected.tsv (`key<TAB>run|opt`) is what tools/gate/ledger_expect.py took
before the first row. `check` fails a `run` key with no record, a key with two
records, a record with no verdict and no skip, and a record with more than one
verdict or skip unless ledger_multi.tsv (`key, most verdicts, why`) allows it; a
table line for an unregistered key, or that allows no more than one, is stale.
"""
import contextlib
import glob
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "rows")
MULTI = os.path.join(HERE, "ledger_multi.tsv")
FAST = "# FAST"  # the first line of the ledger of a fast repeat (tools/gate/ci/fast.sh)


def manifest_keys(directory):
    keys = []
    for path in sorted(glob.glob(os.path.join(directory, "*.tsv")) + glob.glob(os.path.join(directory, "*.d", "*.tsv"))):
        with open(path, encoding="utf-8") as f:
            keys += [l.split("\t")[0] for l in f if l.strip() and not l.startswith("#")]
    return keys


def read_ledger(path):
    """key -> [(verdicts, skips)], one entry per record the gate appended."""
    ran = {}
    if os.path.exists(path):
        for n, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
            if line == FAST:
                if os.environ.get("CI_FAST") != "1":
                    raise ValueError(f"{path}: the ledger of a fast repeat (CI_FAST), no evidence that a row passed")
                continue
            cols = line.split("\t")
            if len(cols) != 3 or not cols[0].strip() or not all(c.isascii() and c.isdigit() for c in cols[1:]):
                raise ValueError(f"{path}:{n}: expected a row key and two nonnegative counts")
            ran.setdefault(cols[0], []).append((int(cols[1]), int(cols[2])))
    return ran


def read_multi(path):
    """key -> most verdicts the row may print; ValueError for a malformed line."""
    allowed = {}
    with open(path, encoding="utf-8") as table:
        for n, line in enumerate(table.read().splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) != 3 or not cols[1].isdigit() or int(cols[1]) < 2 or not cols[2].strip():
                raise ValueError(f"{path}:{n}: expected key, a count of at least 2 and a reason")
            if cols[0] in allowed:
                raise ValueError(f"{path}:{n}: {cols[0]} is listed twice")
            allowed[cols[0]] = int(cols[1])
    return allowed


def read_expected(path):
    if not os.path.exists(path):
        raise ValueError(f"{path}: missing, the gate recorded no expected rows before its rows ran")
    want = {}
    for n, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        cols = line.split("\t")
        if len(cols) != 2 or not cols[0] or cols[1] not in ("run", "opt"):
            raise ValueError(f"{path}:{n}: expected a row key and run or opt")
        want[cols[0]] = cols[1]
    return want


def judge(expected, ran, multi=None):
    multi = multi or {}
    bad = [k + ": expected and never ran" for k, state in expected.items() if state == "run" and k not in ran]
    for key, records in ran.items():
        seen = sum(records[0])
        if len(records) > 1:
            bad.append(f"{key}: ran {len(records)} times, a row runs once")
        elif seen == 0:
            bad.append(key + ": ran and printed no verdict and no skip")
        elif seen > multi.get(key, 1):
            bad.append(f"{key}: printed {seen} verdicts, a row prints one (tools/gate/ledger_multi.tsv names the rows that run a group)")
    return bad


def check(ledger, expected_path, manifest=MANIFEST, multi_path=None):
    registered = manifest_keys(manifest)
    if not registered:
        print(f"no registered rows in {manifest}/*.tsv")
        return 1
    multi_path = multi_path or os.path.join(os.path.dirname(os.path.abspath(manifest)), "ledger_multi.tsv")
    try:
        multi = read_multi(multi_path) if os.path.exists(multi_path) else {}
        expected = read_expected(expected_path)
        ran = read_ledger(ledger)
    except (OSError, ValueError) as err:
        print(err)
        return 1
    bad = [f"{k}: in {os.path.basename(multi_path)} but not a registered row" for k in multi if k not in registered]
    bad += judge(expected, ran, multi)
    for b in bad:
        print(b)
    return 1 if bad else 0


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def self_test():
    import ledger_expect
    ledger_expect.self_test()
    ran = {"a": [(1, 0)], "b": [(0, 1)], "c": [(0, 0)], "d": [(3, 1)], "e": [(1, 0), (1, 0)], "f": [(2, 0)]}
    assert judge({"a": "run", "b": "run"}, {"a": ran["a"], "b": ran["b"]}) == []
    assert judge({"zz": "run"}, {}) == ["zz: expected and never ran"]
    assert judge({"zz": "opt"}, {}) == [], "an opted-out row need not run"
    assert judge({}, {"c": ran["c"]}) == ["c: ran and printed no verdict and no skip"], "every record is judged"
    assert len(judge({}, {"d": ran["d"]})) == 1 and judge({}, {"d": ran["d"]}, {"d": 4}) == []
    assert len(judge({}, {"d": ran["d"]}, {"d": 3})) == 1, "the table is the most a row may print"
    assert judge({"e": "opt"}, {"e": ran["e"]}) == ["e: ran 2 times, a row runs once"], "an opted-out row that ran is judged"
    assert len(judge({}, {"e": ran["e"]}, {"e": 9})) == 1, "the table does not excuse a second run"
    assert len(judge({}, {"f": ran["f"]})) == 1 and judge({}, {"f": ran["f"]}, {"f": 2}) == []

    with tempfile.TemporaryDirectory() as d:
        src = ledger_expect.fixture_gate(d)
        full, fast, q, f = ledger_expect.fixture_expectations(src, os.path.dirname(HERE))
        man = os.path.join(src, "rows")
        led, want, mul = (os.path.join(d, n) for n in ("ledger.tsv", "expected.tsv", "multi.tsv"))

        def verdict(records, expected):
            open(led, "w").write("".join(f"{k}\t{v}\t{s}\n" for k, v, s in records))
            open(want, "w").write("".join(f"{k}\t{v}\n" for k, v in expected.items()))
            return quiet(check, led, want, man, mul)

        all_ran = [(k, 1, 0) for k in full if k != "grouped row"] + [("grouped row", 2, 0)]
        open(mul, "w").write("grouped row\t2\tone boot, two checks\n")
        assert verdict(all_ran, full) == 0, "a full run where every expected row ran once"
        assert verdict([r for r in all_ran if r[0] != "beta-tests"], full) == 1, "a host suite that never ran must be red"
        assert verdict(all_ran + [("beta-tests", 1, 0)], full) == 1, "a host suite recorded twice must be red"
        assert verdict([r for r in all_ran if r[0] != "fuzz: elf_load"], full) == 1, "a fuzz row that never ran must be red"
        fast_ran = [(k, 1, 0) for k in fast]
        assert verdict(fast_ran, fast) == 0, "a fast run"
        assert verdict([r for r in fast_ran if r[0] != "always row"], fast) == 1, "a skipped always-kept call must turn fast red"
        no_qemu = [r for r in all_ran if not r[0].startswith("qemu")]
        assert verdict(no_qemu, q) == 0, "CI_SKIP_QEMU: its rows need not run"
        assert verdict([r for r in no_qemu if r[0] != "alpha-tests"], q) == 1, "CI_SKIP_QEMU still expects the host suites"
        assert verdict([r for r in no_qemu if r[0] != "fuzz: dtb_parse"], q) == 1, "CI_SKIP_QEMU still expects the fuzz rows"
        assert verdict(no_qemu + [("slow row", 1, 0)], q) == 1, "CI_SKIP_QEMU still judges the records of rows that ran"
        no_fuzz = [r for r in all_ran if not r[0].startswith("fuzz")]
        assert verdict(no_fuzz, f) == 0, "CI_SKIP_FUZZ: its rows need not run"
        assert verdict([r for r in no_fuzz if r[0] != "qemu row"], f) == 1, "CI_SKIP_FUZZ still expects the QEMU rows"
        assert verdict([r for r in no_fuzz if r[0] != "grouped row"] + [("grouped row", 0, 0)], f) == 1, \
            "CI_SKIP_FUZZ still judges the records of rows that ran"
        assert verdict(all_ran, {"qemu row": "maybe"}) == 1, "a malformed expected file must not pass"
        os.remove(want)
        assert quiet(check, led, want, man, mul) == 1, "no expected file must not pass"
        for bad in ("a\t1\tnot multi\n", "grouped row\t2\t\n", "grouped row\ttwo\twhy\n",
                    "grouped row\t2\tx\ngrouped row\t3\ty\n", "gone\t2\twas a group\n"):
            open(mul, "w").write(bad)
            assert verdict(all_ran, full) == 1, "a malformed or stale table must not pass: " + repr(bad)

        section = re.search(r"^(gate_rows_executed_rows_ledger\(\) \{\n.*?^\} # gate rows)$",
                            open(os.path.join(HERE, "rows", "gate.sh"), encoding="utf-8").read(), re.M | re.S)
        assert section, "rows/gate.sh has no executed-rows ledger row"
        shutil.copy(os.path.abspath(__file__), src)
        open(os.path.join(src, "ledger_multi.tsv"), "w").write("grouped row\t2\tone boot, two checks\n")
        script = os.path.join(d, "row.sh")
        open(script, "w").write("ok() { echo ok; }\nbad() { echo FAIL; }\n" + section.group(1) + "\ngate_rows_executed_rows_ledger\n")

        def gate_row(records, expected):
            open(led, "w").write("".join(f"{k}\t{v}\t{s}\n" for k, v, s in records))
            if expected is None:
                os.remove(want)
                open(want + ".err", "w").write("ledger_expect: the reason it failed\n")
            else:
                open(want, "w").write("".join(f"{k}\t{v}\n" for k, v in expected.items()))
            env = dict(os.environ, CI_GATE_SRC=src, CI_LEDGER=led, CI_LEDGER_EXPECT=want)
            return subprocess.run(["bash", script], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout

        assert gate_row(all_ran, full).split()[-1] == "ok", "the gate's ledger row fails a clean run"
        out = gate_row([r for r in all_ran if r[0] != "beta-tests"], full)
        assert "FAIL" in out and "beta-tests: expected and never ran" in out, "the gate's ledger row passes a missing row: " + out
        out = gate_row(all_ran, None)
        assert "FAIL" in out and "the reason it failed" in out, "the gate's ledger row passes a run with no expected rows: " + out

    registered = set(manifest_keys(MANIFEST))
    assert not [k for k in read_multi(MULTI) if k not in registered], "ledger_multi.tsv names a row that is not registered"
    seen = {}
    for path in sorted(glob.glob(os.path.join(HERE, "rows", "*.sh")) + glob.glob(os.path.join(HERE, "rows", "*.d", "*.sh"))):
        for line in open(path, encoding="utf-8").read().splitlines():
            m = re.match(r'\s*par (?:-[a-z] (?:\d+ )?)*"([^"]+)"', line)
            if m:
                seen[m.group(1)] = seen.get(m.group(1), 0) + 1
    twice = [k for k, n in seen.items() if n > 1]
    assert not twice, "a par key is dispatched twice: " + repr(twice)
    src = open(os.path.join(HERE, "ci_check.sh"), encoding="utf-8").read()
    assert src.count('ci_ledger "') >= 2, "par does not write the ledger"
    assert re.search(r'^fi\ngate_rows_executed_rows_ledger "\$@"\nif \[ -s "\$CI_SKIP_LOG" \]; then$', src, re.M), \
        "the ledger row is not a top-level step of every gate"
    print("ledger_check self-test ok")
    return 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["check"] and 3 <= len(argv) <= 5:
        return check(argv[1], argv[2], argv[3] if len(argv) > 3 else MANIFEST, argv[4] if len(argv) > 4 else None)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
