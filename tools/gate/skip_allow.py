#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Verdict check for skipped rows: a skip the allowlist does not name fails the gate.

  skip_allow.py check <skips.tsv> [allow.tsv] [--today YYYY-MM-DD]
  skip_allow.py lint [allow.tsv]   (also: every SKIP the gate prints is counted)
  skip_allow.py layers [allow.tsv] [layers.tsv]   (the entries a closed layer disables, for the gate)
  skip_allow.py --self-test

The gate appends one line per skipped row (label, tab) to skips.tsv. The
allowlist, tools/gate/skip_allow.tsv, holds `row regex, reason, owner, expiry`;
a skip passes only when a regex matches the whole label and the entry has not
expired. The expiry is a date, or `layer:Ln`: the entry holds while Ln is
`closed` in tools/gate/layers.tsv, and the gate does not even start the row
(ci_layer_skips); once Ln is `open` the entry is expired and the row runs.
"""
import contextlib
import datetime
import io
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../lib"))
import azos_tools  # noqa: E402

DEFAULT_ALLOW = os.path.join(HERE, "skip_allow.tsv")
DEFAULT_LAYERS = os.path.join(HERE, "layers.tsv")
LAYER_RE = re.compile(r"layer:(L[0-9]+(\.[0-9]+)?)")


def load_layers(path):
    layers = {}
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != 2 or not LAYER_RE.fullmatch("layer:" + cols[0]) or cols[1] not in ("open", "closed"):
            raise ValueError(f"{path}:{n}: want `layer<TAB>open|closed`")
        if cols[0] in layers:
            raise ValueError(f"{path}:{n}: {cols[0]} is listed twice")
        layers[cols[0]] = cols[1]
    return layers


def load(path, layers=None):
    """(regex, reason, owner, expiry): a date, or the layer name Ln of a `layer:Ln` column."""
    entries = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != 4 or not all(c.strip() for c in cols):
            raise ValueError(f"{path}:{n}: want `row regex<TAB>reason<TAB>owner<TAB>expiry`")
        try:
            rx = re.compile(cols[0])
            m = LAYER_RE.fullmatch(cols[3])
            expiry = m.group(1) if m else datetime.date.fromisoformat(cols[3])
        except (ValueError, re.error) as e:
            raise ValueError(f"{path}:{n}: {e}")
        if m and layers is not None and expiry not in layers:
            raise ValueError(f"{path}:{n}: layer {expiry} is not in layers.tsv")
        entries.append((rx, cols[1], cols[2], expiry))
    return entries


def expired(entry, today, layers):
    exp = entry[3]
    if isinstance(exp, str):
        return (layers or {}).get(exp) != "closed"
    return exp < today


def judge(labels, entries, today, layers=None):
    bad = []
    for label in labels:
        hits = [e for e in entries if e[0].fullmatch(label)]
        if not hits:
            bad.append(f"{label}: skipped and not in skip_allow.tsv")
        elif all(expired(e, today, layers) for e in hits):
            bad.append(f"{label}: allowlist entry expired {max(str(e[3]) for e in hits)}")
    return bad


def check(skips, allow, today, layers_path=DEFAULT_LAYERS):
    labels = []
    if os.path.exists(skips):
        labels = [l.split("\t")[0] for l in open(skips, encoding="utf-8").read().splitlines() if l]
    layers = load_layers(layers_path)
    bad = judge(labels, load(allow, layers), today, layers)
    for b in bad:
        print(b)
    return 1 if bad else 0


PRINT_RE = re.compile(r"""(echo|printf)\b.*["' ](SKIP|skip) \(""")
COUNTED = ("skip_row", "SKIP=$((SKIP")


def uncounted_prints(src, name="ci_check.sh"):
    lines = src.splitlines()
    return [f"{name}:{i + 1}: SKIP printed without skip_row: {line.strip()}"
            for i, line in enumerate(lines)
            if PRINT_RE.search(line) and not any(c in w for w in lines[max(0, i - 4):i + 1] for c in COUNTED)]


def wiring_test():
    src = open(os.path.join(HERE, "ci_check.sh"), encoding="utf-8").read()
    m = re.search(r"^skip_row\(\) \{\n.*?^\}\n", src, re.S | re.M)
    assert m, "skip_row not defined in ci_check.sh"
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "skips.tsv")
        allow = os.path.join(d, "allow.tsv")
        script = m.group(0) + 'SKIP=0; CI_ROW_LABEL="row a..."; skip_row; skip_row "row b..."; echo $SKIP\n'
        r = subprocess.run(["bash", "-c", script], env={"CI_SKIP_LOG": log, "PATH": os.environ["PATH"]},
                           capture_output=True, text=True)
        assert r.stdout.strip() == "2", r
        assert open(log).read().splitlines() == ["row a\t", "row b\t"], open(log).read()
        today = datetime.date(2026, 12, 8)
        open(allow, "w").write("row a\tr\to\t2027-01-01\n")
        assert check(log, allow, today) == 1
        open(allow, "w").write("row .\tr\to\t2027-01-01\n")
        assert check(log, allow, today) == 0


def closed_entries(allow, layers_path):
    layers = load_layers(layers_path)
    return [(e[0].pattern, e[3], e[1]) for e in load(allow, layers) if isinstance(e[3], str) and layers[e[3]] == "closed"]


def layer_audit(layer, keys, allow=DEFAULT_ALLOW, layers_path=DEFAULT_LAYERS):
    """What opening `layer` turns back on: each entry's rows among the gate's row keys. 1 when the layer
    is unknown, has no entry, or an entry names no row (a renamed row would stay disabled by nothing)."""
    layers = load_layers(layers_path)
    if layer not in layers:
        print(f"layer {layer}: not in layers.tsv")
        return 1
    mine = [e for e in load(allow, layers) if e[3] == layer]
    print(f"layer {layer}: {layers[layer]}, {len(mine)} allowlist entries")
    stale = 0
    total = 0
    for rx, why, owner, _ in mine:
        rows = sorted(k for k in keys if rx.fullmatch(k))
        total += len(rows)
        stale += not rows
        print(f"  {rx.pattern}\t{len(rows)} rows\t{why}" + ("" if rows else "\tNAMES NO ROW"))
        for k in rows:
            print(f"    {k}")
    print(f"layer {layer}: {total} rows come back when it opens")
    return 1 if stale or not mine else 0


def layer_test():
    with contextlib.redirect_stdout(io.StringIO()):
        return layer_checks()


def layer_checks():
    today = datetime.date(2026, 12, 8)
    e = [(re.compile(r"lx: .*"), "r", "o", "L1")]
    assert judge(["lx: a"], e, today, {"L1": "closed"}) == []
    assert len(judge(["lx: a"], e, today, {"L1": "open"})) == 1
    assert len(judge(["lx: a"], e, today)) == 1
    with tempfile.TemporaryDirectory() as d:
        allow, lay = os.path.join(d, "a.tsv"), os.path.join(d, "l.tsv")
        open(lay, "w").write("L0\topen\nL1\tclosed\n")
        open(allow, "w").write("lx: .*\treason\to\tlayer:L1\nold\tr\to\t2027-01-01\n")
        assert closed_entries(allow, lay) == [("lx: .*", "L1", "reason")]
        open(lay, "w").write("L0\topen\nL1\topen\n")
        assert closed_entries(allow, lay) == []
        open(allow, "w").write("lx: .*\treason\to\tlayer:L1\ngone\tr\to\tlayer:L1\n")
        open(lay, "w").write("L0\topen\nL1\tclosed\n")
        assert layer_audit("L1", ["lx: a", "lx: b", "other"], allow, lay) == 1
        assert layer_audit("L1", ["lx: a", "gone"], allow, lay) == 0
        assert layer_audit("L0", ["lx: a"], allow, lay) == 1
        open(lay, "w").write("L0\topen\nL1\topen\n")
        open(allow, "w").write("x\tr\to\tlayer:L9\n")
        try:
            load(allow, load_layers(lay))
            raise AssertionError("an entry for an unknown layer was accepted")
        except ValueError:
            pass


def self_test():
    layer_test()
    today = datetime.date(2026, 12, 8)
    e = [(re.compile(r"hyp: .*"), "r", "o", datetime.date(2027, 1, 1)),
         (re.compile(r"old row"), "r", "o", datetime.date(2026, 1, 1))]
    assert judge(["hyp: F11 lanes"], e, today) == []
    assert len(judge(["net queue: lane"], e, today)) == 1
    assert len(judge(["old row"], e, today)) == 1
    assert len(judge(["hyp: F11 lanes"], e, datetime.date(2027, 2, 1))) == 1
    assert len(judge(["xhyp: a"], e, today)) == 1
    wiring_test()
    assert len(uncounted_prints('x=1\necho "SKIP (no tool)"\n')) == 1
    assert uncounted_prints('skip_row; echo "SKIP (no tool)"\n') == []
    print("skip_allow self-test ok")
    return 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    today = datetime.date.today()
    if "--today" in argv:
        i = argv.index("--today")
        today = datetime.date.fromisoformat(argv[i + 1])
        del argv[i:i + 2]
    if argv[:1] == ["check"] and len(argv) in (2, 3):
        return check(argv[1], argv[2] if len(argv) == 3 else DEFAULT_ALLOW, today)
    if argv[:1] == ["layers"]:
        for rx, layer, why in closed_entries(argv[1] if len(argv) > 1 else DEFAULT_ALLOW,
                                             argv[2] if len(argv) > 2 else DEFAULT_LAYERS):
            print(f"{rx}\t{layer}\t{why}")
        return 0
    if argv[:1] == ["lint"]:
        load(argv[1] if len(argv) > 1 else DEFAULT_ALLOW, load_layers(DEFAULT_LAYERS))
        bad = [b for rel in azos_tools.gate_sources()
               for b in uncounted_prints(open(os.path.join(azos_tools.ROOT, rel), encoding="utf-8").read(), rel)]
        print("\n".join(bad))
        return 1 if bad else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
