#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The gate's rows without the robot, flight and stop boot rows: a CI_ROWS_FILE for a rows run.

  close_rows.py --check         the table tools/gate/close_rows.tsv decides every candidate row, and only those
  close_rows.py --candidates    the candidate rows, one a line: area, key, function, robot features, verdict
  close_rows.py --kept [FILE]   every row key the gate prints, less the table's `out` rows (stdout or FILE)
  close_rows.py --log LOG       a rows run made with that list: every skipped row is an `out` row, no `out` row ran
  close_rows.py --self-test     canaries for the three checks

A candidate is a row that boots QEMU (not a host suite) on a robot kernel (a feature that closes over `use-robot`,
or the robot aarch64 configuration) and whose key names the robot vocabulary or whose area is a robot one. The
table gives each candidate `out` (it boots only robot, flight or stop code) or `in` (it boots a piece other
systems share), with the reason. A candidate missing from the table, a table row that is no candidate, an `out`
row with no reason and an `out` row a kept row needs all fail. Every other row is kept: host suites, builds,
lints and every row of a generic kernel, the robot kernel's own builds and suites among them.

The keys come from the rows themselves: the `par`/`par_row`/`host_job` rows (gate_rows.rows) and the literal
labels of the rows written with `build`, `ci_row`, `test_host` and the helpers that pass their first argument on
as the label. A label the gate builds at run time cannot be listed: --kept counts them, and --log on the run
names any of them the list left out.
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import gate_rows  # noqa: E402

TABLE = os.path.join(gate_rows.ROOT, "tools/gate/close_rows.tsv")
ROBOT_AREAS = ("actuation-domains", "domains-robot")
VOCABULARY = re.compile(
    r"robot|flight|drone|e-?stop|\bstop\b|motor|actuat|reflex|fence|attitude|\bimu\b|ahrs|\bpid\b|\besc\b|\brc\b|"
    r"\brc-|kill.?switch|\barm(ing|ed)\b|disarm|lander|landing|hover|propeller|gnss|\bgps\b|encoder|wheel|servo|"
    r"\bpwm\b|humanoid|brake|envelope|behavio|operator key|latch|safe mode|companion|safety|\blease\b|AZES", re.I)
LABEL_VERBS = ("build", "ci_row", "ci_row_begin", "test_host", "ci_tier_skips", "ci_skip_rows")
FIRST_ARG = r'"(?:\$1|\$\{1\})"'
CALL_AT = r'(?:^\s*|[;&|]\s*|\bif\s+(?:!\s*)?|\bthen\s+|\bdo\s+)'
PASSED_ON = re.compile(r"\$(?:\d|\{\d\}|\{?(?:label|key)\}?)")
WORD = r'("[^"$`\\]*"|\'[^\']*\'|[^\s"\'$`;&|()]+)'
SKIPPED = "skipped (CI_TIER=rows)"


def robot_kernel(r, robot):
    return bool(gate_rows.row_features(r) & robot) or "$ROBOT_AARCH64_CONFIG" in r["body"]


def is_candidate(r, area, robot):
    if not gate_rows.is_qemu_row(r) or "-h" in r["flags"] or not robot_kernel(r, robot):
        return False
    return bool(VOCABULARY.search(r["key"])) or (area or "") in ROBOT_AREAS


def label_helpers(fns):
    """The functions whose first argument is the key of the row they print: the LABEL_VERBS and, transitively,
    every function that hands its own first argument (directly or through `label="$1"`) to one of them."""
    found = set(LABEL_VERBS)
    while True:
        verbs = "|".join(sorted(found))
        grew = False
        for name, (_, _, body) in fns.items():
            if name in found:
                continue
            named = re.findall(r'\b(label|key)=%s' % FIRST_ARG, body)
            via = "(?:%s)" % "|".join([FIRST_ARG] + [r'"\$\{?%s\}?"' % n for n in set(named)])
            if re.search(r"%s(?:%s)\s+%s" % (CALL_AT, verbs, via), body, re.M):
                found.add(name)
                grew = True
        if not grew:
            return found


def static_labels(text=None):
    """(labels, unknown): the literal first arguments of calls to the label helpers, in gate order, and how many
    calls name their label with a shell variable."""
    text = text if text is not None else azos_tools.gate_text()
    helpers = label_helpers(gate_rows.functions(text))
    call = re.compile(r"%s(%s)\s+%s" % (CALL_AT, "|".join(sorted(helpers, key=len, reverse=True)), WORD))
    var = re.compile(r"%s(?:%s)\s+\"([^\"]*\$[^\"]*)\"" % (CALL_AT, "|".join(sorted(helpers, key=len, reverse=True))))
    out, unknown = [], 0
    for _, line in gate_rows.joined_lines(text):
        if line.lstrip().startswith("#"):
            continue
        for m in call.finditer(line):
            words = [m.group(2)]
            if m.group(1) == "ci_skip_rows":
                words = re.findall(WORD, line[m.end(1):].split(";")[0])
            for w in words:
                w = w[1:-1] if w[:1] in "\"'" else w
                if w and not w.startswith("-") and w not in out:
                    out.append(w)
        unknown += sum(1 for v in var.findall(line) if not PASSED_ON.fullmatch(v))
    return out, unknown


def read_table(path=TABLE):
    """{key: (verdict, reason)} and the lines that are wrong."""
    table, bad = {}, []
    if not os.path.exists(path):
        return table, ["%s: no such table" % path]
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) != 3 or f[1] not in ("out", "in") or not f[2].strip():
            bad.append("%s:%d: expected key, out|in and a reason: %r" % (os.path.basename(path), n, line))
        elif f[0] in table:
            bad.append("%s:%d: '%s' listed twice" % (os.path.basename(path), n, f[0]))
        else:
            table[f[0]] = (f[1], f[2])
    return table, bad


def gate_state():
    rs = gate_rows.rows()
    areas = {k: p.split(".d/")[0] for p, k, _, _ in gate_rows.manifest_entries()}
    return rs, areas, set(gate_rows.robot_features())


def candidates(rs, areas, robot):
    seen, out = set(), []
    for r in rs:
        if r["key"] not in seen and is_candidate(r, areas.get(r["key"]), robot):
            out.append(r)
        seen.add(r["key"])
    return out


def check(rs, areas, robot, table, needs=None):
    """The table's faults, one line each; empty when every candidate is decided once and nothing else is listed."""
    keys = {r["key"] for r in rs}
    cand = {r["key"] for r in candidates(rs, areas, robot)}
    bad = ["'%s' boots a robot kernel and is in neither list: add it to %s as out or in, with the reason"
           % (k, os.path.basename(TABLE)) for k in sorted(cand - set(table))]
    for k, (verdict, _) in sorted(table.items()):
        if k not in keys:
            bad.append("'%s' is listed but no row has that key (renamed or removed?)" % k)
        elif k not in cand:
            bad.append("'%s' is listed but boots no robot kernel or is a host row: it can never be set aside" % k)
    out = {k for k, (v, _) in table.items() if v == "out"}
    needs = needs if needs is not None else gate_rows.read_needs()
    for k in sorted(keys - out):
        for n in needs.get(k, []):
            if n in out:
                bad.append("'%s' is set aside but the kept row '%s' needs it" % (n, k))
    return bad


def kept(rs, labels, table):
    out = {k for k, (v, _) in table.items() if v == "out"}
    seen, keys = set(), []
    for k in [r["key"] for r in rs] + labels:
        if k not in seen and k not in out:
            seen.add(k)
            keys.append(k)
    return keys


def check_log(text, table):
    """A rows run's faults: a skipped row the table does not set aside, a set-aside row that ran."""
    out = {k for k, (v, _) in table.items() if v == "out"}
    bad = []
    for status, name, why in gate_rows.parse_gate_log(text)[0]:
        if status == "skip" and why == SKIPPED[len("skipped ("):-1] and name not in out:
            bad.append("'%s' was skipped but is no `out` row: it is in neither list" % name)
        elif status in ("ok", "fail") and name in out:
            bad.append("'%s' ran but the table sets it aside" % name)
    return bad


def self_test():
    fails = []

    def expect(what, cond):
        if not cond:
            fails.append(what)

    robot = {"use-robot", "rc-smoke"}
    row = {"key": "rc: sticks (rv)", "fn": "rcfence_row", "flags": [], "args": [], "body": 'rc() { kbuild "qemu,rc-smoke"; "$QEMU_RV" x; }',
           "boots": "", "prior": None, "env": "", "line": 1, "range": (0, 0), "in_fn": False, "template": None}
    gen = dict(row, key="sched: rt (rv)", body='s() { kbuild "qemu"; "$QEMU_RV" x; }')
    shared = dict(row, key="mm: pages (rv)")
    host = dict(row, key="rc: host suite", flags=["-a", "-h"])
    rs = [row, gen, shared, host]
    areas = {"rc: sticks (rv)": "sched", "mm: pages (rv)": "actuation-domains"}
    table = {"rc: sticks (rv)": ("out", "the rc link"), "mm: pages (rv)": ("in", "mm, shared")}
    expect("a decided table passes", check(rs, areas, robot, table, {}) == [])
    expect("canary: a candidate in neither list passes",
           len(check(rs, areas, robot, {"mm: pages (rv)": ("in", "x")}, {})) == 1)
    expect("canary: a generic-kernel row can be set aside",
           len(check(rs, areas, robot, dict(table, **{"sched: rt (rv)": ("out", "x")}), {})) == 1)
    expect("canary: a host suite can be set aside",
           len(check(rs, areas, robot, dict(table, **{"rc: host suite": ("out", "x")}), {})) == 1)
    expect("canary: a stale key passes", len(check(rs, areas, robot, dict(table, gone=("out", "x")), {})) == 1)
    expect("canary: a set-aside row a kept row needs passes",
           len(check(rs, areas, robot, table, {"sched: rt (rv)": ["rc: sticks (rv)"]})) == 1)
    expect("the area alone makes a candidate", is_candidate(shared, "actuation-domains", robot)
           and not is_candidate(shared, "mm", robot))
    k = kept(rs, ["build: robot kernel", "sched: rt (rv)"], table)
    expect("kept is every key less the out rows, once: %r" % k,
           k == ["sched: rt (rv)", "mm: pages (rv)", "rc: host suite", "build: robot kernel"])

    sh = ('lbl_row() {\n    local label="$1"; shift\n    ci_tier_skips "$label" && return 0\n}\n'
          'two_row() {\n    lbl_row "$1" x\n}\n'
          'other() {\n    ci_tier_skips "$2" && return 0\n}\n'
          'build "riscv64 robot kernel" --release\n'
          'ci_row "ring-3 stacks: a" f "ring-3 stacks: a"\n'
          'if ci_row_begin \'inline row\'; then x; fi; ci_row_end\n'
          'two_row "nested helper row"\n'
          'other "not a label" "the label"\n'
          'ci_skip_rows "skip one" "skip two"\n'
          'ci_row "microvm: check ($isa)" f\n'
          '# build "a comment"\n')
    labels, unknown = static_labels(sh)
    expect("literal labels are read through helpers: %r" % labels,
           labels == ["riscv64 robot kernel", "ring-3 stacks: a", "inline row", "nested helper row", "skip one", "skip two"])
    expect("a label built at run time is counted: %d" % unknown, unknown == 1)

    log = ("  rc: sticks (rv)...         skipped (CI_TIER=rows)\n  sched: rt (rv)...          ok\n"
           "  lint x...                  skipped (no tool)\n")
    expect("a run that skipped only out rows passes", check_log(log, table) == [])
    expect("canary: a skipped row in neither list passes",
           len(check_log(log.replace("rc: sticks", "new row"), table)) == 1)
    expect("canary: a set-aside row that ran passes", len(check_log(log.replace("skipped (CI_TIER=rows)", "ok"), table)) == 1)

    for f in fails:
        print("close_rows: self-test FAIL: " + f)
    print("close_rows: self-test %s" % ("FAIL" if fails else "ok"))
    return 1 if fails else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    table, bad = read_table()
    if "--log" in argv:
        i = argv.index("--log")
        if i + 1 >= len(argv):
            print("close_rows: --log needs the log of the run")
            return 2
        bad += check_log(open(argv[i + 1], encoding="utf-8", errors="replace").read(), table)
        for b in bad:
            print("close_rows: " + b)
        print("close_rows: log %s" % ("FAIL" if bad else "ok"))
        return 1 if bad else 0
    rs, areas, robot = gate_state()
    if "--candidates" in argv:
        for r in candidates(rs, areas, robot):
            feats = ",".join(sorted(gate_rows.row_features(r) & robot)) or "-"
            v = table.get(r["key"], ("undecided", ""))
            print("\t".join([areas.get(r["key"], "-"), r["key"], r["fn"], feats, v[0], v[1]]))
        return 0
    bad += check(rs, areas, robot, table)
    for b in bad:
        print("close_rows: " + b)
    if bad:
        print("close_rows: FAIL (%d)" % len(bad))
        return 1
    if "--kept" in argv:
        labels, unknown = static_labels()
        keys = kept(rs, labels, table)
        i = argv.index("--kept")
        dest = argv[i + 1] if i + 1 < len(argv) else None
        text = "".join(k + "\n" for k in keys)
        if dest:
            with open(dest, "w", encoding="utf-8") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        out = sum(1 for v, _ in table.values() if v == "out")
        print("close_rows: %d rows kept, %d set aside, %d labels built at run time not listed (--log names them)"
              % (len(keys), out, unknown), file=sys.stderr)
        return 0
    if "--check" in argv:
        print("close_rows: ok (%d candidates decided)" % len(table))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
