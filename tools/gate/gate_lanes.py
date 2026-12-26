#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""GATE_BUILD_JOBS=<n>: the rows of a CI_TIER=rows run in n lanes, each a gate of its own, and one verdict for all.

A gate builds one row at a time, because every row builds in one output directory. So a lane is a whole gate with a
directory of its own ($AZOS_OUT for the first, $AZOS_OUT-lane<n> for the others): no cargo target directory is shared,
and a row meets in its lane what it meets when it runs alone. ci_check.sh starts this in its own place:

  gate_lanes.py run       the rows of CI_ROWS or CI_ROWS_FILE; reads the settings of ci/machine.sh from the environment

Which lane a row goes to:
  * a row and the rows it needs (gate_needs.tsv) stay together;
  * the rows of one kernel configuration stay together: the lane builds that kernel once;
  * a row no `par` call names (a lint, a build row) goes to the first lane: the gate runs those one after another;
  * a `par -s` row whose function needs only the output directory or a port (serial_rows.tsv) goes to a lane like any
    other, and the rows of one port to one lane: a gate runs its `-s` rows one after another;
  * any other `par -s` row (a wall clock, the whole host) runs after every lane has ended, alone, in the first directory.
The lanes share out GATE_JOBS and the host's build threads, so together they start no more QEMUs than one gate.

The records of the lanes become one set in CI_LOG_DIR (ledger, times, skips, lanes.tsv), judged by the same ledger
check. What every gate does once (its ledger check, its skip check, the rows its tier leaves out) counts once. A lane
that ends before its result is a failure of its own, and its rows are missing from the ledger.
"""
import collections
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_rows  # noqa: E402
import ledger_check  # noqa: E402
import ledger_expect  # noqa: E402
import serial_rows  # noqa: E402

RESULT = re.compile(r"^\[4/4\] Results: (\d+) passed, (\d+) failed(?:, (\d+) skipped)?\b", re.M)
TIER_SKIP = re.compile(r"^  (\S.*?)\.\.\. *skipped \(CI_TIER=rows\)$", re.M)
# The verdicts a gate prints about its run, not about a row.
RUN_CHECKS = ("executed-rows ledger", "skip allowlist")
RUN_SKIPS = "env: "
ALONE = "alone"
STOP_S = 20

Lane = collections.namedtuple("Lane", "name keys")
Record = collections.namedtuple("Record", "name out passed failed skipped expected ledger skips times rows accel")


# ── Which lane runs a row ───────────────────────────────────────────────────

class Groups:
    """Keys joined into groups; a group is named by its first key in the list."""
    def __init__(self, keys):
        self.at = {k: n for n, k in enumerate(keys)}
        self.up = {k: k for k in keys}

    def top(self, k):
        while self.up[k] != k:
            k = self.up[k]
        return k

    def join(self, a, b):
        a, b = sorted((self.top(a), self.top(b)), key=self.at.get)
        self.up[b] = a

    def members(self, keys):
        out = {}
        for k in keys:
            out.setdefault(self.top(k), []).append(k)
        return list(out.values())


def configuration(r):
    """(what the row's lane builds once, whether that is a kernel configuration the row names)."""
    if "-h" in r["flags"]:
        suite = next((m.group() for a in r["args"][1:] for m in [re.match(r"[\w-]+-tests\b", a)] if m), None)
        return ("host", suite or r["fn"]), False
    built = gate_rows.features_of(r)
    # `qemu` is also features_of's answer for a function whose configuration it cannot read.
    if built == ["qemu"] and not r["prior"]:
        return (gate_rows.isa_of(r), r["fn"]), False
    return (gate_rows.isa_of(r), "+".join(built)), True


def runs_alone(r, reasons):
    why = reasons.get(r["fn"])
    return "-s" in r["flags"] and (why is None or why.kind not in serial_rows.JOINS)


def plan(keys, rows, needs, lanes, reasons=()):
    """[Lane] for the keys (closed over `needs`): the parallel ones first, the one that runs alone last.
    `reasons`: serial_rows.read(); a serial row with none runs alone."""
    keys, reasons = list(dict.fromkeys(keys)), dict(reasons)
    calls = {}
    for r in rows:
        calls.setdefault(r["key"], []).append(r)
    groups = Groups(keys)
    for k in keys:
        for n in needs.get(k, ()):
            if n in groups.at:
                groups.join(k, n)
    alone, first, free = [], [], []
    for part in groups.members(keys):
        if any(runs_alone(r, reasons) for k in part for r in calls.get(k, ())):
            alone += part
        elif any(k not in calls for k in part):
            first += part
        else:
            free.append(part)
    named = {}
    by = Groups([k for part in free for k in part])
    whole = set()
    for part in free:
        for k in part:
            by.join(part[0], k)
            for r in calls[k]:
                what, known = configuration(r)
                by.join(named.setdefault(what, k), k)
                ports = reasons[r["fn"]].ports if "-s" in r["flags"] else ()
                for port in ports:
                    by.join(named.setdefault(("port", port), k), k)
                if known or ports:
                    whole.add(k)
    # A group nobody named a configuration for may be cut: at worst each lane builds its common part once.
    share = max(1, (len(first) + len(by.at)) // lanes // 2)
    needed = {k for part in free if len(part) > 1 for k in part}
    pieces = []
    for group in by.members(by.at):
        if len(group) > share and not whole & set(group) and not needed & set(group):
            pieces += [group[i:i + share] for i in range(0, len(group), share)]
        else:
            pieces.append(group)
    loads = [first] + [[] for _ in range(lanes - 1)]
    for piece in sorted(pieces, key=len, reverse=True):
        min(loads, key=len).extend(piece)
    order = groups.at.get
    out = [Lane(str(n), sorted(load, key=order)) for n, load in enumerate(loads, 1) if load]
    return out + ([Lane(ALONE, sorted(alone, key=order))] if alone else [])


# ── Running a lane ──────────────────────────────────────────────────────────

def lane_dir(base, name):
    return base if name in ("1", ALONE) else "%s-lane%s" % (base, name)


def lane_env(env, lane, at_once, log_dir):
    """The environment of one lane's gate, of `at_once` that run together."""
    e = dict(env, AZOS_OUT=lane_dir(env["AZOS_OUT"], lane.name), CI_TIER="rows", CI_ROWS_FILE=os.path.join(log_dir, "lanes", lane.name + ".rows"),
             GATE_BUILD_JOBS="1",
             GATE_JOBS=str(int(env["GATE_JOBS"]) // at_once), AZOS_SHARED_TARGET="0",
             CARGO=env.get("CI_REAL_CARGO") or "cargo",
             CARGO_BUILD_JOBS=str(max(1, int(env.get("CARGO_BUILD_JOBS") or os.cpu_count() or 1) // at_once)))
    e["CI_LOG_DIR"] = os.path.join(e["AZOS_OUT"], "build", "ci-logs-lane-" + lane.name)
    for name in ("CI_ROWS", "CI_JOBS", "CI_CHECK_SNAP", "CI_GATE_SRC", "CI_CHECK_DIR"):
        e.pop(name, None)
    return e


class Run:
    """Lanes in flight. Each has a session of its own, so its gate counts its own QEMUs and stops them all."""
    def __init__(self, src, tools, env, log_dir):
        self.src, self.tools, self.env, self.log_dir, self.live = src, tools, env, log_dir, {}

    def start(self, lane, at_once):
        env = lane_env(self.env, lane, at_once, self.log_dir)
        os.makedirs(env["CI_LOG_DIR"], exist_ok=True)
        with open(env["CI_ROWS_FILE"], "w", encoding="utf-8") as f:
            f.write("".join(k + "\n" for k in lane.keys))
        for old in ("ledger.tsv", "ledger_expected.tsv", "skips.tsv", "timing.tsv", "rows.tsv"):
            if os.path.exists(os.path.join(env["CI_LOG_DIR"], old)):
                os.unlink(os.path.join(env["CI_LOG_DIR"], old))
        # The gate removes the copy it runs from, so each lane has one; all are of the source this run started with.
        copy = subprocess.run(["mktemp", "-d", os.path.join(env.get("TMPDIR") or "/tmp", "ci_check.XXXXXX")],
                              check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
        shutil.copytree(self.src, copy, dirs_exist_ok=True)
        script = os.path.join(copy, "ci_check.sh")
        env.update(CI_CHECK_SNAP=script, CI_GATE_SRC=copy, CI_CHECK_DIR=self.tools)
        log = os.path.join(self.log_dir, "lanes", lane.name + ".log")
        with open(log, "wb") as f:
            p = subprocess.Popen(["bash", script], env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                                 start_new_session=True)
        self.live[lane.name] = (p, copy)
        print("  lane %s: %d row(s), GATE_JOBS=%s, in %s, log %s" % (lane.name, len(lane.keys), env["GATE_JOBS"], env["AZOS_OUT"], log), flush=True)

    def wait(self):
        """Until every lane has ended: {lane: exit status}."""
        done, t0 = {}, time.monotonic()
        while self.live:
            for name, (p, copy) in list(self.live.items()):
                if p.poll() is not None:
                    done[name] = p.returncode
                    shutil.rmtree(copy, ignore_errors=True)
                    del self.live[name]
                    print("  lane %s ended after %d s (exit %d)" % (name, time.monotonic() - t0, p.returncode), flush=True)
            time.sleep(0.2)
        return done

    def stop(self):
        for sig, wait in ((signal.SIGTERM, STOP_S), (signal.SIGKILL, 1)):
            end = time.monotonic() + wait
            for p, _ in self.live.values():
                if p.poll() is None:
                    os.killpg(p.pid, sig)
            while time.monotonic() < end and any(p.poll() is None for p, _ in self.live.values()):
                time.sleep(0.1)
        for _, copy in self.live.values():
            shutil.rmtree(copy, ignore_errors=True)


# ── One verdict ─────────────────────────────────────────────────────────────

def table(path, header=False):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.split("\t") for line in f.read().splitlines()[1 if header else 0:] if line]


def record(name, log, logs):
    """What a lane left; passed is None when it ended before its result."""
    with open(log, encoding="utf-8", errors="replace") as f:
        out = f.read()
    m = RESULT.search(out)
    at = lambda f, header=False: table(os.path.join(logs, f), header)
    return Record(name, out, *((int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else (None, 0, 0)),
                  at("ledger_expected.tsv"), at("ledger.tsv"), at("skips.tsv"), at("timing.tsv"), at("rows.tsv", True),
                  at("qtap/accel.tsv"))


def tier_skips(r):
    return collections.Counter(TIER_SKIP.findall(r.out))


def totals(records, keys):
    """(passed, failed, skipped) as one gate would count them."""
    passed, failed = sum(r.passed or 0 for r in records), sum(r.failed for r in records)
    for check in RUN_CHECKS:
        said = [collections.Counter(t[1] for t in r.times if len(t) > 2 and t[2] == check) for r in records]
        ok, bad = sum(c["ok"] for c in said), sum(c["FAIL"] for c in said)
        passed -= ok - (1 if ok and not bad else 0)
        failed -= bad - (1 if bad else 0)
    skipped, left_out, run_skips = 0, collections.Counter(), set()
    for r in records:
        mine = tier_skips(r)
        skipped += r.skipped - sum(mine.values())
        left_out |= mine
        env = [s[0] for s in r.skips if s[0].startswith(RUN_SKIPS)]
        skipped -= len(env)
        run_skips |= set(env)
    kept = set(keys)
    return passed, failed, skipped + len(run_skips) + sum(n for k, n in left_out.items() if k not in kept)


def write_records(records, keys, lanes, log_dir):
    order = {k: n for n, k in enumerate(keys)}
    by_key = lambda rows: sorted((row for r in records for row in rows(r)), key=lambda c: order.get(c[0], len(order)))
    seen = set()
    files = {"ledger.tsv": by_key(lambda r: r.ledger), "ledger_expected.tsv": by_key(lambda r: r.expected),
             "skips.tsv": [s for s in by_key(lambda r: r.skips) if not s[0].startswith(RUN_SKIPS) or not (s[0] in seen or seen.add(s[0]))],
             "timing.tsv": [t for r in records for t in r.times],
             "rows.tsv": [["row", "stage", "build_s", "run_s", "verdict", "prep_s"]] + [t for r in records for t in r.rows],
             "qtap/accel.tsv": [t for r in records for t in r.accel],
             "lanes.tsv": [[lane.name, k] for lane in lanes for k in lane.keys]}
    os.makedirs(os.path.join(log_dir, "qtap"), exist_ok=True)
    for name, rows in files.items():
        with open(os.path.join(log_dir, name), "w", encoding="utf-8") as f:
            f.write("".join("\t".join(r) + "\n" for r in rows))


def report(records, keys, lanes, src, log_dir, machine):
    """Prints each lane's log and the result of all; the exit status."""
    kept = set(keys)
    for r in records:
        print("\n── lane %s " % r.name + "─" * 60)
        for line in r.out.splitlines():
            m = TIER_SKIP.match(line)
            if m and (m.group(1) in kept or r is not records[0]):
                continue
            print(RESULT.sub("lane %s: \\1 passed, \\2 failed" % r.name, line) if RESULT.match(line) else line)
    write_records(records, keys, lanes, log_dir)
    passed, failed, skipped = totals(records, keys)
    print("")
    for r in records:
        if r.passed is None:
            failed += 1
            print("  lane %s... FAIL\n      it ended before its result: its rows below have no verdict" % r.name)
    lost = ledger_check.check(os.path.join(log_dir, "ledger.tsv"), os.path.join(log_dir, "ledger_expected.tsv"),
                              os.path.join(src, "rows"), os.path.join(src, "ledger_multi.tsv"))
    print("  executed-rows ledger, every lane... %s" % ("FAIL (above)" if lost else "ok"))
    failed = max(failed, lost)
    print("[4/4] Results: %d passed, %d failed%s; %s" %
          (passed, failed, ", %d skipped (CI_TIER=rows; each is marked above)" % skipped if skipped else "", machine))
    print("=== CI FAILED ===" if failed else "=== All checks passed ===")
    return 1 if failed else 0


def main(env):
    src, log_dir = env["CI_GATE_SRC"], env.get("CI_LOG_DIR") or os.path.join(env["AZOS_OUT"], "build", "ci-logs")
    if env.get("CI_ROWS_FILE"):
        with open(env["CI_ROWS_FILE"], encoding="utf-8") as f:
            listed = f.read()
    else:
        listed = env.get("CI_ROWS", "")
    keys = gate_rows.needs_closure([k for k in listed.splitlines() if k.strip()])
    if not keys:
        print("gate_lanes: CI_TIER=rows needs CI_ROWS or CI_ROWS_FILE")
        return 2
    tools = os.path.dirname(HERE)
    text, _ = ledger_expect.gate_text(src, tools)
    lanes = plan(keys, gate_rows.rows(text), gate_rows.read_needs(), int(env["GATE_BUILD_JOBS"]), serial_rows.read())
    shutil.rmtree(os.path.join(log_dir, "lanes"), ignore_errors=True)
    os.makedirs(os.path.join(log_dir, "lanes"))
    run = Run(src, tools, env, log_dir)
    together = [lane for lane in lanes if lane.name != ALONE]
    try:
        for stage in (together, lanes[len(together):]):
            for lane in stage:
                run.start(lane, len(stage))
            run.wait()
    finally:
        run.stop()
    records = [record(lane.name, os.path.join(log_dir, "lanes", lane.name + ".log"),
                      lane_env(env, lane, 1, log_dir)["CI_LOG_DIR"]) for lane in lanes]
    return report(records, keys, lanes, src, log_dir, env["CI_MACHINE"])


def ended(sig, _frame):
    sys.exit(128 + sig)


if __name__ == "__main__":
    if sys.argv[1:] != ["run"]:
        print(__doc__)
        sys.exit(2)
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, ended)
    try:
        sys.exit(main(os.environ))
    finally:
        # ci_check.sh gave its place to this process: the copy it ran from is removed here.
        if re.search(r"/ci_check\.\w{6}$", os.environ.get("CI_GATE_SRC", "")):
            shutil.rmtree(os.environ["CI_GATE_SRC"], ignore_errors=True)
