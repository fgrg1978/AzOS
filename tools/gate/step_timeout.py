#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Wall-clock limit for a gate step that runs host tests (macOS has no `timeout`).

    step_timeout.py [--name NAME] [--build S] [--run S] -- COMMAND [ARGS...]

The command's stdout and stderr pass through as they come. For `cargo test` the
step has two clocks: BUILD seconds until cargo prints its first `Running` or
`Doc-tests` line, then RUN seconds for each test binary, restarted at every such
line. Any other command has only the BUILD clock. When a clock runs out, the
watchdog kills the command's process tree (the PIDs it started and their
descendants, never a pattern), prints a `GATE TIMEOUT` block that names the step,
the suite, the test binary and the tests that had not finished, and exits 124,
which every caller reads as a red step.

Limits come from tools/gate/step_timeouts.tsv (`<suite>\t<build>\t<run>`, `default`
for the rest), keyed on the directory the command runs in. GATE_STEP_BUILD_TIMEOUT
and GATE_STEP_RUN_TIMEOUT replace them; GATE_TIMEOUT_SCALE multiplies whatever
applies (a slow or loaded host). GATE_STEP_TIMEOUT_CANARY=1 turns the kill into a no-op:
the canary that tools/gate/step_timeout_selftest.sh discriminates.
"""

import os
import re
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TSV = os.path.join(HERE, "step_timeouts.tsv")
MARK = re.compile(r"^\s*(Running|Doc-tests)\s")
DONE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)")
SLOW = re.compile(r"^test (\S+) has been running for over")
BIN = re.compile(r"^\s*Running .*\((\S+)\)\s*$")
TIMEOUT_RC = 124


def limits(cwd):
    suite = os.path.basename(os.path.normpath(cwd))
    table = {}
    try:
        for ln in open(TSV):
            f = ln.split()
            if len(f) == 3 and not ln.startswith("#"):
                table[f[0]] = (float(f[1]), float(f[2]))
    except OSError:
        pass
    build, run = table.get(suite, table.get("default", (3600.0, 600.0)))
    build = float(os.environ.get("GATE_STEP_BUILD_TIMEOUT", build))
    run = float(os.environ.get("GATE_STEP_RUN_TIMEOUT", run))
    scale = float(os.environ.get("GATE_TIMEOUT_SCALE", "1"))
    return suite, build * scale, run * scale


def descendants(root):
    """root and every live descendant, by one `ps` snapshot."""
    try:
        ps = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout
    except OSError:
        return [root]
    kids = {}
    for ln in ps.splitlines():
        f = ln.split()
        if len(f) == 2:
            kids.setdefault(int(f[1]), []).append(int(f[0]))
    out, todo = [], [root]
    while todo:
        p = todo.pop()
        out.append(p)
        todo.extend(kids.get(p, []))
    return out


def kill_tree(root):
    if os.environ.get("GATE_STEP_TIMEOUT_CANARY") == "1":
        return
    pids = descendants(root)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for p in pids:
            try:
                os.kill(p, sig)
            except OSError:
                pass
        if sig == signal.SIGTERM:
            end = time.time() + 2
            while time.time() < end and any(alive(p) for p in pids):
                time.sleep(0.1)


def alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:  # an unreaped zombie still answers kill(0)
        st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
        return bool(st.strip()) and not st.strip().startswith("Z")
    except OSError:
        return True


def unfinished(binary, filters, finished, cwd):
    path = binary if os.path.isabs(binary) else os.path.join(cwd, binary)
    if not os.access(path, os.X_OK):
        return []
    try:
        r = subprocess.run([path, "--list"] + filters, capture_output=True, text=True, timeout=20, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return []
    names = [ln[:-6] for ln in r.stdout.splitlines() if ln.endswith(": test")]
    return [n for n in names if n not in finished]


class Watch:
    def __init__(self, argv, cwd, build_s, run_s):
        self.argv, self.cwd, self.build_s, self.run_s = argv, cwd, build_s, run_s
        self.is_test = "test" in argv[:3] and os.path.basename(argv[0]).startswith("cargo")
        self.t_mark = time.time()
        self.marked = False
        self.binary = ""
        self.finished, self.slow = set(), []
        self.lock = threading.Lock()

    def line(self, ln):
        with self.lock:
            if self.is_test and MARK.match(ln):
                self.marked, self.t_mark = True, time.time()
                m = BIN.match(ln)
                self.binary = m.group(1) if m else ""
                self.finished = set()
                self.slow = []
            m = DONE.match(ln)
            if m:
                self.finished.add(m.group(1))
            m = SLOW.match(ln)
            if m:
                self.slow.append(m.group(1))

    def expired(self):
        with self.lock:
            limit = self.run_s if self.marked else self.build_s
            return time.time() - self.t_mark > limit, limit

    def report(self, name, suite, limit):
        with self.lock:
            fin, slow, binary = set(self.finished), list(self.slow), self.binary
            phase = "running tests" if self.marked else "building"
        lines = ["GATE TIMEOUT: step '%s' in suite '%s' made no progress for %d s while %s" %
                 (name, suite, limit, phase)]
        if binary:
            lines.append("GATE TIMEOUT: test binary %s" % binary)
            sep = self.argv.index("--") if "--" in self.argv else len(self.argv)
            names = slow or unfinished(binary, self.argv[sep + 1:], fin, self.cwd)
            if names:
                lines.append("GATE TIMEOUT: unfinished tests (%d): %s" % (len(names), " ".join(names[:12])))
                if slow:
                    lines.append("GATE TIMEOUT: libtest reports these as running over 60 s")
        lines.append("GATE TIMEOUT: killed; raise GATE_STEP_RUN_TIMEOUT or GATE_TIMEOUT_SCALE only if the test is slow, not stuck")
        return "\n".join(lines) + "\n"


def pump(src, dst, watch):
    for raw in iter(src.readline, b""):
        dst.write(raw)
        dst.flush()
        watch.line(raw.decode("utf-8", "replace").rstrip("\n"))


def run(argv, name=None, cwd=None):
    cwd = cwd or os.getcwd()
    suite, build_s, run_s = limits(cwd)
    name = name or " ".join(argv[:4])
    w = Watch(argv, cwd, build_s, run_s)
    p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = [threading.Thread(target=pump, args=(p.stdout, sys.stdout.buffer, w), daemon=True),
           threading.Thread(target=pump, args=(p.stderr, sys.stderr.buffer, w), daemon=True)]
    for t in out:
        t.start()

    def forward(sig, _frm):
        kill_tree(p.pid)
        sys.exit(128 + sig)
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, forward)
    while p.poll() is None:
        time.sleep(0.25)
        over, limit = w.expired()
        if over:
            report = w.report(name, suite, limit)
            kill_tree(p.pid)
            if os.environ.get("GATE_STEP_TIMEOUT_CANARY") != "1":
                p.wait()
            for t in out:
                t.join(timeout=2)
            sys.stdout.write(report)
            sys.stdout.flush()
            return TIMEOUT_RC
    for t in out:
        t.join()
    return p.returncode


def main():
    a = sys.argv[1:]
    name = None
    while a and a[0] != "--":
        if a[0] == "--name" and len(a) > 1:
            name, a = a[1], a[2:]
        elif a[0] == "--build" and len(a) > 1:
            os.environ["GATE_STEP_BUILD_TIMEOUT"], a = a[1], a[2:]
        elif a[0] == "--run" and len(a) > 1:
            os.environ["GATE_STEP_RUN_TIMEOUT"], a = a[1], a[2:]
        else:
            sys.exit("usage: step_timeout.py [--name N] [--build S] [--run S] -- COMMAND...")
    if len(a) < 2:
        sys.exit("usage: step_timeout.py [--name N] [--build S] [--run S] -- COMMAND...")
    return run(a[1:], name)


if __name__ == "__main__":
    sys.exit(main())
