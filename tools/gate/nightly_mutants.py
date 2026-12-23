#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Run every mutant of tools/test/mutants.tsv that no gate row runs.

    nightly_mutants.py [--list] [--only SUITE]

One tools/test/mutate.py for each host suite, given all of the suite's mutants, so the unmutated suite is built once for
each set of cargo arguments and then once for each mutant. Two suites at a time, each with half of the CPUs, the largest
first. Each suite's output goes to $AZOS_OUT/nightly-mutants/<suite>.log. The configuration is the one the gate's
mutant rows have (KCONFIG_CONFIG, else the robot cell of tools/gate/ci/ci_check.sh.in, expanded).

A suite is not started while STOP-LAUNCH holds, or with less than FREE_GB of disk: its mutants did not run, and are red.
A mutant is green only when its own line says the named test caught it. Exit 0 only when every mutant is.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../test"))
import azos_tools  # noqa: E402
import mutate  # noqa: E402
import nightly_rows  # noqa: E402
import out_dir  # noqa: E402

AT_ONCE = 2
FREE_GB = 20
CELL = re.compile(r"^GATE_ROBOT_DEFC_RV=(\S+)$", re.M)
running = set()
stopped = threading.Event()


def suites(root):
    """[(suite, its mutants with no gate row)], the largest first."""
    mutants, out = mutate.group(mutate.read_mutants(root)), {}
    for mid in mutate.without_row(root):
        out.setdefault(mutate.target_of(mutants[mid])[0], []).append(mid)
    return sorted(out.items(), key=lambda s: (-len(s[1]), s[0]))


def configuration(root, out):
    """The path of the configuration the suites are built with."""
    if os.environ.get("KCONFIG_CONFIG"):
        return os.environ["KCONFIG_CONFIG"]
    cell = CELL.search(Path(root, "tools/gate/ci/ci_check.sh.in").read_text(encoding="utf-8"))[1]
    path = out / "robot.config"
    shutil.copyfile(Path(root, "config/defconfigs", cell + ".config"), path)
    subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=root, env=dict(os.environ, KCONFIG_CONFIG=str(path)),
                   check=True, stdout=subprocess.DEVNULL)
    return str(path)


def held(out):
    """Why no suite may start now, or None."""
    if stopped.is_set():
        return "the job was stopped"
    if nightly_rows.STOP.exists():
        return "held by STOP-LAUNCH"
    free = shutil.disk_usage(out).free >> 30
    return f"only {free} GB free, it needs {FREE_GB}" if free < FREE_GB else None


def run_suite(root, suite, ids, out, env):
    """{mutant: None when it was caught, else what its line says}."""
    why = held(out)
    if why:
        return {i: f"did not run: {why}" for i in ids}
    log = out / (suite.replace("/", "-") + ".log")
    cmd = [sys.executable, str(Path(root, "tools/test/mutate.py")), "--root", str(root)]
    with open(log, "wb") as f:
        p = subprocess.Popen(cmd + [w for i in ids for w in ("--id", i)], cwd=root, env=env, stdout=f, stderr=subprocess.STDOUT)
        running.add(p)
        p.wait()
        running.discard(p)
    said = dict(re.findall(r"^mutate: (\S+) (.*)$", log.read_text(encoding="utf-8", errors="replace"), re.M))
    return {i: None if said.get(i, "").startswith("caught: ") else said.get(i, f"no verdict (exit {p.returncode}, log: {log})") for i in ids}


def stop(signum, _frame):
    """Each mutate.py restores its scratch copy on SIGTERM."""
    stopped.set()
    for p in list(running):
        p.terminate()
    raise SystemExit(128 + signum)


def main(argv, root=azos_tools.ROOT):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--list", action="store_true")
    p.add_argument("--only", default="")
    a = p.parse_args(argv)
    todo = [s for s in suites(root) if a.only in ("", s[0])]
    if a.list:
        for suite, ids in todo:
            print(f"{suite}: {len(ids)}: {' '.join(ids)}")
        return 0
    if not todo:
        print("nightly mutants: every mutant has a gate row" if not a.only else f"nightly mutants: no mutant of {a.only} to run")
        return 1 if a.only else 0
    out = Path(out_dir.out_root(), "nightly-mutants")
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, KCONFIG_CONFIG=configuration(root, out))
    env.setdefault("CARGO_BUILD_JOBS", str(max(1, (os.cpu_count() or 2) // AT_ONCE)))
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, stop)
    red = total = 0
    with ThreadPoolExecutor(AT_ONCE) as pool:
        for (suite, _), verdicts in zip(todo, pool.map(lambda s: run_suite(root, *s, out, env), todo)):
            bad = {i: why for i, why in verdicts.items() if why}
            total, red = total + len(verdicts), red + len(bad)
            print(f"  {suite}... {len(verdicts) - len(bad)} of {len(verdicts)} caught", flush=True)
            for i, why in bad.items():
                print(f"      {i}: {why}", flush=True)
    print(f"nightly mutants: {total - red} of {total} caught, {len(todo)} suites")
    return 1 if red else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
