#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Run the nightly rows (tools/gate/rows/nightly/*.tsv: key, command, report), one after the other.

    nightly_rows.py [--list] [--only SUBSTRING]

They are too long for the gate and outside its manifest. Each row's output goes to
$AZOS_OUT/nightly-rows/. The STOP-LAUNCH file is looked at before each row: a row it holds did not run,
and is red. Exit 0 only when every row ran and ended with 0.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import out_dir  # noqa: E402

ROWS = Path(azos_tools.ROOT, "tools/gate/rows/nightly")
STOP = Path.home() / "azos-out/pipeline/STOP-LAUNCH"


def rows(directory):
    out = []
    for path in sorted(directory.glob("*.tsv")):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line or line.startswith("#"):
                continue
            cells = line.split("\t")
            if len(cells) != 3 or not all(cells):
                raise SystemExit(f"nightly rows: {path.name}:{n}: a row is key, command, report")
            out.append(cells)
    return out


def run(key, command, logs):
    """The row's verdict: "ok", or why it is red."""
    if STOP.exists():
        return "FAIL: held by STOP-LAUNCH, it did not run"
    log = logs / (re.sub(r"[^A-Za-z0-9]+", "-", key) + ".log")
    with open(log, "wb") as f:
        rc = subprocess.run(["bash", "-c", command], cwd=azos_tools.ROOT, stdout=f, stderr=subprocess.STDOUT).returncode
    return "ok" if rc == 0 else f"FAIL: exit {rc}, log: {log}"


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--list", action="store_true")
    p.add_argument("--only", default="")
    a = p.parse_args(argv)
    wanted = [r for r in rows(ROWS) if a.only in r[0]]
    if not wanted:
        print("nightly rows: no row to run")
        return 1
    if a.list:
        for key, command, _ in wanted:
            print(f"{key}: {command}")
        return 0
    logs = Path(out_dir.out_root(), "nightly-rows")
    logs.mkdir(parents=True, exist_ok=True)
    red = 0
    for key, command, report in wanted:
        verdict = run(key, command, logs)
        red += verdict != "ok"
        print(f"  {key}... {verdict}" + (f" (report: {report})" if report != "-" and verdict != "ok" else ""), flush=True)
    print(f"nightly rows: {len(wanted) - red} of {len(wanted)} ok")
    return 1 if red else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
