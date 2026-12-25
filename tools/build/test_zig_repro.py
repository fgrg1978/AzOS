#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test that the `zig cc` caller of the third-party C builds (zig_cc.sh) is pinned and reproducible:

  1. a zig other than the pinned release is refused before it compiles anything;
  2. the pinned zig is called with -ffile-prefix-map for the repository, and SOURCE_DATE_EPOCH is
     exported (a value the caller set is kept).

    python3 tools/build/test_zig_repro.py      (exit 0 = all pass)
"""

import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "../.."))
PIN = re.search(r"^ZIG_PIN=(\S+)", open(os.path.join(HERE, "zig_repro.sh")).read(), re.M).group(1)

FAKE_ZIG = """#!/bin/sh
[ "$1" = version ] && { echo "$FAKE_ZIG_VERSION"; exit 0; }
{ echo "SDE=$SOURCE_DATE_EPOCH"; for a in "$@"; do echo "ARG=$a"; done; } > "$FAKE_ZIG_LOG"
"""


def callers():
    return {
        "zig_cc": (["bash", os.path.join(HERE, "zig_cc.sh"), "-c", "x.c"],
                   {"ZIG_CC": None, "ZIG_CC_TARGET": "riscv64-linux-musl"}),
    }


def run(cmd, extra, zig, version, tmp, sde=None):
    log = os.path.join(tmp, "zig.log")
    if os.path.exists(log):
        os.remove(log)
    env = dict(os.environ, TMPDIR=tmp, FAKE_ZIG_VERSION=version, FAKE_ZIG_LOG=log)
    env.pop("SOURCE_DATE_EPOCH", None)
    if sde:
        env["SOURCE_DATE_EPOCH"] = sde
    env.update({k: (zig if v is None else v) for k, v in extra.items()})
    p = subprocess.run(cmd, env=env, cwd=tmp, capture_output=True, text=True)
    return p, (open(log).read() if os.path.exists(log) else "")


def main():
    fails = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = os.path.realpath(tmp)
        zig = os.path.join(tmp, "zig")
        with open(zig, "w") as f:
            f.write(FAKE_ZIG)
        os.chmod(zig, 0o755)
        for name, (cmd, extra) in callers().items():
            p, log = run(cmd, extra, zig, "9.9.9", tmp)
            if p.returncode == 0 or log:
                fails.append(f"{name}: a zig other than {PIN} was not refused (rc={p.returncode}, compiled={bool(log)})")
            p, log = run(cmd, extra, zig, PIN, tmp)
            if p.returncode != 0:
                fails.append(f"{name}: the pinned zig was refused: {p.stderr.strip()}")
            if f"ARG=-ffile-prefix-map={ROOT}=/azos-src" not in log:
                fails.append(f"{name}: no -ffile-prefix-map for the repository in: {log!r}")
            if not re.search(r"^SDE=\d+$", log, re.M):
                fails.append(f"{name}: SOURCE_DATE_EPOCH not exported: {log!r}")
            p, log = run(cmd, extra, zig, PIN, tmp, sde="42")
            if "SDE=42" not in log:
                fails.append(f"{name}: a caller's SOURCE_DATE_EPOCH was replaced: {log!r}")
    for f in fails:
        print("FAIL", f)
    print("zig_repro:", "FAIL" if fails else "ok (refuse / flags / epoch)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
