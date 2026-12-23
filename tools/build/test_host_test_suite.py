#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`make host-test SUITE=` takes a suite as its bare name or as tests/host/<name>, and refuses a name with no directory.

AZOS_TYPECHECK, which lets a program that is not built take a stand-in budget, is set by `make check` and the host-suite
type-checks and by nothing else; every target refuses it in the environment.

    python3 tools/build/test_host_test_suite.py      (exit 0 = all pass)
"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

FAILS = []


def check(cond, what):
    if not cond:
        print("FAIL " + what)
        FAILS.append(what)


SETTERS = {"mk/lints.mk", "mk/vars.mk", "tools/gate/check_compile.sh", "tools/gate/ci/gate_tier.sh.in", "tools/gate/gate_tier.sh",
           "crates/core/topology/build.rs", "crates/core/topology/src/builder/image_budgets.rs",
           "tests/host/topology-tests/src/manager_authority.rs", "tests/host/topology-tests/src/stand_in.rs",
           "Documentation/building.md", "tools/build/test_host_test_suite.py"}


def typecheck(out, env):
    env = dict(env, AZOS_OUT=out)
    for goal in ("build", "check", "qemu", "host-test"):
        r = subprocess.run(["make", "-n", goal], cwd=azos_tools.ROOT, env=dict(env, AZOS_TYPECHECK="1"), capture_output=True, text=True)
        check(r.returncode == 2 and "AZOS_TYPECHECK is set in the environment" in r.stderr, f"make {goal} refuses AZOS_TYPECHECK in the environment")
    r = subprocess.run(["make", "-n", "ARCH=riscv64", "check"], cwd=azos_tools.ROOT, env=env, capture_output=True, text=True)
    check(r.returncode == 0 and r.stdout.count("AZOS_TYPECHECK=1") == 1, "make check sets AZOS_TYPECHECK on its one cargo command")
    r = subprocess.run(["make", "-n", "build"], cwd=azos_tools.ROOT, env=env, capture_output=True, text=True)
    check(r.returncode == 0 and "AZOS_TYPECHECK" not in r.stdout, "make build never sets AZOS_TYPECHECK")
    found = set(subprocess.run(["git", "grep", "-l", "AZOS_TYPECHECK"], cwd=azos_tools.ROOT, capture_output=True, text=True).stdout.split())
    check(found <= SETTERS, f"AZOS_TYPECHECK appears only where the type-checks set it: {sorted(found - SETTERS)}")


def main():
    with tempfile.TemporaryDirectory(prefix="host-test-suite.", dir=os.environ.get("TMPDIR") or None) as out:
        # Observe the recipe at the host_env boundary without compiling a suite.
        bash = Path(out, "bash")
        bash.write_text('#!/bin/sh\ncase "$1" in ../../../tools/test/host_env.sh) shift ;; *) exec /bin/bash "$@" ;; esac\n'
                        'printf "%s\\n" "$PWD" "$CARGO_TARGET_DIR" "$@"\n')
        bash.chmod(0o755)
        env = dict(os.environ, PATH=out + os.pathsep + os.environ["PATH"], AZOS_OUT=out, CARGO_NET_OFFLINE="true")
        for name in ("SUITE", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"):
            env.pop(name, None)

        def run(*args):
            return subprocess.run(["make", "-s", "host-test", "CARGO=false", "PYTHON=echo", "TEST_ARGS=one", *args],
                                  cwd=azos_tools.ROOT, env=env, capture_output=True, text=True)

        for suite in ("libsys-tests", "tests/host/libsys-tests", "tests/host/libsys-tests/", "./tests/host/libsys-tests"):
            r = run(f"SUITE={suite}")
            check(r.returncode == 0 and r.stdout.splitlines() ==
                  [os.path.join(azos_tools.ROOT, "tests/host/libsys-tests"), os.path.join(out, "tgt/tests/host/libsys-tests"),
                   "false", "test", "--release", "one"],
                  f"SUITE={suite} runs tests/host/libsys-tests in its own target dir")
        for suite in ("gate-tools-tests", "tests/host/gate-tools-tests"):
            r = run(f"SUITE={suite}")
            check(r.returncode == 0 and r.stdout.splitlines() ==
                  ["tools/build/gen_userspace_kconfig.py", "-B -m unittest discover -s tests/host/gate-tools-tests one"],
                  f"SUITE={suite} runs the Python gate-tool tests")
        for suite in ("no-such-suite", "tests/host/no-such-suite"):
            r = run(f"SUITE={suite}")
            check(r.returncode == 2 and "no suite tests/host/no-such-suite" in r.stderr, f"SUITE={suite} is refused with the suite named")
        for suite in ("tests/host/", "..", "tests/host/libsys-tests/src"):
            r = run(f"SUITE={suite}")
            check(r.returncode == 2 and "invalid suite" in r.stderr, f"SUITE={suite} is refused")
        r = run()
        check(r.returncode == 2 and "usage: make host-test" in r.stderr, "no SUITE prints the usage")
        typecheck(out, env)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
