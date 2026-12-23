#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Run one test of tests/host/topology-tests under every config/defconfigs/*.config.

    topology_preset_walk.py [--list] [--only SUBSTRING]

The suite's own run knows one configuration. Which rows the built-in topology has, and whether each
one's capabilities find room, follow from the Kconfig values and the features of the image, so the
test that seeds every row (`TEST`) is built once for each defconfig, with the values and the topology
features its kernel has (as tools/lint/check_neverallow.py works them out). The micro kernel boots a
signed topology and not the built-in one, so its defconfig is named and not walked.

Exit 0 only when the test ran and passed, alone, under every other defconfig.
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lint"))
import check_neverallow  # noqa: E402

TEST = "shipped_rows_seed_tests::built_in_rows_have_room"
PASSED = re.compile(r"^test result: ok\. 1 passed; 0 failed", re.M)
TARGET_DIR = os.path.join(check_neverallow.out_root(), "target", "host-canary", "topology-tests-preset-walk")
LIMIT_S = 3600
SHOWN_LINES = 12


def run_test(config):
    """None when the test ran and passed under `config`, else what cargo said."""
    features = ["dev-key"] + [f"azos_topology/{f}" for f in config.features if f != "dev-key"]
    if config.isa_feature:
        features.append(config.isa_feature)
    env = dict(os.environ, KCONFIG_CONFIG=os.path.abspath(config.path), CARGO_TARGET_DIR=TARGET_DIR)
    cmd = [os.environ.get("CARGO") or check_neverallow.cargo(), "test", "--release", "--lib", "--no-default-features",
           "--features", " ".join(features), "--", "--exact", TEST]
    try:
        r = subprocess.run(cmd, cwd=check_neverallow.HOST_CRATE, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=LIMIT_S)
    except subprocess.TimeoutExpired:
        return f"no result in {LIMIT_S} s"
    if r.returncode == 0 and PASSED.search(r.stdout):
        return None
    lines = [x for x in r.stdout.splitlines() if x.strip() and not re.match(r"\s*(Compiling|Running|Finished|Locking) ", x)]
    return "\n".join([f"exit {r.returncode}"] + lines[-SHOWN_LINES:])


def main(argv):
    only = argv[argv.index("--only") + 1] if "--only" in argv else ""
    configs = [c for c in check_neverallow.configs("defconfig ") if only in c.name]
    if "--list" in argv:
        for c in configs:
            print(c.name, "(not walked: micro)" if c.micro else "")
        return 0
    walked = [c for c in configs if not c.micro]
    if not walked:
        print("topology preset walk: no defconfig to walk")
        return 1
    failed = 0
    for c in walked:
        why = run_test(c)
        if why is not None:
            failed += 1
            print(f"topology preset walk: FAIL {c.name}\n    " + why.replace("\n", "\n    "), flush=True)
    print(f"topology preset walk: {len(walked) - failed} of {len(walked)} defconfigs passed; "
          f"not walked (micro): {', '.join(c.name for c in configs if c.micro) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
