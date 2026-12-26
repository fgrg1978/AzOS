#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Run the per-configuration tests of tests/host/topology-tests under every defconfig and every preset.

    topology_preset_walk.py [--list] [--only SUBSTRING]

The suite's own run knows one configuration. Which rows the built-in topology has, whether each one's
capabilities find room, which directories it may change and whether a small package still fits follow from the Kconfig values and the
features of the image, so `TESTS` are built once for each config/defconfigs/*.config, and for each ISA
of a preset that no defconfig is made from, with the values and the topology features its kernel has
(as tools/lint/check_neverallow.py works them out). The micro kernel boots a signed topology and not
the built-in one, so its defconfig is named and not walked.

Exit 0 only when every test ran and passed, and no other, under every configuration walked.
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lint"))
import check_neverallow  # noqa: E402

TESTS = ("shipped_rows_seed_tests::built_in_rows_have_room", "launch_cap_tests::package_source_is_installers_alone",
         "test_signer_tests::small_package_fits")
PASSED = re.compile(rf"^test result: ok\. {len(TESTS)} passed; 0 failed", re.M)
TARGET_DIR = os.path.join(check_neverallow.out_root(), "target", "host-canary", "topology-tests-preset-walk")
LIMIT_S = 3600
SHOWN_LINES = 12


def to_walk(configs):
    """The defconfigs, and the presets none of them is made from."""
    def presets(c):
        return {k for k, v in c.cfg.items() if k.startswith("CONFIG_PRESET_") and v == "y"}

    shipped = set().union(*(presets(c) for c in configs if c.name.startswith("defconfig ")))
    return [c for c in configs if c.name.startswith("defconfig ") or not presets(c) & shipped]


def run_tests(config, path=None):
    """None when the tests ran and passed under `config`, else what cargo said."""
    features = ["dev-key"] + [f"azos_topology/{f}" for f in config.features if f != "dev-key"]
    if config.isa_feature:
        features.append(config.isa_feature)
    env = dict(os.environ, KCONFIG_CONFIG=os.path.abspath(path or config.path), CARGO_TARGET_DIR=TARGET_DIR)
    cmd = [os.environ.get("CARGO") or check_neverallow.cargo(), "test", "--release", "--lib", "--no-default-features",
           "--features", " ".join(features), "--", "--exact", *TESTS]
    try:
        r = subprocess.run(cmd, cwd=check_neverallow.HOST_CRATE, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=LIMIT_S)
    except subprocess.TimeoutExpired:
        return f"no result in {LIMIT_S} s"
    if r.returncode == 0 and PASSED.search(r.stdout):
        return None
    # A bare preset may name sizes no kernel fits in, which the topology does not read.
    sizes = re.search(r"validation FAIL: (.*)", r.stdout)
    relaxed = check_neverallow.relax_sizes(config.path, sizes.group(1)) if sizes and not path else None
    if relaxed:
        return run_tests(config, relaxed)
    lines = [x for x in r.stdout.splitlines() if x.strip() and not re.match(r"\s*(Compiling|Running|Finished|Locking) ", x)]
    return "\n".join([f"exit {r.returncode}"] + lines[-SHOWN_LINES:])


def main(argv):
    only = argv[argv.index("--only") + 1] if "--only" in argv else ""
    configs = [c for c in to_walk(check_neverallow.configs(None)) if only in c.name]
    if "--list" in argv:
        for c in configs:
            print(c.name, "(not walked: micro)" if c.micro else "")
        return 0
    walked = [c for c in configs if not c.micro]
    if not walked:
        print("topology preset walk: no configuration to walk")
        return 1
    failed = 0
    for c in walked:
        why = run_tests(c)
        if why is not None:
            failed += 1
            print(f"topology preset walk: FAIL {c.name}\n    " + why.replace("\n", "\n    "), flush=True)
    print(f"topology preset walk: {len(walked) - failed} of {len(walked)} configurations passed; "
          f"not walked (micro): {', '.join(c.name for c in configs if c.micro) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
