#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the canary and test hook refusal in kernel/build.rs.

The build script is compiled on its own and run the way cargo runs it for a
bare-metal kernel (CARGO_FEATURE_* variables, the target and KCONFIG_CONFIG in
the environment):

  1. a `*-canary` feature, a `DEV_ONLY_FEATURES` or `DEV_ONLY_OPTIONS` one or a hook of
     tools/lint/areas/*/compile_time_hooks.tsv on a BUILD_TYPE_DEV configuration builds;
  2. the same feature on a release or certifiable configuration, or with no
     configuration at all, stops the build and names the feature;
  3. a release configuration with no canary or hook builds;
  4. a release build with a missing or empty hook list stops.

    python3 tools/build/test_kernel_canary_refusal.py      (exit 0 = all pass)
"""

import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

FAILS = []
HOOKS = ("its-skip-mapti", "vdso-write-window", "console-format-in-lock")
DEV_ONLY = ("qemu-demo-grants", "qemu-dev-keys", "qemu-dev-scenarios")
DEV_ONLY_OPTIONS = ("CONFIG_ENTROPY_CPU_TEST_LATE_FLOOR=y", "CONFIG_ENTROPY_CPU_TEST_LATE_AFTER=y")


def check(cond, what):
    print(("PASS " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def main():
    tmp = tempfile.mkdtemp(prefix="canary-refusal-")
    exe = os.path.join(tmp, "build_rs")
    r = subprocess.run(["rustc", "--edition", "2021", "-o", exe, os.path.join(azos_tools.ROOT, "kernel", "build.rs")],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        print("1 failed (kernel/build.rs does not compile)")
        return 1

    def run(config, features, root=azos_tools.ROOT):
        env = {k: v for k, v in os.environ.items() if not k.startswith("CARGO_FEATURE_")}
        out = os.path.join(tmp, "out")
        os.makedirs(out, exist_ok=True)
        env.update(OUT_DIR=out, CARGO_MANIFEST_DIR=os.path.join(root, "kernel"),
                   CARGO_CFG_TARGET_OS="none", CARGO_CFG_TARGET_ARCH="riscv64")
        for f in features:
            env["CARGO_FEATURE_" + f.upper().replace("-", "_")] = "1"
        if config is None:
            env["KCONFIG_CONFIG"] = os.path.join(tmp, "absent.config")
        else:
            path = os.path.join(tmp, "k.config")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("CONFIG_RAM_SIZE=128\n" + config)
            env["KCONFIG_CONFIG"] = path
        return subprocess.run([exe], env=env, capture_output=True, text=True)

    dev, rel, cert = "CONFIG_BUILD_TYPE_DEV=y\n", "CONFIG_BUILD_TYPE_RELEASE=y\n", "CONFIG_BUILD_TYPE_CERTIFIABLE=y\n"
    try:
        r = run(dev, ["nvme-prp-canary", "pci"])
        check(r.returncode == 0, "a canary builds on a development configuration")
        for name, cfg in (("release", rel), ("certifiable", cert)):
            r = run(cfg, ["nvme-prp-canary", "pci"])
            check(r.returncode != 0 and "nvme-prp-canary" in r.stderr, f"a canary is refused on a {name} configuration")
        for feature in DEV_ONLY:
            r = run(dev, [feature, "qemu"])
            check(r.returncode == 0, f"{feature} builds on a development configuration")
            for name, cfg in (("release", rel), ("certifiable", cert), ("no", None)):
                r = run(cfg, [feature, "qemu"])
                check(r.returncode != 0 and feature in r.stderr, f"{feature} is refused with {name} configuration")
        for option in DEV_ONLY_OPTIONS:
            r = run(dev + option + "\n", ["qemu"])
            check(r.returncode == 0, f"{option} builds on a development configuration")
            for name, cfg in (("release", rel), ("certifiable", cert)):
                r = run(cfg + option + "\n", ["qemu"])
                check(r.returncode != 0 and option in r.stderr, f"{option} is refused with {name} configuration")
        r = run(None, ["pci", "msix-enable-canary"])
        check(r.returncode != 0 and "msix-enable-canary" in r.stderr, "a canary is refused with no configuration")
        r = run(rel, ["pci", "qemu"])
        check(r.returncode == 0, "a release configuration with no canary builds")
        for hook in HOOKS:
            r = run(dev, [hook, "qemu"])
            check(r.returncode == 0, f"hook {hook} builds on a development configuration")
            for name, cfg in (("release", rel), ("certifiable", cert), ("no", None)):
                r = run(cfg, [hook, "qemu"])
                check(r.returncode != 0 and hook in r.stderr, f"hook {hook} is refused with {name} configuration")
        r = run(rel, ["nvme-prp-canary", "its-skip-mapti"])
        check(r.returncode != 0 and "its-skip-mapti, nvme-prp-canary" in r.stderr,
              "one refusal names the canary and the hook")
        bare = os.path.join(tmp, "bare")
        r = run(rel, ["qemu"], root=bare)
        check(r.returncode != 0 and "compile_time_hooks.tsv" in r.stderr and "no test hook listed" not in r.stderr,
              "a missing hook list stops a release build")
        empty = os.path.join(bare, "tools/lint/areas/a/compile_time_hooks.tsv")
        os.makedirs(os.path.dirname(empty))
        with open(empty, "w", encoding="utf-8") as fh:
            fh.write("# no hook\n\n")
        r = run(rel, ["qemu"], root=bare)
        check(r.returncode != 0 and "no test hook listed" in r.stderr, "an empty hook list stops a release build")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
