#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Bounded, sequential kernel compilation; retain configurations and every red."""
import argparse
import csv
from datetime import datetime, timezone
import fcntl
from functools import lru_cache
import os
from pathlib import Path
import random
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import randconfig  # noqa: E402
import out_dir  # noqa: E402
import kconfiglib as kc  # noqa: E402


def cells(seed, count):
    rng = random.Random(seed)
    return [(isa, rng.getrandbits(64)) for isa in randconfig.ISAS for _ in range(count)]


@lru_cache(maxsize=None)
def owner(path):
    # This file is generated at Kconfig parse time and has no tracked owner.
    if path == "config/Kconfig.userspace":
        path = "tools/build/gen_userspace_kconfig.py"
    result = subprocess.run([sys.executable, "tools/lint/maintainers_lint.py", "--owner", path],
                            capture_output=True, text=True, check=True).stdout.strip()
    if not result or result == "orphan" or result.startswith("double:"):
        raise ValueError(f"cannot route {path}: {result}")
    return result


def guardians(changed):
    # The symbol's defining Kconfig owns it; security definitions also go to security-core.
    owners = set()
    for sym in changed.values():
        refs = sym.referenced | kc.expr_items(sym.rev_dep) | kc.expr_items(sym.weak_rev_dep)
        if any((ref.name or "").startswith("SECURITY_") for ref in refs | {sym}):
            owners.add("security-core")
        for node in sym.nodes:
            try:
                area = owner(node.filename)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                owners.add("gate (owner lookup failed)")
                print(exc, file=sys.stderr)
                continue
            owners.add(area)
            if area in ("security", "security-core"):
                owners.add("security-core")
    return ",".join(sorted(owners or {"gate"}))


def compile_cell(isa, config, log):
    # The normal kernel targets perform codegen and linking with the cell's Kconfig.
    args = ["make", "-j1", "tools/keys/test_pub.bin", f"kernel-{isa}", f"ARCH={isa}",
            f"KCONFIG_CONFIG={config}", "QEMU_LOG_LEVEL=debug", f"{isa.upper()}_SELECT=", "KERNEL_LTO=",
            f"AZOS_OUT={Path(out_dir.out_root()) / 'randconfig'}"]
    if isa != "riscv64":
        args.append(f"{isa.upper()}_DEFCONFIG={config}")
    with log.open("w") as out:
        return subprocess.run(args, stdout=out, stderr=subprocess.STDOUT).returncode


def run(plan, directory, stop, generate=randconfig.generate, compile=compile_cell, route=guardians):
    red = False
    with (directory / "randconfig-reds.tsv").open("w", newline="") as report:
        writer = csv.writer(report, delimiter="\t", lineterminator="\n")
        writer.writerow(("isa", "seed", "symbols", "guardians", "config", "log", "exit"))
        report.flush()
        for isa, seed in plan:
            if stop.exists():
                print(f"STOP-LAUNCH: interrupted before {isa} seed={seed}", flush=True)
                return 1
            config = directory / f"{isa}-{seed}.config"
            log = config.with_suffix(".log")
            try:
                changed = generate(randconfig.base_config(isa), seed, config)
            except (OSError, ValueError, kc.KconfigError) as exc:
                red = True
                log.write_text(f"config generation failed: {exc}\n")
                writer.writerow((isa, seed, "", "gate", config, log, 1))
                report.flush()
                print(f"{isa} seed={seed} RED {log}", flush=True)
                continue
            if stop.exists():
                print(f"STOP-LAUNCH: interrupted before compiling {config}", flush=True)
                return 1
            try:
                status = compile(isa, config, log)
            except OSError as exc:
                log.write_text(f"compiler launch failed: {exc}\n")
                status = 1
            print(f"{isa} seed={seed} {'RED' if status else 'ok'} {config}", flush=True)
            if status:
                red = True
                symbols = " ".join(f"CONFIG_{name}={sym.str_value}" for name, sym in sorted(changed.items()))
                writer.writerow((isa, seed, symbols, route(changed), config, log, status))
                report.flush()
    return int(red)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--count", type=int, default=3, help="cells per ISA")
    default_seed = os.environ.get("KCONFIG_SEED", datetime.now(timezone.utc).strftime("%Y%m%d"))
    p.add_argument("--seed", type=int, default=default_seed,
                   help="seed for the nightly plan (default: KCONFIG_SEED or UTC date)")
    p.add_argument("--report-dir", type=Path, default=Path("rfcs/audits/randconfig"))
    p.add_argument("--stop-file", type=Path, default=Path.home() / "azos-out/pipeline/STOP-LAUNCH")
    args = p.parse_args()
    if args.count < 1:
        p.error("--count must be positive")
    os.chdir(azos_tools.ROOT)
    if args.stop_file.exists():
        print("STOP-LAUNCH: randconfig held")
        return 1
    root = args.report_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    args.stop_file.parent.mkdir(parents=True, exist_ok=True)
    with (args.stop_file.parent / "randconfig.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("randconfig already running", file=sys.stderr)
            return 1
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        directory = root / stamp
        directory.mkdir()
        plan = cells(args.seed, args.count)
        (directory / "plan.tsv").write_text(f"# KCONFIG_SEED={args.seed}\nisa\tseed\n" +
                                            "".join(f"{isa}\t{seed}\n" for isa, seed in plan))
        print(f"randconfig report: {directory}", flush=True)
        return run(plan, directory, args.stop_file)


if __name__ == "__main__":
    sys.exit(main())
