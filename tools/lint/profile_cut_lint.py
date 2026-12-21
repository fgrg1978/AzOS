#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A profile cut leaves its crates out of the kernel.

A symbol cut is a Kconfig symbol and the crates it alone brings in: for each
ISA the cut's defconfig is taken with the symbol turned off. A preset cut is a
preset's own defconfig, as is. Either way the kernel's dependency set for that
cell (`make check-deps`, a `cargo tree`, nothing is built) must name none of
those crates. `--self-test` runs the cut's on defconfig as is, where every
crate must appear: the lint can see what it forbids. LINT_CELL_JOBS cells are
checked at once (default the smaller of 6 and the CPU count; 1 is serial).

  linux     PERSONALITY_LINUX (PERSONALITY_LINUX_RUNTIME depends on it): azos_linux_abi
  board-io  BOARD_IO: the board's sensors, actuators, kill switch and the camera frame pool
  robot     USE_ROBOT: the robot extension's crates (core and kernel name none)
  microvm   PRESET_MICROVM: no Linux personality, no physical-hardware driver
            (TPM, USB and its storage), no board I/O, no extension
"""

import argparse
import concurrent.futures
import functools
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
ARCHES = ("riscv64", "aarch64", "x86_64")

# Every crate kernel/Cargo.toml's `use-robot` turns on and no other feature does.
# azos_bench is a generic harness, but only the robot image's shell `bench` and
# boot bench run it (through azos_robot_bench); giving every image the harness
# would take its own Kconfig symbol, which is not decided.
ROBOT_CRATES = ("azos_robot", "azos_behavior", "azos_safety_core", "azos_robot_drivers", "azos_robot_sensors",
                "azos_flight", "azos_nav", "azos_gps", "azos_imu", "azos_baro", "azos_ahrs", "azos_telemetry",
                "azos_bench", "azos_robot_bench", "azos_camera")
# name: (preset of the defconfig with the symbol on, symbol, lines dropped, crates)
CUTS = {
    "linux": ("generic", "PERSONALITY_LINUX", ("CONFIG_PERSONALITY_LINUX", "CONFIG_PERSONALITY_LINUX_RUNTIME"), ("azos_linux_abi",)),
    "board-io": ("robot", "BOARD_IO", ("CONFIG_BOARD_IO", "CONFIG_USE_ROBOT", "CONFIG_PRESET_"),
                 ("azos_drv_sensor", "azos_cam_ring", "azos_drv_actuator", "azos_kill_switch")),
    "robot": ("robot", "USE_ROBOT", ("CONFIG_USE_ROBOT", "CONFIG_PRESET_"), ROBOT_CRATES),
}
# name: (the presets whose defconfigs have the crates between them, preset of the cut, crates)
PRESET_CUTS = {
    "microvm": (("robot", "generic"), "microvm",
                ("azos_linux_abi", "azos_tpm", "azos_usb", "azos_usb_hid", "azos_usb_msc", "azos_usb_net",
                 "azos_scsi", "azos_drv_sensor", "azos_cam_ring", "azos_drv_actuator", "azos_kill_switch")
                + ROBOT_CRATES),
}
# The overlays of a preset's gate cell (mk/lints.mk CHECK_OVERLAYS).
OVERLAYS = {"microvm": "qemu"}


def defconfig(preset, arch):
    return os.path.join(ROOT, "config", "defconfigs",
                        f"{preset}-sbc-{arch}-dev+{OVERLAYS.get(preset, 'qemu+linux+gui')}.config")


def without(path, drop, symbol, out):
    with open(path, encoding="utf-8") as fh:
        lines = [l for l in fh if not any(d in l for d in drop)]
    lines.append(f"# CONFIG_{symbol} is not set\n")
    with open(out, "w", encoding="utf-8") as fh:
        fh.writelines(lines)


INPUT_DIRS = ("config/", "mk/", "tools/build/", "tools/lib/", ".cargo/")
INPUT_NAMES = {"Cargo.toml", "Cargo.lock", "Makefile", "rust-toolchain.toml", "azos.toml", "busybox.fragment", ".config"}


def is_input(rel):
    base = os.path.basename(rel)
    return not rel.endswith(".pyc") and (rel.startswith(INPUT_DIRS) or base in INPUT_NAMES or base.startswith("Kconfig"))


def inputs_digest(root, rels, extra=b""):
    h = hashlib.sha256(extra)
    for rel in sorted(rels):
        h.update(rel.encode() + b"\0")
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                h.update(fh.read())
        except OSError:
            h.update(b"-")
    return h.hexdigest()


@functools.lru_cache(maxsize=1)
def tree_digest():
    """The digest of everything a cell's dependency set reads, or None when the tree cannot be listed."""
    r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                       capture_output=True)
    c = subprocess.run(["cargo", "--version", "--verbose"], cwd=ROOT, capture_output=True)
    if r.returncode != 0 or c.returncode != 0 or not r.stdout:
        return None
    rels = [p for p in r.stdout.decode(errors="replace").split("\0") if p and is_input(p)]
    with open(os.path.abspath(__file__), "rb") as fh:
        return inputs_digest(ROOT, rels, fh.read() + c.stdout)


def cache_dir():
    root = os.environ.get("AZOS_LINT_CACHE") or os.path.join(os.path.expanduser("~"), "azos-out", "lint-cache")
    return os.path.join(root, "profile-cut")


def cell_key(tree, arch, cfg):
    with open(cfg, "rb") as fh:
        return hashlib.sha256(f"{tree}\0{arch}\0".encode() + fh.read()).hexdigest()


def cache_load(key):
    try:
        with open(os.path.join(cache_dir(), key + ".json"), encoding="utf-8") as fh:
            names = json.load(fh)
    except (OSError, ValueError):
        return None
    return set(names) if isinstance(names, list) and names else None


def cache_store(key, names):
    try:
        os.makedirs(cache_dir(), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=cache_dir(), suffix=".new")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(sorted(names), fh)
        os.replace(tmp, os.path.join(cache_dir(), key + ".json"))
    except OSError:
        pass


class CheckDepsFailed(Exception):
    pass


def cargo_deps(arch, cfg, kconfig):
    r = subprocess.run(
        ["make", "-s", "check-deps", f"ARCH={arch}", f"CHECK_DEFCONFIG_{arch}={cfg}", f"CHECK_KCONFIG={kconfig}"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise CheckDepsFailed(f"profile-cut lint: make check-deps ARCH={arch} failed:\n{r.stderr[-2000:]}")
    return {l.split()[0] for l in r.stdout.splitlines() if l.strip()}


def deps(arch, cfg, kconfig):
    tree = tree_digest()
    try:
        key = cell_key(tree, arch, cfg) if tree else None
    except OSError:
        key = None
    got = cache_load(key) if key else None
    if got is None:
        got = cargo_deps(arch, cfg, kconfig)
        if key:
            cache_store(key, got)
    return got


def run_cells(cells, work, jobs, deps=deps):
    """The dependency set of each (arch, defconfig) cell, in order: one check-deps per distinct
    (arch, content), up to `jobs` at once, each with its own Kconfig files under `work`.
    The first failing cell in order raises, as a serial run would."""
    keys = []
    for arch, cfg in cells:
        try:
            with open(cfg, "rb") as fh:
                keys.append((arch, fh.read()))
        except OSError:
            keys.append((arch, cfg))
    first = {}
    for i, key in enumerate(keys):
        first.setdefault(key, i)
    todo = sorted(first.values())

    def one(i):
        arch, cfg = cells[i]
        return deps(arch, cfg, os.path.join(work, f"deps-{i}.config"))

    if jobs <= 1:
        got = {i: one(i) for i in todo}
    else:
        pool = concurrent.futures.ThreadPoolExecutor(jobs)
        futures = [pool.submit(one, i) for i in todo]
        try:
            got = {i: f.result() for i, f in zip(todo, futures)}
        finally:
            pool.shutdown(cancel_futures=True)
    return [got[first[key]] for key in keys]


def missing_line(name, arch, presets, crates, sets):
    linked = set().union(*sets)
    missing = [c for c in crates if c not in linked]
    if missing:
        return f"{name} {arch}: the {'/'.join(presets)} defconfigs do not link {', '.join(missing)}: the lint cannot see it"
    return None


def found_line(what, arch, crates, sets):
    found = [c for c in crates if c in sets[0]]
    return f"{what} on {arch} still depends on {', '.join(found)}" if found else None


def checks(names, self_test, work):
    """Per cut and ISA, in report order: the cells it reads, and its bad line from their dependency sets."""
    out = []
    for name in names:
        if name in PRESET_CUTS:
            preset, cut, crates = PRESET_CUTS[name]
            what = f"the {cut} preset's kernel"
        else:
            preset, symbol, drop, crates = CUTS[name]
            what = f"a kernel without {symbol}"
        presets = preset if isinstance(preset, tuple) else (preset,)
        for arch in ARCHES:
            if self_test:
                out.append(([(arch, defconfig(p, arch)) for p in presets],
                            functools.partial(missing_line, name, arch, presets, crates)))
                continue
            if name in PRESET_CUTS:
                cfg = defconfig(cut, arch)
            else:
                cfg = os.path.join(work, f"{name}-{arch}.defconfig")
                without(defconfig(presets[0], arch), drop, symbol, cfg)
            out.append(([(arch, cfg)], functools.partial(found_line, what, arch, crates)))
    return out


def lint(plan, work, jobs, deps=deps):
    sets = iter(run_cells([c for cells, _ in plan for c in cells], work, jobs, deps))
    lines = (report([next(sets) for _ in cells]) for cells, report in plan)
    return [l for l in lines if l]


def check_concurrency(work):
    """A concurrent run reports what a serial one does, in the same order, the same first failure,
    and gives no two cells one Kconfig file; cells finish in reverse order."""
    cells = []
    for i, body in enumerate(("a b", "a", "c", "a b", "fail-1", "fail-2")):
        path = os.path.join(work, f"fake-{i}.defconfig")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        cells.append(("riscv64", path))
    lock = threading.Lock()
    state = {"live": 0, "peak": 0, "kconfigs": []}

    def fake(arch, cfg, kconfig):
        with lock:
            state["kconfigs"].append(kconfig)
            state["live"] += 1
            state["peak"] = max(state["peak"], state["live"])
        with open(cfg, encoding="utf-8") as fh:
            body = fh.read()
        time.sleep(0.02 * (len(cells) - [c for _, c in cells].index(cfg)))
        with lock:
            state["live"] -= 1
        if body.startswith("fail"):
            raise CheckDepsFailed(body)
        return set(body.split())

    plan = [(cells[0:1], functools.partial(found_line, "w0", "riscv64", ("a", "b"))),
            (cells[1:3], functools.partial(missing_line, "n1", "riscv64", ("p",), ("a", "b", "c", "d"))),
            (cells[3:4], functools.partial(found_line, "w3", "riscv64", ("b", "z")))]
    serial = ["w0 on riscv64 still depends on a, b",
              "n1 riscv64: the p defconfigs do not link b, d: the lint cannot see it",
              "w3 on riscv64 still depends on b"]
    errors = []
    for jobs in (1, 4):
        state.update(live=0, peak=0, kconfigs=[])
        got = lint(plan, work, jobs, fake)
        if got != serial:
            errors.append(f"jobs={jobs}: {got} is not {serial}")
        if len(state["kconfigs"]) != 3:
            errors.append(f"jobs={jobs}: {len(state['kconfigs'])} check-deps for 3 distinct cells")
        if len(set(state["kconfigs"])) != len(state["kconfigs"]):
            errors.append(f"jobs={jobs}: cells share a Kconfig file: {state['kconfigs']}")
        if (state["peak"] > 1) != (jobs > 1):
            errors.append(f"jobs={jobs}: {state['peak']} cells at once")
        try:
            run_cells(cells, work, jobs, fake)
            errors.append(f"jobs={jobs}: a failing cell raised nothing")
        except CheckDepsFailed as e:
            if str(e) != "fail-1":
                errors.append(f"jobs={jobs}: the failure reported is {e}, not the first in order")
    return errors


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cut", choices=sorted({**CUTS, **PRESET_CUTS}), action="append")
    args = ap.parse_args()
    jobs = int(os.environ.get("LINT_CELL_JOBS") or min(6, os.cpu_count() or 1))
    out_root = os.environ.get("AZOS_OUT") or tempfile.gettempdir()
    with tempfile.TemporaryDirectory(prefix="cut-", dir=out_root) as work:
        bad = check_concurrency(work) if args.self_test else []
        try:
            bad += lint(checks(args.cut or sorted({**CUTS, **PRESET_CUTS}), args.self_test, work), work, jobs)
        except CheckDepsFailed as e:
            sys.exit(str(e))
    for b in bad:
        print(b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
