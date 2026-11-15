#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The WCET point index, crates/drivers/sys/wcet_points.json, from the
`#[wcet(...)]` annotations under crates/, tests/host/ and tests/qemu/.

azos_drv_sys's build script turns the committed index into its POINT_* consts
and watches nothing else: a scan of the tree from the build script made every
`.rs` edit anywhere rebuild azos_drv_sys and every crate above it.

  wcet_points.py --write      rewrite the index (after adding or removing an annotation)
  wcet_points.py --check      exit 1 when the index is not what the tree says
  wcet_points.py --self-test  the scanner's rules on fixed inputs

A point is `<module>_<fn>`: the file stem (the directory name for lib.rs and
mod.rs) and the next `fn` within ten lines of the attribute, not doubled when
the function already starts with the module name. Points are numbered in
sorted order from 9, after the fixed points src/wcet.rs hard-codes; a new point
renumbers those after it. The budget is in microseconds: `ns` rounds up, and
`cycles` is at 10 MHz (QEMU virt).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
INDEX = os.path.join("crates", "drivers", "sys", "wcet_points.json")
SCAN_ROOTS = ("crates", "tests/host", "tests/qemu")
FIXED = ["pid_loop", "sensor_read", "ctx_switch", "timer_isr", "actuator_write",
         "net_send", "cnn_infer", "lidar_scan", "path_plan"]
FIRST_ID = len(FIXED)


def budget_us(arg):
    s = arg.strip()
    i = 0
    while i < len(s) and (s[i].isdigit() and s[i].isascii() or s[i] == "_"):
        i += 1
    num = s[: i - 1] if i > 0 and s[i - 1] == "_" else s[:i]
    suffix = s[i:]
    digits = num.replace("_", "")
    raw = int(digits) if digits.isdigit() and int(digits) < 2**32 else 0
    if suffix == "ns":
        return min(raw + 999, 2**32 - 1) // 1000
    if suffix == "cycles":
        return min(raw + 9, 2**32 - 1) // 10
    return raw


def next_fn(lines, start):
    for line in lines[start : start + 10]:
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        at = line.find("fn ")
        if at >= 0:
            name = ""
            for c in line[at + 3 :]:
                if not (c.isalnum() or c == "_"):
                    break
                name += c
            if name:
                return name
        if line.startswith(("pub", "unsafe", "async", "fn", "extern")):
            break
    return None


def scan_text(path, text, points):
    stem = os.path.splitext(os.path.basename(path))[0]
    module = os.path.basename(os.path.dirname(path)) if stem in ("mod", "lib") else stem
    lines = [l[:-1] if l.endswith("\r") else l for l in text.split("\n")]
    for i, line in enumerate(lines):
        line = line.strip()
        if not line.startswith("#[wcet("):
            continue
        arg = line[len("#[wcet(") :].rstrip("]").rstrip(")")
        fn = next_fn(lines, i + 1)
        if fn is None:
            continue
        name = fn if fn.startswith(module) else f"{module}_{fn}"
        if name in points and points[name][2] != path:
            raise SystemExit(f"wcet_points: point {name} is defined in {points[name][2]} and in {path}")
        points[name] = (fn, budget_us(arg), path)


def scan_tree(root):
    points = {}
    for top in SCAN_ROOTS:
        for d, dirs, files in os.walk(os.path.join(root, top), followlinks=True):
            # Build output is not source, and a stem that is not an identifier
            # ("uart 2.rs", a copy a sync tool left) is never a module.
            dirs[:] = sorted(x for x in dirs if x != "target" and not x.startswith("target "))
            for f in sorted(files):
                stem, ext = os.path.splitext(f)
                if ext != ".rs" or not stem or not all(c.isascii() and (c.isalnum() or c == "_") for c in stem):
                    continue
                path = os.path.join(d, f)
                try:
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                except (UnicodeDecodeError, OSError):
                    continue
                scan_text(os.path.relpath(path, root), text, points)
    return points


def render(points):
    out = ['{\n', '  "schema_version": 2,\n',
           '  "fixed_points": [' + ", ".join(f'"{n}"' for n in FIXED) + '],\n',
           '  "generated_points": [\n']
    names = sorted(points)
    for k, name in enumerate(names):
        fn, budget, _ = points[name]
        comma = "," if k + 1 < len(names) else ""
        out.append(f'    {{"id": {FIRST_ID + k}, "name": "{name}", "fn": "{fn}", "budget_us": {budget}}}{comma}\n')
    out.append("  ]\n}\n")
    return "".join(out)


def self_test():
    pts = {}
    scan_text("crates/net/stack/src/arp.rs", "#[wcet(10_us)]\npub fn arp_lookup() {}\n", pts)
    scan_text("crates/core/caps/src/lib.rs", "    #[wcet(2_000ns)]\n    #[inline]\n    pub(crate) fn get() {}\n", pts)
    scan_text("a/b/src/x.rs", "#[wcet(55cycles)]\nstruct S;\nfn late() {}\n", pts)
    want = {"arp_lookup": ("arp_lookup", 10, "crates/net/stack/src/arp.rs"),
            "src_get": ("get", 2, "crates/core/caps/src/lib.rs"),
            "x_late": ("late", 6, "a/b/src/x.rs")}
    if pts != want:
        print(f"wcet_points self-test: scanned {pts}, want {want}")
        return 1
    try:
        scan_text("crates/other/src/arp.rs", "#[wcet(1)]\nfn lookup() {}\n", pts)
    except SystemExit:
        return 0
    print("wcet_points self-test: one point defined in two files passed")
    return 1


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:] not in (["--write"], ["--check"]):
        print(__doc__.strip().split("\n\n")[1])
        return 2
    want = render(scan_tree(ROOT))
    path = os.path.join(ROOT, INDEX)
    try:
        with open(path, encoding="utf-8") as fh:
            have = fh.read()
    except FileNotFoundError:
        have = None
    if have == want:
        return 0
    if argv[1] == "--check":
        print(f"wcet_points: {INDEX} is not what the #[wcet(...)] annotations say: "
              "run python3 tools/build/wcet_points.py --write")
        return 1
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(want)
    os.replace(tmp, path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
