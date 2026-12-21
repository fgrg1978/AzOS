#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: every aarch64 and x86_64 QEMU line of the gate goes through its launcher.

The accelerator of an arm row is chosen in one place (HVF where the host has it,
TCG where the row needs it: tools/gate/qemu_a64.py). A row that names
`qemu-system-aarch64` itself runs under TCG whatever the host offers, which is
how 111 of 112 rows ran. So:

  * no gate script (tools/gate/ci_check.sh, tools/gate/*.sh, *.py) names
    `qemu-system-aarch64` outside a comment (the helper and the PATH tap, which
    work by that name, are the two files that may);
  * the rows that need CPU features the host lacks carry the `--tcg` tag:
    TAGGED lists the functions, and each must start QEMU through the helper with
    that tag on every line;
  * the helper's decision is what the table in TABLE says, so a row that gives
    `-icount`, a `virtualization=on` or `mte=on` machine, a raspi machine, a CPU
    model other than `max`, or a counter frequency cannot be put on HVF.

The x86_64 twin is tools/gate/qemu_x86.py (KVM where the host has it, TCG where the
row needs it). The rows of other areas that still name `qemu-system-x86_64` are listed
in X86_BARE with their count: a new bare line fails, and so does a count that fell
(move the line to the helper, then lower the number).

  qemu_accel_lint.py              check the tree (exit 1 on a finding)
  qemu_accel_lint.py --self-test  canaries: a planted bare line, an untagged
                                  feature row and a wrong table entry must each
                                  be found
"""

import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
HELPER = "tools/gate/qemu_a64.py"
HELPER_X86 = "tools/gate/qemu_x86.py"
NAMES_QEMU = {HELPER, HELPER_X86, "tools/gate/qemu_accel.py", "tools/gate/qemu_tap.py", "tools/lint/qemu_accel_lint.py"}
# The only gate scripts whose x86_64 starts may go to KVM: every other line through the helper carries
# `--tcg`, because the rows assert CPU features (SVM, CPUID bits) the host's CPU may not have.
X86_KVM_OK = {"tools/gate/kaslr_boot_row.sh"}
X86_BARE = {
    "tools/gate/netboot/row.sh": 1,  # `qemu-system-x86_64 -L help`, a query
    "tools/gate/rows/arch-aarch64.sh": 1,
    "tools/gate/rows/arch-hal.sh": 2,
    "tools/gate/rows/arch-x86_64.sh": 3,
    "tools/gate/rows/fs.sh": 1,
    "tools/gate/rows/ipc.sh": 1,
}

# Functions of tools/gate/ci_check.sh whose arm QEMU lines need TCG for the CPU
# features they test: the ktests (PAC, BTI, MTE, POE, GCS), the 64 KiB granule
# (Apple cores have none), the ID-register probe.
TAGGED = ("ktest_row", "aarch64_granule_row", "cpuid_probe_row")

# (argument line, accelerator under ACCEL=auto on a host with HVF)
TABLE = [
    ("-M virt,gic-version=3 -cpu max,pauth=on -smp 2", "hvf"),
    ("-M virt,gic-version=3,iommu=smmuv3 -cpu max,pauth=on", "hvf"),
    ("-M virt,virtualization=on,gic-version=3 -cpu max,pauth=on", "tcg"),
    ("-M virt,gic-version=3,mte=on -cpu max,pauth=on -smp 2", "tcg"),
    ("-M virt,mte=true -machine virt,gic-version=3 -cpu max", "tcg"),
    ("-M virt,mte=on -machine mte=off -cpu max", "hvf"),
    ("-M virt,gic-version=3 -cpu max,pauth=on -icount shift=0,sleep=off", "tcg"),
    ("-M virt,gic-version=3 -cpu cortex-a76", "tcg"),
    ("-M virt,gic-version=3 -cpu max,pauth=on,cntfrq=19200000", "tcg"),
    ("-M raspi3b -kernel k", "tcg"),
    ("--tcg -M virt,gic-version=3 -cpu max,pauth=on", "tcg"),
]

# The same for tools/gate/qemu_x86.py on a host with KVM.
TABLE_X86 = [
    ("-M microvm -cpu max -m 256M -smp 2", "kvm"),
    ("-M q35 -cpu max", "kvm"),
    ("-M microvm -cpu host", "kvm"),
    ("-M microvm -cpu qemu64", "tcg"),
    ("-M q35 -cpu max,svm=on", "tcg"),
    ("-M microvm -cpu max -icount shift=0,sleep=off", "tcg"),
    ("--tcg -M microvm -cpu max", "tcg"),
]


def code_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if not line.lstrip().startswith("#"):
                yield n, line.rstrip("\n")


def bare_names(files):
    """Lines that name qemu-system-aarch64 where a row should name the helper."""
    out = []
    for rel, text in files:
        if rel in NAMES_QEMU:
            continue
        for n, line in text:
            if "qemu-system-aarch64" in line:
                out.append(f"{rel}:{n}: {line.strip()[:100]}")
    return out


def x86_bare(files, allowed):
    """Files whose count of bare qemu-system-x86_64 lines is not the one in `allowed`.

    A console message that quotes QEMU's own `qemu-system-x86_64: warning` is no start.
    """
    out = []
    for rel, text in files:
        if rel in NAMES_QEMU:
            continue
        hits = [n for n, line in text if re.search(r"qemu-system-x86_64(?![:\w])", line)]
        if len(hits) != allowed.get(rel, 0):
            out.append(f"{rel}: {len(hits)} line(s) name qemu-system-x86_64, X86_BARE allows {allowed.get(rel, 0)}"
                       f" (start QEMU through {HELPER_X86}; lines {hits[:4]})")
    return out


def x86_untagged(files):
    """Starts through the x86_64 helper outside X86_KVM_OK that lack `--tcg`."""
    out = []
    for rel, text in files:
        if rel in NAMES_QEMU or rel in X86_KVM_OK:
            continue
        for n, line in text:
            if re.search(r'\$QEMU_X86"|(?<!\w)qemu_x86\.py', line) and "QEMU_X86=" not in line \
                    and not re.search(r"--(tcg|probe|classify)\b", line):
                out.append(f"{rel}:{n}: {line.strip()[:90]} lacks --tcg (X86_KVM_OK lists the scripts that may use KVM)")
    return out


def functions(text):
    """{name: [lines]} of the shell functions of one file (to the next one)."""
    out, cur = {}, None
    for n, line in text:
        m = re.match(r"^\s*([A-Za-z0-9_]+)\(\)\s*\{", line)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
        if cur:
            out[cur].append(line)
    return out


def untagged(text):
    """Feature rows whose helper lines lack --tcg, and rows that do not exist."""
    fns = functions(text)
    out = []
    for name in TAGGED:
        body = fns.get(name)
        if body is None:
            out.append(f"{name}: no such function in tools/gate/ci_check.sh (TAGGED is stale)")
            continue
        starts = [l for l in body if "$QEMU_A64" in l and "$QEMU_A64_RV" not in l and "QEMU_A64=" not in l]
        if not starts:
            out.append(f"{name}: starts no aarch64 QEMU through $QEMU_A64")
        out += [f"{name}: {l.strip()[:90]} lacks --tcg" for l in starts if "--tcg" not in l]
    return out


def table_errors(accel_hvf="1", helper=HELPER, table=None, var="AZOS_HVF_OK"):
    env = dict(os.environ, ACCEL="auto")
    env[var] = accel_hvf
    bad = []
    for args, want in (TABLE if table is None else table):
        got = subprocess.run([sys.executable, os.path.join(ROOT, helper), "--classify", *args.split()],
                             capture_output=True, text=True, env=env).stdout.split()[:1]
        if got != [want]:
            bad.append(f"{args!r}: {got} (wanted {want})")
    return bad


def load():
    paths = []
    for pat in ("tools/gate/**/*.sh", "tools/gate/**/*.py"):
        paths += [os.path.relpath(p, ROOT) for p in sorted(glob.glob(os.path.join(ROOT, pat), recursive=True))]
    paths += [p for p in azos_tools.gate_sources() if p not in paths]
    return [(rel, list(code_lines(os.path.join(ROOT, rel)))) for rel in paths]


def check():
    files = load()
    by_path = dict(files)
    text = [l for rel in azos_tools.gate_sources() for l in by_path[rel]]
    out = bare_names(files) + x86_bare(files, X86_BARE) + x86_untagged(files) + untagged(text) + table_errors()
    out += table_errors("1", HELPER_X86, TABLE_X86, "AZOS_KVM_OK")
    if "$QEMU_A64" not in " ".join(l for _, l in text):
        out.append("ci_check.sh never names $QEMU_A64")
    return out


def self_test():
    bad = []
    planted = [("planted.sh", [(1, "    qemu-system-aarch64 -M virt -cpu max -kernel k &")])]
    if not bare_names(planted):
        bad.append("a bare qemu-system-aarch64 line was not found")
    if bare_names([("planted.sh", [(1, '    "$QEMU_A64" -M virt -cpu max -kernel k &')])]):
        bad.append("a line through the helper was flagged")
    fn = [(1, "ktest_row() {"), (2, '    "$QEMU_A64" -M virt -cpu max -kernel k &'), (3, "}")]
    if untagged(fn + [(4, "aarch64_granule_row() {"), (5, '    "$QEMU_A64" --tcg -M virt &'), (6, "}"),
                      (7, "cpuid_probe_row() {"), (8, '    "$QEMU_A64" --tcg -M virt &'), (9, "}")]) != [
            'ktest_row: "$QEMU_A64" -M virt -cpu max -kernel k & lacks --tcg']:
        bad.append("an untagged feature row was not the one finding")
    saved = list(TABLE)
    try:
        TABLE[0] = (TABLE[0][0], "tcg")
        if not table_errors():
            bad.append("a wrong table entry was not found")
    finally:
        TABLE[:] = saved
    if table_errors("0") == []:
        bad.append("with no HVF on the host the table still holds: the probe is not read")
    if not x86_bare([("planted.sh", [(1, "    qemu-system-x86_64 -M microvm -kernel k &")])], {}):
        bad.append("a bare qemu-system-x86_64 line was not found")
    if x86_bare([("planted.sh", [(1, '    "$QEMU_X86" -M microvm -kernel k &')])], {}):
        bad.append("an x86 line through the helper was flagged")
    planted = [("planted.sh", [(1, '    "$QEMU_X86" -M microvm -cpu max -kernel k &')])]
    if len(x86_untagged(planted)) != 1 or x86_untagged([("tools/gate/kaslr_boot_row.sh", planted[0][1])]):
        bad.append("an untagged x86 start was not the one finding, or the KVM-ok script was flagged")
    if x86_untagged([("planted.sh", [(1, '    "$QEMU_X86" --tcg -M microvm -kernel k &'), (2, 'python3 "$QEMU_X86" --probe')])]):
        bad.append("a tagged x86 start was flagged")
    nested = [("tools/gate/netboot/row.sh", [(1, "    run_qemu qemu-system-x86_64 stop -M q35")])]
    if not x86_bare(nested, {}):
        bad.append("a bare x86 start in a nested gate script was not found")
    if not any(p == "tools/gate/netboot/row.sh" for p, _ in load()):
        bad.append("the nested gate scripts are not read")
    if not x86_bare([("planted.sh", [])], {"planted.sh": 1}):
        bad.append("an X86_BARE count that fell was not found")
    if table_errors("1", HELPER_X86, [(TABLE_X86[0][0], "tcg")], "AZOS_KVM_OK") == []:
        bad.append("a wrong x86 table entry was not found")
    if table_errors("0", HELPER_X86, TABLE_X86, "AZOS_KVM_OK") == []:
        bad.append("with no KVM on the host the x86 table still holds: the probe is not read")
    return bad


def main(argv):
    if "--self-test" in argv:
        bad = self_test()
        for b in bad:
            print(f"qemu_accel_lint self-test: {b}")
        return 1 if bad else 0
    out = check()
    for o in out:
        print(f"qemu_accel_lint: {o}")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
