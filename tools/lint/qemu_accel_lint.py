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

The x86_64 twin is tools/gate/qemu_x86.py: KVM with ACCEL=kvm, TCG where the row needs
it. A row that needs TCG says why in X86_TCG="<reason>" (its `par` line or its function), and
the PATH tap refuses to start it under KVM; TCG_ROWS lists those rows, so a lost mark and a
new one both fail. `--tcg` is for the scripts of TCG_SCRIPTS, which are no rows. The rows of
other areas that still name `qemu-system-x86_64` run under QEMU's default, TCG; they are
listed in X86_BARE with their count: a new bare line fails, and so does a count that fell
(move the line to the helper, then lower the number).

No script waits for a free QEMU by a number of its own: `qemu_wait` (tools/lib/qemu_count.sh)
follows GATE_QEMU_MAX.

  qemu_accel_lint.py              check the tree (exit 1 on a finding)
  qemu_accel_lint.py --tcg-rows   the x86_64 rows that never run under KVM, with their reason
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
NAMES_QEMU = {HELPER, HELPER_X86, "tools/gate/qemu_accel.py", "tools/gate/qemu_tap.py", "tools/lint/qemu_accel_lint.py",
              "tools/gate/ci/preflight.sh"}  # preflight.sh asks whether the programs are there
# Scripts that are no rows of the gate and fix TCG with `--tcg`.
TCG_SCRIPTS = {"tools/gate/check_fast.sh", "tools/gate/netboot/row.sh", "tools/gate/sysimage_boot_row.sh"}
# The owner of every X86_TCG mark: the label of a `par` line, else the function.
TCG_ROWS = {
    "ktest (x86)", "ktest bhb vmexit canary (x86)", "ktest rsb vmexit canary (x86)", "ktest gpr vmexit canary (x86)",
    "ktest mca consumed canary (x86)", "ktest mca nested canary (x86)", "x86_corrected_error_row",
    "x86_ktest_row_pks", "x86_64: an AP without the pool lock is offline", "x86_64: AVX probe canary", "x86_ir_row",
    "ktest iommu unmap batch (x86)", "x86_iommu_row", "x86_iommu_nvme2_row", "x86_ahci_row", "x86_master_row",
    "nic_iommu_row", "blk_pci_row", "x86_tsc_watchdog_row", "ktest tick rate canary (x86)",
}
X86_BARE = {
    "tools/gate/netboot/row.sh": 1,  # `qemu-system-x86_64 -L help`, a query
    "tools/gate/ci/area/gate-rows.sh": 1,  # `-device amd-iommu,help`, a query
    "tools/gate/ci_check.sh": 1,  # the same, generated
    "tools/gate/rows/arch-hal.sh": 2,
    "tools/gate/rows/arch-x86_64.sh": 3,
    "tools/gate/rows/ipc.d/ring3_drivers.sh": 1,
    "tools/gate/rows/ota-pkg.sh": 1,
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

# The same for tools/gate/qemu_x86.py under ACCEL=kvm on a host with KVM; under any other ACCEL all are TCG.
TABLE_X86 = [
    ("-M microvm -cpu max -m 256M -smp 2", "kvm"),
    ("-M q35 -cpu max", "kvm"),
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


def tcg_marks(files):
    """{owner: reason} of the X86_TCG marks of the rows."""
    out = {}
    for rel, text in files:
        if not rel.startswith("tools/gate/") or rel == "tools/gate/ci_check.sh":
            continue
        fn = ""
        for _, line in text:
            m = re.match(r"^\s*([A-Za-z0-9_]+)\(\)\s*\{", line)
            fn = m.group(1) if m else fn
            mark = re.search(r'\bX86_TCG="([^"]+)"', line)
            if mark:
                label = re.search(r'\bpar (?:-\w+ )*"([^"]+)"', line[mark.end():])
                out[label.group(1) if label else fn] = mark.group(1)
    return out


def tcg_findings(files, rows, scripts):
    """Marks that differ from `rows`, and `--tcg` where a row should give its reason."""
    marks = tcg_marks(files)
    out = [f"{o}: no X86_TCG mark, and it needs TCG (TCG_ROWS)" for o in sorted(rows - set(marks))]
    out += [f"{o}: marked X86_TCG and not in TCG_ROWS" for o in sorted(set(marks) - rows)]
    for rel, text in files:
        if rel in NAMES_QEMU or rel in scripts:
            continue
        for n, line in text:
            if re.search(r'(?:\$QEMU_X86"|(?<!\w)qemu_x86\.py"?) .*--tcg\b', line):
                out.append(f"{rel}:{n}: {line.strip()[:90]} says --tcg without a reason: X86_TCG=\"<reason>\"")
    return out


def fixed_waits(files):
    """Waits for a free QEMU that compare the count with a number."""
    return [f"{rel}:{n}: {line.strip()[:90]} waits at a fixed number of QEMUs: qemu_wait" for rel, text in files
            for n, line in text if re.search(r"qemu_(?:count|slots)\b.*-(?:ge|gt) \"?\d", line)]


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


def table_errors(accel_hvf="1", helper=HELPER, table=None, var="AZOS_HVF_OK", accel="auto"):
    env = dict(os.environ, ACCEL=accel)
    env.pop("X86_TCG", None)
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
    out = bare_names(files) + x86_bare(files, X86_BARE) + untagged(text) + table_errors()
    out += tcg_findings(files, TCG_ROWS, TCG_SCRIPTS) + fixed_waits(files)
    out += table_errors("1", HELPER_X86, TABLE_X86, "AZOS_KVM_OK", "kvm")
    out += table_errors("1", HELPER_X86, [(args, "tcg") for args, _ in TABLE_X86], "AZOS_KVM_OK")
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
    marked = [("tools/gate/rows/planted.sh", [
        (1, '    X86_TCG="needs it" par "row a" row_fn "row a"'), (2, "row_b() {"), (3, '    local -x X86_TCG="unverified: b"')])]
    if tcg_marks(marked) != {"row a": "needs it", "row_b": "unverified: b"} or tcg_findings(marked, {"row a", "row_b"}, set()):
        bad.append("the X86_TCG marks of a row line and of a function were not read")
    if len(tcg_findings(marked, {"row a"}, set())) != 1 or len(tcg_findings([], {"row a"}, set())) != 1:
        bad.append("a new or a lost X86_TCG mark was not the one finding")
    fixed = [("planted.sh", [(1, '    "$QEMU_X86" --tcg -M microvm -kernel k &')])]
    if len(tcg_findings(fixed, set(), set())) != 1 or tcg_findings(fixed, set(), {"planted.sh"}):
        bad.append("--tcg without a reason was not the one finding, or a script of TCG_SCRIPTS was flagged")
    waits = [("planted.sh", [(1, 'while [ "$(qemu_count)" -ge 4 ]; do sleep 2; done'), (2, "qemu_wait")])]
    if len(fixed_waits(waits)) != 1:
        bad.append("a wait at a fixed number of QEMUs was not the one finding")
    nested = [("tools/gate/netboot/row.sh", [(1, "    run_qemu qemu-system-x86_64 stop -M q35")])]
    if not x86_bare(nested, {}):
        bad.append("a bare x86 start in a nested gate script was not found")
    if not any(p == "tools/gate/netboot/row.sh" for p, _ in load()):
        bad.append("the nested gate scripts are not read")
    if not x86_bare([("planted.sh", [])], {"planted.sh": 1}):
        bad.append("an X86_BARE count that fell was not found")
    if table_errors("1", HELPER_X86, [(TABLE_X86[0][0], "tcg")], "AZOS_KVM_OK", "kvm") == []:
        bad.append("a wrong x86 table entry was not found")
    if table_errors("0", HELPER_X86, TABLE_X86, "AZOS_KVM_OK", "kvm") == []:
        bad.append("with no KVM on the host the x86 table still holds: the probe is not read")
    return bad


def main(argv):
    if "--self-test" in argv:
        bad = self_test()
        for b in bad:
            print(f"qemu_accel_lint self-test: {b}")
        return 1 if bad else 0
    if "--tcg-rows" in argv:
        for owner, why in sorted(tcg_marks(load()).items(), key=lambda row: (row[1].startswith("unverified:"), row)):
            print(f"{owner}\t{why}")
        return 0
    out = check()
    for o in out:
        print(f"qemu_accel_lint: {o}")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
