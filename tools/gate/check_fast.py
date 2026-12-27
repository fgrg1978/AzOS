#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The judge of `make check-fast` (tools/gate/check_fast.sh).

One QEMU log in, one `ok`/`FAIL` line per property out; exit 0 when every
property holds. The properties are the full gate's, read from
tools/gate/ci_check.sh so the two cannot drift:

  ktest    the `ktest (rv|arm|x86)` rows: plan == the tests the source registers
           for the kernel (tools/gate/ktest_registry.py), every test
           1..N reported exactly once, no `not ok`, the summary line, no
           `Bail out!`, and QEMU's exit status (0 rv/arm, 1 x86).
           A test that skips (`ok N - name # SKIP why`) for want of harts this
           boot has, that MUST_RUN lists, or that blames the host with no line
           that shows it (HOST_SKIPS), is a failure, not an `ok`.
  canary   the ktest runtime-canary rows, all armed in ONE boot: the `not
           ok` set equals the union of the armed sets' expected names
           (each canary breaks exactly its own tests), every other test
           `ok`, the summary counts them, QEMU status (1 rv/arm, 3 x86).
  system   the abitest rows (`userspace: ABI conformance`, `aarch64
           abitest`, `x86_64 abitest`): a nonzero summary, no FAIL line,
           ALL PASSED, no live page-table root at teardown,
           no panic or unhandled trap; plus the boot's own milestones.

  Every kind, when CHECK_FAST_CONFIG names the kernel's expanded config and
  its KASLR policy is not `n` (KASLR_AVAILABLE): the boot slid the image
  (`[KASLR] image slid to 0x..`; every boot line gives its ISA a seed
  source, RISC-V through tools/gate/qemu_rv.py). A `probe` image
  that runs at its link address is a build that lost the slide, and one
  that hangs after the slide fails the plan or the milestones anyway.

  check_fast.py ktest  <isa> <log> <qemu status>
  check_fast.py canary <isa> <log> <qemu status>
  check_fast.py system <isa> <log>
  check_fast.py cmdline <isa> [<config>]
                                   prints the canary boot's `canary=` list;
                                   exits 2 (stderr, nothing on stdout) when
                                   it does not fit the kernel's
                                   KERNEL_CMDLINE_MAX less CMDLINE_MARGIN
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import ktest_registry  # noqa: E402

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
KCONFIG_LIMITS = os.path.join(ROOT, "config", "limits", "Kconfig.limits")
# Bytes of the kernel's command-line buffer (Kconfig KERNEL_CMDLINE_MAX) the
# canary list must leave free for other boot arguments. The kernel cuts a
# longer line silently: a name cut in half is not armed, its tests pass, and
# the canary judge fails with a diff that does not say why.
CMDLINE_MARGIN = 128

# The runtime-canary sets one canary boot arms together, per ISA, by the
# names of their gate variables (KTEST_<SET>_CANARIES / _CANARIED). Every set
# here is a non-panicking one whose row already boots it as a group; sets
# left out break other sets' tests (`chaos-inert` disarms `chaos-leak`'s
# point), stop the run (`ioring-rt-inline` bails, and needs a disk) or invert
# the verdict (`ktest-exit-pass`).
SETS = {
    "rv": ["RT", "LOCKDEP", "RCU", "IPC", "FUTEX", "KMUTEX", "SCHED", "WG", ("spin-patch-skip", "spin_sites_patched"),
           ("console-drop", "console_task_line_waits_never_drops"),
           ("tlb-space-mask-drop", "tlb_space_mask_reaches_the_harts_that_ran"),
           ("asid-per-thread", "asid_one_per_space_across_rollover"),
           ("copyout-raw-kernel-ctx", "copyout_refused_in_kernel_context")],
    "arm": ["RT", "LOCKDEP", "RCU", "IPC", "FUTEX", "KMUTEX", "SCHED", "WG", ("spin-patch-skip", "spin_sites_patched"),
            ("pan-patch-skip", "a64_pan_sites_patched"),
            ("console-drop", "console_task_line_waits_never_drops"),
            ("asid-per-thread", "asid_one_per_space_across_rollover"),
            ("copyout-raw-kernel-ctx", "copyout_refused_in_kernel_context")],
    "x86": [("x86-fork-fp-skip,ioring-fsync-inline",
             "x86_ring3_syscall_fork_fp ioring_fsync_completes_after_flush"),
            ("x86-low-alias", "x86_low_half_maps_no_ram"),
            ("camera-encode-per-consumer", "camera_one_encode_per_frame"),
            ("irq-storm", "irq_storm_is_contained"),
            ("geofence-stale-read", "safety_geofence_breach_latches_estop"),
            ("console-drop", "console_task_line_waits_never_drops"),
            ("copyout-raw-kernel-ctx", "copyout_refused_in_kernel_context"),
            ("x86-tlb-join-skip", "tlb_kernel_shootdown_names_every_online_cpu"),
            "LOCKDEP", "RCU", "IPC", "FUTEX", "KMUTEX", "SCHED", "WG"],
}
# A test that skips for want of what this check's QEMU line gives (four harts, a PAuth CPU)
# proves nothing and is no `ok`: its reason names the CPUs, or it is listed with the
# configuration line that makes it run.
MACHINE_SKIP = re.compile(r"needs? (?:a second|two|[0-9]+) (?:CPUs?|harts?)")
MUST_RUN = {"arm": [("a64_user_pac_keys_differ_between_processes", "CONFIG_A64_PAUTH_PROC_KEYS=y")]}
# A skip blamed on a host that stopped a CPU (kernel/src/smokes/wheel_guard.rs) is an `ok` only
# with the kernel's own line that a CPU took no timer interrupt.
HOST_SKIPS = [("the host stopped a CPU: the liveness guard latched", r"\[SAFETY\] .*took no timer interrupt either"),
              ("the host stopped a CPU: an op missed its deadline", r"\[SAFETY\] .*took no timer interrupt for [0-9]+ us")]
# No boot of this check has a disk without a volume, the only cause of this one.
LATCHED_SKIP = "the start is latched: "
CLEAN_STATUS = {"rv": "0", "arm": "0", "x86": "1"}
FAILED_STATUS = {"rv": "1", "arm": "1", "x86": "3"}


def registered(isa):
    """The tests the source registers for the kernel check-fast.sh built: its configuration
    (CHECK_FAST_CONFIG) and selection (CHECK_FAST_SELECT)."""
    cfg, sel = os.environ.get("CHECK_FAST_CONFIG"), os.environ.get("CHECK_FAST_SELECT", "")
    if not cfg:
        sys.exit("check_fast: CHECK_FAST_CONFIG names no kernel configuration, so no test list can be derived")
    try:
        return [r[0] for r in ktest_registry.registry(isa, ktest_registry.kernel_features(cfg, sel))]
    except ktest_registry.Unsupported as e:
        sys.exit("check_fast: %s" % e)


def gate_vars():
    out = {}
    for line in azos_tools.gate_text().splitlines():
        m = re.match(r'\s*(KTEST_[A-Z0-9_]+)="?([^"#]*)"?\s*$', line)
        if m:
            value = re.sub(r"\$(KTEST_[A-Z0-9_]+)", lambda v: out.get(v.group(1), v.group(0)), m.group(2))
            out.setdefault(m.group(1), value.strip())
    return out


def canary_plan(isa):
    v = gate_vars()
    names, want = [], []
    for s in SETS[isa]:
        if isinstance(s, tuple):
            names += s[0].split(",")
            want += s[1].split()
        else:
            names += v["KTEST_%s_CANARIES" % s].replace("canary=", "").split(",")
            want += v["KTEST_%s_CANARIED" % s].split()
    return [n for n in names if n], sorted(set(want))


def cmdline_max(config):
    """KERNEL_CMDLINE_MAX of the expanded `config` when it has one, else the
    Kconfig default under CANARY_RUNTIME (said on stderr)."""
    if config and os.path.exists(config):
        for line in open(config, encoding="utf-8", errors="replace"):
            m = re.match(r"CONFIG_KERNEL_CMDLINE_MAX=(\d+)\s*$", line)
            if m:
                return int(m.group(1)), config
    text = open(KCONFIG_LIMITS, encoding="utf-8").read()
    m = re.search(r"^config KERNEL_CMDLINE_MAX\n(?:[ \t].*\n)*?\s*default (\d+) if CANARY_RUNTIME\s*$", text, re.M)
    if not m:
        sys.exit("check_fast: no KERNEL_CMDLINE_MAX in %s nor a CANARY_RUNTIME default in %s"
                 % (config or "(no config)", KCONFIG_LIMITS))
    print("check_fast: %s; KERNEL_CMDLINE_MAX is the Kconfig default %s under CANARY_RUNTIME"
          % ("no KERNEL_CMDLINE_MAX in " + config if config else "no config given", m.group(1)), file=sys.stderr)
    return int(m.group(1)), KCONFIG_LIMITS


RESULTS = []


def prop(name, good, why=""):
    RESULTS.append(good)
    print("  %-44s %s" % (name, "ok" if good else "FAIL  " + why))


def kaslr_on(config):
    """Is Kconfig KASLR not `n` in the expanded `config` (where available)?"""
    if not config or not os.path.exists(config):
        return False
    lines = set(open(config, encoding="utf-8", errors="replace").read().split("\n"))
    return "CONFIG_KASLR_AVAILABLE=y" in lines and "CONFIG_KASLR_NEVER=y" not in lines


def judge_kaslr(log):
    """The slide property (module doc): judged only for a KASLR build."""
    if not kaslr_on(os.environ.get("CHECK_FAST_CONFIG")):
        return
    text = read(log)
    m = re.search(r"^\[KASLR\] image slid to 0x[0-9a-f]+, \d+ bits", text, re.M)
    prop("kaslr: image slid (KASLR not n)", m is not None,
         (re.findall(r"^.*\[KASLR\].*$", text, re.M) or ["no [KASLR] line"])[0][:120])


def read(log):
    return open(log, encoding="utf-8", errors="replace").read().replace("\r", "")


def config_lines():
    cfg = os.environ.get("CHECK_FAST_CONFIG")
    if not cfg or not os.path.exists(cfg):
        return set()
    with open(cfg, encoding="utf-8", errors="replace") as f:
        return set(f.read().split("\n"))


def skips(text):
    return re.findall(r"^ok \d+ - ([A-Za-z0-9_]+) # SKIP ?(.*)$", text, re.M)


def judge_skips(isa, text):
    got = skips(text)
    machine = ["%s (%s)" % (n, why) for n, why in got if MACHINE_SKIP.search(why)]
    prop("no test skipped for want of a CPU this boot has", not machine, "; ".join(machine[:3]))
    host = ["%s (%s)" % (n, why) for n, why in got for reason, line in HOST_SKIPS
            if why.startswith(reason) and not re.search(line, text)]
    host += ["%s (%s)" % (n, why) for n, why in got if why.startswith(LATCHED_SKIP)]
    prop("no skip blames the host without its line", not host, "; ".join(host[:3]))
    lines = config_lines()
    for name, cfg in MUST_RUN.get(isa, []):
        if cfg in lines and name in registered(isa):
            prop("  %s ran, not skipped" % name, name not in [n for n, _ in got],
                 dict(got).get(name, ""))


def judge_ktest(isa, log, status, want):
    text = read(log)
    names = registered(isa)
    n = len(names)
    plans = re.findall(r"^1\.\.(\d+)$", text, re.M)
    prop("ktest plan 1..%d (the source's list)" % n, plans[:1] == [str(n)],
         "plan %s; %s" % (plans[:1] or "missing", ktest_registry.diff_against_log(names, text)))
    seen = {}
    for k in re.findall(r"^(?:not )?ok (\d+) - ", text, re.M):
        seen[int(k)] = seen.get(int(k), 0) + 1
    bad = [k for k in range(1, n + 1) if seen.get(k) != 1]
    prop("every test 1..%d reported once" % n, not bad,
         "tests %s reported %s times" % (bad[:5], [seen.get(k, 0) for k in bad[:5]]))
    got = sorted(re.findall(r"^not ok \d+ - ([A-Za-z0-9_]+)", text, re.M))
    prop("not-ok set == expected (%d)" % len(want), got == sorted(want),
         "got %s, expected %s" % (sorted(set(got) - set(want)) or "-",
                                  sorted(set(want) - set(got)) or "-"))
    prop("no Bail out!", "Bail out!" not in text,
         (re.findall(r"^Bail out!.*$", text, re.M) or [""])[0])
    summ = "# ktest: %d tests, %d passed" % (n, n - len(want))
    prop("summary '%s'" % summ, re.search("^" + re.escape(summ), text, re.M) is not None)
    judge_skips(isa, text)
    exp = FAILED_STATUS[isa] if want else CLEAN_STATUS[isa]
    prop("QEMU exit status %s" % exp, status == exp, "status %s" % status)
    # Per test, by name: each canary's own test turned red (the
    # discrimination line the owner reads first).
    for t in want:
        prop("  canary breaks %s" % t, re.search(r"^not ok \d+ - %s\b" % t, text, re.M) is not None)


# Fixed strings every userspace boot prints on the way to abitest, the same
# on every ISA: the volume mounted, its signed CONFIG verified, autorun
# loading the image.
SYSTEM_MILESTONES = ["[FS] FAT32 mounted at /fat", "/fat/CONFIG.SIG v2 verified",
                     "[AUTORUN] Loading ELF: /fat/ABITEST.ELF"]
# abitest forks children that fault on purpose: user faults are logged
# ([X86-TRAP] user fault, [PAGE FAULT] killing) and are not crashes.
CRASH = r"^.*(?:KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled).*$"


def judge_system(isa, log):
    text = read(log)
    for m in SYSTEM_MILESTONES:
        prop("boot: %s" % m, m in text)
    prop("abitest summary '[ABITEST] N check(s) run' (N > 0)",
         re.search(r"\[ABITEST\] [1-9][0-9]* check\(s\) run", text) is not None)
    fails = re.findall(r"^\[ABITEST\]  FAIL  (.*)$", text, re.M)
    prop("abitest: no FAIL line", not fails, "; ".join(fails[:4]))
    prop("abitest: '[ABITEST] ALL PASSED'", "[ABITEST] ALL PASSED" in text)
    prop("abitest: no live page-table root at teardown", "[MM] page-table root" not in text)
    crash = re.findall(CRASH, text, re.M)
    prop("no panic, fatal or unhandled trap", not crash, (crash or [""])[0][:120])


def main(a):
    if len(a) >= 2 and a[0] == "cmdline":
        line = "canary=" + ",".join(canary_plan(a[1])[0])
        cap, src = cmdline_max(a[2] if len(a) >= 3 else None)
        if len(line) > cap - CMDLINE_MARGIN:
            print("check_fast: FAIL the %s canary command line is %d bytes, over KERNEL_CMDLINE_MAX %d (%s) "
                  "less a %d-byte margin: the kernel would cut it and disarm the canaries past the cut; "
                  "raise KERNEL_CMDLINE_MAX" % (a[1], len(line), cap, src, CMDLINE_MARGIN), file=sys.stderr)
            return 2
        print(line)
        return 0
    if len(a) < 3 or a[1] not in SETS:
        print(__doc__)
        return 2
    kind, isa, log = a[0], a[1], a[2]
    if not os.path.exists(log):
        prop("%s log" % kind, False, "no log %s" % log)
    elif kind == "ktest":
        judge_kaslr(log)
        judge_ktest(isa, log, a[3], [])
    elif kind == "canary":
        judge_ktest(isa, log, a[3], canary_plan(isa)[1])
    elif kind == "system":
        judge_kaslr(log)
        judge_system(isa, log)
    else:
        print(__doc__)
        return 2
    return 0 if RESULTS and all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
