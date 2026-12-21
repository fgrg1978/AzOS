#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The one way a gate row starts qemu-system-x86_64: the accelerator is chosen here.

    qemu_x86.py [--tcg] <qemu-system-x86_64 arguments>
    qemu_x86.py --classify [--tcg] <arguments>     print "<kvm|tcg|named> <why>", start nothing
    qemu_x86.py --probe                            print 1 where this host can use KVM, else 0

The process is replaced (exec), so the pid a row keeps and kills is QEMU's.

ACCEL=auto (default): KVM where this host can run an x86_64 guest under it (a
Linux x86_64 host with a usable /dev/kvm), TCG otherwise. ACCEL=tcg forces TCG;
ACCEL=kvm asks for KVM and refuses to start where there is none (ACCEL=hvf, meant for the
aarch64 launcher of the same gate, reads as auto here). AZOS_KVM_OK=0|1
carries one probe to the processes below it.

TCG is forced, whatever ACCEL says, by what KVM cannot do or would change:
  * `-icount`: virtual time exists only under TCG;
  * a CPU model other than plain `max` or `host`, or `max` with feature
    properties (`svm=on`, `+smep`, ...): under KVM the guest sees the host's
    features, so a row that asserts a feature set or needs one the host lacks
    would judge the host instead of the kernel;
  * `--tcg`, the tag of a row that asserts the CPU's identity or timing.
An argument list that names `-accel` itself is passed on unchanged.
"""

import os
import platform
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import qemu_accel  # noqa: E402

QEMU = "qemu-system-x86_64"


def kvm_host():
    """Can this host run an x86_64 guest under KVM: asked once, remembered for the children."""
    known = os.environ.get("AZOS_KVM_OK")
    if known in ("0", "1"):
        return known == "1"
    ok = False
    if platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"):
        try:
            probe = subprocess.run([QEMU, "-M", "microvm", "-accel", "kvm", "-cpu", "max", "-S",
                                    "-nodefaults", "-display", "none", "-monitor", "stdio"],
                                   input=b"quit\n", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            ok = probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    os.environ["AZOS_KVM_OK"] = "1" if ok else "0"
    return ok


def why_tcg(args, tagged):
    """What forces TCG for this argument list, or None."""
    if tagged:
        return "tagged --tcg"
    if "-icount" in args or "--icount" in args:
        return "-icount"
    cpu = qemu_accel.option(args, ("-cpu",))
    if cpu is not None:
        model, *props = cpu.split(",")
        if model not in ("max", "host"):
            return f"cpu {model}"
        if model == "max" and props:
            return f"cpu {model} with {props[0]}"
    return None


def decide(args, tagged, accel, kvm):
    """(accelerator or None for 'the arguments name it', why)."""
    if qemu_accel.named_accels(args):
        return None, "the row names its accelerator"
    forced = why_tcg(args, tagged)
    if forced:
        return "tcg", forced
    if accel == "tcg":
        return "tcg", "ACCEL=tcg"
    if accel == "kvm":
        return ("kvm", "ACCEL=kvm") if kvm else ("error", "ACCEL=kvm but this host has no KVM")
    return ("kvm", "auto: KVM host") if kvm else ("tcg", "auto: no KVM here")


def main(argv):
    if argv == ["--probe"]:
        print(int(kvm_host()))
        return 0
    classify = bool(argv) and argv[0] == "--classify"
    if classify:
        argv = argv[1:]
    tagged = bool(argv) and argv[0] == "--tcg"
    if tagged:
        argv = argv[1:]
    accel = qemu_accel.requested("kvm", "qemu_x86")
    kvm = False if (tagged or why_tcg(argv, False) or accel == "tcg") else kvm_host()
    pick, why = decide(argv, tagged, accel, kvm)
    if pick == "tcg" and (qemu_accel.option(argv, ("-cpu",)) or "").split(",")[0] == "host":
        pick, why = "error", f"-cpu host needs KVM ({why})"
    if classify:
        print(f"{pick or 'named'} {why}")
        return 0
    if pick == "error":
        sys.exit(f"qemu_x86: {why}")
    qemu_accel.note("x86_64", pick, argv)
    args = ([] if pick is None else ["-accel", pick]) + argv
    os.execvp(QEMU, [QEMU] + args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
