#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""check_presets.py — every preset expands on every ISA (`make check-presets`).

For each PRESET_* symbol of config/axes/Kconfig.preset and each ISA
(tools/build/kconfig_to_cargo.py ARCH_TO_TARGET), a two-line .config (the preset and
the ISA) is expanded with kconfiglib, as `olddefconfig` does, and handed to
tools/build/kconfig_to_cargo.py (the cargo arguments and the baseline rustflags).
A pair fails when:

  * the expansion warns (a value assigned and ignored: a `depends on` ate it), or the tree
    names a symbol no Kconfig file defines (KCONFIG_WARN_UNDEF);
  * the preset is not the one that came out, or an axis has no value;
  * kconfig_to_cargo.py fails, or names another target than the ISA's;
  * the QoS timer tolerance is not what the owner decided for the preset
    (QOS_TOLERANCE below);
  * the image is a small board (HWCLASS_EMBEDDED, as the preset sets it or
    forced on it) and a Linux adapter layer or a driver its config does not
    name is on (small_board_violations below).

Small boards run only the native drivers their board topology names; large
ones (sbc, desktop, server) may opt in to Linux drivers. The same rule is
asserted on every config/defconfigs/*.config of a small board, and a canary
(a server-class image with the Linux layers and a default-on driver) must
trip the same function, so a rule that went blind fails the check.

The console program (console_violations below) is checked on every expansion
and every defconfig: the CONSOLE_PROGRAM choice matches the fixed choices and
program metadata; a defconfig that names a console program gets it; and CONSOLE_LOGIN comes
with the native shell as the console program (the build refuses it otherwise).
A canary (login with no shell) must trip the same function.

The robot extension records its motor commands and user faults in the record
region (robot_sink_violations below), whose only sink is `logd`: USE_ROBOT without
KLOG would record them nowhere. Checked on every expansion and every defconfig; a
canary (the robot extension with the structured log forced off) must trip it.

The desktop, laptop, server and ia presets turn on PCI, NVMe, AHCI, the PCIe NICs, the xHCI and their ISA's IOMMU, and refuse
a PCI driver with no unit (DMA_MASTER_NEEDS_IOMMU); no other preset turns that refusal on (pc_disk_violations below).
Canaries: a desktop without the refusal, without its unit or without the xHCI, and a robot with the refusal.

The ia preset is the desktop plus accelerators and the laptop preset the desktop on a battery: on every ISA,
development and release, every option either sets apart from the desktop is named with its reason in IA_ALLOWED or
LAPTOP_ALLOWED, and every name there is met (desktop_differences below); the laptop has its battery options on
(laptop_violations). Canaries: a scheduler option set apart, and a laptop without suspend to idle.

A preset is built and booted only through its cells, the files of config/defconfigs
(missing_cells below): PRESET_CELLS says which presets have one on every ISA. A canary
(the aarch64 desktop cell taken away) must trip the same function.

The kernels are not built; that is `make check` / the gate. Usage:

    python3 tools/lint/check_presets.py [--list]
"""

import os
import subprocess
import sys
import tempfile
from functools import cache

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
ROOT = azos_tools.ROOT
import gen_userspace_kconfig as gus  # noqa: E402
import kconfig_dropped  # noqa: E402
import kconfig_to_cargo as k2c  # noqa: E402

# The axes (config/axes/Kconfig.preset; USE is the USE_* set, derived from the
# preset and never asked; BUILD_TYPE is the one of config/axes/Kconfig.build):
# each must come out with one member on, except USE for a preset that has no
# USE_* symbol (config/axes/Kconfig.use: one exists only where something reads it),
# which must come out with none.
AXIS_MEMBERS = {
    "HWCLASS": ["HWCLASS_EMBEDDED", "HWCLASS_SBC", "HWCLASS_DESKTOP", "HWCLASS_SERVER"],
    "USE": ["USE_GENERIC", "USE_ROBOT", "USE_IOT_HMI", "USE_GATEWAY", "USE_INDUSTRIAL",
            "USE_AUTOMOTIVE", "USE_DESKTOP", "USE_SERVER", "USE_WEARABLE"],
    "STRUCTURE": ["STRUCTURE_HYBRID", "STRUCTURE_RING3_DRIVERS"],
    "RT": ["RT_SOFT", "RT_HARD", "RT_MIXED"],
    "SECURITY": ["SECURITY_GENERAL", "SECURITY_HARDENED", "SECURITY_SEPARATION_STATIC",
                 "SECURITY_CONFIDENTIAL"],
    "BUILD_TYPE": ["BUILD_TYPE_DEV", "BUILD_TYPE_RELEASE", "BUILD_TYPE_CERTIFIABLE"],
    "VIRT": ["VIRT_NONE", "VIRT_HOSTED", "VIRT_SPLIT", "VIRT_STATIC"],
}


# QoS timer tolerance: on for every task of the desktop, server, IoT
# and wearable presets; opt-in per topology row on robot and industrial (and
# automotive, which is industrial); off elsewhere. (QOS_TIMER_TOLERANCE,
# QOS_TIMER_TOLERANCE_ROWS_ONLY) per preset.
_ALL, _ROWS, _OFF = ("y", "n"), ("y", "y"), ("n", "n")
QOS_TOLERANCE = {
    "PRESET_DESKTOP": _ALL, "PRESET_SERVER": _ALL, "PRESET_IOT_HMI": _ALL, "PRESET_WEARABLE": _ALL,
    "PRESET_ROBOT": _ROWS, "PRESET_INDUSTRIAL": _ROWS, "PRESET_AUTOMOTIVE": _ROWS,
    "PRESET_GENERIC": _OFF, "PRESET_GATEWAY": _OFF, "PRESET_FIRMWARE": _OFF,
    "PRESET_MICROVM": _OFF, "PRESET_IA": _ALL, "PRESET_LAPTOP": _ALL,
}


# Timer slack of a task with no QoS hint (QOS_SLACK_DEFAULT_US), us.
QOS_SLACK_DEFAULT = {"PRESET_DESKTOP": "50", "PRESET_SERVER": "50", "PRESET_IA": "50", "PRESET_LAPTOP": "50"}

# The USE symbol of a preset that has none of its own name: ia and laptop are desktops (config/axes/Kconfig.use).
USE_OF = {"PRESET_IA": "USE_DESKTOP", "PRESET_LAPTOP": "USE_DESKTOP"}

# The ia preset is the desktop plus accelerators and inference (owner 22-12, KCONFIG-GUIA Q7): every option they set
# differently, on every ISA and build type, matches one of these (an fnmatch glob) with its reason, and each entry is met.
IA_ALLOWED = {
    "PRESET_DESKTOP": "the preset choice itself",
    "PRESET_IA": "the preset choice itself",
    "ACCEL": "ia adds the accelerator contract (config/subsys/Kconfig.accel)",
    "ACCEL_*": "the accelerator's backend and sizes, which exist with it",
    "NTP_SERVER": "a factory public time server is the desktop's alone (KCONFIG-GUIA Q10: empty elsewhere)",
}


# The laptop preset is the desktop on a battery (owner 22-12): the same rule as ia, with these differences.
LAPTOP_ALLOWED = {
    "PRESET_DESKTOP": "the preset choice itself",
    "PRESET_LAPTOP": "the preset choice itself",
    "USB_AUTOSUSPEND_MS": "a silent keyboard's port is suspended on a battery, as on the wearable and IoT/HMI",
}

# What a battery asks of the laptop on every ISA, and on x86_64 the ring-3 ACPI service that reads its battery and lid.
LAPTOP_ON = ("ENERGY", "ENERGY_MODE_BALANCED", "SYSTEM_SUSPEND", "SUSPEND_FREEZER", "SUSPEND_TO_IDLE", "THERMAL")
LAPTOP_ON_ISA = {"CONFIG_ARCH_X86_64": ("X86_ACPI_SERVICE",)}


def desktop_differences(desktop, other, allowed, name):
    """(unexplained differences, `allowed` entries met) between the desktop's and preset `name`'s {symbol: value}."""
    from fnmatch import fnmatchcase

    bad, met = [], set()
    for sym in sorted(set(desktop) | set(other)):
        if desktop.get(sym) == other.get(sym):
            continue
        hit = [g for g in allowed if fnmatchcase(sym, g)]
        met.update(hit)
        if not hit:
            bad.append(f"{sym} is {desktop.get(sym)!r} in desktop and {other.get(sym)!r} in {name}, and "
                       f"{name.upper()}_ALLOWED does not name it")
    return bad, met


def ia_desktop_differences(desktop, ia):
    return desktop_differences(desktop, ia, IA_ALLOWED, "ia")


def laptop_violations(values, arch):
    """The battery options a laptop expansion `values` on `arch` (a CONFIG_ARCH_* line) leaves off."""
    bad = [f"{s} is {values.get(s) or 'absent'}, a laptop wants y" for s in (*LAPTOP_ON, *LAPTOP_ON_ISA.get(arch, ()))
           if values.get(s) != "y"]
    return bad + ["USB_AUTOSUSPEND_MS is 0 on a laptop"] * (values.get("USB_AUTOSUSPEND_MS") in ("0", None))


def _values(kconf):
    return {s.name: s.str_value for s in kconf.unique_defined_syms}


def _desktop_like_sweep(kconf, td, archs, failures):
    """ia and laptop against desktop on every ISA, development and release, the laptop's battery options, and their
    canaries. Returns the number of expansions."""
    cfg = os.path.join(td, "like.config")
    allowed = {"ia": IA_ALLOWED, "laptop": LAPTOP_ALLOWED}
    done, met = 0, {name: set() for name in allowed}
    for arch in archs:
        isa = arch.removeprefix("CONFIG_ARCH_").lower()
        for build in ("CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BUILD_TYPE_RELEASE=y"):
            _expand(kconf, cfg, ["CONFIG_PRESET_DESKTOP=y", f"{arch}=y", build])
            desktop = _values(kconf)
            done += 1
            for name in allowed:
                _expand(kconf, cfg, [f"CONFIG_PRESET_{name.upper()}=y", f"{arch}=y", build])
                other = _values(kconf)
                done += 1
                bad, hit = desktop_differences(desktop, other, allowed[name], name)
                met[name] |= hit
                if name == "laptop":
                    bad += laptop_violations(other, arch)
                    if not laptop_violations(dict(other, SUSPEND_TO_IDLE="n"), arch):
                        failures.append((f"laptop canary on {isa}", ["the laptop rule did not flag suspend to idle off"]))
                if bad:
                    failures.append((f"{name} against desktop on {isa} ({build[7:-2]})", bad))
                canary = dict(other, SCHED_EAS="n" if desktop.get("SCHED_EAS") == "y" else "y")
                if not any(b.startswith("SCHED_EAS ") for b in desktop_differences(desktop, canary, allowed[name], name)[0]):
                    failures.append((f"{name} canary on {isa}",
                                     [f"the {name} rule did not flag a scheduler option {name} sets apart"]))
    for name in allowed:
        stale = sorted(set(allowed[name]) - met[name])
        if stale:
            failures.append((f"{name} allowed differences",
                             [f"{name.upper()}_ALLOWED names {g}, which no expansion differs on" for g in stale]))
    return done


# Clock step budget (owner 21-12; CLOCK_FIRST_STEP_MAX_S in crates/drivers/rtc/Kconfig.rtc): an
# unauthenticated source may step the wall clock one day per window, a node
# whose clock only a trusted source or the operator sets (robot, industrial, automotive) none,
# and a development build any amount. The window is one day in every preset.
CLOCK_STEP_NONE = ("PRESET_ROBOT", "PRESET_INDUSTRIAL", "PRESET_AUTOMOTIVE")
CLOCK_STEP_UNLIMITED = "4294967295"


# The SECURITY posture of each preset, (development build, release build). The robot is Hardened once released and
# General in its QEMU development cells (owner 22-12, KCONFIG-GUIA Q2).
_SEP, _HARD, _GEN = "SEPARATION_STATIC", "HARDENED", "GENERAL"
SECURITY_DECISION = {
    "PRESET_GENERIC": (_GEN, _GEN), "PRESET_ROBOT": (_GEN, _HARD),
    "PRESET_INDUSTRIAL": (_SEP, _SEP), "PRESET_AUTOMOTIVE": (_SEP, _SEP),
    "PRESET_FIRMWARE": (_HARD, _HARD), "PRESET_IOT_HMI": (_HARD, _HARD), "PRESET_WEARABLE": (_HARD, _HARD),
    "PRESET_GATEWAY": (_HARD, _HARD), "PRESET_DESKTOP": (_HARD, _HARD), "PRESET_SERVER": (_HARD, _HARD),
    "PRESET_IA": (_HARD, _HARD), "PRESET_LAPTOP": (_HARD, _HARD), "PRESET_MICROVM": (_HARD, _HARD),
}


def security_violations(kconf, preset, dev):
    """The posture of the loaded config against SECURITY_DECISION for `preset`, in a development build or not."""
    if preset not in SECURITY_DECISION:
        return [f"{preset} has no posture decision in SECURITY_DECISION"]
    want = SECURITY_DECISION[preset][0 if dev else 1]
    got = [m.removeprefix("SECURITY_") for m in AXIS_MEMBERS["SECURITY"] if kconf.syms[m].str_value == "y"]
    return [] if got == [want] else [f"SECURITY is {got}, the decision is {want}"]


def clock_step_violations(kconf, preset, dev):
    """The step budget and window of the loaded config against the decision for `preset`, in a development build or not."""
    want = (CLOCK_STEP_UNLIMITED if dev else "0" if preset in CLOCK_STEP_NONE else "86400", "86400")
    got = (kconf.syms["CLOCK_FIRST_STEP_MAX_S"].str_value, kconf.syms["CLOCK_STEP_WINDOW_S"].str_value)
    return [] if got == want else [f"CLOCK_FIRST_STEP_MAX_S / CLOCK_STEP_WINDOW_S are {got}, the decision is {want}"]


# A machine with no safety path under a time bound follows the demand; the others keep the boot clock.
ENERGY_CHOICE = {p: ("ENERGY", "ENERGY_MODE_BALANCED", "ENERGY_WCET_UNSTATED_NONE")
                 for p in ("PRESET_DESKTOP", "PRESET_LAPTOP", "PRESET_SERVER", "PRESET_IA", "PRESET_IOT_HMI",
                           "PRESET_WEARABLE")}


# Seal period of the security log (SEC_LOG_SEAL_S, crates/core/trace/Kconfig.trace): a machine whose security records
# never stop (server, desktop, laptop, ia) seals every 900 s so that the TPM's NV indexes, one write each per seal, outlive it longer;
# every other preset every 60 s. SEAL_INDEX_DAYS is the shortest life of an index of NV_INDEX_WRITES writes under any load
# that the Kconfig help and Documentation/security.md state for each period with the default budgets.
SEAL_PERIOD = {"PRESET_SERVER": 900, "PRESET_DESKTOP": 900, "PRESET_IA": 900, "PRESET_LAPTOP": 900}
SEAL_PERIOD_OTHERS = 60
NV_INDEX_WRITES = 100_000
SEAL_INDEX_DAYS = {900: 208, 60: 54}


def seal_writes_per_day(seal_s, waiting_s, urgent_per_day, declaration_per_day):
    """Writes to each TPM index of the sealed log in a day under any load: one per seal, periodic (sooner while a high-value
    record waits), urgent or declaration."""
    return 86400 // min(seal_s, waiting_s) + urgent_per_day + declaration_per_day


def seal_wear_violations(kconf, preset):
    """The seal period of the loaded config against the decision for `preset`, and the index life its budgets give."""
    want = SEAL_PERIOD.get(preset, SEAL_PERIOD_OTHERS)
    got = int(kconf.syms["SEC_LOG_SEAL_S"].str_value)
    if got != want:
        return [f"SEC_LOG_SEAL_S is {got}, the decision is {want}"]
    per_day = seal_writes_per_day(got, int(kconf.syms["SEC_LOG_SEAL_WAITING_S"].str_value),
                                  int(kconf.syms["SEC_LOG_URGENT_PER_DAY"].str_value),
                                  int(kconf.syms["SEC_LOG_DECLARATION_SEALS_PER_DAY"].str_value))
    days = NV_INDEX_WRITES // per_day
    return [] if days == SEAL_INDEX_DAYS[want] else [
        f"{per_day} TPM index writes a day: an index lasts {days} days, the help says {SEAL_INDEX_DAYS[want]}"]


# Hardware bus policy (HWBUS_AUTOBIND, crates/drivers/hwbus/Kconfig.hwbus): the presets that
# are machines users plug things into bind what the driver tables match; the
# embedded-control presets (and the small-board firmware and wearable ones)
# detect everything and bind only what the signed topology admits.
HWBUS_POLICY = {
    "PRESET_GENERIC": "AUTO", "PRESET_DESKTOP": "AUTO", "PRESET_SERVER": "AUTO",
    "PRESET_IOT_HMI": "AUTO", "PRESET_GATEWAY": "AUTO", "PRESET_MICROVM": "AUTO", "PRESET_IA": "AUTO",
    "PRESET_LAPTOP": "AUTO",
    "PRESET_ROBOT": "TOPOLOGY", "PRESET_INDUSTRIAL": "TOPOLOGY", "PRESET_AUTOMOTIVE": "TOPOLOGY",
    "PRESET_FIRMWARE": "TOPOLOGY", "PRESET_WEARABLE": "TOPOLOGY",
}


# Owner rule: a small board (HWCLASS_EMBEDDED) uses only native drivers named by
# its board topology. FOREIGN_DRIVERS_LX, PERSONALITY_LINUX_RUNTIME and every LX_* bool (the Linux
# driver layer) are off whatever the config says (a `depends on`); a driver
# symbol is off unless the config names it (a preset or an `imply` is not the
# board naming it). A ring-3 image symbol (USERSPACE_<STEM>, generated by
# tools/build/gen_userspace_kconfig.py) is on only when the config names it or the
# image's `start` condition (its program metadata: the rows the topology
# starts) holds, and is on whenever that condition holds and the config does
# not say otherwise.
EMBEDDED_REFUSED = ("PRESET_IA", "PRESET_LAPTOP")
SMALL_BOARD_ALWAYS_OFF = ("FOREIGN_DRIVERS_LX", "PERSONALITY_LINUX_RUNTIME")
SMALL_BOARD_ALWAYS_OFF_PREFIXES = ("LX_",)
SMALL_BOARD_NAMED_ONLY_PREFIXES = ("DRV_", "FB_", "USB_", "HID_", "SND_", "AUDIO_")
# Placement policy, not a driver.
SMALL_BOARD_NOT_DRIVERS = ("DRV_RING3_DEFAULT",)


_IMAGE_STARTS = None


def userspace_image_starts():
    """{USERSPACE_<STEM>: the Kconfig condition under which the topology starts
    the image, or None} for every image the program metadata under userspace/
    names (the symbols tools/build/gen_userspace_kconfig.py generates)."""
    global _IMAGE_STARTS
    if _IMAGE_STARTS is None:
        _IMAGE_STARTS = {"USERSPACE_" + gus.stem_of(img): meta.get("start")
                         for _, _, imgs, meta, _ in gus.scan(ROOT) for img in imgs}
    return _IMAGE_STARTS


def small_board_violations(kconf):
    """What is on in the loaded config that a small board must not have (or off
    that its topology starts), and how many symbols were examined per rule (so a
    rename cannot make the rule vacuous): (violations, {"always": n, "named": n,
    "images": n})."""
    from kconfiglib import BOOL

    bad, seen = [], {"always": 0, "named": 0, "images": 0}
    images = userspace_image_starts()
    for sym in kconf.unique_defined_syms:
        if sym.type != BOOL or sym.choice is not None:
            continue
        name = sym.name
        on = sym.str_value == "y"
        if name in images:
            seen["images"] += 1
            if sym.user_value is None:
                start = images[name]
                started = bool(start) and kconf.eval_string(start) == 2
                if on and not started:
                    bad.append(f"{name} is on, the config does not name it and the topology does not "
                               "start it: a small board builds only the images its topology starts")
                elif started and not on:
                    bad.append(f"{name} is off but the topology starts it ({start})")
        elif name in SMALL_BOARD_ALWAYS_OFF or name.startswith(SMALL_BOARD_ALWAYS_OFF_PREFIXES):
            seen["always"] += 1
            if on:
                bad.append(f"{name} is on: no Linux layer on a small board")
        elif name.startswith(SMALL_BOARD_NAMED_ONLY_PREFIXES) and name not in SMALL_BOARD_NOT_DRIVERS:
            seen["named"] += 1
            if on and sym.user_value is None:
                bad.append(f"{name} is on and the config does not name it: a small board "
                           "starts only the drivers its topology names")
    return bad, seen


@cache
def console_members():
    return gus.FIXED_CHOICES | {stem for _, stem in gus.console_candidates(gus.scan(ROOT))}


def console_violations(kconf):
    """What is wrong with the console program of the loaded config, and how
    many rules looked at something (so a rename cannot make the rule vacuous):
    (violations, {"members": n, "login": n})."""
    bad, seen = [], {"members": 0, "login": 0}
    choice = kconf.syms["CONSOLE_PROGRAM_SH"].nodes[0].parent.item
    offered = {sym.name.removeprefix("CONSOLE_PROGRAM_"): sym for sym in choice.syms}
    expected = console_members()
    if set(offered) != expected:
        bad.append(f"CONSOLE_PROGRAM offers {sorted(offered)}, the metadata asks for {sorted(expected)}")
    seen["members"] = len(offered)
    if kconf.syms["CONSOLE_LOGIN"].str_value == "y":
        seen["login"] += 1
        if kconf.syms["CONSOLE_PROGRAM_SH"].str_value != "y":
            bad.append("CONSOLE_LOGIN is on and the console program is not the native shell: "
                       "nothing would ask for the login")
    return bad, seen


def robot_sink_violations(kconf):
    """USE_ROBOT without KLOG: the actuation telemetry would be recorded nowhere.
    (violations, {"robot": n}); n counts the configs the rule looked at."""
    if kconf.syms["USE_ROBOT"].str_value != "y":
        return [], {"robot": 0}
    bad = []
    if kconf.syms["KLOG"].str_value != "y":
        bad.append("USE_ROBOT is on and KLOG is off: motor commands and user faults are recorded nowhere")
    return bad, {"robot": 1}


def tcp_table_violations(kconf):
    """The TCP table is made from the kernel heap's pages, so its rings (2 x TCP_BUF_SIZE per entry, a bound under
    the table) must pass at most TCP_HEAP_SHARE_PCT percent of KERNEL_HEAP_SIZE: boot stops at the first cache
    otherwise. The build checks the exact size (crates/net/stack/src/tcp.rs)."""
    n, buf, heap, pct = (int(kconf.syms[k].str_value) for k in
                         ("TCP_MAX_CONNS", "TCP_BUF_SIZE", "KERNEL_HEAP_SIZE", "TCP_HEAP_SHARE_PCT"))
    rings = n * 2 * buf
    if rings * 100 > heap * 1024 * pct:
        return [f"the TCP rings alone are {rings} B ({n} x 2 x {buf}), over {pct}% of the {heap} KiB heap"]
    return []


def topology_source_violations(kconf):
    """A shipped (non-dev) image whose topology source falls back to the built-in
    one when the signed files are missing: deleting them from the (USB-exposed)
    volume would boot a topology that may grant more than the deployment's signed
    one. (violations, {"or_builtin": n}); n counts the configs the rule flagged
    or passed over with the source on."""
    if kconf.syms["TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN"].str_value != "y":
        return [], {"or_builtin": 0}
    bad = []
    if kconf.syms["BUILD_TYPE_DEV"].str_value != "y":
        bad.append("TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN is on in a build that is not BUILD_TYPE_DEV: "
                   "deleting CAPS.TOM boots the built-in topology")
    return bad, {"or_builtin": 1}


# The PC presets see their disks and NICs, and no PCI device masters the bus without the IOMMU of its ISA (owner 22-12,
# KCONFIG-GUIA Q1). Every other preset keeps DMA_MASTER_NEEDS_IOMMU off: their boards may have PCIe and no unit.
PC_PRESETS = ("PRESET_DESKTOP", "PRESET_LAPTOP", "PRESET_SERVER", "PRESET_IA")
PC_ON = ("DRV_PCI", "DRV_NVME", "DRV_AHCI", "DRV_E1000E", "DRV_IGC", "USB_HOST", "USB_XHCI", "DMA_MASTER_NEEDS_IOMMU",
         "DEVICE_FAIL_CLOSED", "IOMMU_STORAGE_TRANSLATE")
PC_UNITS = {"CONFIG_ARCH_RISCV64": ("IOMMU_RISCV",), "CONFIG_ARCH_AARCH64": ("IOMMU_SMMUV3",),
            "CONFIG_ARCH_X86_64": ("IOMMU_VTD", "IOMMU_AMDVI")}


def pc_disk_violations(kconf, preset, arch):
    """The PC rule for the loaded config of `preset` on `arch` (a CONFIG_ARCH_* line)."""
    val = lambda s: kconf.syms[s].str_value  # noqa: E731
    if preset not in PC_PRESETS:
        return [] if val("DMA_MASTER_NEEDS_IOMMU") != "y" else [f"DMA_MASTER_NEEDS_IOMMU is on in {preset}"]
    bad = [f"{s} is {val(s) or 'absent'}, a PC preset wants y" for s in (*PC_ON, *PC_UNITS[arch]) if val(s) != "y"]
    return bad + ["IOMMU_BYPASS is on in a PC preset"] * (val("IOMMU_BYPASS") == "y")


def _pc_canary(kconf, td, archs, failures):
    """A desktop with DMA_MASTER_NEEDS_IOMMU, its ISA's unit or the xHCI off must trip the PC rule; a robot with the
    refusal on too."""
    cfg = os.path.join(td, "pc.config")
    for arch in archs:
        tag = f"pc canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        for off in ("DMA_MASTER_NEEDS_IOMMU", PC_UNITS[arch][0], "USB_XHCI"):
            _expand(kconf, cfg, ["CONFIG_PRESET_DESKTOP=y", f"{arch}=y", f"# CONFIG_{off} is not set"])
            if not any(b.startswith(off + " ") for b in pc_disk_violations(kconf, "PRESET_DESKTOP", arch)):
                failures.append((tag, [f"the PC rule did not flag a desktop with {off} off"]))
        _expand(kconf, cfg, ["CONFIG_PRESET_ROBOT=y", f"{arch}=y", "CONFIG_DRV_PCI=y", "CONFIG_DMA_MASTER_NEEDS_IOMMU=y"])
        if not pc_disk_violations(kconf, "PRESET_ROBOT", arch):
            failures.append((tag, ["the PC rule did not flag DMA_MASTER_NEEDS_IOMMU on a robot"]))


def _topology_sweep(kconf, td, archs, failures):
    """Every defconfig with the deletion fallback is a dev build, and the canary:
    a release build asking for it trips topology_source_violations. Returns the
    number of expansions."""
    cfg = os.path.join(td, "topology.config")
    done, seen_on = 0, 0
    defdir = os.path.join(ROOT, "config", "defconfigs")
    for fname in sorted(os.listdir(defdir)):
        kconf.load_config(os.path.join(defdir, fname))
        done += 1
        bad, seen = topology_source_violations(kconf)
        seen_on += seen["or_builtin"]
        if bad:
            failures.append((f"defconfig {fname}", bad))
    if seen_on == 0:
        failures.append(("topology source", ["no defconfig has the deletion fallback: the rule looked at nothing"]))
    for arch in archs:
        tag = f"topology source canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        _expand(kconf, cfg, [f"{arch}=y", "CONFIG_BUILD_TYPE_RELEASE=y", "CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN=y"])
        if not topology_source_violations(kconf)[0]:
            failures.append((tag, ["the topology source rule did not flag a release build with the deletion fallback"]))
        done += 1
    return done


def _robot_sweep(kconf, td, archs, failures):
    """Every defconfig with the robot extension has the structured log, and the
    canary: the robot extension with KLOG forced off trips robot_sink_violations.
    Returns the number of expansions."""
    cfg = os.path.join(td, "robot.config")
    done, robots = 0, 0
    defdir = os.path.join(ROOT, "config", "defconfigs")
    for fname in sorted(os.listdir(defdir)):
        kconf.load_config(os.path.join(defdir, fname))
        done += 1
        bad, seen = robot_sink_violations(kconf)
        robots += seen["robot"]
        if bad:
            failures.append((f"defconfig {fname}", bad))
    if robots == 0:
        failures.append(("robot sink", ["no defconfig has the robot extension: the rule looked at nothing"]))
    for arch in archs:
        tag = f"robot sink canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        _expand(kconf, cfg, [f"{arch}=y", "CONFIG_PRESET_ROBOT=y", "# CONFIG_KLOG is not set"])
        bad, seen = robot_sink_violations(kconf)
        if not bad or not seen["robot"]:
            failures.append((tag, ["the robot sink rule did not flag the robot extension with KLOG off"]))
        done += 1
    return done


def _console_sweep(kconf, td, archs, failures):
    """Every defconfig names the console program it gets, and the canary: a
    login with no shell trips console_violations. Returns the number of expansions."""
    cfg = os.path.join(td, "console.config")
    done = 0
    defdir = os.path.join(ROOT, "config", "defconfigs")
    for fname in sorted(os.listdir(defdir)):
        path = os.path.join(defdir, fname)
        kconf.load_config(path)
        done += 1
        bad = console_violations(kconf)[0]
        with open(path, encoding="utf-8") as fh:
            asked = [ln[len("CONFIG_"):-len("=y")] for ln in fh.read().splitlines()
                     if ln.startswith("CONFIG_CONSOLE_PROGRAM_") and ln.endswith("=y")]
        bad += [f"the defconfig names {a} and the choice resolved to another program"
                for a in asked if kconf.syms[a].str_value != "y"]
        if bad:
            failures.append((f"defconfig {fname}", bad))
    for arch in archs:
        tag = f"console canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        _expand(kconf, cfg, [f"{arch}=y", "CONFIG_CONSOLE_LOGIN=y", "CONFIG_CONSOLE_PROGRAM_NONE=y"])
        bad, seen = console_violations(kconf)
        if not any(b.startswith("CONSOLE_LOGIN is on") for b in bad):
            failures.append((tag, ["the console rule did not flag a login with no console program"]))
        if not all(seen.values()):
            failures.append((tag, [f"the console rule examined {seen}: a name matches nothing"]))
        done += 1
    return done


# Whether a preset has a defconfig on every ISA. The others are only expanded.
PRESET_CELLS = {
    "PRESET_GENERIC": True, "PRESET_ROBOT": True, "PRESET_DESKTOP": True, "PRESET_SERVER": True,
    "PRESET_MICROVM": True,
    "PRESET_INDUSTRIAL": False, "PRESET_AUTOMOTIVE": False, "PRESET_FIRMWARE": False, "PRESET_IOT_HMI": False,
    "PRESET_WEARABLE": False, "PRESET_GATEWAY": False, "PRESET_IA": False, "PRESET_LAPTOP": False,
}


def missing_cells(cells, names, archs):
    """What PRESET_CELLS asks for and `cells`, a set of (preset, ISA), lacks."""
    bad = [f"{p} has no decision in PRESET_CELLS" for p in names if p not in PRESET_CELLS]
    return bad + [f"{p} has no defconfig on {a.removeprefix('CONFIG_ARCH_').lower()}"
                  for p in names if PRESET_CELLS.get(p) for a in archs if (p, a) not in cells]


def _cell_sweep(cells, names, archs, failures):
    bad = missing_cells(cells, names, archs)
    if bad:
        failures.append(("preset cells", bad))
    gone = ("PRESET_DESKTOP", "CONFIG_ARCH_AARCH64")
    if missing_cells(cells - {gone}, names, archs) == missing_cells(cells | {gone}, names, archs):
        failures.append(("preset cells canary", ["the rule did not flag a missing aarch64 desktop cell"]))


def _dropped_sweep(kconf, names, archs, failures):
    """No defconfig asks for a symbol the tree refuses (olddefconfig would drop it
    silently). Returns the number of defconfigs read and their (preset, ISA) set."""
    cells = set()
    defdir = os.path.join(ROOT, "config", "defconfigs")
    files = sorted(os.listdir(defdir))
    for fname in files:
        kconf.load_config(os.path.join(defdir, fname))
        cells |= {(p, a) for p in names for a in archs
                  if kconf.syms[p].str_value == "y" and kconf.syms[a.removeprefix("CONFIG_")].str_value == "y"}
        bad = [f"CONFIG_{n}=y is refused (depends on {dep})" for n, dep in kconfig_dropped.dropped(kconf)]
        bad += [f"CONFIG_{n}=n is refused (n needs {cond})" for n, cond in kconfig_dropped.forced(kconf)]
        bad += tcp_table_violations(kconf)
        if bad:
            failures.append((f"defconfig {fname}", bad))
    return len(files), cells


def presets(kconf):
    """The members of the PRESET choice, in Kconfig order."""
    return [s.name for s in kconf.syms["PRESET_GENERIC"].nodes[0].parent.item.syms]


# What a config asks for to get the Linux layers; on a small board none of it may stick.
ASKED_LINUX = ["CONFIG_PERSONALITY_LINUX=y", "CONFIG_PERSONALITY_LINUX_RUNTIME=y", "CONFIG_FOREIGN_DRIVERS_LX=y",
               "CONFIG_LX_SERVER_SKELETON=y"]


def _expand(kconf, path, lines):
    """Load a config made of `lines` (no warnings kept: the main sweep owns them)."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(f"{line}\n" for line in lines))
    kconf.load_config(path)


def _clock_step_sweep(kconf, td, names, archs, failures):
    """Every preset on every ISA, as a development and as a release build, has the step budget the owner decided, and the
    canary: the rule flags the robot preset against the general decision. Returns the number of expansions."""
    cfg = os.path.join(td, "clockstep.config")
    done = 0
    for preset in names:
        for arch in archs:
            for dev in (False, True):
                build = "CONFIG_BUILD_TYPE_DEV=y" if dev else "CONFIG_BUILD_TYPE_RELEASE=y"
                _expand(kconf, cfg, [f"CONFIG_{preset}=y", f"{arch}=y", build])
                done += 1
                bad = clock_step_violations(kconf, preset, dev) + security_violations(kconf, preset, dev)
                if bad:
                    failures.append((f"{preset} on {arch.removeprefix('CONFIG_ARCH_').lower()} ({'dev' if dev else 'release'}) clock step and posture", bad))
    for arch in archs:
        _expand(kconf, cfg, ["CONFIG_PRESET_ROBOT=y", f"{arch}=y", "CONFIG_BUILD_TYPE_RELEASE=y"])
        done += 1
        if clock_step_violations(kconf, "PRESET_GENERIC", False) == []:
            failures.append((f"clock step canary on {arch.removeprefix('CONFIG_ARCH_').lower()}",
                             ["the clock step rule did not flag the robot preset against the general decision"]))
        # The released robot measured against its own development decision, and General forced on it.
        if security_violations(kconf, "PRESET_ROBOT", True) == []:
            failures.append((f"posture canary on {arch.removeprefix('CONFIG_ARCH_').lower()}",
                             ["the posture rule did not flag a released robot against the development decision"]))
        _expand(kconf, cfg, ["CONFIG_PRESET_ROBOT=y", f"{arch}=y", "CONFIG_BUILD_TYPE_RELEASE=y", "CONFIG_SECURITY_GENERAL=y"])
        done += 1
        if security_violations(kconf, "PRESET_ROBOT", False) == []:
            failures.append((f"posture canary on {arch.removeprefix('CONFIG_ARCH_').lower()}",
                             ["the posture rule did not flag a released robot left at General"]))
    return done


def _tcp_canary(kconf, td, archs, failures):
    """A small board with the 128 KiB rings of the larger classes must trip the TCP rule, and with its own default must not."""
    cfg = os.path.join(td, "tcp.config")
    for arch in archs:
        tag = f"tcp canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        base = ["CONFIG_PRESET_FIRMWARE=y", f"{arch}=y"]
        _expand(kconf, cfg, [*base, "CONFIG_TCP_BUF_SIZE=131072"])
        if not tcp_table_violations(kconf):
            failures.append((tag, ["the TCP rule did not flag 4 rings of 128 KiB in a 512 KiB heap"]))
        _expand(kconf, cfg, base)
        if tcp_table_violations(kconf):
            failures.append((tag, [f"the TCP rule flags the firmware default: {tcp_table_violations(kconf)}"]))


def _seal_canary(kconf, td, archs, failures):
    """A server that seals every 60 s, or every 900 s with an urgent budget the help does not count, must trip the seal rule."""
    cfg = os.path.join(td, "seal.config")
    for arch in archs:
        tag = f"seal canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        for extra, what in (("CONFIG_SEC_LOG_SEAL_S=60", "a server sealing every 60 s"),
                            ("CONFIG_SEC_LOG_URGENT_PER_DAY=17280", "a server spending 17280 urgent seals a day")):
            _expand(kconf, cfg, ["CONFIG_PRESET_SERVER=y", f"{arch}=y", "CONFIG_SEC_LOG=y", extra])
            if not seal_wear_violations(kconf, "PRESET_SERVER"):
                failures.append((tag, [f"the seal rule did not flag {what}"]))


def _small_board_sweep(kconf, td, names, archs, failures):
    """The small-board rule beyond the presets' own HWCLASS: every preset on every
    ISA with HWCLASS_EMBEDDED forced and the Linux layers asked for, every defconfig that is a small board, and
    the canary. Failures are appended; returns the number of expansions."""
    cfg = os.path.join(td, "small.config")
    done = 0
    for preset in names:
        for arch in archs:
            _expand(kconf, cfg, [f"CONFIG_{preset}=y", f"{arch}=y", "CONFIG_HWCLASS_EMBEDDED=y", *ASKED_LINUX])
            done += 1
            embedded = kconf.syms["HWCLASS_EMBEDDED"].str_value == "y"
            if preset in EMBEDDED_REFUSED:
                bad = ["HWCLASS_EMBEDDED stayed on: the profile does not exist on a small board"] if embedded else []
            else:
                bad = [] if embedded else ["HWCLASS_EMBEDDED did not stay on"]
                bad += small_board_violations(kconf)[0]
            if bad:
                failures.append((f"{preset} on {arch.removeprefix('CONFIG_ARCH_').lower()} forced to HWCLASS_EMBEDDED", bad))
    defdir = os.path.join(ROOT, "config", "defconfigs")
    for fname in sorted(os.listdir(defdir)):
        path = os.path.join(defdir, fname)
        with open(path, encoding="utf-8") as fh:
            if "CONFIG_HWCLASS_EMBEDDED=y" not in fh.read().splitlines():
                continue
        kconf.load_config(path)
        done += 1
        bad = small_board_violations(kconf)[0]
        if bad:
            failures.append((f"defconfig {fname}", bad))
    # Canary: a server-class image that asks for the Linux layers must trip the
    # rule, on every ISA the Linux layers exist on, and the rule must have looked
    # at symbols of both kinds. If it does not, the rule is blind.
    for arch in archs:
        _expand(kconf, cfg, ["CONFIG_PRESET_GENERIC=y", f"{arch}=y", "CONFIG_HWCLASS_SERVER=y",
                             *ASKED_LINUX])
        bad, seen = small_board_violations(kconf)
        tag = f"canary on {arch.removeprefix('CONFIG_ARCH_').lower()}"
        wanted = {"FOREIGN_DRIVERS_LX", "PERSONALITY_LINUX_RUNTIME", "LX_SERVER_SKELETON", "DRV_VIRTIO_INPUT", "USERSPACE_TOOLBOX"}
        missed = sorted(w for w in wanted if not any(b.startswith(w + " ") for b in bad))
        if missed:
            failures.append((tag, [f"the small-board rule did not flag {m} on a server-class image" for m in missed]))
        if not all(seen.values()):
            failures.append((tag, [f"the small-board rule examined {seen}: a prefix matches nothing"]))
        # The started-image exemption must discriminate. On a server-class image
        # DECISD.ELF is on by default; without the decision records its `start`
        # condition fails and the rule must flag it, with them it must not.
        no_records = ["# CONFIG_DECISION_REFUSALS_DURABLE is not set", "# CONFIG_DECISION_RECORDS_DEV is not set"]
        _expand(kconf, cfg, ["CONFIG_PRESET_GENERIC=y", f"{arch}=y", "CONFIG_HWCLASS_SERVER=y", *no_records])
        if not any(b.startswith("USERSPACE_DECISD ") for b in small_board_violations(kconf)[0]):
            failures.append((tag, ["the small-board rule did not flag USERSPACE_DECISD although "
                                   "the topology does not start it"]))
        _expand(kconf, cfg, ["CONFIG_PRESET_GENERIC=y", f"{arch}=y", "CONFIG_HWCLASS_SERVER=y",
                             "CONFIG_DECISION_REFUSALS_DURABLE=y"])
        if any(b.startswith("USERSPACE_DECISD ") for b in small_board_violations(kconf)[0]):
            failures.append((tag, ["the small-board rule flagged USERSPACE_DECISD although the "
                                   "topology starts it"]))
        # And on the small board itself: with the records the started image is
        # built, without them it is not, and neither is a violation.
        for records, built in (("CONFIG_DECISION_REFUSALS_DURABLE=y", "y"),
                               ("# CONFIG_DECISION_REFUSALS_DURABLE is not set", "n")):
            _expand(kconf, cfg, ["CONFIG_PRESET_GENERIC=y", f"{arch}=y", "CONFIG_HWCLASS_EMBEDDED=y",
                                 records, "# CONFIG_DECISION_RECORDS_DEV is not set"])
            got, bad = kconf.syms["USERSPACE_DECISD"].str_value, small_board_violations(kconf)[0]
            if got != built or bad:
                failures.append((tag, [f"small board with `{records}`: USERSPACE_DECISD is {got}, "
                                       f"wanted {built}; violations {bad}"]))
    return done


def main() -> int:
    from kconfiglib import Kconfig

    os.chdir(ROOT)
    os.environ["KCONFIG_WARN_UNDEF"] = "y"
    kconf = Kconfig("Kconfig", warn_to_stderr=False)
    names = presets(kconf)
    if "--list" in sys.argv[1:]:
        print("\n".join(names))
        return 0
    archs = sorted(k2c.ARCH_TO_TARGET)
    failures = [("Kconfig tree", [w.splitlines()[0] for w in kconf.warnings])] if kconf.warnings else []
    with tempfile.TemporaryDirectory() as td:
        small_boards = _small_board_sweep(kconf, td, names, archs, failures)
        console_expansions = _console_sweep(kconf, td, archs, failures)
        robot_expansions = _robot_sweep(kconf, td, archs, failures)
        topology_expansions = _topology_sweep(kconf, td, archs, failures)
        clock_expansions = _clock_step_sweep(kconf, td, names, archs, failures)
        defconfigs, cells = _dropped_sweep(kconf, names, archs, failures)
        _cell_sweep(cells, names, archs, failures)
        _tcp_canary(kconf, td, archs, failures)
        _seal_canary(kconf, td, archs, failures)
        _pc_canary(kconf, td, archs, failures)
        like_expansions = _desktop_like_sweep(kconf, td, archs, failures)
        for preset in names:
            for arch in archs:
                tag = f"{preset} on {arch.removeprefix('CONFIG_ARCH_').lower()}"
                cfg = os.path.join(td, "x.config")
                with open(cfg, "w", encoding="utf-8") as fh:
                    fh.write(f"CONFIG_{preset}=y\n{arch}=y\n")
                before = len(kconf.warnings)
                kconf.load_config(cfg)
                bad = []
                if kconf.syms["HWCLASS_EMBEDDED"].str_value == "y":
                    small_boards += 1
                    bad += small_board_violations(kconf)[0]
                bad += console_violations(kconf)[0]
                bad += robot_sink_violations(kconf)[0]
                bad += tcp_table_violations(kconf)
                bad += seal_wear_violations(kconf, preset)
                bad += pc_disk_violations(kconf, preset, arch)
                expected = "y" if preset in ("PRESET_ROBOT", "PRESET_INDUSTRIAL", "PRESET_AUTOMOTIVE") else "n"
                actual = kconf.syms["ENTROPY_UNSEEDED_FAIL_CLOSED"].str_value
                if actual != expected:
                    bad.append(f"ENTROPY_UNSEEDED_FAIL_CLOSED is {actual}, expected {expected}")
                kconf.write_config(cfg)
                bad += list(kconf.warnings[before:])
                if kconf.syms[preset].str_value != "y":
                    bad.append(f"{preset} is not on after the expansion")
                want = QOS_TOLERANCE.get(preset)
                if want is None:
                    bad.append(f"{preset} has no QoS timer tolerance decision in QOS_TOLERANCE")
                else:
                    got = (kconf.syms["QOS_TIMER_TOLERANCE"].str_value,
                           kconf.syms["QOS_TIMER_TOLERANCE_ROWS_ONLY"].str_value)
                    if got != want:
                        bad.append(f"QOS_TIMER_TOLERANCE / _ROWS_ONLY are {got}, the decision is {want}")
                want_slack = QOS_SLACK_DEFAULT.get(preset, "0")
                got_slack = kconf.syms["QOS_SLACK_DEFAULT_US"].str_value
                if got_slack != want_slack:
                    bad.append(f"QOS_SLACK_DEFAULT_US is {got_slack}, the decision is {want_slack}")
                for symbol in ENERGY_CHOICE.get(preset, ()):
                    if kconf.syms[symbol].str_value != "y":
                        bad.append(f"{symbol} is off, the decision for a machine on mains or battery with no safety path")
                if preset not in ENERGY_CHOICE and kconf.syms["ENERGY_MODE_PERFORMANCE"].str_value != kconf.syms["ENERGY"].str_value:
                    bad.append("the energy mode of a preset outside ENERGY_CHOICE is performance")
                want_bus = HWBUS_POLICY.get(preset)
                if want_bus is None:
                    bad.append(f"{preset} has no hardware bus policy decision in HWBUS_POLICY")
                else:
                    on = [m for m in ("AUTO", "TOPOLOGY")
                          if kconf.syms["HWBUS_AUTOBIND_" + m].str_value == "y"]
                    if on != [want_bus]:
                        bad.append(f"HWBUS_AUTOBIND is {on}, the decision is {want_bus}")
                want_vdso = "n" if kconf.syms["MICRO"].str_value == "y" else "y"
                if kconf.syms["SYSCALL_VDSO_ONLY"].str_value != want_vdso:
                    bad.append(f"SYSCALL_VDSO_ONLY is {kconf.syms['SYSCALL_VDSO_ONLY'].str_value}, a non-micro build wants y")
                want_use = USE_OF.get(preset, "USE_" + preset.removeprefix("PRESET_"))
                has_use = want_use in kconf.syms and bool(kconf.syms[want_use].nodes)
                if has_use and kconf.syms[want_use].str_value != "y":
                    bad.append(f"{want_use} is not on: USE follows the preset 1:1")
                for axis, members in AXIS_MEMBERS.items():
                    on = [m for m in members if kconf.syms[m].str_value == "y"]
                    if len(on) != (0 if axis == "USE" and not has_use else 1):
                        bad.append(f"axis {axis} has {len(on)} members on: {on}")
                for extra in ([], ["--rustflags"]):
                    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/kconfig_to_cargo.py"), *extra, cfg],
                                       capture_output=True, text=True)
                    if r.returncode != 0:
                        bad.append(f"kconfig_to_cargo.py {' '.join(extra)}: {r.stderr.strip()[:200]}")
                    elif not extra and f"--target {k2c.ARCH_TO_TARGET[arch]}" not in r.stdout:
                        bad.append(f"kconfig_to_cargo.py names another target than {k2c.ARCH_TO_TARGET[arch]}")
                if bad:
                    failures.append((tag, bad))
    for tag, bad in failures:
        print(f"check-presets: FAIL {tag}")
        for b in bad:
            print(f"    {b}")
    if failures:
        return 1
    print(f"check-presets: ok ({len(names)} presets x {len(archs)} ISAs, "
          f"{small_boards} small-board expansions, {console_expansions} console-program expansions, "
          f"{robot_expansions} robot-sink expansions, {topology_expansions} topology-source expansions, "
          f"{clock_expansions} clock-step expansions, {like_expansions} ia- and laptop-desktop expansions, "
          f"{defconfigs} defconfigs with no refused ask, {len(cells)} preset cells)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
