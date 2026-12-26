#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""kconfig_posture.py -- the SECURITY posture decides trust policy, and one table says how.

POSTURE_FILE names each option whose default depends on SECURITY_* with the value it has under each
posture.  What is checked:
  values    each ISA is expanded with each posture forced, as a development and as a release build, alone
            and with each preset, and with each preset at its own posture; a value that differs from the
            table is an error, and so is a preset that differs by design and never does.  An option whose
            dependencies a preset lacks is not held there.  SECURITY_CONFIDENTIAL needs a resident monitor
            no ISA has, so it is expanded with ARCH_HAS_HYP_MONITOR forced;
  certified a certifiable image, which no emulated board offers, is expanded on BOARD_GENERIC with each preset and
            posture: nothing is named as weaker, and a value is a release build's or the one of BY_CERTIFICATION;
  moves     a posture set by hand on the full .config of a preset, followed by tools/build/kconfig_level.py,
            gives every option of the tree the value of that posture from the start (owner 22-12);
  by use    an option of BY_USE has its value in the presets it names and the other value elsewhere, whatever
            the posture;
  complete  an option whose default, prompt, dependency or `imply` names SECURITY_* is in the table or
            in NOT_A_POLICY with its reason;
  weaker    no preset or posture starts with a SECURITY_WEAKER_<option> on, but for SECURITY_WEAKER_PRESET_LEVEL
            where the posture itself is below the preset's own, and each row's weaker value turns
            that row's on wherever the row applies, or is not taken above General.  A protection a posture
            starts with is named under that posture, General included: `applies` never names General;
  derived   the SECURITY_WEAKER_<option> symbols of WEAKER_FILE and the list of WEAKER_RUST the boot walks are
            the ones this table gives (--write);
  level     above General a development build has the values of a release build (owner 22-12): a row whose
            release values differ there is an error, and so is an option whose default names BUILD_TYPE_* and
            is neither in the table nor in BY_BUILD_TYPE with its reason;
  unleveled an option of WITHOUT_LEVEL exists: a protection or a permission no level moves, with its reason;
  code      no Rust source reads SECURITY_* or BUILD_TYPE_DEV where it should read the option
            (READS_THE_POSTURE and READS_THE_BUILD list the ones that must).

Table columns, tab separated: symbol, value under general, hardened, separation_static, confidential,
presets that differ by design (`-` none), options the row needs to exist (`-` none; NAME=value, comma
separated, `isa:X86_64` for one ISA), the weaker assignment (never empty; `!NAME=value` when only General
offers it), the four values of a release build, slash separated, when they differ (`-` the same), and
the Kconfig condition under which a weaker value means something (`-` always). A protection the use of the
machine brings, at every posture, is a row that needs its preset.

  lint         (called by kconfig_lint.py) the differences, one error per symbol, ISA and expansion
  --write      write WEAKER_FILE's symbols and WEAKER_RUST from the table
  --self-test  the canary: a seeded difference is reported, a matching table is clean
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../build"))
import azos_tools  # noqa: E402
import kconfig_level  # noqa: E402

POSTURE_FILE = "tools/lint/kconfig_posture.tsv"
WEAKER_FILE = "config/axes/Kconfig.security"
WEAKER_BEGIN = "    # generated from tools/lint/kconfig_posture.tsv: python3 tools/lint/kconfig_posture.py --write\n"
WEAKER_END = "    # end of the generated lines\n"
POSTURES = ("general", "hardened", "separation_static", "confidential")
ISAS = ("RISCV64", "AARCH64", "X86_64")
BUILDS = ("DEV", "RELEASE")
MONITOR = "ARCH_HAS_HYP_MONITOR"
WEAKER = "SECURITY_WEAKER_"
WEAKER_RUST = "kernel/src/boot/weaker.rs"
# The posture set below the one the preset starts at: a row of the boot's list and no option of the table.
PRESET_LEVEL = "PRESET_LEVEL"
PRESET_LEVEL_COND = ("SECURITY_PRESET_STATIC && (SECURITY_GENERAL || SECURITY_HARDENED) || "
                     "SECURITY_PRESET_HARDENED && SECURITY_GENERAL")
PRESET_LEVEL_NAME = "SECURITY (this preset starts at a stronger level)"
RUST_HEAD = '''// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generated from tools/lint/kconfig_posture.tsv: python3 tools/lint/kconfig_posture.py --write

/// Every trust policy that has a weaker value, and whether this build sets it below its SECURITY posture's default.
#[rustfmt::skip]
pub(super) const POLICIES: &[(bool, &str)] = &[
'''
BUILD_RE = re.compile(r"\bazos_limits::BUILD_TYPE_DEV\b")
LEVEL_RE = re.compile(r"\bSECURITY_(?:GENERAL|HARDENED|SEPARATION_STATIC|CONFIDENTIAL)\b")

# Names the posture and decides no trust: the reason.
NOT_A_POLICY = {
    "DEV_RELAXED_ACCESS": "the development profile itself; CONSOLE_LOCKDOWN and CONSOLE_LOGIN are the policies",
    "PMM_PAGE_OWNER": "a diagnostic of a refused free",
    "X86_PV_TLB_FLUSH": "a speed option; a confidential guest shares no such record with its host",
    "PMM_BAD_FREE_RECORD_OFFSET": "a development record field, offered with KASLR off only",
    "PT_PROTECTION_ASKED": "derived: whether the boot records the page-table key",
    "DTB_FIRMWARE_TRUST_TOLD": "derived: whether the boot warns that the firmware's device tree is trusted; DTB_SOURCE is the policy",
    "BLK_INSTALL_USED_WEAKER": "derived: the two rows of BLK_INSTALL_USED",
    "SECURITY_LEVEL_SAVED": "the level itself, written for tools/build/kconfig_level.py",
}
# A protection or a permission no level moves: the reason. The option must exist.
WITHOUT_LEVEL = {
    "A64_BTI_ENFORCE": "refuses programs built without BTI, a property of what is installed",
    "TOPOLOGY_INVALID_FALLBACK": "a refused set boots what a deleted one would; TOPOLOGY_SOURCE_SIGNED_REQUIRED is the policy",
    "KASLR_MODULE": "moves a pool only General has (AZ_MODULES_KERNEL)",
    "HYP_ALLOW_DEGRADED": "a development build only, on an ISA with a resident monitor",
}
# A default that follows the build type and decides no trust, or that is kept on purpose: the reason.
BY_BUILD_TYPE = {
    "CLOCK_FIRST_STEP_MAX_S": "a development build is unbounded: recorded decision, tools/lint/check_presets.py",
    "QEMU_DEV_KEYS": "whose signature a development image takes; without a key no image builds",
    "KERNEL_LTO": "a build cost",
    "USER_LTO_DRIVERS_HOT": "a build cost", "USER_LTO_NET_STACK": "a build cost",
    "BOOT_SLOTS": "a certifiable image cannot do without them",
    "GPIO_SOFT_EXPANDER": "a simulated part for a test", "CANARY_RUNTIME": "a test, and refused with secure boot",
    "HUNG_TASK_TIMEOUT_MS": "a time under emulation", "HUNG_CPU_TIMEOUT_MS": "a time under emulation",
    "RCU_STALL_TIMEOUT_MS": "a time under emulation",
    "KHEAP_SLAB_DEBUG": "a checker", "KHEAP_GUARD": "a checker", "LOCKDEP": "a checker", "LOCKDEP_HOLD_ENFORCE": "a checker's verdict",
    "PMM_PAGE_OWNER": "a diagnostic", "CHAOS": "a test",
    "KTEST_SEMIHOSTING_EXIT": "how a test run ends", "SDK_TEST_PROGRAMS": "what is built",
    "CRASHDUMP_CORE": "core files of kernel test runs only", "EFFECT_SPECULATION": "asks the same gate earlier",
    "HUNG_ACTION": "availability: a slow host is not a hung task", "OTA_BOOT_GOOD_STEADY_S": "a time under emulation",
    "PANIC_STOP_WAIT_US": "a time under emulation",
    "SECURITY_PRESET_HARDENED": "the robot preset is Hardened in a release build and General in its QEMU development cells (owner 22-12): "
                "tools/lint/check_presets.py SECURITY_DECISION",
}
# A row a certifiable image holds at another value than a release one: (the value, the reason).
BY_CERTIFICATION = {
    "DRIVER_RESTART_PER_BOOT": ("y", "a driver's restarts are counted over the whole boot"),
    "KASLR_REQUIRE": ("y", "the kernel is slid or does not boot"),
    "TOPOLOGY_DEVICE_ALLOW": ("n", "no function masters the bus by exception"),
}
# An option the use of the machine decides and no posture moves: (value in the presets named, value elsewhere, the presets,
# the reason).
PC = ("PRESET_DESKTOP", "PRESET_LAPTOP", "PRESET_IA", "PRESET_SERVER")
SMALL = ("PRESET_FIRMWARE", "PRESET_WEARABLE")
BY_USE = {
    "SEC_LOG_SEAL_S": ("900", "60", PC, "a machine whose records never stop wears its TPM index out at 60 s"),
    "CRASHDUMP": ("n", "y", SMALL, "a small board has no volume to keep a dump on"),
    "PKG_VOLUME": ("y", "n", PC, "packages are installed on a machine a person keeps; elsewhere the user turns it on"),
}
# A source that must know the build type itself: the reason.
READS_THE_BUILD = {
    "crates/core/mm/src/addr.rs": "a diagnostic check of an address",
    "crates/core/ota/src/lib.rs": "QEMU starts a kernel with no loader to name its slot",
    "kernel/src/boot/chaos.rs": "fault injection exists in development builds only",
    "kernel/src/boot/launch.rs": "a development volume may carry no component manager",
    "kernel/src/canary_rt.rs": "test canaries exist in development builds only",
    "kernel/src/console_mode.rs": "init= is a development tool; KERNEL_CMDLINE_INIT is the policy",
    "kernel/src/ktest.rs": "tests exist in development builds only",
    "userspace/services/pkgd/src/main.rs": "refuses PKG_FETCH_TFTP in a release build",
}
# A source that must know the posture itself: the reason.
READS_THE_POSTURE = {
    "crates/core/limits/build.rs": "refuses a confidential build with no monitor",
    "kernel/src/entry/aarch64/ext/hyp_monitor.rs": "a confidential split image halts on DMA outside an IOMMU",
    "kernel/src/boot/security.rs": "the posture's number in the below-level record",
}


def cells(text):
    return [] if text in ("", "-") else text.split(",")


def read_table(root):
    with open(os.path.join(root, POSTURE_FILE), encoding="utf-8") as fh:
        rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
    table = {}
    for r in rows:
        r += ["-"] * (10 - len(r))
        needs = cells(r[6])
        table[r[0]] = dict(zip(POSTURES, r[1:5]), by_design=set(cells(r[5])),
                           needs=[n for n in needs if not n.startswith("isa:")],
                           isas={n[4:] for n in needs if n.startswith("isa:")},
                           weaker=[w.lstrip("!") for w in cells(r[7])], refused=r[7].startswith("!"),
                           release=dict(zip(POSTURES, r[8].split("/"))) if r[8] != "-" else None,
                           applies=None if r[9] == "-" else r[9])
    return table


def wanted(row, posture, build):
    return (row["release"] if build == "RELEASE" and row.get("release") else row)[posture]


def differences(table, got, posture, where, preset=None, build="DEV"):
    """got: {symbol: value} of one expansion that sits under `posture`."""
    return [f"posture: {sym} is {got.get(sym)} {where}, the table says {wanted(want, posture, build)} under {posture}"
            for sym, want in sorted(table.items())
            if got.get(sym) != wanted(want, posture, build) and preset not in want["by_design"]]


def guard(names):
    """The Kconfig condition of a set of postures; None for all of them."""
    if set(names) == set(POSTURES):
        return None
    if set(names) == set(POSTURES[1:]):
        return "!SECURITY_GENERAL"
    return " || ".join("SECURITY_" + p.upper() for p in POSTURES if p in names)


def weaker_condition(sym, row):
    """When `sym` is set weaker than the default the table gives it; None when no build starts it stronger."""
    weak = dict(a.split("=", 1) for a in row["weaker"]).get(sym, "n")
    release = row["release"] or row
    dev = [p for p in POSTURES if row[p] != weak]
    rel = [p for p in POSTURES if release[p] != weak]
    strict = {row[p] for p in dev} | {release[p] for p in rel}
    if not strict:
        return None
    if len(strict) != 1 and release is row and all(v.isdigit() and int(v) > int(weak, 0) for v in strict):
        # A number that grows with the level: each level holds its own.
        by_value = {v: [p for p in dev if row[p] == v] for v in sorted(strict, key=int)}
        steps = " || ".join(f"(({guard(ps)}) && {sym} < {v})" for v, ps in by_value.items())
        return " && ".join([f"({row['applies']})"] * bool(row["applies"]) + [f"({steps})"])
    if len(strict) != 1:
        raise SystemExit(f"{POSTURE_FILE}: {sym} has two values stronger than {weak}: {sorted(strict)}")
    strict = strict.pop()
    if strict in ("y", "n"):
        state = ("!" if strict == "y" else "") + sym
    else:
        state = f"{sym} {'<' if int(weak, 0) < int(strict, 0) else '>'} {strict}"
    if dev == rel:
        level = guard(dev)
    elif not dev:
        level = "!BUILD_TYPE_DEV" + (f" && ({guard(rel)})" if guard(rel) else "")
    elif guard(rel) is None:
        level = f"{guard(dev)} || !BUILD_TYPE_DEV"
    else:
        level = f"(BUILD_TYPE_DEV && ({guard(dev)})) || (!BUILD_TYPE_DEV && ({guard(rel)}))"
    parts = [state] + [f"({p})" if "||" in p else p for p in (row["applies"], level) if p]
    isas = " || ".join(f"ARCH_{isa}" for isa in sorted(row["isas"]))
    return (f"({isas}) && " if len(row["isas"]) > 1 else f"{isas} && " if isas else "") + " && ".join(parts)


def weaker_rows(table):
    """[(symbol, the condition under which it is weaker)], every row a build can weaken."""
    rows = [(sym, weaker_condition(sym, row)) for sym, row in sorted(table.items()) if row["weaker"] and not row["refused"]]
    return [(sym, cond) for sym, cond in rows if cond]


def weaker_lines(table):
    return "".join(f"config {WEAKER}{sym}\n    def_bool {cond}\n\n" for sym, cond in [(PRESET_LEVEL, PRESET_LEVEL_COND)] + weaker_rows(table))


def weaker_rust(table):
    names = [(PRESET_LEVEL, PRESET_LEVEL_NAME)] + [(sym, sym) for sym, _ in weaker_rows(table)]
    return RUST_HEAD + "".join(f'    (azos_limits::{WEAKER}{sym}, "{name}"),\n' for sym, name in names) + "];\n"


def split_weaker(text):
    """WEAKER_FILE around its generated lines: (before, lines, after)."""
    head, begin, rest = text.partition(WEAKER_BEGIN)
    lines, end, after = rest.partition(WEAKER_END)
    if not begin or not end:
        raise SystemExit(f"{WEAKER_FILE}: the markers of the generated lines are gone")
    return head + begin, lines, end + after


def underived(root, table):
    with open(os.path.join(root, WEAKER_FILE), encoding="utf-8") as fh:
        _, lines, _ = split_weaker(fh.read())
    with open(os.path.join(root, WEAKER_RUST), encoding="utf-8") as fh:
        rust = fh.read()
    return [f"posture: {where} is not the table's: run python3 tools/lint/kconfig_posture.py --write"
            for where, got, want in ((WEAKER_FILE, lines, weaker_lines(table)), (WEAKER_RUST, rust, weaker_rust(table))) if got != want]


def write(root):
    path = os.path.join(root, WEAKER_FILE)
    with open(path, encoding="utf-8") as fh:
        head, _, after = split_weaker(fh.read())
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(head + weaker_lines(read_table(root)) + after)
    with open(os.path.join(root, WEAKER_RUST), "w", encoding="utf-8") as fh:
        fh.write(weaker_rust(read_table(root)))


def weaker_errors(named, where, lowered=False):
    """`lowered`: the posture is below the preset's own, and that alone is named."""
    if lowered and PRESET_LEVEL not in named:
        return [f"posture: a posture below the preset's own is not named {where}"]
    named = [n for n in named if not (lowered and n == PRESET_LEVEL)]
    return [f"posture: {', '.join(named)} is named as weaker {where}, where nothing was set by hand"] if named else []


def readers(sources, wanted_re, listed, what):
    """sources: {path: text} -> errors for a source outside `listed` that reads `what`, and for a listed one that no longer does."""
    errors, seen = [], set()
    for path, text in sorted(sources.items()):
        code = "\n".join(ln.split("//")[0] for ln in text.splitlines())
        found = wanted_re.search(code)
        if found and path in listed:
            seen.add(path)
        elif found:
            errors.append(f"posture: {path} reads {found.group(0)}: read the policy's own option, whose default follows the posture")
    return errors + [f"posture: {p} is listed as a reader of the {what} and is none" for p in sorted(set(listed) - seen)]


def level_readers(sources):
    return readers(sources, LEVEL_RE, READS_THE_POSTURE, "posture")


def silent_under(table):
    return [f"posture: {sym} is silent under General ({row['applies']}): the values of the table say where it is weaker"
            for sym, row in sorted(table.items()) if "SECURITY_GENERAL" in (row["applies"] or "")]


def nameless(table):
    return [f"posture: {sym} has no weaker value in {POSTURE_FILE}: the boot would not say that it is off"
            for sym, row in sorted(table.items()) if not row["weaker"]]


def level_wins(table):
    return [f"posture: {sym} is {row[p]} in development and {row['release'][p]} in release under {p}: above General the level decides"
            for sym, row in sorted(table.items()) if row.get("release") and sym not in BY_BUILD_TYPE
            for p in POSTURES[1:] if row[p] != row["release"][p]]


def follows_the_build(kconf):
    """Every option whose default names BUILD_TYPE_*, or that only a development build has and that starts on;
    a choice is named by the common start of its members."""
    from kconfiglib import expr_items

    types = {kconf.syms["BUILD_TYPE_" + b] for b in ("DEV", "RELEASE", "CERTIFIABLE")}
    out = []
    for sc in list(kconf.unique_defined_syms) + list(kconf.unique_choices):
        members = getattr(sc, "syms", None)
        if sc in types or (sc.name or "").startswith(WEAKER) or (members and kconf.syms["BUILD_TYPE_DEV"] in members) or (members is None and sc.choice is not None):
            continue
        by_default = any(types & set(expr_items(e)) for pair in sc.orig_defaults for e in pair)
        dev_only = members is None and kconf.syms["BUILD_TYPE_DEV"] in expr_items(sc.direct_dep) and any(v is not kconf.n for v, _ in sc.orig_defaults)
        if by_default or dev_only:
            out.append({m.name for m in members} | {os.path.commonprefix([m.name for m in members]).rstrip("_")} if members else {sc.name})
    return out


def by_build_alone(follows, table):
    known = set(table) | set(BY_BUILD_TYPE) | set(NOT_A_POLICY)
    return [f"posture: {'/'.join(sorted(names))} follows the build type and is neither in {POSTURE_FILE} nor in BY_BUILD_TYPE"
            for names in sorted(follows, key=sorted) if not names & known]


def rust_sources(root):
    out = subprocess.run(["git", "-C", root, "grep", "-lE", "SECURITY_(GENERAL|HARDENED|SEPARATION_STATIC|CONFIDENTIAL)|BUILD_TYPE_DEV",
                          "--", "*.rs", ":!tests"], capture_output=True, text=True, check=False)
    files = {}
    for path in out.stdout.split():
        with open(os.path.join(root, path), encoding="utf-8") as fh:
            files[path] = fh.read()
    return files


def follows_the_posture(kconf):
    """Every option with a default, prompt condition, dependency or `imply` on a SECURITY_* choice symbol, the
    members of a choice standing for the choice: [set of names, any of which may hold the row]."""
    from kconfiglib import expr_items

    levels = {kconf.syms["SECURITY_" + p.upper()] for p in POSTURES}
    choice = kconf.syms["SECURITY_GENERAL"].choice
    named, implied = [], set()
    for lv in levels:
        implied |= {s.name for s, _ in lv.implies}
    for sc in list(kconf.unique_defined_syms) + list(kconf.unique_choices):
        if sc in levels or sc is choice or getattr(sc, "name", None) and sc.name.startswith(WEAKER):
            continue
        exprs = [e for pair in sc.defaults for e in pair]
        for node in sc.nodes:
            exprs.append(node.prompt[1] if node.prompt else kconf.y)
            exprs.append(node.dep)
        if not any(levels & set(expr_items(e)) for e in exprs):
            continue
        if hasattr(sc, "syms"):
            named.append({m.name for m in sc.syms})
        elif sc.choice is None or not any(levels & set(expr_items(e)) for pair in sc.choice.defaults for e in pair):
            named.append({sc.name})
    return named + [{n} for n in implied]


def incomplete(follows, table):
    known = set(table) | set(NOT_A_POLICY)
    return [f"posture: {'/'.join(sorted(names))} follows the posture and is not in {POSTURE_FILE}"
            for names in sorted(follows, key=sorted) if not names & known]


class Expander:
    """Values of one Kconfig tree under a list of assignments; `monitor` pretends the ISA has a resident monitor."""

    def __init__(self, root, td, monitor=False):
        from kconfiglib import Kconfig

        here, saved = os.getcwd(), os.environ.pop("KCONFIG_CONFIG", None)
        os.chdir(root)
        try:
            self.kconf = Kconfig("Kconfig", warn=False)
        finally:
            os.chdir(here)
            if saved is not None:
                os.environ["KCONFIG_CONFIG"] = saved
        if monitor:
            self.kconf.syms[MONITOR].defaults = [(self.kconf.y, self.kconf.y)]
        self.cfg = os.path.join(td, "monitor.config" if monitor else "posture.config")

    def load(self, *assignments):
        with open(self.cfg, "w", encoding="utf-8") as fh:
            fh.write("".join(f"CONFIG_{a}\n" for a in assignments))
        self.kconf.load_config(self.cfg)

    def value(self, name):
        return self.kconf.syms[name].str_value

    def weaker(self):
        """The options this configuration names as weaker than its level."""
        return sorted(s.name[len(WEAKER):] for s in self.kconf.unique_defined_syms if s.name.startswith(WEAKER) and s.str_value == "y")

    def applies(self, row):
        return row["applies"] is None or self.kconf.eval_string(row["applies"]) != 0

    def exists(self, name):
        from kconfiglib import expr_value

        return expr_value(self.kconf.syms[name].direct_dep)

    def text(self):
        """The full .config of what is loaded."""
        self.kconf.write_config(self.cfg, save_old=False)
        with open(self.cfg, encoding="utf-8") as fh:
            return fh.read()

    def has_machine(self, row):
        """The board or the preset the row is about, if it names one, is the loaded one."""
        return all(self.value(n.split("=")[0]) == n.split("=")[1] for n in row["needs"] if n.startswith(("BOARD_", "PRESET_")))

    def posture(self):
        return next((p for p in POSTURES if self.value("SECURITY_" + p.upper()) == "y"), None)


def on_isa(table, isa):
    return {s: r for s, r in table.items() if not r["isas"] or isa in r["isas"]}


def check_values(plain, monitor, table):
    errors, met = [], set()
    groups = sorted({tuple(r["needs"]) for r in table.values()})
    for isa in ISAS:
        for posture in POSTURES:
            ex = monitor if posture == "confidential" else plain
            for build in BUILDS:
                base = [f"ARCH_{isa}=y", f"SECURITY_{posture.upper()}=y", f"BUILD_TYPE_{build}=y"]
                for needs in groups:
                    ex.load(base[0], base[2], *needs)
                    own = ex.posture()
                    ex.load(*base, *needs)
                    where = f"on {isa} with {posture} forced ({build.lower()}) {' '.join(needs)}".rstrip()
                    if ex.posture() != posture:
                        errors.append(f"posture: {posture} was forced on {isa} and not reached: its rows were not checked")
                        continue
                    rows = {s: r for s, r in on_isa(table, isa).items() if tuple(r["needs"]) == needs}
                    errors += [f"posture: {s} does not exist {where}: its `needs` column is short"
                               for s in sorted(rows) if not rows[s]["refused"] and wanted(rows[s], posture, build) != "n" and not ex.exists(s)]
                    errors += differences(rows, {s: ex.value(s) for s in rows}, posture, where, None, build)
                    errors += weaker_errors(ex.weaker(), where, POSTURES.index(posture) < POSTURES.index(own))
        for preset in presets(plain.kconf):
            for build in BUILDS:
                base, own = [f"ARCH_{isa}=y", f"{preset}=y", f"BUILD_TYPE_{build}=y"], None
                for posture in (None, *POSTURES):
                    ex = monitor if posture == "confidential" else plain
                    ex.load(*base, *([f"SECURITY_{posture.upper()}=y"] if posture else []))
                    own = own or ex.posture()
                    where = f"on {isa} for {preset}{f' with {posture} set by hand' if posture else ''} ({build.lower()})"
                    if posture and ex.posture() != posture:
                        errors.append(f"posture: {posture} was not reached {where}")
                        continue
                    rows = {s: r for s, r in on_isa(table, isa).items() if ex.exists(s) and ex.has_machine(r)}
                    got = {s: ex.value(s) for s in rows}
                    errors += differences(rows, got, ex.posture(), where, preset, build)
                    met |= {(s, preset) for s, r in rows.items() if got[s] != wanted(r, ex.posture(), build)}
                    errors += weaker_errors(ex.weaker(), where, POSTURES.index(ex.posture()) < POSTURES.index(own))
                    if posture != "confidential":
                        errors += by_use_errors({n: ex.value(n) for n in BY_USE if n in ex.kconf.syms}, preset, where)
    return errors + [f"posture: {p} differs from {s} by design in {POSTURE_FILE} and never does"
                     for s, r in sorted(table.items()) for p in sorted(r["by_design"]) if (s, p) not in met]


def check_certifiable(ex, table):
    errors, met = [], set()
    for isa in ISAS:
        for preset in presets(ex.kconf):
            own = None
            for posture in (None, *POSTURES[:3]):
                ex.load(f"ARCH_{isa}=y", f"{preset}=y", "BOARD_GENERIC=y", "BUILD_TYPE_CERTIFIABLE=y",
                        *([f"SECURITY_{posture.upper()}=y"] if posture else []))
                got_posture = ex.posture()
                own = own or got_posture
                where = f"on {isa} for {preset}{f' with {posture} set by hand' if posture else ''} (certifiable)"
                if ex.value("BUILD_TYPE_CERTIFIABLE") != "y" or posture not in (None, got_posture):
                    errors.append(f"posture: a certifiable build was not reached {where}")
                    continue
                rows = {s: r for s, r in on_isa(table, isa).items() if ex.exists(s) and ex.has_machine(r) and ex.applies(r)}
                got = {s: ex.value(s) for s in rows}
                own_value = {s for s in rows if s in BY_CERTIFICATION and got[s] == BY_CERTIFICATION[s][0]}
                met |= {s for s in own_value if got[s] != wanted(rows[s], got_posture, "RELEASE")}
                errors += differences({s: r for s, r in rows.items() if s not in own_value}, got, got_posture, where, preset, "RELEASE")
                errors += weaker_errors(ex.weaker(), where, POSTURES.index(got_posture) < POSTURES.index(own))
    return errors + [f"posture: {s} of BY_CERTIFICATION never differs from a release build" for s in sorted(set(BY_CERTIFICATION) - met)]


def presets(kconf):
    return [s.name for s in kconf.syms["PRESET_GENERIC"].choice.syms]


def by_use_errors(got, preset, where):
    """got: {symbol of BY_USE this tree has: value}."""
    out = []
    for sym, value in sorted(got.items()):
        on, off, named, _ = BY_USE[sym]
        want = on if preset in named else off
        if value != want:
            out.append(f"posture: {sym} is {value} {where}: the use of the machine decides it, and it is {want} there")
    return out


def moved_errors(scratch, moved, where):
    return [f"posture: {n} is {moved.get(n)} {where}, and {v} with that posture from the start"
            for n, v in sorted(scratch.items()) if moved.get(n) != v]


def check_moves(plain, monitor):
    """A posture set by hand on a preset's full .config against that posture from the start, every option of the tree."""
    errors = []
    for isa in ISAS:
        for preset in presets(plain.kconf):
            for build in BUILDS:
                base = [f"ARCH_{isa}=y", f"{preset}=y", f"BUILD_TYPE_{build}=y"]
                for posture in POSTURES:
                    ex = monitor if posture == "confidential" else plain
                    ex.load(*base)
                    own, full = ex.posture(), ex.text()
                    if posture == own:
                        continue
                    ex.load(*base, f"SECURITY_{posture.upper()}=y")
                    scratch = kconfig_level.values(ex.kconf)
                    kconfig_level.follow(ex.kconf, f"{full}CONFIG_SECURITY_{posture.upper()}=y\n")
                    errors += moved_errors(scratch, kconfig_level.values(ex.kconf), f"on {isa} for {preset} ({build.lower()}) moved from {own} to {posture}")
    return errors


def check_weaker(plain, monitor, table):
    """Each row's weaker value, under every posture that starts it stronger, is named; where the row does not apply it is not."""
    errors = []
    for sym, row in sorted(table.items()):
        if not row["weaker"]:
            continue
        isa = sorted(row["isas"] or ISAS)[0]
        asked = 0
        weak = dict(a.split("=", 1) for a in row["weaker"])
        for posture, build in ((p, b) for p in POSTURES for b in BUILDS):
            ex = monitor if posture == "confidential" else plain
            base = [f"ARCH_{isa}=y", f"SECURITY_{posture.upper()}=y", f"BUILD_TYPE_{build}=y", *row["needs"]]
            ex.load(*base)
            if all(ex.value(k) == v for k, v in weak.items()):
                continue
            ex.load(*(b for b in base if b.split("=")[0] not in weak), *row["weaker"])
            if not row["refused"] and not ex.exists(sym):
                continue
            taken = all(ex.value(k) == v for k, v in weak.items())
            under = f"{posture} ({build.lower()})"
            if row["refused"]:
                if taken != (posture == "general"):
                    errors.append(f"posture: {','.join(row['weaker'])} is {'taken' if taken else 'not taken'} under {under}: only General offers it")
            elif not taken:
                errors.append(f"posture: {sym}: {','.join(row['weaker'])} cannot be set under {under}")
            elif (sym in ex.weaker()) != ex.applies(row):
                errors.append(f"posture: {sym} set to {','.join(row['weaker'])} under {under}: it is "
                              f"{'not named' if ex.applies(row) else 'named'}, with `{row['applies'] or '-'}` {'on' if ex.applies(row) else 'off'}")
            asked += row["refused"] or ex.applies(row)
        if not asked:
            errors.append(f"posture: {sym}: no build starts stronger than {','.join(row['weaker'])}: the weaker column checks nothing")
    return errors


def lint(root, notes=None):
    if not os.path.exists(os.path.join(root, POSTURE_FILE)):
        return []
    table = read_table(root)
    with tempfile.TemporaryDirectory() as td:
        plain, monitor = Expander(root, td), Expander(root, td, monitor=True)
        errors = check_values(plain, monitor, table) + check_weaker(plain, monitor, table) + check_moves(plain, monitor)
        errors += check_certifiable(plain, table)
        errors += incomplete(follows_the_posture(plain.kconf), table) + underived(root, table)
        errors += [f"posture: {n} of WITHOUT_LEVEL does not exist or has a row" for n in sorted(WITHOUT_LEVEL)
                   if n in table or n not in plain.kconf.syms or not plain.kconf.syms[n].nodes]
        errors += [f"posture: {n} of BY_USE does not exist" for n in sorted(BY_USE)
                   if n not in plain.kconf.syms or not plain.kconf.syms[n].nodes]
        by_build = follows_the_build(plain.kconf)
        errors += level_wins(table) + silent_under(table) + nameless(table) + by_build_alone(by_build, table)
        errors += [f"posture: {n} is in BY_BUILD_TYPE and no default of it names the build type"
                   for n in sorted(set(BY_BUILD_TYPE) - set().union(*by_build))]
    if notes is not None:
        notes.append(f"posture: confidential was checked with {MONITOR} forced: no ISA sets it")
    sources = rust_sources(root)
    return errors + level_readers(sources) + readers(sources, BUILD_RE, READS_THE_BUILD, "build type")


def self_test():
    row = lambda v, **kw: dict(zip(POSTURES, v), by_design=set(), **kw)  # noqa: E731
    table = {"A": dict(row("nyyy"), by_design={"P"}), "B": row("yyyy")}
    fails = []
    if differences(table, {"A": "y", "B": "y"}, "hardened", "x"):
        fails.append("a matching table was not clean")
    bad = differences(table, {"A": "n", "B": "y"}, "hardened", "x")
    if len(bad) != 1 or "A is n x, the table says y under hardened" not in bad[0]:
        fails.append(f"a difference was missed: {bad}")
    if differences(table, {"A": "n", "B": "y"}, "hardened", "x", "P"):
        fails.append("a by-design preset was flagged")
    if not differences(table, {"B": "y"}, "general", "x"):
        fails.append("a missing symbol passed")
    released = {"A": row("nyyy", release=row("yyyy"))}
    if differences(released, {"A": "y"}, "general", "x", build="RELEASE") or not differences(released, {"A": "y"}, "general", "x"):
        fails.append("the release column was not used for a release build alone")
    if incomplete([{"A"}, {"B", "C"}], table) or len(incomplete([{"NEW"}], table)) != 1:
        fails.append("an option outside the table was not named")
    if weaker_errors([], "x") or len(weaker_errors(["A", "B"], "x")) != 1:
        fails.append("a preset that starts weaker passed")
    if weaker_errors([PRESET_LEVEL], "x", True) or not weaker_errors([PRESET_LEVEL], "x") or not weaker_errors([], "x", True) \
            or not weaker_errors([PRESET_LEVEL, "A"], "x", True):
        fails.append("a posture below the preset's own is not told from a policy set weaker")
    if moved_errors({"A": "y"}, {"A": "y"}, "x") or len(moved_errors({"A": "y", "B": "n"}, {"A": "n", "B": "n"}, "x")) != 1:
        fails.append("an option that did not follow the posture passed")
    seal = {"SEC_LOG_SEAL_S": "900"}
    if by_use_errors(seal, "PRESET_SERVER", "x") or len(by_use_errors(seal, "PRESET_ROBOT", "x")) != 1:
        fails.append("an option the use decides passed with another machine's value")
    listed = {p: "if SECURITY_HARDENED {}" for p in READS_THE_POSTURE}
    if level_readers(listed) or level_readers(dict(listed, **{"a.rs": "// SECURITY_HARDENED\nSECURITY_WEAKER"})):
        fails.append("a comment or a listed source was flagged")
    if len(level_readers(dict(listed, **{"a.rs": "azos_limits::SECURITY_HARDENED"}))) != 1 or not level_readers({}):
        fails.append("a source that reads the posture passed")
    split = {"A": row("nnyy", release=row("yyyy"))}
    if len(level_wins(split)) != 1 or level_wins(released) or level_wins({"CLOCK_FIRST_STEP_MAX_S": split["A"]}):
        fails.append("a development build that differs from a release one above General passed")
    if len(by_build_alone([{"NEW"}, {"A"}, {"LOCKDEP", "LOCKDEP_Y"}], table)) != 1:
        fails.append("an option that follows the build type alone was not named")
    base = dict(weaker=["A=n"], refused=False, isas=set(), applies=None, release=None)
    for want, case in (("!A && !SECURITY_GENERAL", row("nyyy", **base)),
                       ("!A && X && (SECURITY_SEPARATION_STATIC || SECURITY_CONFIDENTIAL || !BUILD_TYPE_DEV)",
                        row("nnyy", **dict(base, applies="X", release=row("yyyy")))),
                       ("ARCH_X86_64 && A && SECURITY_CONFIDENTIAL", row("yyyn", **dict(base, weaker=["A=y"], isas={"X86_64"}))),
                       ("A > 9 && !BUILD_TYPE_DEV", dict(row("1111", **dict(base, weaker=["A=99"])), general="99", hardened="99",
                                                          separation_static="99", confidential="99", release=row("9999")))):
        if weaker_condition("A", case) != want:
            fails.append(f"the condition is `{weaker_condition('A', case)}`, not `{want}`")
    if silent_under({"A": row("yyyy", **base)}) or len(silent_under({"A": row("yyyy", **dict(base, applies="X && !SECURITY_GENERAL"))})) != 1:
        fails.append("a protection named above General only passed")
    if nameless({"A": row("yyyy", **base)}) or len(nameless({"A": row("yyyy", **dict(base, weaker=[]))})) != 1:
        fails.append("a policy whose weaker value has no name passed")
    three = {"A": row("nyyy", **base), "B": row("nnnn", **dict(base, weaker=["B=y"], refused=True)),
             "C": row("yyyy", **dict(base, weaker=["C=n"]))}
    if weaker_rows(three) != [("A", "!A && !SECURITY_GENERAL"), ("C", "!C")]:
        fails.append(f"the weaker rows are {weaker_rows(three)}")
    if weaker_lines(three).count("def_bool") != 3 or weaker_rust(three).count(f"azos_limits::{WEAKER}") != 3:
        fails.append("the Kconfig symbols and the boot's list do not hold every row a build can weaken")
    print("kconfig_posture self-test " + ("FAILED: " + "; ".join(fails) if fails else "ok"))
    return 1 if fails else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    if "--write" in sys.argv:
        write(azos_tools.ROOT)
        sys.exit(0)
    notes = []
    errs = lint(azos_tools.ROOT, notes)
    print("\n".join(notes + errs) or "kconfig_posture: ok")
    sys.exit(1 if errs else 0)
