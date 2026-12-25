#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`make defconfig`: two questions (ISA, domain) and a defconfig name that boots in QEMU.

Usage: python3 tools/build/defconfig_menu.py [--arch ISA] [--preset NAME]
       python3 tools/build/defconfig_menu.py --after NAME
       python3 tools/build/defconfig_menu.py --status PRESET ISA
       python3 tools/build/defconfig_menu.py --release
       python3 tools/build/defconfig_menu.py --self-test

The first form asks what --arch and --preset did not answer (on a terminal;
without one it takes the default of each) and prints the defconfig name on
stdout, for `make defconfig-<name>`; the menu goes to stderr. The name is
<preset>-<hwclass>-<arch>-dev+qemu[+gui], assembled by
tools/build/gen_defconfigs.py:

  * the preset is the domain; its fragment name is the spelling (iot_hmi);
  * the hardware class is the one Kconfig gives that preset
    (config/axes/Kconfig.hwclass), read from Kconfig, not listed here;
  * the build is dev and the image is the QEMU one, so `make build && make
    qemu` boots it; +gui is added when the preset's USE is the desktop;
  * every preset defaults to the native userland, including desktop and
    server. To request Linux compatibility, append +linux-dev to the name used
    with `make defconfig-<name>` or select it in `make config`. The +linux
    overlay retains the gate's explicit pins.

--after NAME prints what was chosen and what to run next; it marks the choice
green when tools/gate/preset_boot_green.tsv names a green boot row for the
(preset, ISA) and experimental otherwise. --status prints that word alone, for
the gate's preset boot rows (tools/gate/ci_check.sh), which run the green cells
and skip the experimental ones. A green line names its gate row,
`preset boot: PRESET ISA` (row_key), which the self-test finds in
tools/gate/rows/*.tsv.

--release prints the gate rows of tools/gate/preset_release.tsv, which names, for
each preset and ISA a release is tested on, what a person does with it; then, on
stderr, what has no row or a row the gate skips, and exits 1 while there is any.
The menu says which presets those are; the self-test refuses a line that names a
row the gate does not have.
"""

import glob
import os
import platform
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

REPO = azos_tools.ROOT
PRESETS_DIR = os.path.join(REPO, "config", "fragments", "presets")
GREEN_FILE = os.path.join(REPO, "tools/gate/preset_boot_green.tsv")
RELEASE_FILE = os.path.join(REPO, "tools/gate/preset_release.tsv")
RELEASE_TEXTS = ("README.md", "ROADMAP.md", "config/axes/Kconfig.preset")  # each says which presets a release is tested on
PROOFS = ("preset", "other", "gap")
ISA_TAGS = {"riscv64": ("riscv64", "(rv)"), "aarch64": ("aarch64", "(arm)"), "x86_64": ("x86",)}  # how a row's name says its ISA
ISAS = ("riscv64", "aarch64", "x86_64")
HOST_ISA = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64", "amd64": "x86_64", "riscv64": "riscv64"}
DEFAULT_PRESET = "generic"
OVERLAYS_BY_PRESET = {"desktop": ("gui",)}  # the preset whose USE gets the compositor's inputs
STATUSES = ("green", "experimental")


class Refused(Exception):
    pass


def presets():
    return sorted(f[:-len(".frag")] for f in os.listdir(PRESETS_DIR) if f.endswith(".frag"))


def host_isa():
    isa = HOST_ISA.get(platform.machine().lower())
    if isa is None:
        raise Refused(f"the host machine {platform.machine()!r} is not one of {', '.join(ISAS)}: name the ISA with ARCH=")
    return isa


def normalise_preset(name):
    n = name.strip().lower().replace("-", "_")
    if n not in presets():
        raise Refused(f"no domain {name!r}; the domains are {', '.join(presets())}")
    return n


def normalise_isa(name):
    n = HOST_ISA.get(name.strip().lower(), name.strip().lower())
    if n not in ISAS:
        raise Refused(f"no ISA {name!r}; the ISAs are {', '.join(ISAS)}")
    return n


def read_green(path=GREEN_FILE):
    """{(preset, isa): (status, evidence)} of the data file, or Refused if it is malformed."""
    out = {}
    for no, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) != 4:
            raise Refused(f"{path}:{no}: want preset, isa, status and evidence separated by tabs")
        preset, isa, status, evidence = f
        if preset not in presets() or isa not in ISAS or status not in STATUSES:
            raise Refused(f"{path}:{no}: {preset!r} {isa!r} {status!r}: not a preset, an ISA and green|experimental")
        if status == "green" and not evidence.strip():
            raise Refused(f"{path}:{no}: green without the row that proves it")
        if (preset, isa) in out:
            raise Refused(f"{path}:{no}: {preset} on {isa} is listed twice")
        out[(preset, isa)] = (status, evidence)
    missing = [(p, i) for p in presets() for i in ISAS if (p, i) not in out]
    if missing:
        raise Refused(f"{path}: no row for {', '.join(f'{p}/{i}' for p, i in missing)}")
    return out


def row_key(preset, isa):
    """The key of the gate row that boots this cell (tools/gate/ci_check.sh, preset_boot_row)."""
    return f"preset boot: {preset} {isa}"


def gate_keys(rows_path=None):
    """The names of the gate's rows."""
    if rows_path is None:
        import gate_rows
        return gate_rows.read_manifest().keys()
    return {l.split("\t")[0] for l in open(rows_path, encoding="utf-8").read().splitlines()}


def read_release(path=RELEASE_FILE):
    """[(preset, isa, act, proof, row, note)] of the release file, or Refused if it is malformed."""
    out = []
    for no, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = tuple(line.split("\t"))
        if len(f) != 6 or not all(x.strip() for x in f):
            raise Refused(f"{path}:{no}: want preset, isa, act, proof, row and note separated by tabs")
        preset, isa, _, proof, row, note = f
        if preset not in presets() or isa not in ISAS or proof not in PROOFS:
            raise Refused(f"{path}:{no}: {preset!r} {isa!r} {proof!r}: not a preset, an ISA and {'|'.join(PROOFS)}")
        if (proof == "gap") != (row == "-") or (proof == "gap" and note == "-"):
            raise Refused(f"{path}:{no}: a gap has no row and says why; any other line names its row")
        out.append(f)
    return out


def release_cells(release):
    """The (preset, isa) pairs a release is tested on, in the file's order."""
    return list(dict.fromkeys(l[:2] for l in release))


def release_words(release):
    """`Desktop and Server presets on x86_64 and aarch64`: what every text of RELEASE_TEXTS says."""
    names, isas = (list(dict.fromkeys(l[n] for l in release)) for n in (0, 1))
    return f"{' and '.join(p.capitalize() for p in names)} presets on {' and '.join(isas)}"


def release_problems(release, keys):
    """Every row named is a row of the gate, of this ISA and no canary; a preset has the same acts on each ISA."""
    out, acts = [], {}
    gaps = {l[:3] for l in release if l[3] == "gap"}
    for preset, isa, act, proof, row, _ in release:
        acts.setdefault((preset, isa), set()).add(act)
        where = f"{preset} on {isa}, {act!r}:"
        if proof == "gap":
            continue
        if (preset, isa, act) in gaps:
            out.append(f"{where} a gap and a row")
        if row not in keys:
            out.append(f"{where} the gate has no row {row!r}")
        elif "canary" in row or any(t in row for i in ISAS if i != isa for t in ISA_TAGS[i]):
            out.append(f"{where} {row!r} is a canary or another ISA's row")
    for (preset, isa), have in acts.items():
        for lost in sorted(set().union(*(a for (p, _), a in acts.items() if p == preset)) - have):
            out.append(f"{preset} on {isa}: no line for {lost!r}, which another ISA has")
    return out


def opt_in_rows():
    """{row: variable} of the rows the gate skips unless a variable asks for them (`ci_opt_in`, tools/gate/ci/layers.sh)."""
    out = {}
    for path in glob.glob(os.path.join(REPO, "tools/gate/ci/*.in")) + glob.glob(os.path.join(REPO, "tools/gate/rows/*.sh")):
        for var, labels in re.findall(r'\bci_opt_in (\w+)((?: "[^"]+")+)', open(path, encoding="utf-8").read()):
            out.update(dict.fromkeys(re.findall(r'"([^"]+)"', labels), var))
    return out


def release_open(release, green, opt_in):
    """What stands between the rows and a release: each gap, and each row the gate skips."""
    skipped = {row_key(p, i): "experimental in tools/gate/preset_boot_green.tsv"
               for (p, i), (status, _) in green.items() if status != "green"}
    skipped.update({row: f"only {var}=1 runs it" for row, var in opt_in.items()})
    return ([f"{p} on {i}: {act}: no row ({note})" for p, i, act, proof, _, note in release if proof == "gap"]
            + [f"{p} on {i}: {act}: the gate skips {row!r} ({skipped[row]})" for p, i, act, _, row, _ in release if row in skipped])


def evidence_problems(green, rows_path=None):
    """Each green cell's evidence names its gate row, and the gate has that row."""
    keys = gate_keys(rows_path)
    out = []
    for (p, i), (status, evidence) in sorted(green.items()):
        if status != "green":
            continue
        if row_key(p, i) not in evidence:
            out.append(f"{p} on {i} is green but its evidence does not name the row {row_key(p, i)!r}")
        if row_key(p, i) not in keys:
            out.append(f"{p} on {i} is green but the gate manifest has no row {row_key(p, i)!r}")
    return out


def preset_hwclass(preset):
    """The hardware class Kconfig defaults to under `preset`."""
    import kconfiglib
    old = os.getcwd()
    os.chdir(REPO)
    try:
        k = kconfiglib.Kconfig("Kconfig", warn_to_stderr=False)
        k.syms["PRESET_" + preset.upper()].set_value(2)
        chosen = [s.name[len("HWCLASS_"):].lower() for s in k.syms.values()
                  if s.name.startswith("HWCLASS_") and s.str_value == "y"]
    finally:
        os.chdir(old)
    if len(chosen) != 1:
        raise Refused(f"preset {preset}: Kconfig selects {len(chosen)} hardware classes ({chosen})")
    return chosen[0]


def defconfig_name(preset, isa, hwclass):
    overlays = ("qemu",) + OVERLAYS_BY_PRESET.get(preset, ())
    return f"{preset}-{hwclass}-{isa}-dev+" + "+".join(overlays)


def ask(question, options, default, labels, tty):
    """One question on stderr: the number or the name of an option; Enter takes the default."""
    if not tty:
        print(f"{question}: {default} (no terminal: the default)", file=sys.stderr)
        return default
    print(question, file=sys.stderr)
    w = max(len(o) for o in options) + 2
    for i, o in enumerate(options, 1):
        print(f"  {i:2d}) {o:<{w}s}{labels[o]}{'   [default]' if o == default else ''}", file=sys.stderr)
    while True:
        sys.stderr.write(f"choice [{default}]: ")
        sys.stderr.flush()
        a = sys.stdin.readline()
        if a == "":
            raise Refused("no answer (end of input)")
        a = a.strip()
        if not a:
            return default
        if a.isdigit() and 1 <= int(a) <= len(options):
            return options[int(a) - 1]
        for o in options:
            if a.lower().replace("-", "_") == o:
                return o
        print(f"  not one of the choices: {a!r}", file=sys.stderr)


def choose(arch, preset, tty):
    green = read_green()
    if arch is None:
        arch = ask("ISA (the host's is the default)", list(ISAS), host_isa(),
                   {i: ("the host's" if i == host_isa() else "") for i in ISAS}, tty)
    else:
        arch = normalise_isa(arch)
    if preset is None:
        tested = release_cells(read_release())
        labels = {p: ("in the release tests; " if (p, arch) in tested else "available; ")
                  + ("boot row green" if green[(p, arch)][0] == "green" else "no green boot row yet") for p in presets()}
        preset = ask(f"Domain, on {arch}", presets(), DEFAULT_PRESET, labels, tty)
    else:
        preset = normalise_preset(preset)
    return arch, preset


def after(name):
    parts = name.split("-")
    preset, hwclass, isa = parts[0], parts[1], parts[2]
    status, evidence = read_green()[(preset, isa)]
    linux = any(o in ("linux", "linux-dev") for o in name.split("+")[1:])
    print(f"Chosen: {preset} on {isa} (hardware class {hwclass}, dev build, QEMU image, "
          f"{'Linux personality' if linux else 'native userland'}"
          f"{', GUI inputs' if '+gui' in name else ''}).")
    if linux:
        print("Boot row: native preset evidence applies to the cell without the Linux overlay.")
    elif status == "green":
        print(f"Boot row: green ({evidence}).")
    else:
        print("Boot row: experimental, no green preset boot row yet; it may not boot.")
    if (preset, isa) in release_cells(read_release()):
        print("Release tests: this preset on this ISA is in them (tools/gate/preset_release.tsv).")
    else:
        print("Release tests: not in them; this preset on this ISA is available.")
    print("Next: make build && make qemu       (make config refines it; make defconfig-<name> picks a board or an advanced combination)")


def self_test():
    """Each rule on a scratch data file and the real fragments; the last two run Kconfig and
    gen_defconfigs on all presets x ISAs."""
    import tempfile
    import gen_defconfigs
    import kconfig_dropped
    fails = []

    def refused(text, why, read=read_green):
        with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as t:
            t.write(text)
        try:
            read(t.name)
            fails.append(f"{why} was not refused")
        except Refused:
            pass
        finally:
            os.unlink(t.name)

    good = "".join(f"{p}\t{i}\texperimental\t-\n" for p in presets() for i in ISAS)
    with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as t:
        t.write(good)
    try:
        if len(read_green(t.name)) != len(presets()) * len(ISAS):
            fails.append("a complete green file did not read")
    finally:
        os.unlink(t.name)
    refused(good + "nosuch\triscv64\texperimental\t-\n", "a row for a preset that has no fragment")
    refused(good.replace("generic\triscv64\texperimental\t-", "generic\triscv64\tgreen\t"), "green without a row name")
    refused("".join(good.splitlines(True)[1:]), "a (preset, ISA) with no row")
    refused(good + good.splitlines()[0] + "\n", "a combination listed twice")
    refused(good.replace("experimental", "maybe", 1), "a status that is not green or experimental")

    with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as t:
        t.write("# header\n" + row_key("generic", "riscv64") + "\tn2\tx\n")
    try:
        rows = t.name
        fake = {("generic", "riscv64"): ("green", f"{row_key('generic', 'riscv64')}; run"),
                ("generic", "aarch64"): ("green", "a run nobody can find again"),
                ("robot", "aarch64"): ("experimental", "-")}
        got = evidence_problems(fake, rows)
        if len(got) != 2 or "generic on aarch64" not in got[0]:
            fails.append(f"green evidence: {got}")
        fake[("generic", "aarch64")] = ("green", row_key("generic", "aarch64"))
        if len(evidence_problems(fake, rows)) != 1:
            fails.append("a green cell whose row the gate lacks was not reported")
    finally:
        os.unlink(t.name)
    fails += evidence_problems(read_green())

    line = "desktop\tx86_64\tlog in\t{}\t{}\t{}\n".format
    for text, why in ((line("gap", "a row", "why"), "a gap with a row"), (line("gap", "-", "-"), "a gap with no reason"),
                      (line("other", "-", "-"), "a proof with no row"), (line("maybe", "a row", "-"), "an unknown proof")):
        refused(text, why, read_release)
    d, s, x, a = "desktop", "server", "x86_64", "aarch64"
    sound = [(d, x, "log in", "preset", "boot (x86)", "-"), (d, a, "log in", "preset", "boot (arm)", "-")]
    keys = {"boot (x86)", "boot (arm)", "boot canary (x86)"}
    if release_problems(sound, keys):
        fails.append(f"a sound release file is refused: {release_problems(sound, keys)}")
    for extra, why in (((d, x, "log in", "preset", "boot (x87)", "-"), "a row the gate does not have"),
                       ((d, x, "log in", "preset", "boot canary (x86)", "-"), "a canary"),
                       ((d, x, "log in", "preset", "boot (arm)", "-"), "another ISA's row"),
                       ((d, x, "log in", "gap", "-", "why"), "a gap beside a row"),
                       ((d, x, "print", "preset", "boot (x86)", "-"), "an act one ISA has no line for")):
        if len(release_problems(sound + [extra], keys)) != 1:
            fails.append(f"release file: {why} was not reported once: {release_problems(sound + [extra], keys)}")
    waits = release_open([(s, a, "log in", "preset", row_key(s, a), "-"), (d, x, "print", "gap", "-", "why"), sound[0]],
                         {(s, a): ("experimental", "-"), (d, x): ("green", "-")}, {"boot (x86)": "CI_X"})
    if len(waits) != 3 or release_open(sound, {(d, x): ("green", "-")}, {}):
        fails.append(f"a gap, a skipped boot row and an opt-in row do not each hold a release: {waits}")
    if not opt_in_rows():
        fails.append("no opt-in row found in the gate: the reader of `ci_opt_in` is blind")
    release = read_release()
    fails += release_problems(release, gate_keys())
    for text in RELEASE_TEXTS:
        if release_words(release) not in " ".join(open(os.path.join(REPO, text), encoding="utf-8").read().split()):
            fails.append(f"{text} does not say that a release is tested with the {release_words(release)}")

    import kconfiglib
    os.chdir(REPO)
    k = kconfiglib.Kconfig("Kconfig", warn_to_stderr=False)
    menu = os.path.abspath(__file__)
    default = subprocess.run([sys.executable, menu], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=30)
    expected = f"generic-{preset_hwclass('generic')}-{host_isa()}-dev+qemu"
    if default.returncode or default.stdout.strip() != expected:
        fails.append(f"non-interactive default: got {default.stdout.strip()!r}, want {expected!r}")
    for isa in ISAS:
        selected = subprocess.run([sys.executable, menu, "--preset", "desktop", "--arch", isa],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        expected = f"desktop-{preset_hwclass('desktop')}-{isa}-dev+qemu+gui"
        if selected.returncode or selected.stdout.strip() != expected or selected.stderr:
            fails.append(f"explicit desktop/{isa}: got {selected.stdout.strip()!r}, want {expected!r} without questions")
    for p in presets():
        hw = preset_hwclass(p)
        for isa in ISAS:
            name = defconfig_name(p, isa, hw)
            if "+linux" in name:
                fails.append(f"{name}: default defconfig requests Linux")
                continue
            try:
                text = gen_defconfigs.assemble(name)
            except gen_defconfigs.Refused as e:
                fails.append(f"{name}: gen_defconfigs refuses it: {e}")
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as t:
                t.write(text)
            try:
                warned = len(k.warnings)
                k.load_config(t.name)
            finally:
                os.unlink(t.name)
            for w in k.warnings[warned:]:
                fails.append(f"{name}: Kconfig drops an assignment: {w.strip()}")
            for sym, dep in kconfig_dropped.dropped(k):
                fails.append(f"{name}: CONFIG_{sym}=y is refused (depends on {dep}), which `make defconfig` stops on")
            for sym, cond in kconfig_dropped.forced(k):
                fails.append(f"{name}: CONFIG_{sym}=n is refused (n needs {cond}), which `make defconfig` stops on")
            for sym in (f"PRESET_{p.upper()}", f"HWCLASS_{hw.upper()}", f"ARCH_{isa.upper()}",
                        "BUILD_TYPE_DEV", "USERLAND_NATIVE"):
                if k.syms[sym].str_value != "y":
                    fails.append(f"{name}: expands without {sym}")
            for sym in ("PERSONALITY_LINUX", "RELIBC", "PERSONALITY_LINUX_RUNTIME"):
                if k.syms[sym].str_value != "n":
                    fails.append(f"{name}: {sym} is {k.syms[sym].str_value}, want n")
            if (k.syms["INPUTD"].str_value == "y") != (p in OVERLAYS_BY_PRESET):
                fails.append(f"{name}: +gui is on exactly for the {', '.join(OVERLAYS_BY_PRESET)} preset")
            if p == DEFAULT_PRESET:
                path = os.path.join(gen_defconfigs.DEFDIR, name + ".config")
                if not os.path.isfile(path) or open(path, encoding="utf-8").read() != text:
                    fails.append(f"{name}: missing or stale defconfig for the Makefile default")
                # Both the development overlay and the gate's pinned cell remain explicit.
                for overlay in ("linux", "linux-dev"):
                    explicit = name + "+" + overlay
                    with tempfile.NamedTemporaryFile("w", suffix=".config") as t:
                        t.write(gen_defconfigs.assemble(explicit))
                        t.flush()
                        k.load_config(t.name)
                    for sym in ("USERLAND_BOTH", "PERSONALITY_LINUX", "RELIBC"):
                        if k.syms[sym].str_value != "y":
                            fails.append(f"{explicit}: expands without {sym}")
                    if isa == "x86_64":
                        want = "y" if overlay == "linux-dev" else "n"
                        if k.syms["PERSONALITY_LINUX_RUNTIME"].str_value != want:
                            fails.append(f"{explicit}: x86-64 Linux runtime must be {want}")
    for f in fails:
        print("defconfig_menu self-test: FAIL", f)
    if not fails:
        print(f"defconfig_menu self-test: ok (7 data-file rules, 13 release-file rules, CLI selection, "
              f"{len(presets()) * len(ISAS)} native cells and {2 * len(ISAS)} explicit Linux cells)")
    return 1 if fails else 0


def main(argv):
    arch = preset = after_name = None
    i = 0
    try:
        if argv[:1] == ["--self-test"]:
            return self_test()
        if argv == ["--release"]:
            release = read_release()
            print("\n".join(dict.fromkeys(l[4] for l in release if l[3] != "gap")))
            waits = release_open(release, read_green(), opt_in_rows())
            for w in waits:
                print(w, file=sys.stderr)
            return 1 if waits else 0
        while i < len(argv):
            if argv[i] == "--arch" and i + 1 < len(argv):
                arch = argv[i + 1]
            elif argv[i] == "--preset" and i + 1 < len(argv):
                preset = argv[i + 1]
            elif argv[i] == "--after" and i + 1 < len(argv):
                after_name = argv[i + 1]
            elif argv[i] == "--status" and i + 2 < len(argv):
                print(read_green()[(normalise_preset(argv[i + 1]), normalise_isa(argv[i + 2]))][0])
                return 0
            else:
                raise Refused(f"unknown argument {argv[i]!r}")
            i += 2
        if after_name is not None:
            after(after_name)
            return 0
        arch, preset = choose(arch, preset, sys.stdin.isatty())
        print(defconfig_name(preset, arch, preset_hwclass(preset)))
        return 0
    except Refused as e:
        print("make defconfig:", e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
