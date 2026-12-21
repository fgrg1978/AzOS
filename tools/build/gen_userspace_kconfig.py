#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Write config/Kconfig.userspace from the programs under userspace/.

    python3 tools/build/gen_userspace_kconfig.py [--root DIR] [--out FILE]
    python3 tools/build/gen_userspace_kconfig.py [--root DIR] --all-on

The root `Kconfig` runs this script from a `$(shell,...)` line before it
sources the file, so every kconfiglib entry point (menuconfig, olddefconfig,
`make defconfig-*`, the build's own `.config` refresh, tools that load the
tree) sees the programs that exist now. `crates/core/limits/build.rs` runs it
too, before it reads the Kconfig tree. The output is not committed
(`.gitignore`): a program directory added under userspace/ appears in the
menu at the next configuration, and a deleted one disappears (olddefconfig
drops its symbol).

What it scans (one program directory = one directory below a class):

    userspace/{bench,drivers,services,tests}/<prog>/   Cargo.toml, or C sources
    third_party/busybox.fragment                       BusyBox (BUSYBOX.ELF)

Each program directory names the FAT32 images it builds. A Cargo crate says so
in `[package.metadata.azos]`, a C program in `azos.toml` (`[azos]` table):

    images   = ["SH.ELF"]   # default: the directory name, upper-cased, 8.3
    topology = true         # the built-in topology has a row for it whenever
                            # the volume carries it (always, but on a small board)
    default  = "y"          # or a Kconfig expression; default n
    depends  = "<expr>"     # the image exists only when this holds (its
                            # hardware class compiled in, e.g. BOARD_IO)
    image_depends = ["NAME.ELF: <expr>"]   # `depends` for one image of a directory
                            # that builds several (famtools: FLIGHT.ELF is the
                            # robot domain's, CONFIG.ELF is every domain's)
    start    = "<expr>"     # the Kconfig condition under which the topology
                            # STARTS the image at boot (absent: never)
    console  = "NAME.ELF"   # an image this directory builds that can run at
                            # boot as the console program

`images = []` marks a directory that builds no AzOS program (a Linux module,
a Linux baseline's init). A `topology = true` image defaults y and, outside a
small board, has no prompt: the board volume must carry every image the
topology declares (`tools/image/gen_board_manifest.py` fails otherwise), so it is
not a choice there.

A small board (HWCLASS_EMBEDDED) builds only what its topology names, so
there every image defaults n except the ones whose `start` condition holds
(the rows the kernel starts: `set_last_task_start` in
crates/core/topology/src/builder.rs). Every image has a prompt on a small
board, so the config can name the others (a defconfig line) and the
volume then carries them; `start` must not read a symbol that depends on
a USERSPACE_ symbol (the console choice does), which would be a cycle.

Output, in a menu "Userspace programs":

  * one bool per image, `USERSPACE_<STEM>` ("include in the board volume");
    BusyBox is not generated: its one symbol is `BUSYBOX` in
    config/axes/Kconfig.personality, which the console choice below reads;
  * `choice` CONSOLE_PROGRAM: native sh, BusyBox sh, none, and the enabled
    images whose metadata declares them as console programs;
  * the derived strings the kernel and the topology read: CONSOLE_PATH and
    CONSOLE_ARGS.

`--all-on` prints `CONFIG_USERSPACE_<STEM>=y` for every image, and `CONFIG_<SYM>=y` for
each one-symbol `depends`, and writes nothing:
the lines a configuration appends to ask for every program (the gate, whose
scenario volumes boot test programs that no product configuration enables).

The output file is rewritten only when its contents change (it is a
`rerun-if-changed` input of `azos_limits`). On an error it is removed, so
the `source` line fails instead of reading a stale menu.
"""

import os
import re
import sys

CLASSES = ("bench", "drivers", "services", "tests")
OUT_REL = os.path.join("config", "Kconfig.userspace")

# The members of the CONSOLE_PROGRAM choice.
FIXED_CHOICES = {"SH", "BUSYBOX_SH", "NONE"}


class GenError(Exception):
    pass


def parse_value(raw, where):
    raw = raw.strip()
    if raw in ("true", "false"):
        return raw == "true"
    if raw.startswith('"'):
        m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', raw)
        if not m:
            raise GenError(f"{where}: bad string {raw!r}")
        return m.group(1).replace('\\"', '"').replace("\\\\", "\\")
    if raw.startswith("["):
        if not raw.endswith("]"):
            raise GenError(f"{where}: arrays must be on one line: {raw!r}")
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [parse_value(x, where) for x in re.findall(r'"(?:[^"\\]|\\.)*"', inner)]
    raise GenError(f"{where}: unsupported value {raw!r} (strings, booleans, string arrays)")


def read_table(path, table):
    """The `key = value` lines of `[table]` in a TOML file (the subset the
    program metadata uses: strings, booleans, one-line string arrays)."""
    out = {}
    cur = None
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            s = line.strip() if '"' in line else line.split("#", 1)[0].strip()
            if s.startswith("#"):
                continue
            if not s:
                continue
            if s.startswith("["):
                cur = s.strip("[]").strip()
                continue
            if cur != table or "=" not in s:
                continue
            k, v = s.split("=", 1)
            out[k.strip()] = parse_value(v, f"{path}:{n}")
    return out


def default_image(dirname):
    stem = re.sub(r"[^A-Z0-9]", "", dirname.upper())[:8] or "PROG"
    return stem + ".ELF"


def image_depends(meta, image, where):
    """The `depends` expression of one image: the directory's, then its own
    entry of `image_depends`, joined by &&; None when it has none."""
    exprs = []
    dep = meta.get("depends")
    if dep is not None:
        if not (isinstance(dep, str) and dep.strip()):
            raise GenError(f"{where}: depends must be a Kconfig expression")
        exprs.append(dep.strip())
    own = meta.get("image_depends", [])
    if not isinstance(own, list) or not all(isinstance(e, str) and ":" in e for e in own):
        raise GenError(f"{where}: image_depends must be a list of \"NAME.ELF: expr\"")
    for e in own:
        name, expr = (x.strip() for x in e.split(":", 1))
        if not expr:
            raise GenError(f"{where}: image_depends {name} has no expression")
        if name == image:
            exprs.append(expr)
    return " && ".join(exprs) if exprs else None


def stem_of(image):
    return re.sub(r"[^A-Z0-9]", "_", image.rsplit(".", 1)[0].upper())


def scan(root):
    """[(class, dir, images, meta, description)] in a stable order."""
    progs = []
    for cls in CLASSES:
        base = os.path.join(root, "userspace", cls)
        if not os.path.isdir(base):
            continue
        for d in sorted(os.listdir(base)):
            p = os.path.join(base, d)
            if not os.path.isdir(p) or d.startswith(".") or re.search(r" \d+$", d):
                continue
            cargo = os.path.join(p, "Cargo.toml")
            sidecar = os.path.join(p, "azos.toml")
            if os.path.isfile(cargo):
                meta = read_table(cargo, "package.metadata.azos")
                pkg = read_table(cargo, "package")
                desc = pkg.get("description", "") if isinstance(pkg.get("description", ""), str) else ""
            elif os.path.isfile(sidecar) or any(f.endswith((".c", ".S")) for f in os.listdir(p)):
                meta = read_table(sidecar, "azos") if os.path.isfile(sidecar) else {}
                desc = meta.get("description", "")
            else:
                continue
            images = meta.get("images", [default_image(d)])
            if not isinstance(images, list) or not all(isinstance(i, str) for i in images):
                raise GenError(f"{p}: images must be a list of strings")
            for img in images:
                if not re.fullmatch(r"[A-Z0-9_]{1,8}\.ELF", img):
                    raise GenError(f"{p}: image {img!r} is not an 8.3 NAME.ELF")
            progs.append((cls, d, images, meta, desc))
    seen = {}
    for cls, d, images, _, _ in progs:
        for img in images:
            if img in seen:
                raise GenError(f"image {img} is built by both {seen[img]} and userspace/{cls}/{d}")
            seen[img] = f"userspace/{cls}/{d}"
    return progs


def busybox_present(root):
    return os.path.isfile(os.path.join(root, "third_party", "busybox.fragment"))


def console_candidates(progs):
    for cls, directory, images, meta, _ in progs:
        image = meta.get("console")
        if image is None:
            continue
        if image not in images or stem_of(image) in FIXED_CHOICES | {"TERMD", "BUSYBOX"}:
            raise GenError(f"userspace/{cls}/{directory}: console must name a non-reserved image from this directory")
        yield image, stem_of(image)


def wrap(text, indent="      ", width=76):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width - len(indent):
            lines.append(indent + cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(indent + cur)
    return lines


def kstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render(root):
    progs = scan(root)
    candidates = list(console_candidates(progs))
    bb = busybox_present(root)
    L = []
    a = L.append
    a("# GENERATED by tools/build/gen_userspace_kconfig.py from the directories under")
    a("# userspace/ at every configuration. Not committed; do not edit.")
    a("")
    a('menu "Userspace programs"')
    a("")
    a('comment "Images on the board volume (AZOS_OUT/build/disk-board*.img)"')
    images = []  # (image, stem, cls, dir)
    for cls in CLASSES:
        members = [p for p in progs if p[0] == cls]
        if not members:
            continue
        a("")
        a(f'menu "{cls}"')
        for _, d, imgs, meta, desc in members:
            for img in imgs:
                stem = stem_of(img)
                images.append((img, stem, cls, d))
                a("")
                a(f"config USERSPACE_{stem}")
                topo = bool(meta.get("topology"))
                if topo:
                    # No prompt outside a small board: the volume always carries it.
                    a(f'    bool "{img} (userspace/{cls}/{d})" if HWCLASS_EMBEDDED')
                else:
                    a(f'    bool "{img} (userspace/{cls}/{d})"')
                dep = image_depends(meta, img, f"userspace/{cls}/{d}")
                if dep is not None:
                    a(f"    depends on {dep}")
                dflt = meta.get("default")
                start = meta.get("start")
                if start is not None and not (isinstance(start, str) and start.strip()):
                    raise GenError(f"userspace/{cls}/{d}: start must be a Kconfig expression")
                # Large boards: the program's own default. Small boards: only a
                # started row (the owner rule, tools/lint/check_presets.py).
                if topo or dflt is True or dflt == "y":
                    a("    default y if !HWCLASS_EMBEDDED")
                elif isinstance(dflt, str) and dflt and dflt != "n":
                    a(f"    default y if !HWCLASS_EMBEDDED && ({dflt})")
                if start:
                    a(f"    default y if HWCLASS_EMBEDDED && ({start})")
                a("    default n")
                a("    help")
                for ln in wrap(desc or f"The program built from userspace/{cls}/{d}."):
                    a(ln)
                a("")
                if topo:
                    for ln in wrap(
                        f"The built-in topology has a row for {img}, so the board volume "
                        "carries it (not a choice). On a small board (HWCLASS_EMBEDDED) the "
                        "volume carries only what the topology starts"
                        + (f" ({start})" if start else " (this image it never starts)")
                        + " and what the config names, and the topology has the row only then."
                    ):
                        a(ln)
                else:
                    for ln in wrap(
                        f"y: the board volume carries /fat/{img}. A program the topology has "
                        "no row for is refused at spawn unless it is the console program "
                        "below, which gets a row of its own. Cost: the image's size on the volume."
                    ):
                        a(ln)
        a("")
        a("endmenu")
    # The console program.
    a("")
    a("choice CONSOLE_PROGRAM")
    a('    prompt "Console program (started on the console at boot)"')
    if bb:
        a("    default CONSOLE_PROGRAM_BUSYBOX_SH if USERLAND_LINUX && !ARCH_X86_64")
    a("    default CONSOLE_PROGRAM_SH if !HWCLASS_EMBEDDED")
    a("    default CONSOLE_PROGRAM_NONE")
    a("    help")
    for ln in wrap(
        "The ring-3 program the kernel starts on the console when boot completes. "
        "Its topology row says start = true, so it is hash-bound, runs under its "
        "seccomp profile and its row's capabilities, and is started and supervised "
        "like any other row, by the component manager. The in-kernel shell stays "
        "the recovery console: it takes the "
        "console in safe mode, when the image is missing from the volume, when the "
        "program does not take console input within SH_START_TIMEOUT_S, or after "
        "it ended and its row does not restart it. With secure boot off, `init=/fat/NAME.ELF` "
        "on the kernel command line starts another image instead (its row must "
        "say start = true); with secure boot on it is ignored and the boot log says so. "
        "To offer another program here, enable its image above. Its metadata must "
        "declare it as a console program. The default follows USERLAND: BusyBox sh with linux "
        "(on x86_64 the ring-3 runtime gives it no console input, so the native "
        "shell stays), the native shell otherwise. Whenever the "
        "console program ends and is not restarted, or does not take the console in "
        "time, the console prints one `console program NAME gave up` line and the "
        "recovery console takes over. The console login (CONSOLE_LOGIN) is a layer "
        "over the native shell, not a program of its own."
    ):
        a(ln)
    a("")
    a("config CONSOLE_PROGRAM_SH")
    a('    bool "Native shell (SH.ELF, served by TERMD.ELF, named by NAMESD.ELF)"')
    a("    depends on USERSPACE_SH && USERSPACE_TERMD && USERSPACE_NAMESD && CAP_SLOT_EXT && MAX_FDS >= 16 && MAX_MEMOBJS >= 8")
    a("    help")
    for ln in wrap(
        "userspace/services/sh runs programs with SYS_SPAWN_EX, each under its own "
        "row; it reads no console: its terminal is the Terminal object that "
        "userspace/services/termd (TERMD.ELF, the console program) serves over "
        "the endpoint.term endpoint, with the line editing, echo and history in "
        "the server and ^C as a typed event. The shell holds no grant on that "
        "endpoint: its row imports the name term, and the name server "
        "(userspace/services/namesd, NAMESD.ELF) lends it an attenuated "
        "capability, telling callers apart by the badge the kernel stamps from "
        "the signed row (CAP_SLOT_EXT). All three images start; the server takes "
        "console input. Needs MAX_FDS >= 16 and MAX_MEMOBJS >= 8 (a "
        "pipe is a memory object; a pipeline with redirections holds several)."
    ):
        a(ln)
    if bb:
        a("")
        a("config CONSOLE_PROGRAM_BUSYBOX_SH")
        a('    bool "BusyBox sh (BUSYBOX.ELF, Linux personality, GPL-2.0-only)"')
        a("    depends on USERSPACE_GPL && PERSONALITY_LINUX && BUSYBOX")
        a("    help")
        for ln in wrap(
            "BusyBox's ash, run as `sh` under the Linux personality: the kernel "
            "starts BUSYBOX.ELF with argv `sh`, descriptors 0-2 on the console and "
            "console input lent to it (^C is SIGINT to it and its children). "
            "Needs USERSPACE_GPL (the volume is then distributed under GPL-2.0, "
            "see `make busybox-source-offer`), PERSONALITY_LINUX and BUSYBOX on. Needs zig and "
            "the pinned tarball to build (`make busybox`)."
        ):
            a(ln)
    a("")
    a("config CONSOLE_PROGRAM_NONE")
    a('    bool "None (the in-kernel shell has the console)"')
    for image, stem in candidates:
        a("")
        a(f"config CONSOLE_PROGRAM_{stem}")
        a(f'    bool "{image}"')
        a(f"    depends on USERSPACE_{stem}")
    a("")
    a("endchoice")
    a("")
    a("config CONSOLE_PATH")
    a("    string")
    a('    default "/fat/TERMD.ELF" if CONSOLE_PROGRAM_SH')
    if bb:
        a('    default "/fat/BUSYBOX.ELF" if CONSOLE_PROGRAM_BUSYBOX_SH')
    for image, stem in candidates:
        a(f'    default "/fat/{image}" if CONSOLE_PROGRAM_{stem}')
    a('    default ""')
    a("    help")
    a("      Derived from CONSOLE_PROGRAM: the console program's image, \"\" for none.")
    a("")
    a("config CONSOLE_ARGS")
    a("    string")
    if bb:
        a('    default "sh" if CONSOLE_PROGRAM_BUSYBOX_SH')
    a('    default ""')
    a("    help")
    a("      Derived from CONSOLE_PROGRAM: the console program's argv, \"\" for its name.")
    a("")
    a("endmenu")
    a("")
    return "\n".join(L)


def main(argv):
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    out = None
    all_on = False
    it = iter(argv[1:])
    for arg in it:
        if arg == "--all-on":
            all_on = True
        elif arg == "--root":
            root = next(it)
        elif arg == "--out":
            out = next(it)
        else:
            sys.stderr.write(f"gen_userspace_kconfig.py: unknown argument {arg!r}\n")
            return 2
    if all_on:
        try:
            deps = set()
            for _, _, images, meta, _ in scan(root):
                for img in images:
                    print(f"CONFIG_USERSPACE_{stem_of(img)}=y")
                    dep = image_depends(meta, img, img)
                    if dep and re.fullmatch(r"[A-Z0-9_]+", dep):
                        deps.add(dep)
            for dep in sorted(deps):
                print(f"CONFIG_{dep}=y")
        except (GenError, OSError) as e:
            sys.stderr.write(f"gen_userspace_kconfig.py: {e}\n")
            return 1
        return 0
    out = out or os.path.join(root, OUT_REL)
    try:
        text = render(root)
    except (GenError, OSError) as e:
        try:
            os.remove(out)
        except OSError:
            pass
        sys.stderr.write(f"gen_userspace_kconfig.py: {e}\n")
        return 1
    try:
        with open(out, encoding="utf-8") as f:
            if f.read() == text:
                return 0
    except OSError:
        pass
    tmp = f"{out}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
