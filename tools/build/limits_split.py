#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The constants of a `.config`, resolved and split by subsystem.

A `.config` leaves out what kconfiglib hides; the constants fill it in: a bool
that something can hide (an enclosing `if`, a `visible if` or `depends on`
menu or choice, its own `depends on`, an `if` on its prompt) is n, and an int,
hex or string that something can hide takes the first `default` that is a
lone literal. A bool that nothing can hide is always written, and a `.config`
without one predates the tree: it is not filled, so its reader fails to
compile.

The resolved symbols are split into groups by the crates that read them (GROUPS): `<config>.limits/<group>.config`
holds one group's lines, and each `crates/core/limits/<group>` crate builds
from that file alone. The file is rewritten only when its bytes change, so a
change to one subsystem's options rebuilds only the crates that read that
group. `azos_limits` (crates/core/limits) still builds from the whole
configuration, and refreshes a stale split before it fails the build.

    limits_split.py write <config>              write <config>.limits/ (kconfig_to_cargo.py --out does)
    limits_split.py resolve <config> [GROUP]    the resolved lines (of GROUP) on stdout, after one
                                                `# rerun-if-changed: PATH` line per file read
    limits_split.py check <config>              exit 3 (after rewriting it) if <config>.limits/ is stale
    limits_split.py group SYMBOL...             the group of each symbol and its readers
    limits_split.py notes                       the symbols readers of two groups send down to core
    limits_split.py --self-test
"""

import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
SPLIT_SUFFIX = ".limits"

# A symbol goes to the group its readers share: the crates whose Cargo.toml
# takes azos_limits from a group crate (`package = "azos_limits_<view>"`)
# and name the symbol in their source. Each view reaches its own group and
# the groups below it (crates/core/limits/<view>/Cargo.toml); the symbol goes
# to the highest group every reader reaches, so one read by crates of two
# groups goes down to the group both reach (core, mostly), and a new symbol
# needs no entry here. FORCE overrides that; GROUPS (the Kconfig files and
# name patterns of a group) places a symbol no group crate reads, and breaks
# a tie between two groups every reader reaches.
FORCE = [("KHEAP_*", "core"), ("PRESET_*", "core")]
# The Kconfig files of a group are listed once per layout of the tree: BESIDE keeps each file next to the code that
# reads it, CENTRAL keeps the subsystems' files under config/. layout_of picks the one a tree has.
GROUPS_CENTRAL = [
    ("core", [], []),
    ("sys", [
        "config/subsys/Kconfig.topology", "config/subsys/Kconfig.ota", "config/subsys/Kconfig.packages",
        "third_party/ports/Kconfig", "kernel/src/boot/Kconfig.keystore", "kernel/src/boot/Kconfig.secure-boot",
        "config/subsys/Kconfig.netsvc", "config/subsys/Kconfig.rpc", "config/Kconfig.userspace",
    ], ["INFSRV_*", "SDK_*"]),
    ("netdev", [], ["E1000E_*", "IGC_*", "DWMAC_*", "NET_VIRTIO_*"]),
    ("net", ["config/subsys/Kconfig.net"], []),
    ("storage", ["config/subsys/Kconfig.fs", "config/subsys/Kconfig.storage"], [
        "VFS_*", "FAT32_*", "FAT_*", "TMPFS_*", "VIRTIO_BLK_*", "NVME_*", "AHCI_*",
    ]),
    ("drivers", [
        "config/subsys/Kconfig.drivers", "config/subsys/Kconfig.usb", "config/subsys/Kconfig.display",
        "config/subsys/Kconfig.console", "userspace/services/audiod/Kconfig.audio",
    ], ["USB_*"]),
    ("robot", ["config/subsys/Kconfig.robot", "config/subsys/Kconfig.estop"], []),
]
GROUPS_BESIDE = [
    ("core", [], []),
    ("sys", [
        "crates/core/topology/Kconfig.topology", "crates/core/ota/Kconfig.ota", "crates/core/pkg/Kconfig.packages",
        "third_party/ports/Kconfig", "kernel/src/boot/Kconfig.keystore", "kernel/src/boot/Kconfig.secure-boot",
        "kernel/src/tasks/Kconfig.ntp", "userspace/services/zenohd/Kconfig.zenoh", "userspace/services/ptpd/Kconfig.ptpd", "userspace/services/ntpd/Kconfig.ntpd",
        "userspace/services/mcpd/Kconfig.mcp", "userspace/services/sshd/Kconfig.sshd",
        "userspace/services/rpcsrv/Kconfig.rpc", "config/Kconfig.userspace",
    ], ["INFSRV_*", "SDK_*"]),
    ("netdev", [], ["E1000E_*", "IGC_*", "DWMAC_*", "NET_VIRTIO_*"]),
    ("net", ["crates/net/stack/Kconfig.net"], []),
    ("storage", ["crates/fs/Kconfig.fs", "crates/drivers/block/Kconfig.storage"], [
        "VFS_*", "FAT32_*", "FAT_*", "TMPFS_*", "VIRTIO_BLK_*", "NVME_*", "AHCI_*",
    ]),
    ("drivers", [
        "crates/drivers/net/Kconfig.nic", "kernel/src/boot/Kconfig.proxy", "crates/drivers/hwbus/Kconfig.hwbus",
        "crates/drivers/wdt/Kconfig.wdt-jh7110", "crates/drivers/console/Kconfig.uart",
        "crates/drivers/pci/Kconfig.pci", "crates/drivers/block/Kconfig.nvme-ahci",
        "crates/drivers/net/Kconfig.e1000e", "crates/drivers/wdt/Kconfig.wdt", "crates/drivers/net/Kconfig.igc",
        "crates/drivers/virtio/Kconfig.virtio-input-snd", "crates/drivers/input/Kconfig.ps2",
        "crates/drivers/rtc/Kconfig.rtc", "crates/drivers/bus/Kconfig.spi", "crates/drivers/bus/Kconfig.can",
        "config/subsys/Kconfig.drivers", "crates/core/devhost/Kconfig.wakelocks",
        "crates/drivers/sensor/Kconfig.ads1115", "crates/core/devhost/Kconfig.frame",
        "kernel/src/tasks/Kconfig.camera", "crates/drivers/gpio/Kconfig.gpio", "crates/drivers/base/Kconfig.sensor",
        "crates/domains/robot/Kconfig.sensors", "crates/drivers/bus/Kconfig.i2c",
        "crates/drivers/iommu/Kconfig.dma-iommu", "crates/drivers/usb/Kconfig.usb",
        "userspace/services/compositor/Kconfig.display",
        "crates/drivers/console/Kconfig.console", "userspace/services/audiod/Kconfig.audio",
    ], ["USB_*"]),
    ("robot", ["crates/domains/robot/Kconfig.robot", "crates/domains/robot/Kconfig.estop"], []),
]
GROUPS_BY_LAYOUT = {"beside": GROUPS_BESIDE, "central": GROUPS_CENTRAL}


def layout_of(root, by_layout=None):
    """The layout of GROUPS the tree at root has: the one that lists the fewest Kconfig files the tree lacks (the first of
    GROUPS_BY_LAYOUT on a tie), so a tree of either layout is read by its own list and a stale entry still shows."""
    by_layout = by_layout if by_layout is not None else GROUPS_BY_LAYOUT
    lacking = {name: sum(1 for _, files, _ in groups for f in files if not os.path.isfile(os.path.join(root, f)))
               for name, groups in by_layout.items()}
    return min(lacking, key=lacking.get)


GROUPS = GROUPS_BY_LAYOUT[layout_of(ROOT)]
# crates/core/azos-config `byte_expanded_key`: derived const -> source symbol.
DERIVED = {
    "KERNEL_HEAP_SIZE_BYTES": "KERNEL_HEAP_SIZE",
    "USER_STACK_SIZE_BYTES": "USER_STACK_SIZE_KB",
    "USER_STACK_MAX_BYTES": "USER_STACK_MAX_KB",
    "KERNEL_STACK_SIZE_BYTES": "KERNEL_STACK_SIZE_KB",
    "INTERRUPT_STACK_SIZE_BYTES": "INTERRUPT_STACK_SIZE_KB",
    "SECONDARY_STACK_SIZE_BYTES": "SECONDARY_STACK_SIZE_KB",
    "OTA_MAX_IMAGE_SIZE_BYTES": "OTA_MAX_IMAGE_SIZE_MB",
}
SCAN = ("arch", "crates", "kernel", "userspace")
GROUP_NAMES = [g for g, _, _ in GROUPS]


class SplitError(Exception):
    pass


# ---------------------------------------------------------------------------
# The Kconfig tree: a line reader for the subset this tree uses, not a parser.
# ---------------------------------------------------------------------------

class Sym:
    __slots__ = ("name", "file", "is_bool", "always_written", "is_value", "is_hex", "is_string",
                 "literal_default", "ranges")

    def __init__(self, name, file):
        self.name, self.file = name, file
        self.is_bool = self.always_written = self.is_value = self.is_hex = self.is_string = False
        self.literal_default = None
        self.ranges = []


def _number(word):
    """Integer of a Kconfig int or hex literal, None for a symbol or an expression."""
    neg = word.startswith("-")
    digits = word[1:] if neg else word
    try:
        n = int(digits[2:], 16) if digits[:2] in ("0x", "0X") else int(digits, 10) if digits.isdigit() else None
    except ValueError:
        return None
    return None if n is None else -n if neg else n


def _bound(word):
    """A range bound: its integer for a literal, the symbol's name for a symbol, None for anything else."""
    word = word[1:-1] if len(word) > 1 and word[0] == word[-1] == '"' else word
    n = _number(word)
    return n if n is not None else word if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", word) else None


def _range(rest):
    """(low, high) of a `range` line, each bound an integer or a symbol name; None when a bound is neither or the
    tail is not `if ...`."""
    words = rest.split()
    if len(words) < 2 or (len(words) > 2 and words[2] != "if"):
        return None
    low, high = _bound(words[0]), _bound(words[1])
    return None if low is None or high is None else (low, high)


def _bound_value(bound, lines):
    """A bound's integer in the configuration of `lines`. A symbol with no number there counts 0, as kconfiglib
    reads an empty value."""
    if isinstance(bound, int):
        return bound
    line = lines.get(bound, "")
    v = _number(line.split("=", 1)[1].strip().strip('"')) if line.startswith("CONFIG_") and "=" in line else None
    return 0 if v is None else v


def _literal(s, rest):
    if s.is_string:
        r = rest.strip()
        if not r.startswith('"'):
            return None
        inner = r[1:]
        end = inner.find('"')
        if end < 0 or inner[end + 1:].strip() or "\\" in inner[:end]:
            return None
        return inner[:end]
    words = rest.split()
    if len(words) != 1:
        return None
    lit = words[0]
    h = lit[2:] if lit[:2] in ("0x", "0X") else None
    if s.is_hex and h and all(c in "0123456789abcdefABCDEF" for c in h):
        return lit
    return lit if lit.isascii() and lit.isdigit() else None


def read_tree(root, kconfig="Kconfig"):
    """([Sym], [file]) of the tree rooted at root/kconfig, `source` paths relative to root."""
    syms, files = [], []
    stack = []  # one entry per open block: True when the block can hide what it holds

    def read_one(rel):
        path = os.path.join(root, rel)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        files.append(path)
        st = {"cur": None, "cond": False, "prompt": False, "header": False}

        def flush():
            s = st["cur"]
            if s is not None:
                s.always_written = not st["cond"] and st["prompt"]
                syms.append(s)
                st["cur"] = None

        help_indent = None
        for raw in text.splitlines():
            line = raw.strip()
            indent = len(raw) - len(raw.lstrip())
            if help_indent is not None:
                if not line or indent > help_indent:
                    continue
                help_indent = None
            if not line or line.startswith("#"):
                continue
            word = line.split()[0]
            if word in ("help", "---help---"):
                help_indent = indent
                continue
            rest = line[len(word):].strip()
            cur = st["cur"]
            if word == "source":
                flush()
                st["header"] = False
                read_one(rest.strip('"'))
            elif word in ("config", "menuconfig"):
                flush()
                st.update(cur=Sym(rest, os.path.relpath(path, root)), cond=any(stack), prompt=False,
                          header=False)
            elif word in ("menu", "choice"):
                flush()
                stack.append(False)
                st["header"] = True
            elif word == "if":
                flush()
                stack.append(True)
                st["header"] = False
            elif word in ("endmenu", "endchoice", "endif"):
                flush()
                if stack:
                    stack.pop()
                st["header"] = False
            elif word in ("comment", "mainmenu"):
                flush()
                st["header"] = False
            elif word in ("visible", "depends"):
                if cur is not None:
                    st["cond"] = True
                elif st["header"] and stack:
                    stack[-1] = True
            elif word == "default":
                if cur is not None and cur.is_value and cur.literal_default is None:
                    cur.literal_default = _literal(cur, rest)
            elif word == "range":
                if cur is not None:
                    cur.ranges.append(_range(rest))
            elif word in ("bool", "def_bool", "int", "hex", "string", "tristate", "prompt"):
                if cur is None:
                    continue
                if word in ("bool", "def_bool"):
                    cur.is_bool = True
                if word in ("int", "hex", "string"):
                    cur.is_value, cur.is_hex, cur.is_string = True, word == "hex", word == "string"
                if (word == "prompt" or rest.startswith('"')) and word != "def_bool":
                    st["prompt"] = True
                    if rest.rsplit('"', 1)[-1].lstrip().startswith("if "):
                        st["cond"] = True
        flush()

    read_one(kconfig)
    return syms, files


def hidden_bools(syms):
    return sorted({s.name for s in syms if s.is_bool and not s.always_written})


def value_ranges(syms):
    """{name: [(low, high)]} of each int or hex symbol whose every `range`, over all its definitions, has
    literal or symbol bounds. kconfiglib applies the first range whose condition holds; a value outside all of
    them is outside that one too, so the union refuses no value kconfiglib accepts."""
    out, unknown = {}, set()
    for s in syms:
        if not s.is_value or s.is_string or not s.ranges:
            continue
        if None in s.ranges:
            unknown.add(s.name)
        out.setdefault(s.name, []).extend(r for r in s.ranges if r is not None)
    return {n: r for n, r in out.items() if n not in unknown}


def out_of_range(lines, ranges):
    """One message per value of `lines` outside every range its symbol declares."""
    bad = []
    for name in sorted(ranges):
        line = lines.get(name, "")
        if not line.startswith("CONFIG_"):
            continue
        word = line.split("=", 1)[1].strip()
        if not word:
            continue
        v = _number(word)
        if v is None:
            bad.append(f"{name}={word} is not a number")
            continue
        got = [(_bound_value(lo, lines), _bound_value(hi, lines)) for lo, hi in ranges[name]]
        if not any(lo <= v <= hi for lo, hi in got):
            said = lambda b, n: str(n) if isinstance(b, int) else f"{b}({n})"  # noqa: E731
            bad.append(f"{name}={word} outside " + " or ".join(
                f"{said(lo, a)}..={said(hi, b)}" for (lo, hi), (a, b) in zip(ranges[name], got)))
    return bad


def hidden_value_defaults(syms):
    return sorted({(s.name, s.literal_default) for s in syms
                   if s.is_value and not s.always_written and s.literal_default is not None})


# ---------------------------------------------------------------------------
# The .config: crates/core/azos-config parse_config reads these lines back.
# ---------------------------------------------------------------------------

def read_config(path):
    """{KEY: line} in file order, the last line of a key winning."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            t = raw.strip()
            if not t:
                continue
            if t.startswith("# CONFIG_"):
                if t.endswith(" is not set"):
                    key = t[len("# CONFIG_"):-len(" is not set")]
                    out.pop(key, None)
                    out[key] = t
                continue
            if t.startswith("#"):
                continue
            if not t.startswith("CONFIG_") or "=" not in t:
                raise SplitError(f"{path}:{n}: not a .config line: {t!r}")
            key = t[len("CONFIG_"):t.index("=")]
            out.pop(key, None)
            out[key] = t
    return out


def resolve(root, config):
    """({KEY: line} with the hidden symbols filled in, {KEY: declaring file}, [files read])."""
    gen = os.path.join(root, "tools/build/gen_userspace_kconfig.py")
    sys.path.insert(0, os.path.dirname(gen))
    try:
        import gen_userspace_kconfig
    finally:
        sys.path.pop(0)
    if gen_userspace_kconfig.main(["gen_userspace_kconfig.py", "--root", root]) != 0:
        raise SplitError(f"{gen} failed (see the line above)")
    syms, files = read_tree(root)
    lines = read_config(config)
    for name in hidden_bools(syms):
        lines.setdefault(name, f"# CONFIG_{name} is not set")
    for name, default in hidden_value_defaults(syms):
        if name not in lines:
            s = next(s for s in syms if s.name == name and s.literal_default == default)
            lines[name] = f'CONFIG_{name}="{default}"' if s.is_string else f"CONFIG_{name}={default}"
    bad = out_of_range(lines, value_ranges(syms))
    if bad:
        raise SplitError(f"{config}: a value outside its Kconfig range ({'; '.join(bad)}). "
                         "Fix: set it with `make menuconfig`; a .config edited by hand passes no range.")
    decl = {}
    for s in syms:
        decl.setdefault(s.name, s.file)
    return lines, decl, files + [gen, os.path.abspath(__file__)]


def _match(name, pats):
    return any(name == p or (p.endswith("*") and name.startswith(p[:-1])) for p in pats)


def default_group(name, decl):
    """The group of a symbol no group crate reads: its name pattern, else its file's group, else core."""
    for g, _, pats in GROUPS:
        if _match(name, pats):
            return g
    f = decl.get(name)
    for g, kfiles, _ in GROUPS:
        if f in kfiles:
            return g
    return "core"


VIEW_RE = re.compile(r'^\s*azos_limits\s*=\s*\{[^}\n]*\bpackage\s*=\s*"(azos_limits_[a-z_]+)"', re.M)
TOKEN_RE = re.compile(r"\b[A-Z][A-Z0-9_]+\b")
STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"')
BLOCK_RE = re.compile(r"/\*.*?\*/", re.S)


def views(root):
    """{package: the groups it reaches} of the crates under crates/core/limits/."""
    base = os.path.join(root, "crates/core/limits")
    own, deps = {}, {}
    for d in sorted(os.listdir(base)):
        toml = os.path.join(base, d, "Cargo.toml")
        if not os.path.isfile(toml):
            continue
        t = open(toml, encoding="utf-8").read()
        name = re.search(r'^name\s*=\s*"([^"]+)"', t, re.M).group(1)
        deps[name] = re.findall(r"^(azos_limits_[a-z_]+)\s*=", t, re.M)
        # crates/core/limits/group_build.rs builds the group the package is named after.
        own[name] = {name[len("azos_limits_"):]} if re.search(r'^build\s*=\s*"../group_build.rs"', t, re.M) else set()

    def reach(n):
        return own[n].union(*(reach(x) for x in deps[n]))
    return {n: reach(n) for n in own}


def readers(root):
    """{NAME: {(package, crate dir)}}: what the crates on a group crate name in their
    source, outside comments; a name in a macro call counts as a read."""
    crates = {}
    for top in SCAN:
        for d, subs, names in os.walk(os.path.join(root, top)):
            subs[:] = [x for x in subs if x not in ("target", "third_party") and not x.startswith(".")]
            if "Cargo.toml" in names:
                with open(os.path.join(d, "Cargo.toml"), encoding="utf-8") as f:
                    m = VIEW_RE.search(f.read())
                crates[d] = m.group(1) if m else None
    out = {}
    for d, pkg in crates.items():
        if pkg is None:
            continue
        rel = os.path.relpath(d, root)
        for sd, subs, names in os.walk(d):
            subs[:] = [x for x in subs if x != "target" and not x.startswith(".")
                       and os.path.join(sd, x) not in crates]
            for n in names:
                if not n.endswith(".rs"):
                    continue
                try:
                    with open(os.path.join(sd, n), encoding="utf-8") as f:
                        text = f.read()
                except (OSError, UnicodeDecodeError):
                    continue
                code = BLOCK_RE.sub(" ", STRING_RE.sub('""', text))
                code = "\n".join(l.split("//", 1)[0] for l in code.splitlines())
                for t in set(TOKEN_RE.findall(code)):
                    out.setdefault(DERIVED.get(t, t), set()).add((pkg, rel))
    return out


def assign(names, decl, read, reach):
    """({NAME: group}, [note]) for every name (see GROUPS)."""
    below = {g: reach.get("azos_limits_" + g, {g}) for g in GROUP_NAMES}
    groups, notes = {}, []
    for name in names:
        forced = next((g for p, g in FORCE if _match(name, [p])), None)
        who = read.get(name, set())
        if forced or not who:
            groups[name] = forced or default_group(name, decl)
            continue
        common = set(GROUP_NAMES).intersection(*(reach.get(pkg, set()) for pkg, _ in who))
        top = [g for g in GROUP_NAMES if g in common and not any(g in below[h] and g != h for h in common)]
        fallback = default_group(name, decl)
        groups[name] = fallback if fallback in top else (top[0] if top else "core")
        pkgs = sorted({pkg for pkg, _ in who})
        if len(pkgs) > 1 and groups[name] == "core" and fallback != "core":
            notes.append(f"{name}: read by " + ", ".join(sorted(f"{d} ({p})" for p, d in who)) + ": core")
    return groups, notes


def split(root, lines, decl):
    """{group: its lines} and the notes of the assignment."""
    groups, notes = assign(lines, decl, readers(root), views(root))
    by = {g: [] for g in GROUP_NAMES}
    for key in sorted(lines):
        by[groups[key]].append(lines[key])
    return {g: "".join(l + "\n" for l in ls) for g, ls in by.items()}, notes


def split_dir(config):
    return config + SPLIT_SUFFIX


def _write_if_changed(path, text):
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)
    return True


def _others(d):
    """The files of <config>.limits/ that no group writes (a group renamed or removed)."""
    keep = {g + ".config" for g in GROUP_NAMES}
    return sorted(n for n in os.listdir(d) if n.endswith(".config") and n not in keep)


def write(root, config):
    """Write <config>.limits/<group>.config; the groups whose bytes changed."""
    lines, decl, _ = resolve(root, config)
    d = split_dir(config)
    os.makedirs(d, exist_ok=True)
    for n in _others(d):
        os.remove(os.path.join(d, n))
    return [g for g, text in split(root, lines, decl)[0].items()
            if _write_if_changed(os.path.join(d, g + ".config"), text)]


def stale(root, config):
    """What in <config>.limits/ differs from the configuration (nothing: no split)."""
    d = split_dir(config)
    if not os.path.isdir(d):
        return []
    lines, decl, _ = resolve(root, config)
    bad = _others(d)
    for g, text in split(root, lines, decl)[0].items():
        try:
            with open(os.path.join(d, g + ".config"), encoding="utf-8") as f:
                if f.read() == text:
                    continue
        except OSError:
            pass
        bad.append(g)
    return bad


# ---------------------------------------------------------------------------
# Self-test: the reader's rules, the split and its files.
# ---------------------------------------------------------------------------

def _tree(files):
    d = tempfile.mkdtemp(prefix="limits_split_")
    for rel, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        with open(os.path.join(d, rel), "w", encoding="utf-8") as f:
            f.write(body)
    return d


def self_test():
    fails = []

    def check(cond, what):
        if not cond:
            fails.append(what)

    d = _tree({
        "Kconfig": 'mainmenu "t"\nsource "config/Kconfig.a"\nconfig TOP\n    bool "top"\n    default y\n',
        "config/Kconfig.a": (
            'menu "Hidden"\n    visible if TOP\nconfig IN_VISIBLE_IF\n    bool "x"\nconfig INT_IN_VISIBLE_IF\n'
            '    int "n"\n    default 3\nendmenu\n'
            'menu "Plain"\nconfig PLAIN\n    bool "p"\n    help\n      if this line were read, PLAIN would look '
            'hidden\n      source "nowhere"\n\n      menu text\nconfig DEP\n    bool "d"\n    depends on TOP\n'
            'config PROMPT_IF\n    bool "q" if TOP\nconfig NOPROMPT\n    bool\n    default y if TOP\nendmenu\n'
            'choice\n    prompt "c"\nconfig CH_A\n    bool "a"\nconfig CH_B\n    bool "b"\nendchoice\n'
            'if TOP\nconfig IN_IF\n    bool "i"\nendif\n'),
    })
    syms, files = read_tree(d)
    check(len(files) == 2, "both files are read")
    check(hidden_bools(syms) == ["DEP", "IN_IF", "IN_VISIBLE_IF", "NOPROMPT", "PROMPT_IF"],
          f"hidden bools follow visibility: {hidden_bools(syms)}")
    check(all(any(s.name == n and s.always_written for s in syms) for n in ("TOP", "PLAIN", "CH_A", "CH_B")),
          "a bool nothing hides is always written")
    check("INT_IN_VISIBLE_IF" not in hidden_bools(syms), "an int is never a hidden bool")
    check(hidden_value_defaults(syms) == [("INT_IN_VISIBLE_IF", "3")], "a hidden int keeps its default")

    d = _tree({
        "Kconfig": 'mainmenu "t"\nconfig TOP\n    bool "top"\nsource "config/Kconfig.a"\n',
        "config/Kconfig.a": (
            'config BASE\n    hex "b"\n    default 0xFEC00000\n    depends on TOP\n'
            'config PLACE\n    string "p"\n    depends on TOP\n    default "general"\n'
            'if TOP\nconfig IN_IF\n    hex "i"\n    default 0x10\nendif\n'
            'config SHOWN\n    string "s"\n    default "x"\n'
            'config COND_STR\n    string "c"\n    default "y" if TOP\n    depends on TOP\n'
            'config NOT_HEX\n    hex "n"\n    default BASE\n    depends on TOP\n'
            'config ZERO\n    hex "z"\n    default 0\n    depends on TOP\n'
            'config COND\n    int "c"\n    default 5 if TOP\n    depends on TOP\n'),
    })
    syms, _ = read_tree(d)
    check(hidden_value_defaults(syms) == [("BASE", "0xFEC00000"), ("IN_IF", "0x10"), ("PLACE", "general"),
                                          ("ZERO", "0")],
          f"hidden hex and strings keep a literal default only: {hidden_value_defaults(syms)}")

    d = _tree({
        "Kconfig": 'mainmenu "t"\nconfig TOP\n    bool "top"\nsource "config/Kconfig.a"\n',
        "config/Kconfig.a": (
            'config N\n    int "n"\n    range 1 64\n    default 8\n'
            'config C\n    int "c"\n    range 1 4 if TOP\n    range 10 20\n'
            'config H\n    hex "h"\n    range 0x1000 0xFFFF\n'
            'config S\n    int "s"\n    range 1 N\n'
            'config TWICE\n    int "t"\n    range 1 8\nconfig TWICE\n    int\n    range 1 MAX\n'
            'config NEG\n    int "g"\n    range -5 5\n'
            'config Q\n    int "q"\n    range "2" N if TOP\n'
            'config BAD\n    int "b"\n    range 1\n'),
    })
    syms, _ = read_tree(d)
    r = value_ranges(syms)
    check(r == {"N": [(1, 64)], "C": [(1, 4), (10, 20)], "H": [(0x1000, 0xFFFF)], "NEG": [(-5, 5)], "S": [(1, "N")],
                "TWICE": [(1, 8), (1, "MAX")], "Q": [(2, "N")]},
          f"literal and symbol ranges are read, a malformed bound anywhere drops the symbol: {r}")
    ok = {"N": "CONFIG_N=64", "C": "CONFIG_C=15", "H": "CONFIG_H=0x2000", "S": "CONFIG_S=64", "NEG": "CONFIG_NEG=-5",
          "TWICE": "CONFIG_TWICE=8", "Q": "CONFIG_Q=2", "BAD": "CONFIG_BAD=999", "TOP": "# CONFIG_TOP is not set"}
    check(out_of_range(ok, r) == [], f"values inside a range pass: {out_of_range(ok, r)}")
    for key, line in (("N", "CONFIG_N=65"), ("N", "CONFIG_N=0"), ("C", "CONFIG_C=7"), ("H", "CONFIG_H=0x10000"),
                      ("NEG", "CONFIG_NEG=-6"), ("N", "CONFIG_N=ten"), ("S", "CONFIG_S=65"), ("TWICE", "CONFIG_TWICE=9"),
                      ("Q", "CONFIG_Q=1")):
        own = [b for b in out_of_range(dict(ok, **{key: line}), r) if b.startswith(key + "=")]
        check(len(own) == 1, f"canary: {line} passes its range")
    lower = dict(ok, N="CONFIG_N=16")
    check(out_of_range(lower, r) == ["S=64 outside 1..=N(16)"],
          f"canary: a symbol bound is read from the same configuration: {out_of_range(lower, r)}")
    unset = {k: v for k, v in ok.items() if k != "N"}
    check(sorted(out_of_range(unset, r)) == ["Q=2 outside 2..=N(0)", "S=64 outside 1..=N(0)"],
          f"canary: a bound symbol with no value counts 0, as in kconfiglib: {out_of_range(unset, r)}")

    syms, _ = read_tree(ROOT)
    real = value_ranges(syms)
    check(real.get("EXEC_BOUNCE_KB") == [(8, 1024)], f"the tree's ranges are read: {real.get('EXEC_BOUNCE_KB')}")
    check(real.get("QEMU_SMP") == [(1, "NR_CPUS")], f"the tree's symbol bounds are read: {real.get('QEMU_SMP')}")
    literal = {n: rs for n, rs in real.items() if all(isinstance(b, int) for lo_hi in rs for b in lo_hi)}
    check(out_of_range({n: f"CONFIG_{n}={v}" for n, v in hidden_value_defaults(syms)}, literal) == [],
          "a hidden literal default lies outside its own range")
    hb = hidden_bools(syms)
    check("ROBOT_DRONE" in hb, "the Robot menu is `visible if USE_ROBOT`")
    check("LINK_PROVISIONING_ENFORCED" in hb, "a Robot-only switch is filled in a Generic .config")
    check("CONTROL_TXN_TICKS" not in hb, "a top-level switch is always written")

    saved = GROUPS
    for layout, groups in GROUPS_BY_LAYOUT.items():
        globals()["GROUPS"] = groups

        def kfile(group):
            return next(f for g, files, _ in groups if g == group for f in files)
        decl = {"TCP_BUF_SIZE": kfile("net"), "NET_MAX_INTERFACES": kfile("net"),
                "MAX_TASKS": "config/limits/Kconfig.limits", "NVME_QUEUES": "config/limits/Kconfig.limits",
                "USB_ROWS": kfile("drivers"), "NEW_FS_CAPS": kfile("storage"),
                "KHEAP_X": "config/limits/Kconfig.limits"}
        check(default_group("TCP_BUF_SIZE", decl) == "net", "an unread symbol takes its file's group (%s)" % layout)
        check(default_group("NEW_FS_CAPS", decl) == "storage", "an unread symbol of a file listed in two groups' tables (%s)" % layout)
        check(default_group("NVME_QUEUES", decl) == "storage", "a name pattern places an unread limit (%s)" % layout)
        check(default_group("MAX_TASKS", decl) == "core", "the rest is core (%s)" % layout)
        check(default_group("UNDECLARED", decl) == "core", "an undeclared key is core (%s)" % layout)
    globals()["GROUPS"] = saved
    check([(g, p) for g, _, p in GROUPS_BESIDE] == [(g, p) for g, _, p in GROUPS_CENTRAL],
          "both layouts name the same groups with the same patterns")
    layout_tree = tempfile.mkdtemp(prefix="limits-layout-")
    try:
        tables = {"beside": [("g", ["a/Kconfig.x", "b/Kconfig.y"], [])], "central": [("g", ["Kconfig.x", "Kconfig.y"], [])]}
        check(layout_of(layout_tree, tables) == "beside", "a tree with neither layout's files takes the first layout")
        for rel in ("Kconfig.x", "Kconfig.y"):
            open(os.path.join(layout_tree, rel), "w").close()
        check(layout_of(layout_tree, tables) == "central", "a tree of the central layout is read by its list")
        for rel in ("a/Kconfig.x", "b/Kconfig.y"):
            os.makedirs(os.path.join(layout_tree, os.path.dirname(rel)))
            open(os.path.join(layout_tree, rel), "w").close()
        check(layout_of(layout_tree, tables) == "beside", "a tree with both layouts' files takes the first")
        os.remove(os.path.join(layout_tree, "b/Kconfig.y"))
        for rel in ("Kconfig.x", "Kconfig.y"):
            os.remove(os.path.join(layout_tree, rel))
        check(layout_of(layout_tree, tables) == "beside", "a tree of the beside layout minus one file is read by its list")
    finally:
        shutil.rmtree(layout_tree, ignore_errors=True)
    reach = {"azos_limits_core": {"core"}, "azos_limits_net": {"core", "net"},
             "azos_limits_sys": {"core", "sys"}, "azos_limits_storage": {"core", "storage"},
             "azos_limits_drivers": {"core", "drivers"},
             "azos_limits_drivers_sys": {"core", "drivers", "sys"}}
    read = {"TCP_BUF_SIZE": {("azos_limits_net", "crates/net")},
            "NET_MAX_INTERFACES": {("azos_limits_net", "crates/net"), ("azos_limits_core", "crates/ipc")},
            "NEW_FS_CAPS": {("azos_limits_sys", "crates/topology")},
            "USB_ROWS": {("azos_limits_drivers_sys", "crates/usb"), ("azos_limits_sys", "crates/topology")},
            "NVME_QUEUES": {("azos_limits_net", "crates/net"), ("azos_limits_storage", "crates/fs")},
            "KHEAP_X": {("azos_limits_net", "crates/net")}}
    got, notes = assign(list(read) + ["MAX_TASKS"], decl, read, reach)
    check(got["TCP_BUF_SIZE"] == "net", f"a symbol only net crates read is in net: {got}")
    check(got["NET_MAX_INTERFACES"] == "core", "a symbol a core crate reads is in core")
    check(got["NEW_FS_CAPS"] == "sys", "a new symbol goes where its reader is, whatever its file")
    check(got["USB_ROWS"] == "sys", "two readers share the highest group both reach")
    check(got["NVME_QUEUES"] == "core", "readers of two groups share core")
    check(any(n.startswith("NVME_QUEUES:") for n in notes) and not any(n.startswith("USB_ROWS") for n in notes),
          f"a symbol sent down to core by two groups is noted: {notes}")
    check(got["KHEAP_X"] == "core", "FORCE wins over the readers")
    check(got["MAX_TASKS"] == "core", "an unread symbol takes its default")

    tmp = tempfile.mkdtemp(prefix="limits_split_cfg_")
    cfg = os.path.join(tmp, "t.config")
    with open(cfg, "w") as f:
        f.write("CONFIG_TCP_BUF_SIZE=16384\nCONFIG_MAX_TASKS=64\n# CONFIG_ARCH_AARCH64 is not set\n")
    lines = read_config(cfg)
    check(set(lines) == {"TCP_BUF_SIZE", "MAX_TASKS", "ARCH_AARCH64"}, "every .config line is read")
    tree = os.path.join(tmp, "x.config")
    os.makedirs(split_dir(tree))
    p = os.path.join(split_dir(tree), "net.config")
    _write_if_changed(p, "a\n")
    os.utime(p, (1, 1))
    check(not _write_if_changed(p, "a\n") and os.stat(p).st_mtime == 1, "the same bytes keep the old mtime")
    check(_write_if_changed(p, "b\n") and os.stat(p).st_mtime > 1, "other bytes are written")

    leftover = os.path.join(split_dir(tree), "gone.config")
    _write_if_changed(leftover, "CONFIG_BUILD_TYPE_RELEASE=y\n")
    check(_others(split_dir(tree)) == ["gone.config"], "a file no group writes is found")

    names = [g for g, _, _ in GROUPS]
    check(len(names) == len(set(names)), "group names are unique")
    for f in fails:
        print(f"limits_split self-test FAIL: {f}", file=sys.stderr)
    print("limits_split self-test:", "FAIL" if fails else "ok")
    return 1 if fails else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) < 3 and argv[1:] != ["notes"]:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, rest = argv[1], argv[2:]
    root = os.environ.get("AZOS_LIMITS_ROOT", ROOT)
    try:
        if cmd == "group":
            _, decl, _ = resolve(root, os.devnull)
            read = readers(root)
            groups, _ = assign(rest, decl, read, views(root))
            for name in rest:
                who = ", ".join(sorted(d for _, d in read.get(name, ()))) or "no group crate"
                print(f"{name} {groups[name]} (read by {who})")
            return 0
        if cmd == "notes":
            _, decl, _ = resolve(root, os.devnull)
            for n in assign(sorted(decl), decl, readers(root), views(root))[1]:
                print(n)
            return 0
        config = rest[0]
        if cmd == "write":
            write(root, config)
            return 0
        if cmd == "resolve":
            lines, decl, files = resolve(root, config)
            group = rest[1] if len(rest) > 1 else None
            if group is not None and group not in GROUP_NAMES:
                raise SplitError(f"no group {group!r} (groups: {', '.join(GROUP_NAMES)})")
            for p in files:
                print(f"# rerun-if-changed: {p}")
            # Without a split the groups' readers are not watched: everything is
            # core, which every group crate reaches.
            whole = "".join(lines[k] + "\n" for k in sorted(lines))
            text = whole if group in (None, "core") else ""
            sys.stdout.write(text)
            return 0
        if cmd == "check":
            bad = stale(root, config)
            if bad:
                write(root, config)
                print(f"limits_split: {split_dir(config)} did not match {config} (groups {', '.join(bad)}): "
                      f"it is rewritten now; run the build again", file=sys.stderr)
                return 3
            return 0
    except (SplitError, OSError) as e:
        print(f"limits_split: {e}", file=sys.stderr)
        return 1
    print(f"limits_split: unknown command {cmd!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
