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

The resolved symbols are split into groups (GROUPS): `<config>.limits/<group>.config`
holds one group's lines, and each `crates/core/limits/<group>` crate builds
from that file alone. The file is rewritten only when its bytes change, so a
change to one subsystem's options rebuilds only the crates that read that
group. `azos_limits` (crates/core/limits) still builds from the whole
configuration, and refreshes a stale split before it fails the build.

    limits_split.py write <config>              write <config>.limits/ (kconfig_to_cargo.py --out does)
    limits_split.py resolve <config> [GROUP]    the resolved lines (of GROUP) on stdout, after one
                                                `# rerun-if-changed: PATH` line per file read
    limits_split.py check <config>              exit 3 (after rewriting it) if <config>.limits/ is stale
    limits_split.py group SYMBOL...             the group of each symbol
    limits_split.py --self-test
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
SPLIT_SUFFIX = ".limits"

# (group, Kconfig files, symbols): a symbol goes to the first group naming it
# (a trailing `*` matches a prefix), then to the group of the file declaring
# it, else to core. A crate reads one group and the groups below it
# (crates/core/limits/<group>/Cargo.toml), so a symbol that low crates read
# belongs in core even when its menu is a subsystem's: the crates under
# sched, ipc and caps rebuild with every group they reach.
GROUPS = [
    ("core", [], [
        "NET_MAX_INTERFACES", "DMA_MAP_ENTRIES", "IORING_ASYNC", "BLK_DISCARD_OFF",
        "FS_PKG_DIR_RESERVED", "TOPOLOGY_MAX_GUESTS", "TOPOLOGY_MAX_FIREWALL_ROWS",
        "TOPOLOGY_MAX_ROUTES", "DEVICE_TIMEOUT_RESETS", "MAX_FDS",
    ]),
    ("sys", [
        "config/subsys/Kconfig.topology", "config/subsys/Kconfig.ota", "config/subsys/Kconfig.packages",
        "config/subsys/Kconfig.ports", "config/subsys/Kconfig.keystore", "config/subsys/Kconfig.secure-boot",
        "config/subsys/Kconfig.netsvc", "config/subsys/Kconfig.rpc", "config/Kconfig.userspace",
    ], [
        "INFSRV_*", "SDK_*", "TOOLBOX_INSTANCES", "COREUTIL_INSTANCES", "AUTORUN_MEM_PAGES",
        "RING3_MEM_PAGES_DEFAULT", "AUDIOD", "COMPOSITOR", "COMPOSITOR_SURFACE_PAGES", "CONSOLE_LOGIN",
        "DRV_BUZZER_CALL_BUDGET_US", "DRV_PS2", "DRV_VIRTIO_INPUT", "DRV_VIRTIO_SND", "FB_CONSOLE",
        "FS_EXT4_RING3*", "INPUTD", "USB_ADMIT_WITHOUT_ROWS", "USB_HID", "USB_SMSC95XX",
        "USB_STORAGE_VOLUME",
    ]),
    ("netdev", [], [
        "E1000E_*", "IGC_*", "DWMAC_*", "NET_VIRTIO_*", "NET_RX_BATCH_MAX", "NET_TX_TIMEOUT_MS",
        "NET_TX_BATCH_MAX",
    ]),
    ("net", ["config/subsys/Kconfig.net"], ["TCP_MAX_CONNS", "MAX_SOCKETS", "ESTOP_INGRESS_UDP_PORT"]),
    ("storage", ["config/subsys/Kconfig.fs", "config/subsys/Kconfig.storage"], [
        "VFS_*", "FS_BLOCK_CACHE_KB", "FS_WRITEBACK_RUN_KB", "FS_DEFERRED_FREE_SLOTS", "FAT32_*", "FAT_*",
        "TMPFS_*", "VIRTIO_BLK_*", "NVME_*", "AHCI_*", "USB_VOLUME_*",
    ]),
    ("drivers", [
        "config/subsys/Kconfig.drivers", "config/subsys/Kconfig.usb", "config/subsys/Kconfig.display",
        "config/subsys/Kconfig.console", "config/subsys/Kconfig.audio",
    ], ["USB_*", "FB_CONSOLE_SCROLLBACK", "HWBUS_MAX_DEVICES", "MOTOR_COMMANDER_EXIT_STOP"]),
    ("robot", ["config/subsys/Kconfig.robot", "config/subsys/Kconfig.estop"], []),
]
GROUP_NAMES = [g for g, _, _ in GROUPS]


class SplitError(Exception):
    pass


# ---------------------------------------------------------------------------
# The Kconfig tree: a line reader for the subset this tree uses, not a parser.
# ---------------------------------------------------------------------------

class Sym:
    __slots__ = ("name", "file", "is_bool", "always_written", "is_value", "is_hex", "is_string",
                 "literal_default")

    def __init__(self, name, file):
        self.name, self.file = name, file
        self.is_bool = self.always_written = self.is_value = self.is_hex = self.is_string = False
        self.literal_default = None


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
    decl = {}
    for s in syms:
        decl.setdefault(s.name, s.file)
    return lines, decl, files + [gen, os.path.abspath(__file__)]


def group_of(name, decl):
    for g, _, names in GROUPS:
        for pat in names:
            if name == pat or (pat.endswith("*") and name.startswith(pat[:-1])):
                return g
    f = decl.get(name)
    for g, kfiles, _ in GROUPS:
        if f in kfiles:
            return g
    return "core"


def fragments(lines, decl):
    by = {g: [] for g in GROUP_NAMES}
    for key in sorted(lines):
        by[group_of(key, decl)].append(lines[key])
    return {g: "".join(l + "\n" for l in ls) for g, ls in by.items()}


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
    return [g for g, text in fragments(lines, decl).items()
            if _write_if_changed(os.path.join(d, g + ".config"), text)]


def stale(root, config):
    """What in <config>.limits/ differs from the configuration (nothing: no split)."""
    d = split_dir(config)
    if not os.path.isdir(d):
        return []
    lines, decl, _ = resolve(root, config)
    bad = _others(d)
    for g, text in fragments(lines, decl).items():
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

    syms, _ = read_tree(ROOT)
    hb = hidden_bools(syms)
    check("ROBOT_DRONE" in hb, "the Robot menu is `visible if USE_ROBOT`")
    check("LINK_PROVISIONING_ENFORCED" in hb, "a Robot-only switch is filled in a Generic .config")
    check("CONTROL_TXN_TICKS" not in hb, "a top-level switch is always written")

    decl = {"TCP_BUF_SIZE": "config/subsys/Kconfig.net", "NET_MAX_INTERFACES": "config/subsys/Kconfig.net",
            "MAX_TASKS": "config/limits/Kconfig.limits", "NVME_QUEUES": "config/limits/Kconfig.limits"}
    check(group_of("TCP_BUF_SIZE", decl) == "net", "a symbol takes its file's group")
    check(group_of("NET_MAX_INTERFACES", decl) == "core", "a symbol rule wins over the file")
    check(group_of("NVME_QUEUES", decl) == "storage", "a prefix rule places a limit")
    check(group_of("MAX_TASKS", decl) == "core", "the rest is core")
    check(group_of("UNDECLARED", decl) == "core", "an undeclared key is core")

    tmp = tempfile.mkdtemp(prefix="limits_split_cfg_")
    cfg = os.path.join(tmp, "t.config")
    with open(cfg, "w") as f:
        f.write("CONFIG_TCP_BUF_SIZE=16384\nCONFIG_MAX_TASKS=64\n# CONFIG_ARCH_AARCH64 is not set\n")
    lines = read_config(cfg)
    fr = fragments(lines, decl)
    check(fr["net"] == "CONFIG_TCP_BUF_SIZE=16384\n", f"the net file holds the net lines: {fr['net']!r}")
    check(fr["core"] == "# CONFIG_ARCH_AARCH64 is not set\nCONFIG_MAX_TASKS=64\n", "core holds the rest")
    check(set(fr) == set(GROUP_NAMES), "every group has a file")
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
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, rest = argv[1], argv[2:]
    root = os.environ.get("AZOS_LIMITS_ROOT", ROOT)
    try:
        if cmd == "group":
            _, decl, _ = resolve(root, os.devnull)
            for name in rest:
                print(f"{name} {group_of(name, decl)}")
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
            text = fragments(lines, decl)[group] if group else "".join(lines[k] + "\n" for k in sorted(lines))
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
