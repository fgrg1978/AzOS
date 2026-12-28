# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The three lists tools/lint/test_table.py asks a test of, read from the code.

    user    commands (shell builtins, applets), services, options a preset turns on
    native  syscalls and their queries, SYS_INVOKE operations, interface methods, rights
    kernel  Kconfig features, invariants, safety requirements, neverallow rules

An item carries the cases it needs. The rules that decide them are the ones below; no
item is named by hand except in FAMILIES, which only says where a call's sub-operations
are declared.
"""
import glob
import os
import re

SNAPSHOT = "tools/lint/abi_snapshot.tsv"
ISAS = ("rv", "arm", "x86")
GOOD = tuple("good@" + i for i in ISAS)
ARCH_OPTIONS = {"ARCH_RISCV64": "rv", "ARCH_AARCH64": "arm", "ARCH_X86_64": "x86"}

# One case stands for each group of answers.
REFUSED_RIGHT = {"CapPerms", "CapKind", "CapStale", "BadHandle", "Denied"}
EXHAUSTED = {"TableFull", "Quota", "NoMemory", "NoSpace"}

# The constants that select a sub-operation, and the call or operation that takes them.
FAMILIES = (
    ("SYS_CAP_INFO", r"CAP_INFO_[A-Z]+"),
    ("SYS_SCHEDCTL", r"SCHEDCTL_\w+"),
    ("PORT_BIND", r"PORT_SRC_\w+"),
    ("SYS_MO_CREATE", r"SHM_(?:CREATE_CLONE|ATTR_(?:SWAPPABLE|NO_KERNEL_MAP|VOLATILE|SECRET|RETAIN))"),
    ("SYS_MO_MAP", r"SHM_MAP_(?:LOAN|TAGGED|OP_PROTECT)"),
)
# Ends or moves an object another task may be using.
ENDS = re.compile(r"_(CLOSE|REVOKE|UNMAP|STOP|EXIT|DESTROY|DETACH|LEAVE|UNLINKAT|RENAMEAT|TRUNCATE|TRUNCATEAT|SWAP_OFF)$")
# Waits on, or hands something to, another task.
PEER = re.compile(r"^SYS_(IPC|FUTEX|PORT|RING)_|_WAIT$")
# Called per message, packet, fault, wake or interrupt.
HOT = re.compile(r"_(READ|WRITE|SEND|RECV|SENDTO|RECVFROM|POLL|IRQ_ACK|DMA_MAP|DMA_UNMAP|KICK|MO_MAP|MO_UNMAP|INVOKE)$")
# Interfaces a stop, a control loop or a sound buffer waits for.
DEADLINE_IFACES = {"Motor", "Flight", "Pwm", "Sound", "Sensor", "Frame", "Can"}
ENERGY = re.compile(r"(TICKLESS|IDLE|CPUFREQ|SUSPEND|ENERGY|COALESC|MODERATION|SLACK|TIMER_TOLERANCE|THERMAL)")
PROVIDERS = ("sh", "toolbox", "coreutil", "uutils")


class Item:
    __slots__ = ("list", "id", "needs", "src", "note", "later")

    def __init__(self, lst, ident, needs, src, note=""):
        self.list, self.id, self.src, self.note = lst, ident, src, note
        self.needs = list(dict.fromkeys(needs))
        self.later = ""

    @property
    def key(self):
        return self.list, self.id


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def snapshot(root):
    """{surface: {key: value}} of the ABI snapshot."""
    out = {}
    for line in read(root, SNAPSHOT).splitlines():
        f = line.split("\t")
        if len(f) >= 3 and not line.startswith("#"):
            out.setdefault(f[0], {})[f[1]] = f[2]
    return out


def doc_errors(text, statuses):
    """{constant: the statuses its doc comment names}: the answers a call documents."""
    out, doc = {}, []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("///"):
            doc.append(s[3:])
        elif m := re.match(r"pub const (\w+)\s*:", s):
            names = re.findall(r"`(?:[\w:]*Status::)?([A-Z][A-Za-z]+)`", " ".join(doc))
            out[m[1]] = {n for n in names if n in statuses}
            doc = []
        elif not s.startswith("#["):
            doc = []
    return out


def unsupported_on(text):
    """{constant: the ISAs whose doc comment says that the call is `Unsupported` there}: no good answer is owed on them."""
    out, doc = {}, []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("///"):
            doc.append(s[3:].strip())
        elif m := re.match(r"pub const (\w+)\s*:", s):
            said = re.search(r"`Unsupported` on ((?:riscv64|aarch64|x86_64)(?: and (?:riscv64|aarch64|x86_64))*)", " ".join(doc))
            out[m[1]] = {ARCH_OPTIONS["ARCH_" + a.upper()] for a in said[1].split(" and ")} if said else set()
            doc = []
        elif not s.startswith("#["):
            doc = []
    return out


def error_cases(names):
    out = ["err:" + n for n in sorted(names - REFUSED_RIGHT - EXHAUSTED)]
    if names & REFUSED_RIGHT:
        out.append("right")
    if names & EXHAUSTED:
        out.append("exhaust")
    return out


def call_needs(name, errors, blocks, handle):
    needs = list(GOOD) + error_cases(errors)
    if handle:
        needs.append("right")
    if blocks or ENDS.search(name):
        needs.append("race")
    if PEER.search(name):
        needs.append("death")
    needs.append("red")
    if blocks or HOT.search(name):
        needs += ["measure", "limit"]
    return needs


def good_on(isas):
    return ["good@" + i for i in ISAS if i in isas]


def ring3_interfaces(root, syms):
    """{interface: the ISAs whose configuration can have a program that serves it} of those no kernel code serves."""
    out = {}
    for d, images, _, _ in programs(root):
        served = {n for p in glob.glob(os.path.join(root, d, "src/**/*.rs"), recursive=True)
                  for n in re.findall(r"\b([A-Z]\w+)Idl::dispatch\b", read(root, os.path.relpath(p, root)))}
        for n in served:
            out.setdefault(n, set()).update(image_isas(images, syms))
    for top in ("crates", "kernel"):
        for p in glob.glob(os.path.join(root, top, "**/*.rs"), recursive=True):
            if out and "/devif/" not in p and "/target/" not in p:
                for n in set(re.findall(r"\b([A-Z]\w+)Idl\b", read(root, os.path.relpath(p, root)))) & set(out):
                    del out[n]
    return out


def native(root, syms=None):
    snap = snapshot(root)
    ring3 = ring3_interfaces(root, syms) if syms else {}
    statuses = {k.split("::")[1] for k in snap.get("errors", {}) if k.startswith("variant Status::")}
    sysc, inv, idl = (snap.get(s, {}) for s in ("syscall", "invoke", "idl"))
    out, src = [], "crates/core/abi/src/syscall_nr.rs"
    docs = doc_errors(read(root, src), statuses)
    blocking = set(re.findall(r"t\[(SYS_\w+)as usize\]=CASE_BLOCK_WAKE|t\[(SYS_\w+) as usize\]=CASE_BLOCK_WAKE",
                              sysc.get("const SYSCALL_CASE", "")))
    blocking = {a or b for a, b in blocking}
    typed = set(re.findall(r"SYS_\w+", sysc.get("const CAP_TYPED_SYSCALLS", "")))
    for key in sysc:
        if (m := re.fullmatch(r"const (SYS_\w+)", key)) and m[1] != "SYS_NR_RESERVED_UPPER":
            n = m[1]
            handle = n in typed or n.startswith("SYS_CAP_") or n == "SYS_INVOKE"
            out.append(Item("native", n, call_needs(n, docs.get(n, set()), n in blocking, handle), src))
        elif m := re.fullmatch(r"names (SYS_\w+)/([A-Z]\w+)", key):
            out.append(Item("native", m[2], ["good", "red"], src, m[1]))
        elif key.startswith("const "):
            for owner, pat in FAMILIES:
                if re.fullmatch(pat, key[6:]):
                    out.append(Item("native", key[6:], ["good", "red"], src, owner))
    src = "crates/core/abi/src/invoke.rs"
    docs, absent = doc_errors(read(root, src), statuses), unsupported_on(read(root, src))
    for key, val in inv.items():
        if key.startswith("const ") and "=op(CapKind::" in val and "::" not in key:
            n = key[6:]
            needs = call_needs(n, docs.get(n, set()), "CLASS_WAIT" in val, True)
            out.append(Item("native", n, [c for c in needs if c not in good_on(absent.get(n, ()))], src))
    for key, val in idl.items():
        m = re.fullmatch(r"method (\w+)\.(\w+)", key)
        # `op=NODE_READ`: the method is the operation listed above.
        if not m or re.search(r"#\[op=[A-Z]", val):
            continue
        needs = good_on(ring3.get(m[1], ISAS)) + ["refused"]
        if "on_failure(safe_state)" in val:
            needs.append("death")
        needs.append("red")
        if m[1] in DEADLINE_IFACES:
            needs += ["measure", "limit"]
        out.append(Item("native", f"{m[1]}.{m[2]}", needs, "crates/core/devif/src"))
    for key, val in snap.get("cap", {}).items():
        if (m := re.fullmatch(r"const CapPerms::(\w+)", key)) and "Self::" not in val and m[1] not in ("ALL", "NONE"):
            out.append(Item("native", "CapPerms::" + m[1], ["held", "missing"], "crates/core/abi/src/cap.rs"))
    return dedup(out)


def dedup(items):
    seen = {}
    for i in items:
        if i.key in seen:
            seen[i.key].needs = list(dict.fromkeys(seen[i.key].needs + i.needs))
        else:
            seen[i.key] = i
    return list(seen.values())


def programs(root):
    """[(package directory, images, starts at boot, reads its arguments)] of the ring-3 services and drivers."""
    import gen_userspace_kconfig
    out = []
    for cls, name, images, meta, _ in gen_userspace_kconfig.scan(root):
        if cls in ("services", "drivers") and images:
            d = f"userspace/{cls}/{name}"
            src = "".join(read(root, os.path.relpath(p, root))
                          for p in glob.glob(os.path.join(root, d, "src/**/*.rs"), recursive=True))
            out.append((d, images, cls == "drivers" or bool(meta.get("start")),
                        bool(re.search(r"\bsys::arg\(|\bargs_os\(", src))))
    return out


def commands(root, progs):
    """{command: the programs that serve it}: shell builtins, applets and the programs that read arguments."""
    out = {}
    sh = read(root, "userspace/services/sh/src/main.rs")
    core = read(root, "userspace/lib/coreutils/src/lib.rs")
    box = read(root, "userspace/services/toolbox/src/main.rs")
    path = read(root, "userspace/services/sh/src/path.rs")
    for who, names in (
        ("uutils", re.findall(r'\(b"([a-z]+)", b"/fat/[A-Z]+\.ELF", (?:true|false)\)', path)),
        ("sh", re.findall(r'^\s*b"([a-z][\w-]*)" => ', sh[sh.find('b"help" =>') - 40:], re.M)),
        ("coreutil", re.findall(r'^\s*b"([a-z][\w-]*)" => \w+::\w+\(h, args', core, re.M)),
        ("toolbox", re.findall(r'^\s*b"([a-z][\w-]*)" => (?:[\w:]+\((?:true|false)?\)|[01]),', box, re.M)),
    ):
        for n in names:
            out.setdefault(n, []).append(who)
    for d, images, starts, argv in progs:
        if argv and not starts and os.path.basename(d) not in PROVIDERS:
            for i in images:
                out.setdefault(i.split(".")[0].lower(), []).append(os.path.basename(d))
    return out


def possible(expr, arch, busy=()):
    """May the Kconfig expression hold on `arch`? What does not depend on the architecture may."""
    import kconfiglib as K
    if isinstance(expr, tuple):
        op, rest = expr[0], expr[1:]
        if op is K.NOT:
            return getattr(rest[0], "name", None) != arch
        parts = [possible(e, arch, busy) for e in rest] if op in (K.AND, K.OR) else [True]
        return all(parts) if op is K.AND else any(parts)
    if isinstance(expr, K.Choice) or expr in busy:
        return True
    if expr.is_constant:
        return expr.str_value != "n"
    return expr.name == arch if expr.name in ARCH_OPTIONS else possible(expr.direct_dep, arch, busy + (expr,))


def image_isas(images, syms):
    """The ISAs whose configuration can have one of the images."""
    return {i for elf in images for i in syms.get("USERSPACE_" + elf.split(".")[0].upper(), ("", (), ISAS))[2]}


def kconfig(root):
    """(symbols, tags): every promptable bool with the file that defines it, the presets that
    turn it on and the ISAs that can have it, and {symbol: cargo feature}."""
    import kconfig_to_cargo
    import kconfiglib
    tags = {sym: feat for sym, feat, _ in kconfig_to_cargo.parse_cargo_feature_tags(root)[0]}
    here = os.getcwd()
    os.chdir(root)
    try:
        k = kconfiglib.Kconfig("Kconfig", warn=False, warn_to_stderr=False)
        bools = [s for s in k.unique_defined_syms if s.type == kconfiglib.BOOL and any(n.prompt for n in s.nodes)]
        on = {s.name: set() for s in bools}
        for cfg in sorted(glob.glob("config/defconfigs/*.config")):
            k.load_config(cfg)
            for s in bools:
                if s.str_value == "y":
                    on[s.name].add(os.path.basename(cfg)[:-7])
        return {s.name: (s.nodes[0].filename, on[s.name], {i for a, i in ARCH_OPTIONS.items() if possible(s, a)})
                for s in bools}, tags
    finally:
        os.chdir(here)


def user(root, syms):
    progs = programs(root)
    own = {i.split(".")[0].lower(): image_isas(images, syms) for _, images, _, _ in progs for i in images}
    out = [Item("user", "cmd:" + n, good_on(own.get(n, ISAS) if len(who) == 1 else ISAS) + ["bad", "red"],
                "userspace/services", "+".join(who))
           for n, who in commands(root, progs).items()]
    recovery = "crates/core/recovery/src/lib.rs"
    out += [Item("user", "recovery:" + n, list(GOOD) + ["red"], recovery)
            for n in re.findall(r'\bcmd == b"(\w+)"', read(root, recovery))]
    out += [Item("user", "svc:" + os.path.basename(d), good_on(image_isas(images, syms)) + ["death", "red"], d, " ".join(images))
            for d, images, starts, argv in progs if (starts or not argv) and os.path.basename(d) not in PROVIDERS]
    out += [Item("user", "CONFIG_" + n, ["boot", "red"], f, f"{len(on)} presets") for n, (f, on, _) in syms.items() if on]
    return dedup(out)


def kernel(root, syms):
    import req_trace
    import safety_core_trace
    out = []
    for n, (f, *_) in syms.items():
        out.append(Item("kernel", "CONFIG_" + n, ["test", "red"] + (["measure", "limit"] if ENERGY.search(n) else []), f))
    for r in req_trace.parse_ledger(read(root, req_trace.LEDGER))[0]:
        out.append(Item("kernel", f"INV-{r.inv}", ["test", "red"], req_trace.LEDGER, " ".join(sorted(r.chk_tests))))
    for i in safety_core_trace.parse_data(root)[0]:
        out.append(Item("kernel", i, ["test", "boot", "red"], safety_core_trace.DATA))
    src = "crates/core/topology/src/neverallow.rs"
    for i in re.findall(r'^\s*id: "([\w-]+)"', read(root, src), re.M):
        out.append(Item("kernel", "neverallow:" + i, ["test", "red"], src))
    return out


def later_rows(root, rel):
    """[(glob on the item id, card, why)]: what a later card rewrites, or another list owns."""
    out = []
    for line in read(root, rel).splitlines():
        f = line.split("\t")
        if line.strip() and not line.startswith("#"):
            if len(f) != 3 or not all(f):
                raise ValueError(f"{rel}: a row is `glob<TAB>card<TAB>why`: {line!r}")
            out.append(tuple(f))
    return out
