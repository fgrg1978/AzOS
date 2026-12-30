#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Size budget: the kernel image's .text, .rodata, .data and .bss against a
committed baseline, a ratchet that only moves in a reviewed commit.

Each group is the sum of the ELF's output sections whose name starts with it
(`.text` holds .text.boot, .text and .text.patch_pool; `.data` holds
.data.ro_after_init and .data), plus riscv's small-data twins (.srodata,
.sdata, .sbss) and the dynamic relocations (.rela.dyn, in `.rodata`), as
`llvm-size -A` reports them. The ELF is a build of a
pinned configuration (`make size-check` builds the robot gate cell
config/defconfigs/robot-sbc-riscv64-dev+qemu+native+gui.config,
never the developer's .config), so the number does not depend on who runs it.

tools/lint/size_budget.tsv: `label<TAB>group<TAB>bytes` lines and one
`label<TAB>reason<TAB>text` line per label (why the baseline last moved). A
group more than TOLERANCE above its baseline FAILS: the commit that grows the
image updates the baseline (`--update --reason ".."`), which puts the growth
and its reason in the diff. A group more than TOLERANCE below fails too, as
stale: the gain is locked in by updating, so it cannot silently come back.

  size_budget.py LABEL=ELF ...                       check (the gate row)
  size_budget.py --update --reason TEXT LABEL=ELF ...  rewrite those labels
  size_budget.py --report LABEL=ELF ...              current sizes and deltas
  size_budget.py --diff OLD.elf NEW.elf              the symbols that grew most, per group (TOP: how many, 20)
  size_budget.py --memory [LABEL=ELF[,CONFIG] ...]   static memory report (below)
  size_budget.py --programs ISA [--config FILE] [--table TSV] [--update [--reason TEXT]] ELF...  the ring-3 programs (below)
  size_budget.py --self-test                         the tool's own canaries

--programs: what each ring-3 program takes before it runs an instruction, against
tools/lint/size_programs.tsv: the bytes the loader zeroes (p_memsz past p_filesz)
and the 4 KiB pages its segments cover, per ISA. A program over its number, or
with none, fails; so does one well under it, until `--update` records the lower
number. `--update` never raises one without `--reason`. A static over 64 KiB
fails without a line that says why it is one. A recorded program that is not
among the ELFs fails too, so the check cannot shrink unseen. The zeroed bytes
that only end PT_GNU_RELRO on a page (past the file bytes of its segment) are
told apart, and a program with more than one 4 KiB page of them fails: it was
linked for a larger page than the kernel's.

A preset may size a program's tables (a server has 4096 tasks). FILE, the .config the ELFs were built
from, says which lines hold them: the plain ISA lines for the generic preset, the ISA/PRESET lines for
another one. Those exist for the programs whose tables the preset sizes; every other program of the
preset stays under its plain ISA number (a lower one is not recorded from a preset), and one over it
fails until `--update --reason` gives it a line of the preset's own. A program that has a line for the
preset on another ISA and none on this fails.

--memory: static memory of kernel ELFs: sections, image end, per-subsystem
(crate) totals, the large static buffers, and what is left of a 16 / 64 MiB
board once the image and the kernel heap are placed. CONFIG is the expanded
.config the ELF was built from: the report looks for the `azos_limits`
generated.rs next to the ELF whose SHA-256 prefix matches it and reads the
constants (heap, RAM_SIZE, tasks, TCP) from THAT file, so a report never pairs
an ELF with a config it was not built from. With no LABEL=ELF, the builds
under $AZOS_OUT/target where they exist (default, fleet, embedded; see
memory_defaults). Figures are what the linker placed: symbol sizes from
`llvm-nm -S`, section sizes from `llvm-size -A`. Heap, page tables and task
frames are not in the image; the heap size comes from the config, the rest is
reported as what is left for the PMM. Environment: TOP (rows in the crate
table, 25), BIG_KIB (smallest buffer listed, 64).

Environment: LLVM_BIN, the directory holding llvm-size and llvm-nm (default:
the active rustup toolchain's llvm-tools).
"""
import contextlib
import glob
import hashlib
import io
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from out_dir import out_root  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/size_budget.tsv"
GROUPS = (".text", ".rodata", ".data", ".bss")
# riscv's small-data sections count with their group, and the dynamic relocations (.rela.dyn: one per absolute pointer
# in a position-independent image, applied at boot) with the read-only data they are loaded beside.
SMALL = {".srodata": ".rodata", ".sdata": ".data", ".sbss": ".bss", ".rela": ".rodata"}
# Allowed drift either way before the check fails: 0.25% of the baseline, and
# never less than 512 bytes (alignment padding moves small groups by that much).
TOL_PER_10K = 25
TOL_MIN = 512


def tolerance(base):
    return max(TOL_MIN, base * TOL_PER_10K // 10000)


def group_of(section):
    for g in GROUPS:
        if section == g or section.startswith(g + "."):
            return g
    for s, g in SMALL.items():
        if section == s or section.startswith(s + "."):
            return g
    return None


def llvm_tool(name):
    d = os.environ.get("LLVM_BIN")
    if not d:
        try:
            sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True,
                                     capture_output=True, text=True, cwd=ROOT).stdout.strip()
            host = [l.split(": ", 1)[1] for l in subprocess.run(
                ["rustc", "-vV"], check=True, capture_output=True, text=True, cwd=ROOT).stdout.splitlines()
                if l.startswith("host: ")][0]
        except (OSError, IndexError, subprocess.CalledProcessError) as e:
            raise SystemExit(f"size_budget: cannot find the toolchain's llvm-tools: {e}")
        d = os.path.join(sysroot, "lib", "rustlib", host, "bin")
    tool = os.path.join(d, name)
    if not os.access(tool, os.X_OK):
        raise SystemExit(f"size_budget: no {name} in {d} (rustup component add llvm-tools-preview, or set LLVM_BIN)")
    return tool


def parse_size_a(text):
    """`llvm-size -A` output -> {group: bytes}."""
    sizes = dict.fromkeys(GROUPS, 0)
    for line in text.splitlines():
        cols = line.split()
        if len(cols) >= 2 and cols[0].startswith(".") and cols[1].isdigit():
            g = group_of(cols[0])
            if g:
                sizes[g] += int(cols[1])
    return sizes


def measure(elf):
    if not os.path.isfile(elf):
        raise SystemExit(f"size_budget: no ELF at {elf} (make size-kernel builds it)")
    try:
        out = subprocess.run([llvm_tool("llvm-size"), "-A", elf], check=True, capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as e:
        raise SystemExit(f"size_budget: llvm-size -A {elf} failed: {e.stderr.strip()}")
    return parse_size_a(out)


def read_baseline(path):
    """-> {label: {"sizes": {group: bytes}, "reason": text}}."""
    base = {}
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) == 3 and cols[1] == "reason" and cols[2].strip():
                ent = base.setdefault(cols[0], {"sizes": {}, "reason": None})
                if ent["reason"] is not None:
                    raise SystemExit(f"{path}:{no}: second reason for {cols[0]}")
                ent["reason"] = cols[2]
            elif len(cols) == 3 and cols[1] in GROUPS and cols[2].isdigit():
                ent = base.setdefault(cols[0], {"sizes": {}, "reason": None})
                if cols[1] in ent["sizes"]:
                    raise SystemExit(f"{path}:{no}: duplicate {cols[0]} {cols[1]}")
                ent["sizes"][cols[1]] = int(cols[2])
            else:
                raise SystemExit(f"{path}:{no}: want label<TAB>group<TAB>bytes or label<TAB>reason<TAB>text, got {line!r}")
    for label, ent in base.items():
        missing = [g for g in GROUPS if g not in ent["sizes"]]
        if missing or not ent["reason"]:
            raise SystemExit(f"{path}: {label} lacks " + ", ".join(missing + ([] if ent["reason"] else ["a reason"])))
    return base


HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    "# Size budget baseline (tools/lint/size_budget.py): bytes of each section group of\n"
    "# the kernel ELF per build label, and why the label last moved. The gate fails\n"
    "# when a group drifts from its line by more than the tolerance (0.25%, at least\n"
    "# 512 B): a commit that grows the image updates this file with a reason,\n"
    "# make size-update REASON=\"..\" (one that shrinks it, to lock the gain in).\n"
    "# label\tgroup\tbytes   |   label\treason\ttext\n"
)


def write_baseline(path, base):
    with open(path, "w", encoding="utf-8") as f:
        f.write(HEADER)
        for label in sorted(base):
            for g in GROUPS:
                f.write(f"{label}\t{g}\t{base[label]['sizes'][g]}\n")
            f.write(f"{label}\treason\t{base[label]['reason']}\n")


def compare(base, label, cur):
    """-> (grew, stale) messages for one label's current sizes."""
    if label not in base:
        return [f"{label}: not in {BASELINE} (make size-update REASON=..)"], []
    grew, stale = [], []
    for g in GROUPS:
        b, c = base[label]["sizes"][g], cur[g]
        if abs(c - b) > tolerance(b):
            (grew if c > b else stale).append(
                f"{label} {g}: {b} -> {c} B ({c - b:+d}, tolerance {tolerance(b)})")
    return grew, stale


def parse_args(args):
    """-> (mode, reason, [(label, elf)])."""
    mode, reason, pairs = "check", None, []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--update", "--report"):
            mode = a[2:]
        elif a == "--reason" and i + 1 < len(args):
            reason = " ".join(args[i + 1].split())
            i += 1
        elif "=" in a and not a.startswith("-"):
            pairs.append(tuple(a.split("=", 1)))
        else:
            raise SystemExit(__doc__)
        i += 1
    if not pairs:
        raise SystemExit(__doc__)
    if mode == "update" and not reason:
        raise SystemExit("size_budget: --update needs --reason TEXT (why the image moved)")
    return mode, reason, pairs


def run(root, args, measure_fn=measure):
    mode, reason, pairs = parse_args(args)
    path = os.path.join(root, BASELINE)
    base = read_baseline(path) if os.path.isfile(path) else {}
    cur = {label: measure_fn(elf) for label, elf in pairs}
    if mode == "update":
        for label, sizes in cur.items():
            base[label] = {"sizes": sizes, "reason": reason}
        write_baseline(path, base)
        return 0
    if mode == "report":
        for label, sizes in cur.items():
            for g in GROUPS:
                b = base.get(label, {}).get("sizes", {}).get(g)
                print(f"{label:20s} {g:8s} {sizes[g]:10d} B" + ("" if b is None else f"  ({sizes[g] - b:+d} vs baseline)"))
        return 0
    fail = 0
    for label, sizes in cur.items():
        grew, stale = compare(base, label, sizes)
        for m in grew:
            print("FAIL (image grew beyond the baseline): " + m)
        for m in stale:
            print("FAIL (baseline stale, the image shrank): " + m)
        if grew or stale:
            fail = 1
        else:
            print(f"size budget ok: {label} " + " ".join(f"{g} {sizes[g]}" for g in GROUPS))
    if fail:
        print("update the baseline in the same commit, with the reason: make size-update REASON=\"..\"")
    return fail


# ---- --memory: the static memory report -----------------------------------

# Firmware window below the kernel on every rv64 layout here.
OPENSBI_KIB = 2048
# Sections the report leaves out: debug info and the ELF's own tables.
NOT_LOADED = re.compile(r"^\.(debug|riscv\.attributes|comment|symtab|strtab|shstrtab)")
LLVM_SUFFIX = re.compile(r" \(\.llvm\.[0-9]+\)$")
# Named buffers the budget discussion refers to: absent means not linked.
NAMED_BUFFERS = (
    ("azos_net::tcp::TCP", "TCP connection table (TCP)"),
    ("scheduler::TASK_STACKS", "task kernel stacks (TASK_STACKS)"),
    ("scheduler::TASKS", "task slots (TASKS)"),
    ("scheduler::PER_CPU", "per-CPU scheduler state (PER_CPU)"),
    ("azos_mm::pmm::PCP", "per-hart frame caches (PCP)"),
    ("cap_store::CAP_TABLES", "capability tables (CAP_TABLES)"),
    ("cmd_exec::ELF_BUF", "shell exec buffer (ELF_BUF)"),
    ("exec_bounce::EXEC_BOUNCE", "exec bounce slots (EXEC_BOUNCE)"),
)
HWCLASSES = ("EMBEDDED", "SBC", "DESKTOP", "SERVER")


def memory_defaults():
    out = out_root()
    rel = "riscv64imac-unknown-none-elf/release/kernel"
    return [f"default={out}/target/{rel},{os.environ.get('KCONFIG_CONFIG', '.config')}",
            f"fleet={out}/target/fleet/{rel},{out}/target/fleet/fleet.config",
            f"embedded={out}/target/embedded/{rel},{out}/target/embedded/embedded.config"]


def kib(b):
    return f"{b / 1024:.1f}"


def nm_hex(h):
    """awk's hex read of an nm size column (a non-hex digit counts -1)."""
    v = 0
    for ch in h.lower():
        v = v * 16 + "0123456789abcdef".find(ch)
    return v


def nm_rows(text):
    """`llvm-nm -S -C` lines -> [(size column, type, demangled name)]."""
    rows = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 4:
            rows.append((f[1], f[2], " ".join(f[3:])))
    return rows


def crate_lines(rows, top):
    """The per-subsystem table: a symbol's crate is the first path segment of
    its demangled name; `<T as Trait>` impls count toward T's crate. Local
    labels and names that do not demangle to a path are "(unattributed)"."""
    acc, total = {}, 0
    for size, t, name in rows:
        if len(size) < 8 or not re.fullmatch(r"[tTrRdDbBsSgG]", t):
            continue
        n = re.sub(r"^<(&mut |&)?", "", name, count=1)
        k = n.find("::")
        crate = n[:k] if k > 0 else "(unattributed)"
        if re.search(r"[ .$]", crate) or crate.startswith("_R"):
            crate = "(unattributed)"
        col = 0 if t in "tT" else 1 if t in "rR" else 2 if t in "dDgG" else 3
        e = acc.setdefault(crate, [0, 0, 0, 0])
        e[col] += nm_hex(size)
        total += nm_hex(size)
    # sort -k1,1nr: by total, ties by the whole line
    order = sorted(acc.items(), key=lambda kv: (-sum(kv[1]), f"{sum(kv[1])} {kv[0]} " + " ".join(map(str, kv[1]))))
    out, rest, others = [], [0, 0, 0, 0, 0], 0
    for i, (crate, c) in enumerate(order):
        if i < top:
            out.append("  %-32s %11.1f %11.1f %11.1f %11.1f %11.1f" % ((crate,) + tuple(x / 1024 for x in c + [sum(c)])))
        else:
            rest = [a + b for a, b in zip(rest, c + [sum(c)])]
            others += 1
    if others:
        out.append("  %-32s %11.1f %11.1f %11.1f %11.1f %11.1f" % ((f"({others} more)",) + tuple(x / 1024 for x in rest)))
    out.append("  %-32s %59.1f" % ("symbols, all crates", total / 1024))
    return out


def data_rows(rows):
    """(bytes, name) of the data and bss symbols, the LLVM suffix dropped."""
    return [(nm_hex(size), LLVM_SUFFIX.sub("", name)) for size, t, name in rows
            if re.fullmatch(r"[dDbBsSgG]", t)]


def symbol_sizes(rows):
    """{(group, name): bytes}. The number LLVM gives a merged or private symbol differs in every build, so those are one each."""
    kinds = {"t": ".text", "r": ".rodata", "d": ".data", "g": ".data", "b": ".bss", "s": ".bss"}
    out = {}
    for size, t, name in rows:
        name = LLVM_SUFFIX.sub("", name)
        if re.match(r"\.?L?\.?L?anon\.|\.L", name):
            name = "(merged and unnamed)"
        if t.lower() in kinds and len(size) >= 8:
            key = kinds[t.lower()], name
            out[key] = out.get(key, 0) + nm_hex(size)
    return out


def growth_lines(old, new, top):
    """Per group: the total before and after, then the `top` symbols that grew most."""
    out = []
    for g in GROUPS:
        names = {n for s in (old, new) for (group, n) in s if group == g}
        moved = sorted(((new.get((g, n), 0) - old.get((g, n), 0), n) for n in names), key=lambda x: (-x[0], x[1]))
        out.append(f"{g}: {sum(old.get((g, n), 0) for n in names)} -> {sum(new.get((g, n), 0) for n in names)} B in symbols")
        out += [f"  {d:+10d}  {old.get((g, n), 0):9d} -> {new.get((g, n), 0):9d}  {n}" for d, n in moved[:top] if d > 0]
    return out


def diff(args):
    if len(args) != 2:
        raise SystemExit(__doc__)
    sizes = []
    for elf in args:
        if not os.path.isfile(elf):
            raise SystemExit(f"size_budget: no ELF at {elf}")
        sizes.append(symbol_sizes(nm_rows(subprocess.run([llvm_tool("llvm-nm"), "-S", "-C", "--defined-only", elf],
                                                         check=True, capture_output=True, text=True).stdout)))
    print("\n".join(growth_lines(*sizes, int(os.environ.get("TOP", "20")))))
    return 0


def big_lines(rows, min_bytes):
    big = [(s, n) for s, n in data_rows(rows) if s >= min_bytes]
    big.sort(key=lambda x: (-x[0], f"{x[0]}\t{x[1]}"))
    return ["  %-68s %11d %11.1f" % (n, s, s / 1024) for s, n in big]


def named_lines(rows):
    d = data_rows(rows)
    out = []
    for pat, what in NAMED_BUFFERS:
        hits = [s for s, n in d if n.endswith(pat)]
        if hits:
            out.append("  %-50s %11d %11.1f" % (what, sum(hits), sum(hits) / 1024))
        else:
            out.append("  %-50s %23s" % (what, "absent (not linked)"))
    return out


def gen_const(text, name):
    m = re.search(r"^pub const %s: [a-z0-9]* = (.*);$" % re.escape(name), text, re.M)
    return m.group(1) if m else ""


def memory_report(label, elf, cfg, top, big_kib):
    p = print
    p("==================================================================")
    p(f"== {label}")
    p("==================================================================")
    if not os.path.isfile(elf):
        p(f"  not built: {elf}")
        p("")
        return
    p(f"  elf:    {elf} ({time.strftime('%Y-%m-%d %H:%M', time.localtime(os.path.getmtime(elf)))})")

    # The config the ELF was compiled from.
    gen = None
    if cfg and os.path.isfile(cfg):
        with open(cfg, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()[:12]
        # cargo's build-script outputs beside the ELF, in its target directory
        gens = glob.glob(os.path.join(os.path.dirname(elf), "build", "azos_limits-*", "out", "generated.rs"))  # out-dir-lint: ok
        for g in sorted(gens):
            with open(g, encoding="utf-8", errors="replace") as f:
                text = f.read()
            if f"Config SHA-256 prefix: {sha} " in text:
                gen = text
                break
        if gen is not None:
            p(f"  config: {cfg} ({sha}, compiled in)")
        else:
            p(f"  config: {cfg} ({sha}) is NOT the one compiled into this ELF:")
            p(f"          no generated.rs under {os.path.dirname(elf)}/build carries it")
    else:
        p("  config: none given")
    heap = ram_mib = None
    if gen is not None:
        hw = [c for c in HWCLASSES if gen_const(gen, "HWCLASS_" + c) == "true"]
        ram_mib, heap = gen_const(gen, "RAM_SIZE"), gen_const(gen, "KERNEL_HEAP_SIZE_BYTES")
        p(f"  consts: HWCLASS_{hw[-1] if hw else '?'} RAM_SIZE={ram_mib} MiB "
          f"KERNEL_HEAP={kib(int(heap or 0))} KiB MAX_TASKS={gen_const(gen, 'MAX_TASKS')} "
          f"KERNEL_STACK={gen_const(gen, 'KERNEL_STACK_SIZE_BYTES')} B "
          f"TCP={gen_const(gen, 'TCP_MAX_CONNS')}x{gen_const(gen, 'TCP_BUF_SIZE')} B")

    # Sections.
    p("")
    p("  section                      bytes         KiB")
    for line in subprocess.run([llvm_tool("llvm-size"), "-A", elf], capture_output=True, text=True).stdout.splitlines():
        c = line.split()
        if len(c) >= 2 and c[0].startswith(".") and not NOT_LOADED.match(c[0]) and c[1].isdigit():
            p("  %-20s %13d %11.1f" % (c[0], int(c[1]), int(c[1]) / 1024))

    # Image bounds.
    syms = {}
    for line in subprocess.run([llvm_tool("llvm-nm"), elf], capture_output=True, text=True).stdout.splitlines():
        f = line.split()
        if len(f) >= 3:
            syms.setdefault(f[2], f[0])
    text_start, kernel_end = syms.get("_text_start", ""), syms.get("_kernel_end", "")
    stack_start, stack_end, bss_end = syms.get("_stack_start", ""), syms.get("_stack_end", ""), syms.get("_bss_end", "")
    image = int(kernel_end or "0", 16) - int(text_start or "0", 16)
    p("")
    p(f"  _text_start  0x{text_start}")
    p(f"  _bss_end     0x{bss_end}")
    p(f"  _stack_start 0x{stack_start}   _stack_end 0x{stack_end}")
    p(f"  _kernel_end  0x{kernel_end}")
    p(f"  image [_text_start, _kernel_end): {image} B = {kib(image)} KiB")
    if not stack_end or int(stack_end, 16) > int(kernel_end or "0", 16):
        p("  WARNING: boot stack is not inside the image: this ELF was linked with a")
        p("           script older than the in-image .stack section; rebuild it.")

    # Per subsystem, the large static buffers, the named ones. Symbol sizes
    # exclude alignment padding, so the sum is compared with the sections'.
    rows = nm_rows(subprocess.run([llvm_tool("llvm-nm"), "-S", "-C", "--defined-only", elf],
                                  capture_output=True, text=True).stdout)
    p("")
    p("  subsystem (crate)                       text      rodata        data         bss       total (KiB)")
    for line in crate_lines(rows, top):
        p(line)
    p("")
    p(f"  static objects >= {big_kib} KiB (data and bss)                            bytes         KiB")
    for line in big_lines(rows, big_kib * 1024):
        p(line)
    p("")
    p("  named buffers                                         bytes         KiB")
    for line in named_lines(rows):
        p(line)

    # What is left on a board. RAM starts one firmware window below the link
    # address (every rv64 script here links the kernel 2 MiB above RAM; the
    # ELF, not RAM_BASE, is the authority: the qemu build of an edge/VF2
    # .config links at 0x80200000). The heap is reserved right after
    # _kernel_end (kernel/src/entry/{riscv64,aarch64}/boot_hooks.rs). What
    # remains is the PMM's for page tables, task frames and user memory. The
    # device tree QEMU passes also sits in the top megabytes of RAM.
    if heap and text_start:
        p("")
        p("  board RAM   image + heap (KiB)   left for PMM frames (KiB)")
        rb, heap_b, seen = int(text_start, 16) - OPENSBI_KIB * 1024, int(heap), set()
        for mib in [16, 64] + ([int(ram_mib)] if ram_mib else []):
            left = rb + mib * 1024 * 1024 - int(kernel_end, 16) - heap_b
            line = "  %4d MiB    %18s   %24s%s" % (mib, kib(image + heap_b), kib(left),
                                                  "   DOES NOT FIT" if left < 0 else "")
            if line not in seen:
                seen.add(line)
                p(line)
    p("")


def memory(args):
    top, big_kib = int(os.environ.get("TOP", "25")), int(os.environ.get("BIG_KIB", "64"))
    llvm_tool("llvm-nm")
    llvm_tool("llvm-size")
    for a in args or memory_defaults():
        label, rest = a.split("=", 1)
        elf, _, cfg = rest.partition(",")
        memory_report(label, elf, cfg, top, big_kib)
    return 0


# ---- --programs: the ring-3 programs ----------------------------------------

PROGRAMS = "tools/lint/size_programs.tsv"
ISAS = ("riscv64", "aarch64", "x86_64")
PAGE = 4096
STATIC_MAX = 64 * 1024
PT_GNU_RELRO = 0x6474E552
PADDING_MAX = PAGE
PAGES_SLACK = 1

PROGRAMS_HEADER = (
    "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
    "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
    "# Memory each ring-3 program takes at launch (tools/lint/size_budget.py --programs), measured on the\n"
    "# gate's generic cells. `make size-update-programs-<isa>` lowers a number or adds a program; REASON=\"..\"\n"
    "# also raises one, and is kept in its line.\n"
    "# static\tprogram\tsymbol\twhy it is over 64 KiB and static\n"
    "# isa\tprogram\tzeroed bytes\t4 KiB pages[\twhy it was raised]\n"
    "# isa/preset\tprogram\tzeroed bytes\t4 KiB pages\twhy the preset has a number of its own\n"
)


def program_memory(elf):
    """(zeroed bytes, pages, writable bytes) of the image's loadable segments."""
    from elf_page_perms import loads
    with open(elf, "rb") as f:
        segs = loads(f.read())
    if not segs:
        raise SystemExit(f"size_budget: {elf}: not an ELF64 image with segments")
    pages = set()
    for _, _, va, _, memsz in segs:
        pages.update(range(va // PAGE, (va + memsz - 1) // PAGE + 1))
    return (sum(m - f for _, _, _, f, m in segs), len(pages), sum(m for fl, _, _, _, m in segs if fl & 2))


def relro_padding(elf):
    """Zeroed bytes of the image's PT_GNU_RELRO past the file bytes of the PT_LOAD that holds it."""
    from elf_page_perms import loads
    with open(elf, "rb") as f:
        data = f.read()
    segs = loads(data) or []
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    pad = 0
    for i in range(phnum):
        p_type, _fl, _off, va, _pa, _fs, memsz = struct.unpack_from("<IIQQQQQ", data, phoff + i * phentsize)
        if p_type != PT_GNU_RELRO or not memsz:
            continue
        end = va + memsz
        pad += sum(max(0, end - max(va, lva + fs)) for _, _, lva, fs, lm in segs if lva <= va and end <= lva + lm)
    return pad


def padding_lines(cur, padding):
    """-> the lines of the programs whose RELRO padding is over one page, with their own zeroed bytes beside it."""
    return [f"{name}: {pad} B of its {cur[name][0]} B zeroed only pad RELRO to a page, over {PADDING_MAX} B"
            f" ({cur[name][0] - pad} B its own): link it for the kernel's page (-z common-page-size)"
            for name, pad in sorted(padding.items()) if pad > PADDING_MAX]


def program_statics(elf):
    """[(bytes, name)] of the writable statics over STATIC_MAX, or None when no symbols name them."""
    import user_stacks
    sym = user_stacks.sibling(elf, *user_stacks.elf_info(elf)[:2])
    for path in [elf] + ([sym] if sym else []):
        rows = nm_rows(subprocess.run([llvm_tool("llvm-nm"), "-S", "-C", "--defined-only", path],
                                      capture_output=True, text=True).stdout)
        if rows:
            return sorted((b, n) for b, n in data_rows(rows) if b > STATIC_MAX)
    return None


def as_linked(elf):
    """The ELF the linker made of image `elf`. The shared system image packs the images in place, so an image alone
    would be one size before that step and another after it."""
    sym = os.path.splitext(elf)[0] + ".sym"
    return sym if os.path.isfile(sym) else elf


def measure_programs(elfs):
    out = {}
    for elf in map(as_linked, elfs):
        name = os.path.splitext(os.path.basename(elf))[0]
        if name in out:
            raise SystemExit(f"size_budget: {name} given twice")
        zeroed, pages, writable = program_memory(elf)
        out[name] = (zeroed, pages, program_statics(elf) if writable > STATIC_MAX else [])
    return out


def cell_ok(c):
    isa, slash, preset = c[0].partition("/")
    return isa in ISAS and (not slash or bool(re.fullmatch("[a-z][a-z0-9_]*", preset) and "".join(c[4:]).strip()))


def cell_of(isa, config):
    """The lines that hold the programs of `config`: `isa`, or `isa/preset`."""
    with open(config, encoding="utf-8") as f:
        presets = re.findall(r"^CONFIG_PRESET_(\w+)=y$", f.read(), re.M)
    if len(presets) != 1:
        raise SystemExit(f"size_budget: {config}: {len(presets)} presets chosen, want one")
    return isa if presets[0] == "GENERIC" else f"{isa}/{presets[0].lower()}"


def own_numbers(sizes, cell):
    """{program: why} of the programs with a line for the cell's preset, on any ISA."""
    preset = cell.partition("/")[2]
    return {p: why for (c, p), (_, _, why) in sorted(sizes.items()) if preset and c.partition("/")[2] == preset}


def read_programs(path):
    """-> ({(isa[/preset], program): (zeroed, pages, reason or "")}, {(program, symbol): reason})."""
    sizes, statics = {}, {}
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            c = line.split("\t")
            if c[0] == "static" and len(c) == 4 and all(x.strip() for x in c):
                table, key, value = statics, (c[1], c[2]), c[3]
            elif cell_ok(c) and len(c) in (4, 5) and c[2].isdigit() and c[3].isdigit():
                table, key, value = sizes, (c[0], c[1]), (int(c[2]), int(c[3]), c[4] if len(c) == 5 else "")
            else:
                raise SystemExit(f"{path}:{no}: want static, program, symbol, reason or isa, program, bytes, pages: {line!r}")
            if key in table:
                raise SystemExit(f"{path}:{no}: second line for {' '.join(key)}")
            table[key] = value
    return sizes, statics


def write_programs(path, sizes, statics):
    with open(path, "w", encoding="utf-8") as f:
        f.write(PROGRAMS_HEADER)
        for (prog, sym), why in sorted(statics.items()):
            f.write(f"static\t{prog}\t{sym}\t{why}\n")
        for (isa, prog), (zeroed, pages, why) in sorted(sizes.items()):
            f.write(f"{isa}\t{prog}\t{zeroed}\t{pages}" + (f"\t{why}" if why else "") + "\n")


def over(cur, rec):
    return cur[0] > rec[0] + tolerance(rec[0]) or cur[1] > rec[1] + PAGES_SLACK


def under(cur, rec):
    return cur[0] + tolerance(rec[0]) + PAGE < rec[0] or cur[1] + PAGES_SLACK < rec[1]


def compare_programs(sizes, statics, isa, cur):
    """-> the lines that fail the programs `cur` measured on `isa`."""
    bad = []
    for name, (zeroed, pages, _) in sorted(cur.items()):
        now, rec = f"{zeroed} B zeroed, {pages} pages", sizes.get((isa, name))
        if rec is None:
            bad.append(f"{name}: no number recorded for {isa} ({now})")
        elif over((zeroed, pages), rec):
            bad.append(f"{name}: grew from {rec[0]} B zeroed, {rec[1]} pages to {now}")
        elif under((zeroed, pages), rec):
            bad.append(f"{name}: fell from {rec[0]} B zeroed, {rec[1]} pages to {now}: record it")
    bad += static_lines(statics, cur)
    bad += [f"{p}: recorded for {isa} and not among the programs given" for i, p in sorted(sizes) if i == isa and p not in cur]
    return bad


def ceiling_lines(sizes, isa, cell, cur):
    """-> the lines that fail the programs of preset `cell` without a number of their own: over `isa`'s, or none."""
    bad = []
    for name, (zeroed, pages, _) in sorted(cur.items()):
        now, rec = f"{zeroed} B zeroed, {pages} pages", sizes.get((isa, name))
        if rec is None:
            bad.append(f"{name}: no number recorded for {isa} nor {cell} ({now})")
        elif over((zeroed, pages), rec):
            bad.append(f"{name}: grew from {rec[0]} B zeroed, {rec[1]} pages to {now} on {cell}, which has no number of its own for it")
    return bad


def static_lines(statics, cur):
    """-> the lines of the statics over STATIC_MAX without a reason, and of the reasons whose static is gone."""
    bad = []
    for name, (_, _, big) in sorted(cur.items()):
        if big is None:
            bad.append(f"{name}: over {STATIC_MAX // 1024} KiB writable and no symbols name it (no .sym beside it)")
            continue
        for b, sym in big:
            if (name, sym) not in statics:
                bad.append(f"{name}: static {sym} is {b} B, over {STATIC_MAX // 1024} KiB, and no line says why")
        for prog, sym in statics:
            if prog == name and sym not in {n for _, n in big}:
                bad.append(f"{name}: static {sym} is not over {STATIC_MAX // 1024} KiB any more: delete its line")
    return bad


def update_programs(sizes, isa, cur, reason):
    """Lower and add numbers; raise one only with a reason. -> the programs left as they were."""
    kept = []
    for name, (zeroed, pages, _) in sorted(cur.items()):
        rec = sizes.get((isa, name))
        if rec is None:
            sizes[isa, name] = (zeroed, pages, own_numbers(sizes, isa).get(name, ""))
        elif not over((zeroed, pages), rec):
            sizes[isa, name] = (min(zeroed, rec[0]), min(pages, rec[1]), rec[2])
        elif reason:
            sizes[isa, name] = (zeroed, pages, reason)
        else:
            kept.append(f"{name}: {rec[0]} B, {rec[1]} pages -> {zeroed} B, {pages} pages")
    return kept


def update_ceilings(sizes, isa, cell, cur, reason):
    """A preset's program over `isa`'s number, or with none, gets a line of `cell` with the reason. -> those left."""
    kept = []
    for name, (zeroed, pages, _) in sorted(cur.items()):
        rec = sizes.get((isa, name))
        if rec is not None and not over((zeroed, pages), rec):
            continue
        if reason:
            sizes[cell, name] = (zeroed, pages, reason)
        else:
            was = f"{rec[0]} B, {rec[1]} pages on {isa}" if rec else f"no number on {isa}"
            kept.append(f"{name}: {was} -> {zeroed} B, {pages} pages on {cell}")
    return kept


def programs(root, args):
    isa, args = (args or [""])[0], args[1:]
    update, reason = "--update" in args, None
    if update:
        args.remove("--update")
        if "--reason" in args:
            i = args.index("--reason")
            reason = " ".join(" ".join(args[i + 1:i + 2]).split())
            del args[i:i + 2]
    config = None
    if "--config" in args:
        i = args.index("--config")
        config = "".join(args[i + 1:i + 2])
        del args[i:i + 2]
    path = os.path.join(root, PROGRAMS)
    if "--table" in args:
        i = args.index("--table")
        path = "".join(args[i + 1:i + 2])
        del args[i:i + 2]
    if isa not in ISAS or config == "" or path == "" or not args or any(a.startswith("-") for a in args) or reason == "":
        raise SystemExit(__doc__)
    sizes, statics = read_programs(path) if os.path.isfile(path) else ({}, {})
    plain, isa = isa, cell_of(isa, config) if config else isa
    cur = measure_programs(args)
    own = own_numbers(sizes, isa) if isa != plain else cur
    rest = {n: m for n, m in cur.items() if n not in own}
    cur = {n: m for n, m in cur.items() if n in own}
    others = f"; {len(rest)} held to the {plain} numbers" if isa != plain else ""
    padding = {os.path.splitext(os.path.basename(e))[0]: relro_padding(as_linked(e)) for e in args}
    if update:
        kept = update_programs(sizes, isa, cur, reason) + update_ceilings(sizes, plain, isa, rest, reason)
        write_programs(path, sizes, statics)
        for k in kept:
            print(f"FAIL (grew, not raised without REASON=\"..\"): {k}")
        return 1 if kept else 0
    bad = compare_programs(sizes, statics, isa, cur) + ceiling_lines(sizes, plain, isa, rest)
    bad += static_lines(statics, rest) + padding_lines({**cur, **rest}, padding)
    for m in bad:
        print("FAIL (program memory): " + m)
    if not bad:
        every = {**cur, **rest}.values()
        print(f"program memory ok: {isa}, {len(cur) + len(rest)} programs, {sum(z for z, _, _ in every)} B zeroed,"
              f" {sum(padding.values())} B of it RELRO padding, {sum(p for _, p, _ in every)} pages{others}")
    return 1 if bad else 0


# ---- self-test -------------------------------------------------------------

def craft_program(statics, symbols=True, relro=0):
    """A bare ELF64 with a text page and a .bss of `statics` [(name, bytes)]; `relro`: bytes of it a PT_GNU_RELRO covers."""
    names, syms, at = b"\0", struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0), 0x2000
    for name, size in statics:
        syms += struct.pack("<IBBHQQ", len(names), 0x11, 0, 1, at, size)
        names += name.encode() + b"\0"
        at += size
    shnames = b"\0.bss\0.symtab\0.strtab\0.shstrtab\0"
    phnum = 3 if relro else 2
    body = 64 + phnum * 56
    offs = [body, body + len(syms), body + len(syms) + len(names)]
    shoff = offs[2] + len(shnames)

    def sh(name, kind, flags, addr, off, size, link=0, info=0, align=1, ent=0):
        return struct.pack("<IIQQQQIIQQ", shnames.index(name) if name else 0, kind, flags, addr, off, size, link, info, align, ent)
    heads = [sh(b"", 0, 0, 0, 0, 0), sh(b".bss", 8, 3, 0x2000, body, at - 0x2000, align=16),
             sh(b".symtab", 2, 0, 0, offs[0], len(syms), 3, 1, 8, 24), sh(b".strtab", 3, 0, 0, offs[1], len(names)),
             sh(b".shstrtab", 3, 0, 0, offs[2], len(shnames))]
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, 0x1000, 64, shoff if symbols else 0,
                                                            0, 64, 56, phnum, 64, len(heads) if symbols else 0, 4 if symbols else 0)
    head += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, body, body, PAGE)
    head += struct.pack("<IIQQQQQQ", 1, 6, 0, 0x2000, 0x2000, 0, at - 0x2000, PAGE)
    if relro:
        head += struct.pack("<IIQQQQQQ", PT_GNU_RELRO, 4, 0, 0x2000, 0x2000, 0, relro, 1)
    return head + syms + names + shnames + b"".join(heads)


def self_test_programs(eq):
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.dirname(os.path.join(root, PROGRAMS)))
        table, elf = os.path.join(root, PROGRAMS), os.path.join(root, "svc.elf")

        def put(path, *a, **k):
            with open(path, "wb") as f:
                f.write(craft_program(*a, **k))

        def says(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = programs(root, ["aarch64", *args])
            return rc, out.getvalue()

        def red(name, word, *args):
            rc, out = says(*(args or (elf,)))
            eq(name, (rc, word in out), (1, True))

        small, large = [("SMALL", 8192)], [("SMALL", 8192), ("LARGE", 1 << 20)]
        put(elf, small)
        red("a program without a number", "no number recorded")
        eq("record a program", says("--update", elf)[0], 0)
        eq("the recorded number", read_programs(table)[0], {("aarch64", "svc"): (8192, 3, "")})
        eq("a small program passes", says(elf)[0], 0)
        put(elf, small, relro=PADDING_MAX)
        eq("one page of RELRO padding passes", says(elf)[0], 0)
        put(elf, small, relro=2 * PADDING_MAX)
        red("RELRO padding over a page", "only pad RELRO to a page")
        eq("the padding is told apart", relro_padding(elf), 2 * PADDING_MAX)
        put(elf, large)
        red("a program that grew", "grew from 8192 B")
        put(os.path.join(root, "svc.sym"), small)
        eq("an image packed after its link is measured as linked", says(elf)[0], 0)
        os.remove(os.path.join(root, "svc.sym"))
        red("no raise without a reason", "not raised", "--update", elf)
        eq("the number did not go up", read_programs(table)[0]["aarch64", "svc"][0], 8192)
        eq("a raise with a reason", says("--update", "--reason", "a table", elf)[0], 0)
        red("a 1 MiB static without a reason", "static LARGE is 1048576 B")
        put(elf, large, symbols=False)
        red("a 1 MiB static without a name", "no symbols name it")
        put(os.path.join(root, "svc.sym"), large)
        red("the name comes from the .sym", "static LARGE is 1048576 B")
        os.remove(os.path.join(root, "svc.sym"))
        put(elf, large)
        with open(table, "a") as f:
            f.write("static\tsvc\tLARGE\tthe test needs one\n")
        eq("a 1 MiB static with its reason", says(elf)[0], 0)
        put(elf, small)
        red("a static that is gone", "delete its line")
        red("a program that fell", "record it")
        eq("the lower number is taken", (says("--update", elf)[0], read_programs(table)[0]["aarch64", "svc"][:2]), (0, (8192, 3)))
        with open(table) as f:
            kept = [line for line in f if not line.startswith("static\tsvc")]
        with open(table, "w") as f:
            f.writelines(kept)
        other = os.path.join(root, "other.elf")
        put(other, small)
        red("a recorded program left out", "not among the programs given", other)

        cfg = os.path.join(root, "cell.config")

        def preset(*names):
            with open(cfg, "w") as f:
                f.write("".join(f"CONFIG_PRESET_{n}=y\n" for n in names) + "# CONFIG_PRESET_ROBOT is not set\n")

        preset("GENERIC")
        eq("the generic preset has the plain lines", says("--config", cfg, elf)[0], 0)
        preset("SERVER")
        eq("a preset with no line holds its programs to the ISA's", says("--config", cfg, elf)[0], 0)
        put(elf, large)
        red("a preset's program over the ISA's number", "grew from 8192 B zeroed, 3 pages", "--config", cfg, elf)
        red("a preset's program with no number at all", "no number recorded for aarch64 nor aarch64/server", "--config", cfg, other)
        red("no line for a preset without a reason", "not raised", "--config", cfg, "--update", elf)
        put(elf, [])
        eq("a preset does not ask for a lower number", says("--config", cfg, elf)[0], 0)
        eq("a preset never lowers the ISA's number", (says("--config", cfg, "--update", elf)[0], read_programs(table)[0]["aarch64", "svc"]),
           (0, (8192, 3, "a table")))
        put(elf, large)
        with open(table, "a") as f:
            f.write("static\tsvc\tLARGE\tthe test needs one\nx86_64/server\tsvc\t1056768\t260\t4096 tasks\n")
        red("a preset's line on another ISA only", "no number recorded for aarch64/server", "--config", cfg, elf, other)
        eq("the first number of an ISA", says("--config", cfg, "--update", elf)[0], 0)
        eq("the preset's number and why, the generic one as it was",
           {k: v for k, v in read_programs(table)[0].items() if k[0] != "x86_64/server"},
           {("aarch64", "svc"): (8192, 3, "a table"), ("aarch64/server", "svc"): (1056768, 259, "4096 tasks")})
        with open(table, "a") as f:
            f.write("aarch64\tother\t8192\t3\n")
        eq("a program with a number and one held to the ISA's", [w in says("--config", cfg, elf, other)[1] for w in
                                                               ("aarch64/server, 2 programs", "; 1 held to the aarch64 numbers")], [True, True])
        red("a held program left out", "not among the programs given", "--config", cfg, other)
        alone = os.path.join(root, "plain.tsv")
        with open(table) as f, open(alone, "w") as g:
            g.writelines(line for line in f if "/server\t" not in line.split("\t", 1)[0] + "\t")
        red("the table a row names", "grew from 8192 B zeroed, 3 pages to 1056768", "--config", cfg, "--table", alone, elf, other)
        put(other, large)
        red("a static of a program held to the ISA's", "static LARGE is 1048576 B", "--config", cfg, elf, other)
        eq("a preset's own line with its reason", (says("--config", cfg, "--update", "--reason", "server tables", elf, other)[0],
                                                   read_programs(table)[0]["aarch64/server", "other"][2], read_programs(table)[0]["aarch64", "other"]),
           (0, "server tables", (8192, 3, "")))
        put(other, small)
        put(elf, [("SMALL", 8192), ("LARGE", 1 << 21)])
        red("a preset's program that grew", "grew from 1056768 B", "--config", cfg, elf)
        red("no raise in a preset without a reason", "not raised", "--config", cfg, "--update", elf)
        preset("SERVER", "ROBOT")
        try:
            says("--config", cfg, elf)
            eq("two presets", "taken", "refused")
        except SystemExit:
            pass
        for row in ("aarch64/server\tsvc\t1\t1\n", "aarch64/\tsvc\t1\t1\twhy\n", "static\tsvc\tLARGE\t \n", "mips\tsvc\t1\t1\n", "aarch64\tsvc\tx\t1\n", "aarch64\tsvc\t1\t1\n" * 2):
            with open(table, "w") as f:
                f.write(row)
            try:
                read_programs(table)
                eq("a malformed line", row, "refused")
            except SystemExit:
                pass


def self_test():
    fails = []

    def eq(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    sample = ("kernel  :\nsection              size         addr\n.text.boot           4096   2149580800\n"
              ".text             1200000   2149584896\n.text.patch_pool     4096   0\n.rodata            300000   0\n"
              ".srodata               16   0\n.azos_patch            64   0\n.data.ro_after_init  4096   0\n"
              ".data               20000   0\n.bss               900000   0\n.stack              65536   0\n"
              ".rela.dyn            4800   0\n.relro_padding        64   0\n"
              ".debug_info      99999999   0\n.comment              153   0\nTotal            100000000\n")
    eq("groups", parse_size_a(sample), {".text": 1208192, ".rodata": 304816, ".data": 24096, ".bss": 900000})
    eq("tolerance floor", tolerance(1000), 512)
    before = symbol_sizes(nm_rows("0000000000000000 0000000000000010 d a::T (.llvm.1)\n0 0000000000000020 t a::f\n"))
    after = symbol_sizes(nm_rows("0000000000000000 0000000000000030 D a::T (.llvm.2)\n0 0000000000000008 b b::N\n0 0000000000000010 t a::f\n"))
    eq("growth", [l.split() for l in growth_lines(before, after, 5) if l.startswith("  ")],
       [["+32", "16", "->", "48", "a::T"], ["+8", "0", "->", "8", "b::N"]])
    eq("tolerance share", tolerance(1200000), 3000)

    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.dirname(os.path.join(root, BASELINE)))
        sizes = {"k": {".text": 1200000, ".rodata": 300000, ".data": 20000, ".bss": 900000}}

        def go(args):
            old = sys.stdout
            sys.stdout = open(os.devnull, "w")
            try:
                return run(root, args, lambda elf: dict(sizes[elf]))
            except SystemExit:
                return "exit"
            finally:
                sys.stdout.close()
                sys.stdout = old
        eq("no baseline fails", go(["q=k"]), 1)
        eq("update needs a reason", go(["--update", "q=k"]), "exit")
        eq("update", go(["--update", "--reason", "initial baseline", "q=k"]), 0)
        eq("equal passes", go(["q=k"]), 0)
        eq("reason recorded", read_baseline(os.path.join(root, BASELINE))["q"]["reason"], "initial baseline")
        sizes["k"][".text"] += 3000
        eq("growth within tolerance passes", go(["q=k"]), 0)
        # canary: .text grown past the tolerance fails until the baseline moves
        sizes["k"][".text"] += 1
        eq("growth fails", go(["q=k"]), 1)
        eq("growth message", compare(read_baseline(os.path.join(root, BASELINE)), "q", sizes["k"])[0],
           ["q .text: 1200000 -> 1203001 B (+3001, tolerance 3000)"])
        eq("update with reason", go(["--update", "--reason", "new driver", "q=k"]), 0)
        eq("updated passes", go(["q=k"]), 0)
        sizes["k"][".bss"] -= 4096
        eq("shrink is stale", go(["q=k"]), 1)
        eq("shrink is not growth", compare(read_baseline(os.path.join(root, BASELINE)), "q", sizes["k"])[0], [])
        eq("unknown label fails", go(["other=k"]), 1)
        for bad in ("q\t.text\tx\n", "q\t.text\t1\n", "q\t.heap\t1\n"):
            with open(os.path.join(root, BASELINE), "w") as f:
                f.write(bad)
            try:
                read_baseline(os.path.join(root, BASELINE))
                fails.append(f"malformed baseline accepted: {bad!r}")
            except SystemExit:
                pass
    # --memory: crate attribution, the big-object floor, the named buffers.
    nm = nm_rows("80200000 0000000000001000 T azos_net::tcp::send\n"
                 "80300000 0000000000002000 b azos_net::tcp::TCP (.llvm.123)\n"
                 "80400000 0000000000000800 T <azos_mm::pmm::Pmm as core::fmt::Debug>::fmt\n"
                 "80500000 0000000000000400 r .Lanon.7\n"
                 "80600000 00000010 t short\n")
    eq("crate table", crate_lines(nm, 25), [
        "  %-32s %11.1f %11.1f %11.1f %11.1f %11.1f" % ("azos_net", 4.0, 0.0, 0.0, 8.0, 12.0),
        "  %-32s %11.1f %11.1f %11.1f %11.1f %11.1f" % ("azos_mm", 2.0, 0.0, 0.0, 0.0, 2.0),
        "  %-32s %11.1f %11.1f %11.1f %11.1f %11.1f" % ("(unattributed)", 0.0, 1.0, 0.0, 0.0, 1.0),
        "  %-32s %59.1f" % ("symbols, all crates", 15.0)])
    eq("crate table, top 1", crate_lines(nm, 1)[1].split()[:2], ["(2", "more)"])
    eq("big objects", big_lines(nm, 8192), ["  %-68s %11d %11.1f" % ("azos_net::tcp::TCP", 8192, 8.0)])
    eq("big objects floor", big_lines(nm, 8193), [])
    eq("named TCP", named_lines(nm)[0].split()[-2:], ["8192", "8.0"])
    eq("named absent", named_lines(nm)[1].endswith("absent (not linked)"), True)
    eq("named by suffix", named_lines(nm_rows("1 0000000000001000 b azos_sched::scheduler::TASK_STACKS\n"))[1].split()[-2:],
       ["4096", "4.0"])
    self_test_programs(eq)
    eq("gen const", gen_const("pub const RAM_SIZE: usize = 256;\n", "RAM_SIZE"), "256")

    if fails:
        print("size_budget self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("size_budget self-test ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if sys.argv[1:2] == ["--memory"]:
        return memory(sys.argv[2:])
    if sys.argv[1:2] == ["--programs"]:
        return programs(ROOT, sys.argv[2:])
    if sys.argv[1:2] == ["--diff"]:
        return diff(sys.argv[2:])
    return run(ROOT, sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
