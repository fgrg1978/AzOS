#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Ratchets for "the native system is not a Unix". Three counts, each held at
its baseline (tools/lint/native_not_unix.tsv); a rise fails, a fall passes and
asks for `--update`.

  sym    symbols of the USERLAND_NATIVE kernel of each ISA (`llvm-nm -C`) whose
         demangled name carries a Linux-personality, foreign-family or
         fork-engine marker.
         `make native-not-unix` builds the three kernels; with no ELF found the
         symbol part is skipped, unless --require-elf is given.
  bss    bytes of the data symbols (.bss, .data) of those kernels whose name
         carries a marker: the per-task tables of a personality (the signal
         words are 88 B a task slot) held at their baseline.
  control  `control=ELF`, a kernel with the personalities on: every marker of
         CONTROL must find a symbol there and their data must be there, so a
         0 above is the code's absence, not a pattern that matches nothing.
  src    lines of crates/core/{abi,libsys,rt-core,stdrt} (comments stripped, files whose
         path names linux exempt) that spell a Unix concept: signal numbers,
         uid/gid, mode bits, O_* flags, AF_*/SOCK_*, the `128 +` exit code.
  doc    docs that say the native SDK has "no file descriptor numbers" or "no
         errno, no signals" while KILL_SIGNO_MAX or FD_TABLE_LEN exist in the
         tree (they count under `src`, rule doc_claim).
  isize  `pub fn ... -> isize` (or `-> i64`, a tuple led by an `isize`, or a
         `Result<_, isize>`) in libsys, stdrt and rt-core, one count each: the
         errno-as-return-value shape.
  native lines of the native crates, services, tests and kernel (comments
         stripped; paths that name linux, lxrt, lx-sys, posix-compat or lx/emul exempt) that
         spell an errno (`errno` rule: the `Errno` type or an `E*` errno name),
         a Unix verb (`unix_verb`: mmap, munmap, waitpid, getpid, dup, fork,
         kill, ioctl, fcntl called or defined, `MAP_ANON_FD`), a status by
         its number instead of its `Status` name (`status_lit`: a negative
         literal other than -1 compared, matched, a match arm or returned), or
         a descriptor taken for the console (`stdio_fd`: `fd == 1`, `fd == 2`,
         `matches!(fd, 1 | 2)`; a line that tests a canary feature is exempt),
         the personality's names (`personality_word`: an identifier holding
         foreign_, auxv, subreaper, set_clear_tid or getpid, or `fork`), a bare -1 from a
         file-operations seam or an invoke handler (`bare_neg1`: `return -1`, `{ -1 }`,
         `Err(-1)`, `=> -1` in a file that defines FileOps or an invoke function; in the
         syscall handlers, crates/core/syscall/src, every file, and also a -1 handed on,
         compared, matched or kept as an i64), an abi
         field that spells a Unix concept (`abi_unix_field`: `pub uid|gid|mode|umask: ..` in
         crates/core/abi), the POSIX compatibility crate (`posix_import`: any mention of
         `azos_posix_compat`, whatever it is renamed to by `use .. as`). Only the
         exempt compatibility crates (lxrt, linux_rt) may name it; any native program that does, the conformance and benchmark
         images included, is a rise. `posix_control` fails when the
         compatibility crates themselves show no such import, so a pattern
         that matches nothing cannot read as a clean tree.
  posix  lines of the POSIX side that read a native word (the
         ring-3 Linux runtime) which turn it into an errno by
         negating it instead of through the status table (`raw_native`:
         `Errno((-e) as c_int)`, `Errno(e as c_int)`, `neg(-r)`, `-e.code()`).
         Held at 0.

Usage: native_not_unix.py [--update] [--require-elf] [isa=ELF ...] [control=ELF] | --self-test
Environment: LLVM_BIN (directory of llvm-nm), AZOS_OUT (where the kernels are)."""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from out_dir import out_root  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = os.path.join(ROOT, "tools/lint/native_not_unix.tsv")
CRATES = ["crates/core/abi/src", "crates/core/libsys/src", "crates/core/rt-core/src", "crates/core/stdrt/src"]
LIBSYS = "crates/core/libsys/src"
ISIZE_CRATES = {"libsys": LIBSYS, "stdrt": "crates/core/stdrt/src", "rt-core": "crates/core/rt-core/src"}

SYM_DENY = {
    "signal_state": r"signal_state|lifecycle::signal::",
    "fork_copy": r"natfork|foreign_fork|linux_fork",
    "sys_fork": r"sys_fork",
    "fork_regions_to_child": r"fork_regions_to_child",
    "write_linux_stack": r"write_linux_stack",
    "sched::foreign": r"sched::foreign",
    "devfs": r"devfs|DevFs",
    "linux::": r"linux::|azos_linux_abi",
}
SYM_RE = {k: re.compile(v) for k, v in SYM_DENY.items()}
# The markers a kernel with PERSONALITY_LINUX and PERSONALITY_FOREIGN on must show
# (`control=ELF`). `devfs` is gone from every build; the fork helpers and the
# stack writer are inlined into their callers.
CONTROL = ["signal_state", "fork_copy", "sys_fork", "sched::foreign", "linux::"]
DATA_TYPES = set("bBdD")

SRC_RULES = {
    "signal": r"\bsigno\b|\b(?!(?:SIGN|SIGNER_OPS|SIGN_KEX|SIGN_MSG_MAX|SIG_BYTES|SIG_MAX)\b)SIG[A-Z0-9_]+\b",
    "uid_gid": r"\b(?:e?uid|e?gid|UID|GID)\b",
    "mode_bits": r"0o7777|\bS_I[A-Z]+\b",
    "o_flags": r"\bO_[A-Z]+\b",
    "af_sock": r"\bAF_[A-Z0-9]+\b|\bSOCK_[A-Z]+\b",
    "exit_128": r"\b128\s*\+",
    # A pipe end is a PipeEnd; an integer that may be a handle or a pipe belongs to the descriptor layers.
    "pipe_token": r"\bis_token\b|\btoken_of\b",
}
SRC_RE = {k: re.compile(v) for k, v in SRC_RULES.items()}
NATIVE_ROOTS = ["crates/core", "kernel/src", "micro/src", "userspace/services", "userspace/tests",
                "userspace/lib", "userspace/bench", "userspace/drivers"]
NATIVE_EXEMPT = re.compile(r"linux|lxrt|lx-sys|posix-compat|lx/emul|/vendor/|(?<!/userspace)/tests/|/benches/")
ERRNO_NAMES = ("PERM|NOENT|SRCH|INTR|IO|BADF|CHILD|AGAIN|NOMEM|ACCES|FAULT|BUSY|EXIST|NODEV|NOTDIR|ISDIR|"
               "INVAL|MFILE|NOSPC|ROFS|PIPE|NOSYS|NAMETOOLONG|NOTEMPTY|TIMEDOUT|CANCELED|NOTOWNER|CAPKIND|"
               "CAPPERMS|CAPSTALE|TOPOLOGY|SAFETY|AUTH|REPLAY|OTASIG|ROLLBACK|QUOTA|ABIVERSION|PEERDIED|"
               "REVOKED|NOSENDERS|MSGFORM|DEADLINE|RTPROXY|EOF|PURGED|ADMIT|WOULDBLOCK|NOTTY|SPIPE|RANGE|DEADLK")
NATIVE_RULES = {
    "errno": r"\bErrno\b|\bE(?:" + ERRNO_NAMES + r")\b",
    "unix_verb": r"\b(?:fn\s+|::)(?:mmap|munmap|waitpid|getpid|dup|fork|kill|ioctl|fcntl)\s*[(<]|\bMAP_ANON_FD\b",
    "status_lit": r"(?:==|!=|=>|\breturn|\bErr\()\s*-\(?(?!1\b)\d+\b|(?<![\w)\]])-(?!1\b)\d+\s*=>",
    "stdio_fd": r"\bfd\s*==\s*[12]\b|\bmatches!\(\s*fd\s*,\s*[12]\s*\|\s*[12]\s*\)",
}
NATIVE_RULES["personality_word"] = (r"foreign_|auxv|subreaper|set_clear_tid|getpid|\bfork\b", re.I)
# A wait for whichever child ends first: a native program waits for what it started by its handle.
NATIVE_RULES["wait_any"] = r"\breap_any\b"
NATIVE_RULES["bare_neg1"] = r"\breturn\s+-1\b|\{\s*-1\s*\}|\bErr\(-1\)|=>\s*-1\b"
NATIVE_RULES["abi_unix_field"] = r"^\s*pub\s+(?:e?uid|e?gid|mode|umask)\s*:"
ABI_SRC = "crates/core/abi/src/"
HANDLERS = "crates/core/syscall/src/"
# `unwrap_or(-1)` prints a missing CPU number: not a refusal.
HANDLER_NEG1 = re.compile(r"\breturn\s+-1\b|\{\s*-1\s*\}|(?<!unwrap_or)\(-1\)|=>\s*-1\b|(?<![\w)\]])-1\s+(?:if\b[^=]*)?=>|"
                          r"[=!]=\s*-1\b|-1i64\b|:\s*i64\s*=\s*-1\b")
NEG1_SCOPE = re.compile(r"\btrait\s+FileOps\b|\bimpl\b[^{;]*\bFileOps\s+for\b|\bfn\s+\w*invoke\w*\s*[(<]")
POSIX_IMPORT = re.compile(r"\bazos_posix_compat\b")
CANARY_LINE = re.compile(r'feature\s*=\s*"[\w-]+-canary"')
NATIVE_RE = {k: re.compile(*v) if isinstance(v, tuple) else re.compile(v) for k, v in NATIVE_RULES.items()}
POSIX_ROOTS = ["userspace/lib/linux_rt/src"]
POSIX_RULES = {
    "raw_native": r"\bErrno\(\s*\(?\s*-|\bErrno\(\s*[a-z_]\w*\s+as\s+c_int\s*\)|\bneg\(\s*-|(?<!errno_of\()(?<!errno_from_native\()-\(?\s*[a-z_]\w*\.code\(\)",
}
POSIX_RE = {k: re.compile(v) for k, v in POSIX_RULES.items()}
ISIZE_RE = re.compile(
    r"\bpub\s+(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\b(?:[^{;\[]|\[[^\]]*\])*?\)\s*->\s*"
    r"(?:isize\b|i64\b|\(\s*isize\s*,|Result<(?:[^{;\[]|\[[^\]]*\])*?,\s*isize\s*>)", re.S)

ISA_ELF = {
    "riscv64": ("native-riscv64", "riscv64imac-unknown-none-elf"),
    "x86_64": ("size-microvm/x86_64", "x86_64-unknown-none"),
    "aarch64": ("size-microvm/aarch64", "aarch64-unknown-none-softfloat"),
}


def llvm_nm():
    d = os.environ.get("LLVM_BIN")
    if not d:
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True,
                                 text=True, cwd=ROOT).stdout.strip()
        host = [l.split(": ", 1)[1] for l in subprocess.run(
            ["rustc", "-vV"], check=True, capture_output=True, text=True, cwd=ROOT).stdout.splitlines()
            if l.startswith("host: ")][0]
        d = os.path.join(sysroot, "lib", "rustlib", host, "bin")
    tool = os.path.join(d, "llvm-nm")
    if not os.access(tool, os.X_OK):
        raise SystemExit(f"native_not_unix: no llvm-nm in {d} (rustup component add llvm-tools-preview, or set LLVM_BIN)")
    return tool


def azos_out():
    return os.environ.get("AZOS_OUT") or out_root(ROOT)


def default_elfs():
    OUT = azos_out()
    return {isa: os.path.join(OUT, "target", d, t, "release", "kernel") for isa, (d, t) in ISA_ELF.items()}


def nm_fields(line):
    """An `llvm-nm -C -S --defined-only` line -> (size, type, name); a line
    without a size (`llvm-nm` without -S, an absolute symbol) has size 0."""
    f = line.split(None, 3)
    if len(f) == 4 and len(f[2]) == 1:
        try:
            return int(f[1], 16), f[2], f[3]
        except ValueError:
            pass
    f = line.split(None, 2)
    if len(f) == 3 and len(f[1]) == 1:
        return 0, f[1], f[2]
    return None


def marked(name):
    return any(rx.search(name) for rx in SYM_RE.values())


def sym_counts(nm_text):
    """`llvm-nm -C [-S] --defined-only` lines -> {pattern: symbols whose name matches}."""
    out = {k: 0 for k in SYM_DENY}
    for line in nm_text.splitlines():
        f = nm_fields(line)
        if not f:
            continue
        for k, rx in SYM_RE.items():
            if rx.search(f[2]):
                out[k] += 1
    return out


def bss_bytes(nm_text):
    """Bytes of the data symbols (.bss, .data) whose name carries a marker."""
    n = 0
    for line in nm_text.splitlines():
        f = nm_fields(line)
        if f and f[1] in DATA_TYPES and marked(f[2]):
            n += f[0]
    return n


def elf_nm(elf):
    r = subprocess.run([llvm_nm(), "-C", "-S", "--defined-only", elf], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"native_not_unix: llvm-nm {elf} failed: {r.stderr.strip()}")
    return r.stdout


def control_misses(nm_text):
    """What a kernel with the personalities on must show and does not."""
    got = sym_counts(nm_text)
    miss = [f"marker {k} finds no symbol" for k in CONTROL if got[k] == 0]
    if bss_bytes(nm_text) == 0:
        miss.append("no marked data symbol")
    return miss


def strip_comment(line):
    i = line.find("//")
    return line if i < 0 else line[:i]


def src_counts(root, crates=CRATES):
    """{(file, rule): lines} over the crates' .rs files; linux-named paths are exempt."""
    out = {}
    for c in crates:
        for d, _, files in os.walk(os.path.join(root, c)):
            for f in sorted(files):
                p = os.path.join(d, f)
                rel = os.path.relpath(p, root)
                if not f.endswith(".rs") or "linux" in rel.lower():
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        code = strip_comment(line)
                        for k, rx in SRC_RE.items():
                            if rx.search(code):
                                out[(rel, k)] = out.get((rel, k), 0) + 1
    return out


def posix_counts(root, roots=POSIX_ROOTS):
    """{(file, "raw_native"): lines} over the POSIX side's .rs files."""
    out = {}
    for c in roots:
        for d, _, files in os.walk(os.path.join(root, c)):
            for f in sorted(files):
                p = os.path.join(d, f)
                if not f.endswith(".rs"):
                    continue
                rel = os.path.relpath(p, root)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        code = strip_comment(line)
                        for k, rx in POSIX_RE.items():
                            if rx.search(code):
                                out[(rel, k)] = out.get((rel, k), 0) + 1
    return out


DOC_RE = re.compile(r"[Nn]o file descriptor numbers|no `errno`, no signals")
DOC_ROOTS = ["ARCHITECTURE.md", "README.md", "Documentation", "sdk"]
DOC_FACTS = {"KILL_SIGNO_MAX": "crates/core/abi/src", "FD_TABLE_LEN": "crates/core/libsys/src"}


def native_counts(root, roots=NATIVE_ROOTS):
    """{(file, rule): lines} for the NATIVE_RULES and the posix_import rule."""
    out = {}
    for c in roots:
        for d, _, files in os.walk(os.path.join(root, c)):
            for f in sorted(files):
                p = os.path.join(d, f)
                rel = os.path.relpath(p, root)
                if not f.endswith(".rs") or NATIVE_EXEMPT.search("/" + rel.lower()):
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    code_lines = [strip_comment(line) for line in fh]
                text = "".join(code_lines)
                skip = set()
                handler = rel.startswith(HANDLERS)
                if handler or not NEG1_SCOPE.search(text):
                    skip.add("bare_neg1")
                if not rel.startswith(ABI_SRC):
                    skip.add("abi_unix_field")
                for code in code_lines:
                    if handler and HANDLER_NEG1.search(code):
                        out[(rel, "bare_neg1")] = out.get((rel, "bare_neg1"), 0) + 1
                    for k, rx in NATIVE_RE.items():
                        if k in skip or (k == "stdio_fd" and CANARY_LINE.search(code)):
                            continue
                        if rx.search(code):
                            out[(rel, k)] = out.get((rel, k), 0) + 1
                n = len(POSIX_IMPORT.findall(text))
                if n:
                    out[(rel, "posix_import")] = n
    return out


def posix_control(root, roots=POSIX_ROOTS + ["userspace/services/lxrt"]):
    """Imports of the POSIX module the compatibility crates make: the control of
    `posix_import`, which has to find them where they are."""
    n = 0
    for c in roots:
        for d, _, files in os.walk(os.path.join(root, c)):
            for f in files:
                if f.endswith(".rs"):
                    with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
                        n += len(POSIX_IMPORT.findall("".join(strip_comment(l) for l in fh)))
    return n


def doc_counts(root, doc_roots=DOC_ROOTS, facts=DOC_FACTS):
    """{(file, "doc_claim"): lines} while the facts that contradict the claim exist."""
    def exists(name, d):
        for dd, _, fs in os.walk(os.path.join(root, d)):
            for f in fs:
                if f.endswith(".rs") and name in open(os.path.join(dd, f), encoding="utf-8", errors="replace").read():
                    return True
        return False
    if not any(exists(n, d) for n, d in facts.items()):
        return {}
    out = {}
    for r in doc_roots:
        p = os.path.join(root, r)
        paths = [p] if os.path.isfile(p) else [os.path.join(d, f) for d, _, fs in os.walk(p) for f in fs]
        for q in sorted(paths):
            if q.endswith(".md"):
                n = sum(1 for l in open(q, encoding="utf-8", errors="replace") if DOC_RE.search(l))
                if n:
                    out[(os.path.relpath(q, root), "doc_claim")] = n
    return out


def isize_counts(root, crates=ISIZE_CRATES):
    """{(crate,): count} of the public signatures that return a status as a signed word."""
    out = {}
    for name, rel in crates.items():
        n = 0
        for d, _, files in os.walk(os.path.join(root, rel)):
            for f in files:
                if f.endswith(".rs"):
                    with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
                        text = "".join(strip_comment(l) + "\n" for l in fh.read().splitlines())
                    n += len(ISIZE_RE.findall(text))
        out[(name,)] = n
    return out


def read_baseline(path=BASELINE):
    sym, src, isz = {}, {}, {}
    if not os.path.exists(path):
        return sym, src, isz
    with open(path, encoding="utf-8") as baseline:
        lines = baseline.readlines()
    for line in lines:
        f = line.rstrip("\n").split("\t")
        if line.startswith("#") or len(f) < 3:
            continue
        if f[0] == "sym" and len(f) == 4:
            sym[(f[1], f[2])] = int(f[3])
        elif f[0] == "bss" and len(f) == 3:
            sym[(f[1], "bss")] = int(f[2])
        elif f[0] == "src" and len(f) == 4:
            src[(f[1], f[2])] = int(f[3])
        elif f[0] == "isize":
            isz[(f[1],)] = int(f[2])
    return sym, src, isz


HEADER = """# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Baseline of tools/lint/native_not_unix.py. Counts may only fall; after a fall,
# `python3 tools/lint/native_not_unix.py --update [isa=ELF ...]` locks it in.
# kind	key	key	count   (sym: isa, symbol marker | bss: isa, bytes | src: file, rule | isize: crate, count)
"""


def write_baseline(sym, src, isz, path=BASELINE):
    lines = [HEADER]
    for (isa, k), n in sorted(sym.items()):
        if k == "bss":
            lines.append(f"bss\t{isa}\t{n}\n")
        else:
            lines.append(f"sym\t{isa}\t{k}\t{n}\n")
    for (f, k), n in sorted(src.items()):
        lines.append(f"src\t{f}\t{k}\t{n}\n")
    for (name,), n in sorted(isz.items()):
        lines.append(f"isize\t{name}\t{n}\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(lines))


def compare(cur, base, what):
    """-> (rises, falls) as message lists; a key absent from the baseline has baseline 0."""
    rises, falls = [], []
    for k in sorted(set(cur) | set(base)):
        c, b = cur.get(k, 0), base.get(k, 0)
        if c > b:
            rises.append(f"{what} {' '.join(k)}: {b} -> {c}")
        elif c < b:
            falls.append(f"{what} {' '.join(k)}: {b} -> {c}")
    return rises, falls


def collect_syms(elfs, require):
    cur, missing = {}, []
    for isa, elf in sorted(elfs.items()):
        if not os.path.exists(elf):
            missing.append(isa)
            continue
        text = elf_nm(elf)
        for k, n in sym_counts(text).items():
            cur[(isa, k)] = n
        cur[(isa, "bss")] = bss_bytes(text)
    return cur, missing


def self_test():
    import tempfile
    bad = []
    nm = "\n".join([
        "0000000080001000 T azos_syscall::natfork::fork_task",
        "0000000080001010 T azos_syscall::handlers::sys_fork",
        "0000000080001020 T azos_syscall::handlers::fork_regions_to_child",
        "0000000080001030 T azos_sched::spawn::write_linux_stack",
        "0000000080001040 T azos_sched::foreign::step",
        "0000000080001050 T azos_fs::devfs::lookup",
        "0000000080001060 T azos_linux_abi::linux::dispatch",
        "0000000080001070 b azos_sched::scheduler::lifecycle::signal::PENDING",
        "0000000080001080 T azos_sched::signal_state::work_pending",
        "0000000080001090 T azos_sched::scheduler::schedule",
    ])
    got = sym_counts(nm)
    for k, n in got.items():
        if n < 1:
            bad.append(f"canary: marker {k} not found in a symbol that carries it")
    if sym_counts("0000000080001090 T azos_sched::scheduler::schedule")["fork_copy"]:
        bad.append("clean symbol counted")
    if sym_counts("0000000080001000 T azos_syscall::foreign_fork::child_setup")["fork_copy"] != 1:
        bad.append("the foreign fork's module is not the fork_copy marker")
    sized = "\n".join([
        "0000000080002000 0000000000000a00 B azos_sched::scheduler::lifecycle::signal::PENDING",
        "0000000080003000 0000000000000100 d azos_sched::signal_state::TABLE",
        "0000000080004000 0000000000000040 T azos_sched::signal_state::work",
        "0000000080005000 0000000000001000 B azos_sched::scheduler::TASKS",
        "0000000080006000 b azos_sched::scheduler::lifecycle::signal::NOSIZE",
    ])
    if bss_bytes(sized) != 0xa00 + 0x100:
        bad.append(f"bss: {bss_bytes(sized):#x} != 0xb00 (marked data only, code and unmarked data out)")
    if sym_counts(sized)["signal_state"] != 4:
        bad.append(f"sized nm lines: signal_state {sym_counts(sized)['signal_state']} != 4")
    if control_misses(nm + "\n" + sized):
        bad.append(f"control: a personality kernel misses {control_misses(nm + chr(10) + sized)}")
    if not control_misses("0000000080001090 T azos_sched::scheduler::schedule"):
        bad.append("control: a native kernel passed as the personality one")
    r, f = compare({("riscv64", "bss"): 2816}, {("riscv64", "bss"): 0}, "sym")
    if len(r) != 1:
        bad.append("bss ratchet: the signal tables back in did not rise")
    with tempfile.TemporaryDirectory() as t:
        for rel, text in {
            "crates/core/abi/src/a.rs": "pub const SIGKILL: u32 = 9;\nlet x = 128 + signo; // uid here\nconst O_CREAT: u32 = 0o100;\nlet pending = SIGNALLED;\n",
            "crates/core/abi/src/linux_compat.rs": "pub const SIGTERM: u32 = 15;\n",
            "crates/core/abi/src/k.rs": "let ops = op::SIGN | op::SIGN_KEX | SIGNER_OPS;\nlet sizes = (SIG_BYTES, SIGN_MSG_MAX);\n",
            "crates/core/libsys/src/lib.rs": "pub fn a() -> isize { 0 }\npub unsafe fn b(\n    x: usize,\n) -> isize { 0 }\npub fn c() -> usize { 0 }\n// pub fn d() -> isize\n",
            "crates/core/stdrt/src/n.rs": "let s = AF_INET; let m = S_IFREG | 0o7777;\nlet g = gid;\nif pipe::is_token(h) {}\n",
        }.items():
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            open(os.path.join(t, rel), "w").write(text)
        s = src_counts(t)
        want = {("crates/core/abi/src/a.rs", "signal"): 3, ("crates/core/abi/src/a.rs", "exit_128"): 1,
                ("crates/core/abi/src/a.rs", "o_flags"): 1, ("crates/core/stdrt/src/n.rs", "af_sock"): 1,
                ("crates/core/stdrt/src/n.rs", "mode_bits"): 1, ("crates/core/stdrt/src/n.rs", "uid_gid"): 1,
                ("crates/core/stdrt/src/n.rs", "pipe_token"): 1}
        if s != want:
            bad.append(f"source lint: {s} != {want}")
        if isize_counts(t)[("libsys",)] != 2:
            bad.append(f"isize count {isize_counts(t)[('libsys',)]} != 2 (multi-line, unsafe, comment, other return)")
        os.makedirs(os.path.join(t, "crates/core/rt-core/src"), exist_ok=True)
        open(os.path.join(t, "crates/core/rt-core/src/t.rs"), "w").write(
            "pub fn a() -> i64 { 0 }\npub fn b() -> (isize, [u64; 4]) { (0, [0; 4]) }\n"
            "pub fn c() -> Result<u8, isize> { Ok(0) }\npub fn d() -> Result<u8, Status> { Ok(0) }\n")
        if isize_counts(t)[("rt-core",)] != 3:
            bad.append(f"isize shapes {isize_counts(t)[('rt-core',)]} != 3 (i64, tuple, Result<_, isize>; not Result<_, Status>)")
    with tempfile.TemporaryDirectory() as t:
        for rel, text in {
            "crates/core/syscall/src/a.rs": "return Errno::EINVAL.to_syscall_ret();\nif r == -11 { }\n=> -1,\n// EBUSY\n",
            "crates/core/syscall/src/w.rs": "if fd == 1 || fd == 2 { }\nif matches!(fd, 1 | 2) { }\nif cfg!(feature = \"x-canary\") && fd == 1 { }\nif fd == 12 { }\n",
            "crates/core/libsys/src/m.rs": "pub fn mmap(a: u64) -> isize { sys::waitpid(1) }\nconst MAP_ANON_FD: u64 = 0;\n",
            "userspace/services/x/src/main.rs": "let r = Status::Busy.to_syscall_ret();\nfn mmap_region() {}\n",
            "crates/core/linux-abi/src/lib.rs": "pub const EINVAL: i64 = 22;\nfn mmap(\n",
            "userspace/services/lxrt/src/main.rs": "Errno::EPERM\n",
            "userspace/tests/t/src/main.rs": "if rc != -13 { }\nmatch r { -22 => 0, -1 => 1, x => x - 2 }\n",
            "crates/core/idl/tests/roundtrip.rs": "Errno::EPERM\n",
            "userspace/services/y/src/main.rs":
                "use azos_posix_compat as posix;\nlet r = azos_posix_compat::stat_at(d, n);\n"
                "let q = posix::file_read_typed(h, b);\nuse azos_posix_compat::{self, file_read_typed};\n"
                "// azos_posix_compat::file_read_typed\nlet fine = sys::fs::stat_at(d, n);\n",
            "userspace/services/lxrt/src/posix.rs": "azos_posix_compat::file_read_typed(h, b);\n",
            "userspace/lib/linux_rt/src/a.rs": "azos_posix_compat::mkdir_at(d, n);\n",
            "userspace/tests/captest/src/main.rs": "azos_posix_compat::mkdir_at(root, n);\n",
        }.items():
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            open(os.path.join(t, rel), "w").write(text)
        n = native_counts(t)
        want = {("crates/core/syscall/src/a.rs", "errno"): 1, ("crates/core/syscall/src/a.rs", "status_lit"): 1,
                ("crates/core/syscall/src/a.rs", "bare_neg1"): 1,
                ("crates/core/syscall/src/w.rs", "stdio_fd"): 2,
                ("crates/core/libsys/src/m.rs", "unix_verb"): 2, ("userspace/tests/t/src/main.rs", "status_lit"): 2,
                ("userspace/services/y/src/main.rs", "posix_import"): 3,
                ("userspace/tests/captest/src/main.rs", "posix_import"): 1}
        if n != want:
            bad.append(f"native lint: {n} != {want}")
        if not compare(n, {k: v for k, v in n.items() if k[1] != "posix_import"}, "src")[0]:
            bad.append("posix import: a native program naming azos_posix_compat did not rise")
        if posix_control(t) != 2:
            bad.append(f"posix control: {posix_control(t)} != 2 (lxrt and linux_rt imports)")
    with tempfile.TemporaryDirectory() as t:
        for rel, text in {
            "crates/core/syscall/src/p.rs": "fn foreign_fork() {}\nlet a = AT_AUXV_X; let b = set_clear_tid(0);\nlet c = SYS_GETPID; fork();\nlet fine = forked + prefork;\n// subreaper\n",
            "userspace/services/sh/src/w.rs": "while let Ok(_) = sys::domain::reap_any(0) {}\nsys::domain::wait(d, 0);\n",
            "crates/core/syscall/src/fo.rs": "impl FileOps for K {\n  fn a(&self) -> i64 { -1 }\n  fn b(&self) -> i64 { return -1; }\n  fn c(&self) -> Result<u8, i64> { Err(-1) }\n  fn d(&self) -> i64 { -2 }\n}\n",
            "crates/core/syscall/src/plain.rs": "fn a() -> i64 { -1 }\nreturn SpawnEx::Failed(-1);\n        -1 if gone(fd) => 0,\nif n == -1 && ended() {}\n"
                                                "let mut r = -1i64;\nconst E: i64 = -1;\nlet pin = cpu.map_or(-1, |c| c);\nlet at = pin.unwrap_or(-1);\n"
                                                "let file = Open { fd: -1 };\nlet e = REFUSED; // -1\nlet n = len -1;\n",
            "crates/core/ipc/src/plain.rs": "fn a() -> i64 { -1 }\n",
            "crates/core/abi/src/s.rs": "pub struct S {\n    pub uid: u32,\n    pub mode: u16,\n    pub modes: u16,\n    pub id: u32,\n}\n",
            "kernel/src/s.rs": "pub struct S {\n    pub mode: u16,\n}\n",
            "crates/core/syscall/src/linux_p.rs": "fn foreign_fork() {}\n",
        }.items():
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            open(os.path.join(t, rel), "w").write(text)
        n = native_counts(t)
        want = {("crates/core/syscall/src/p.rs", "personality_word"): 3,
                ("userspace/services/sh/src/w.rs", "wait_any"): 1,
                ("crates/core/syscall/src/fo.rs", "bare_neg1"): 3,
                ("crates/core/syscall/src/plain.rs", "bare_neg1"): 6,
                ("crates/core/abi/src/s.rs", "abi_unix_field"): 2}
        if n != want:
            bad.append(f"essence lint: {n} != {want}")
        if not compare(n, {}, "src")[0]:
            bad.append("essence lint: a planted violation did not rise")
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "userspace/lib/linux_rt/src"))
        open(os.path.join(t, "userspace/lib/linux_rt/src/a.rs"), "w").write("let r = azos_libsys::stat_at(d, n);\n")
        if posix_control(t) != 0:
            bad.append("posix control: a compatibility crate with no posix import counted one")
    with tempfile.TemporaryDirectory() as t:
        for rel, text in {
            "userspace/lib/linux_rt/src/a.rs":
                "let e = f().map_err(|e| Errno((-e) as c_int))?;\nErr(e) => Err(Errno(e as c_int)),\n"
                "Errno(pure::errno_of_native(ret) as c_int)\nlet x = f().map_err(errno_of)?;\n// Errno((-e) as c_int)\n",
            "userspace/lib/linux_rt/src/lib.rs":
                "return neg(-r);\nlet e = -(s.code() as i64);\nreturn neg(le::EAGAIN);\nlx::errno_from_native(r, le::EIO)\n"
                "Err(errno_of(-(e.code() as isize)))\n",
        }.items():
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            open(os.path.join(t, rel), "w").write(text)
        n = posix_counts(t)
        want = {("userspace/lib/linux_rt/src/a.rs", "raw_native"): 2,
                ("userspace/lib/linux_rt/src/lib.rs", "raw_native"): 2}
        if n != want:
            bad.append(f"posix lint: {n} != {want}")
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "crates/core/abi/src"))
        open(os.path.join(t, "crates/core/abi/src/u.rs"), "w").write("pub const KILL_SIGNO_MAX: u64 = 31;\n")
        open(os.path.join(t, "ARCHITECTURE.md"), "w").write("There are no file descriptor numbers here.\nfine\n")
        if doc_counts(t) != {("ARCHITECTURE.md", "doc_claim"): 1}:
            bad.append(f"doc lint: {doc_counts(t)}")
        open(os.path.join(t, "crates/core/abi/src/u.rs"), "w").write("\n")
        if doc_counts(t):
            bad.append("doc claim counted with no contradicting fact")
    r, f = compare({("a", "x"): 3, ("b", "x"): 1}, {("a", "x"): 2, ("b", "x"): 2, ("c", "x"): 1}, "t")
    if len(r) != 1 or len(f) != 2:
        bad.append(f"ratchet: rises={r} falls={f}")
    if bad:
        print("native_not_unix self-test: " + "; ".join(bad))
        return 1
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    update = "--update" in argv
    require = "--require-elf" in argv
    given = dict(a.split("=", 1) for a in argv if "=" in a and not a.startswith("-"))
    control = given.pop("control", None)
    elfs = given or default_elfs()
    bsym, bsrc, bisz = read_baseline()
    cur_sym, missing = collect_syms(elfs, require)
    cur_src = src_counts(ROOT)
    cur_src.update(doc_counts(ROOT))
    cur_src.update(native_counts(ROOT))
    cur_src.update(posix_counts(ROOT))
    cur_isz = isize_counts(ROOT)
    if not update and posix_control(ROOT) == 0:
        print("native_not_unix: posix_control: no compatibility crate imports azos_posix_compat; the posix_import pattern matches nothing")
        return 1
    if update:
        sym = {k: v for k, v in bsym.items() if k[0] in missing}
        sym.update(cur_sym)
        write_baseline(sym, cur_src, cur_isz)
        print(f"native_not_unix: baseline written ({len(sym)} sym, {len(cur_src)} src, isize {sum(cur_isz.values())})")
        return 0
    rises, falls = [], []
    r, f = compare(cur_src, bsrc, "src")
    rises += r
    falls += f
    r, f = compare(cur_isz, bisz, "isize")
    rises += r
    falls += f
    if missing and require:
        rises.append("no native kernel ELF for " + ", ".join(missing) + " (make native-not-unix)")
    if control:
        if not os.path.exists(control):
            rises.append(f"no control kernel ELF {control}")
        else:
            rises += [f"control {control}: {m}" for m in control_misses(elf_nm(control))]
    r, f = compare(cur_sym, {k: v for k, v in bsym.items() if k[0] not in missing}, "sym")
    rises += r
    falls += f
    if rises:
        print("native_not_unix: the native system grew Unix-shaped:")
        for m in rises:
            print("  " + m)
        return 1
    note = f" (symbols skipped for {', '.join(missing)}: no kernel built)" if missing else ""
    if falls:
        print(f"native_not_unix: {len(falls)} count(s) fell; run --update to lock them in{note}")
    else:
        print("native_not_unix: ok" + note)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
