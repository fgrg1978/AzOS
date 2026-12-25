#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The binary side of tools/lint/vdso_entry_lint.py: no native image the last build bound traps itself.

The image tables the build writes (`$AZOS_OUT/build/image_hashes*.rs` and `build/board/`,
userspace/image_hashes.py) name every image of the configured set with the SHA-256 the kernel
binds. Each listed ELF whose bytes still have that digest, and SYSIMG.ELF and STDIMG.ELF when a
table binds them, is disassembled with llvm-objdump; an executable section's instruction that is a trap
fails: riscv64 `ecall`, aarch64 `svc`, x86_64 `syscall`, `sysenter`, `int $0x80`, matched by
mnemonic and by the encoding of the decoded instruction (bytes inside another one never count).

EXEMPT names the images built from a source exception of vdso_entry_lint.ALLOWED; they are not
scanned, and an exemption whose source exception is gone fails.

    vdso_image_trap_scan.py [--build DIR] [--objdump PATH|none]
    vdso_image_trap_scan.py --self-test [--objdump PATH|none]

Exit 0: an image of every ISA scanned and none traps. 1: a trap, or an image that cannot be
read. 3: SKIP (no table, an ISA with no image, no llvm-objdump, or bytes the table does not
bind), never a pass.
"""

import concurrent.futures
import glob
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../lib"))
sys.path.insert(0, HERE)
import azos_tools  # noqa: E402,F401
from out_dir import out_root  # noqa: E402
import stack_frames  # noqa: E402
import vdso_entry_lint  # noqa: E402

SKIP = 3
ISAS = {243: "riscv64", 183: "aarch64", 62: "x86_64"}
EXEMPT = {
    "ABICHILD.ELF": "userspace/tests/abichild/src/main.rs",
    "ABITEST.ELF": "userspace/tests/abitest/src/syscall_entry.rs",
    "CAPTEST.ELF": "userspace/tests/captest/src/main.rs",
    "VSBENCH.ELF": "userspace/bench/vsbench/src/abi_linux.rs",
    "LXHELLO.ELF": "userspace/tests/lxhello/lxhello.c",
}
ROW_PATH = re.compile(r"^\s+// (.+)$")
ROW = re.compile(r'\("([A-Z0-9_]+\.ELF)", \[([^\]]*)\]\)')
SYSIMAGES = {"SYSIMAGE": "SYSIMG.ELF", "STDIMAGE": "STDIMG.ELF"}
SYSIMAGE = re.compile(r"(SYSIMAGE|STDIMAGE)_SHA256: Option<\[u8; 32\]> = Some\(\[([^\]]*)\]\)")
HEX = re.compile(r"[0-9a-f]+")
X86_PREFIX = set(range(0x40, 0x50)) | {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}
X86_TRAPS = (b"\x0f\x05", b"\x0f\x34", b"\xcd\x80")
HINTS = {"riscv64": ("73", "ecall"), "aarch64": ("d4", "svc"), "x86_64": ("0f 05", "0f 34", "cd 80", "sys", "int")}


def exemption_errors(allowed=None):
    allowed = vdso_entry_lint.ALLOWED if allowed is None else allowed
    return [f"EXEMPT {name}: {src} is no exception of vdso_entry_lint.ALLOWED any more: drop the exemption"
            for name, src in sorted(EXEMPT.items()) if not allowed.get(src)]


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).digest()


def digest(body):
    return bytes(int(b, 16) for b in body.split(","))


def read_table(path):
    """`([(name, elf path, digest)], {system image: digest})` of an image table."""
    rows, last, shared = [], None, {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = ROW_PATH.match(line)
            if m:
                last = m.group(1).strip()
                continue
            m = ROW.search(line)
            if m and last:
                rows.append((m.group(1), last, digest(m.group(2))))
                last = None
            m = SYSIMAGE.search(line)
            if m:
                shared[SYSIMAGES[m.group(1)]] = digest(m.group(2))
    return rows, shared


def collect(build):
    """`(tables, [(name, path)], skips, exempt rows)`: the bound images of every table under `build`, once each."""
    tables = sorted(glob.glob(os.path.join(build, "image_hashes*.rs")) + glob.glob(os.path.join(build, "board", "image_hashes*.rs")))
    images, seen, skips, exempt = [], set(), [], 0
    for t in tables:
        rows, shared = read_table(t)
        dirs = sorted({os.path.dirname(p) for _, p, _ in rows})
        for image, want in shared.items():
            near = [os.path.join(d, image) for d in dirs]
            hit = next((p for p in near if os.path.isfile(p) and sha256(p) == want), None)
            if hit:
                rows.append((image, hit, want))
            else:
                skips.append(f"SKIP {t}: binds a {image} that is not beside its images (rebuild)")
        for name, path, want in rows:
            if name in EXEMPT:
                exempt += 1
            elif not os.path.isfile(path):
                skips.append(f"SKIP {name}: {path} is gone (rebuild)")
            elif sha256(path) != want:
                skips.append(f"SKIP {name}: {path} is not the bytes {os.path.basename(t)} binds (rebuild)")
            elif path not in seen:
                seen.add(path)
                images.append((name, path))
    return tables, images, skips, exempt


def elf_isa(path):
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        return None
    return ISAS.get(struct.unpack_from("<H", head, 18)[0])


def decode(line):
    """`(addr, bytes in memory order, mnemonic, operands)` of an instruction line, else None."""
    head, sep, rest = line.partition(":")
    addr = head.strip()
    if not sep or not addr or not HEX.fullmatch(addr):
        return None
    raw, _, asm = rest.partition("\t")
    toks = raw.split()
    if not toks or not all(HEX.fullmatch(t) and len(t) % 2 == 0 for t in toks):
        return None
    if all(len(t) == 2 for t in toks):
        code = bytes(int(t, 16) for t in toks)
    else:
        code = b"".join(int(t, 16).to_bytes(len(t) // 2, "little") for t in toks)
    words = asm.split(None, 1)
    return addr, code, (words[0] if words else ""), (words[1].strip() if len(words) > 1 else "")


def is_trap(isa, code, mn, ops):
    if mn.startswith("."):
        return False
    if isa == "riscv64":
        return mn == "ecall" or code == b"\x73\x00\x00\x00"
    if isa == "aarch64":
        return mn == "svc" or (len(code) == 4 and int.from_bytes(code, "little") & 0xFFE0001F == 0xD4000001)
    i = 0
    while i < len(code) and code[i] in X86_PREFIX:
        i += 1
    if mn in ("syscall", "sysenter") or code[i:i + 2] in X86_TRAPS:
        return True
    return mn == "int" and ops.lstrip("$").lower() in ("0x80", "128")


def scan_listing(isa, lines):
    """`(instructions seen, [trap lines])` of an llvm-objdump -d listing; counting stops after the first."""
    seen, fn, hits = 0, "?", []
    hints = HINTS[isa]
    for line in lines:
        line = line.rstrip("\n")
        if line.endswith(">:"):
            fn = line[line.find("<") + 1:-2]
            continue
        if seen and not any(h in line for h in hints):
            continue
        d = decode(line)
        if not d:
            continue
        seen = 1
        addr, code, mn, ops = d
        if is_trap(isa, code, mn, ops):
            hits.append(f"0x{addr} <{fn}>: {mn} {ops}".rstrip())
    return seen, hits


def find_objdump(arg):
    if arg == "none":
        return None
    if arg:
        return arg
    try:
        p = os.path.join(stack_frames.llvm_bin(), "llvm-objdump")
        if os.access(p, os.X_OK):
            return p
    except OSError:
        pass
    return shutil.which("llvm-objdump")


def scan_image(objdump, name, path):
    """`(isa, [finding lines])` of one image."""
    isa = elf_isa(path)
    if not isa:
        return None, [f"{name} ({path}): not a riscv64, aarch64 or x86_64 ELF64 image"]
    with tempfile.TemporaryFile() as err:
        try:
            p = subprocess.Popen([objdump, "-d", path], stdout=subprocess.PIPE, stderr=err, text=True, errors="replace")
        except OSError as e:
            return isa, [f"{name} ({path}): cannot run {objdump}: {e}"]
        seen, hits = scan_listing(isa, p.stdout)
        p.stdout.close()
        rc = p.wait()
        err.seek(0)
        msg = err.read().decode(errors="replace").strip().splitlines()
    if rc:
        return isa, [f"{name} ({path}): llvm-objdump exit {rc}: {msg[0] if msg else ''}"]
    if not seen:
        return isa, [f"{name} ({path}): no instruction disassembled (no executable section?)"]
    return isa, [f"{name} ({path}) [{isa}] {h}: raw trap outside the vDSO" for h in hits]


def run(build, objdump, say=print):
    bad = exemption_errors()
    tables, images, skips, exempt = collect(build)
    if not tables:
        skips.append(f"SKIP: no image table under {build} (no image set built: make)")
    elif not objdump:
        skips.append("SKIP: no llvm-objdump (rustup component llvm-tools, or on PATH)")
    scanned = {i: 0 for i in ISAS.values()}
    if tables and objdump:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
            for isa, found in pool.map(lambda np: scan_image(objdump, *np), images):
                bad += found
                if isa:
                    scanned[isa] += 1
        skips += [f"SKIP {isa}: no image of this ISA in {build}" for isa, n in scanned.items() if not n]
    for line in bad + skips:
        say(line)
    say(f"vdso image trap scan: {', '.join(f'{i} {n}' for i, n in scanned.items())} images scanned, "
          f"{exempt} exempt, {len(skips)} SKIP, {len(bad)} finding(s)")
    return 1 if bad else SKIP if skips else 0


def tiny_elf(machine, code, flags=6):
    """An ELF64 with one section `.text` holding `code` (`flags` 6: alloc + exec)."""
    names = b"\0.text\0.shstrtab\0"
    names_off = 64 + len(code)
    shoff = (names_off + len(names) + 7) & ~7
    head = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, machine, 1, 0x1000, 0, shoff, 5 if machine == 243 else 0, 64, 0, 0, 64, 3, 2)
    body = head + code + names
    body += bytes(shoff - len(body))
    return body + bytes(64) + struct.pack("<IIQQQQIIQQ", 1, 1, flags, 0x1000, 64, len(code), 0, 0, 4, 0) \
        + struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, names_off, len(names), 0, 0, 1, 0)


def write_table(build, isa, rows, shared=()):
    lines = ["pub const IMAGE_SHA256: &[(&str, [u8; 32])] = &["]
    for name, path in rows:
        lines += [f"    // {path}", f'    ("{name}", [{", ".join(f"0x{b:02x}" for b in sha256(path))}]),']
    lines.append("];")
    for symbol, path in shared:
        lines.append(f"pub const {symbol}_SHA256: Option<[u8; 32]> = Some([{', '.join(f'0x{b:02x}' for b in sha256(path))}]);")
    with open(os.path.join(build, f"image_hashes_{isa}.rs"), "w") as f:
        f.write("\n".join(lines) + "\n")


LISTINGS = [
    ("x86_64", "  1001: 0f 05                        \tsyscall", True),
    ("x86_64", "  1001: 48 0f 05                     \t<unknown>", True),
    ("x86_64", "  1001: 0f 34                        \tsysenter", True),
    ("x86_64", "  1001: cd 80                        \tintl\t$0x80", True),
    ("x86_64", "  1001: b8 0f 05 00 00               \tmovl\t$0x50f, %eax", False),
    ("x86_64", "  1001: cd 03                        \tint\t$0x3", False),
    ("aarch64", "  1004: d4000001     \tsvc\t#0", True),
    ("aarch64", "  1004: 21 00 00 d4  \tsvc\t#0x1", True),
    ("aarch64", "  1004: d4000021     \t<unknown>", True),
    ("aarch64", "  1004: d4000002     \thvc\t#0", False),
    ("aarch64", "  1004: d4000001     \t.word\t0xd4000001", False),
    ("riscv64", "  1004: 00000073     \tecall", True),
    ("riscv64", "  1004: 73 00 00 00  \t<unknown>", True),
    ("riscv64", "  1004: 00100073     \tebreak", False),
    ("riscv64", "  1004: 0073         \tc.unimp", False),
    # The mnemonic alone, as if the encoding were misread.
    ("x86_64", "  1001: 90  \tsyscall", True),
    ("x86_64", "  1001: 90  \tsysenter", True),
    ("x86_64", "  1001: 90  \tint\t$0x80", True),
    ("aarch64", "  1004: d503201f  \tsvc\t#0", True),
    ("riscv64", "  1004: 00000013  \tecall", True),
]
NOP = {"x86_64": "  1000: 90  \tnop", "aarch64": "  1000: d503201f  \tnop", "riscv64": "  1000: 00000013  \tnop"}
CODE = {  # e_machine: (clean, with a planted trap)
    62: (b"\x90\xb8\x0f\x05\x00\x00\xcd\x03\xc3", b"\x90\x0f\x05\xc3"),
    183: (b"\x1f\x20\x03\xd5\x02\x00\x00\xd4\xc0\x03\x5f\xd6", b"\x1f\x20\x03\xd5\x21\x00\x00\xd4\xc0\x03\x5f\xd6"),
    243: (b"\x13\x00\x00\x00\x73\x00\x10\x00\x67\x80\x00\x00", b"\x13\x00\x00\x00\x73\x00\x00\x00\x67\x80\x00\x00"),
}


def self_test(objdump):
    def fail(why):
        print("self-test:", why)
        return 1

    def quiet_run(build, objdump):
        return run(build, objdump, say=lambda _: None)
    if exemption_errors():
        return fail("an exemption without its source exception: " + "; ".join(exemption_errors()))
    if not exemption_errors({}):
        return fail("an exemption whose source exception is gone passed")
    for isa, line, want in LISTINGS:
        if bool(scan_listing(isa, ["0000000000001000 <f>:\n", NOP[isa] + "\n", line + "\n"])[1]) != want:
            return fail(f"{isa} {line.strip()!r}: trap {not want}, want {want} (vdso-image-trap-scan-canary)")
    if scan_listing("x86_64", ["x.elf:\tfile format elf64-x86-64\n", "Disassembly of section .text:\n"])[0]:
        return fail("a listing with no instruction counted one")
    with tempfile.TemporaryDirectory() as t:
        build = os.path.join(t, "build")  # out-dir-lint: ok (a scratch tree)
        os.makedirs(build)
        if quiet_run(build, objdump) != SKIP:
            return fail("no image table did not SKIP")
        elfs = {}
        for machine, isa in ISAS.items():
            for kind, code in zip(("clean", "trap"), CODE[machine]):
                p = os.path.join(t, f"{isa}-{kind}.elf")
                with open(p, "wb") as f:
                    f.write(tiny_elf(machine, code))
                elfs[isa, kind] = p
        shared = [(symbol, os.path.join(t, name)) for symbol, name in SYSIMAGES.items()]
        for _, path in shared:
            shutil.copy(elfs["x86_64", "clean"], path)
        for isa in ISAS.values():
            write_table(build, isa, [("CLEAN.ELF", elfs[isa, "clean"]), ("VSBENCH.ELF", elfs[isa, "trap"])],
                        shared if isa == "x86_64" else ())
        tables, images, skips, exempt = collect(build)
        if len(tables) != 3 or len(images) != 5 or exempt != 3 or skips \
                or not {(os.path.basename(path), path) for _, path in shared} <= set(images):
            return fail(f"the tables read {len(tables)} tables, {images}, {exempt} exempt, {skips}")
        if quiet_run(build, None) != SKIP:
            return fail("no llvm-objdump did not SKIP")
        with open(elfs["riscv64", "clean"], "ab") as f:
            f.write(b"\0")
        if not collect(build)[2] or (objdump and quiet_run(build, objdump) != SKIP):
            return fail("an image whose bytes the table does not bind did not SKIP")
        write_table(build, "riscv64", [("CLEAN.ELF", elfs["riscv64", "clean"]), ("VSBENCH.ELF", elfs["riscv64", "trap"])])
        if not objdump:
            print("vdso_image_trap_scan self-test: ok (SKIP the llvm-objdump part: no llvm-objdump)")
            return 0
        if quiet_run(build, objdump) != 0:
            return fail("clean images and a trap in an exempt image did not pass")
        for isa in ISAS.values():
            write_table(build, isa, [("CLEAN.ELF", elfs[isa, "clean"]), ("CANARY.ELF", elfs[isa, "trap"])])
            if quiet_run(build, objdump) != 1:
                return fail(f"a planted {isa} trap passed (vdso-image-trap-scan-canary)")
            write_table(build, isa, [("CLEAN.ELF", elfs[isa, "clean"])])
        noexec = os.path.join(t, "noexec.elf")
        with open(noexec, "wb") as f:
            f.write(tiny_elf(62, CODE[62][1], flags=2))
        write_table(build, "x86_64", [("CLEAN.ELF", elfs["x86_64", "clean"]), ("DATA.ELF", noexec)])
        if quiet_run(build, objdump) != 1:
            return fail("an image with nothing to disassemble passed")
    print("vdso_image_trap_scan self-test: ok")
    return 0


def main(argv):
    opt = {}
    for i, a in enumerate(argv):
        if a in ("--build", "--objdump") and i + 1 < len(argv):
            opt[a] = argv[i + 1]
    objdump = find_objdump(opt.get("--objdump"))
    if "--self-test" in argv:
        return self_test(objdump)
    return run(opt.get("--build") or os.path.join(out_root(), "build"), objdump)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
