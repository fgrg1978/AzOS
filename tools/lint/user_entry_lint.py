#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Native user images share the entry linker script of their ISA.

Each target spec in sdk/targets carries the layout and the source of the
generated entry script. LLD places the sections and segments as usual.
Rust programs use the shared `userspace/.cargo/config.toml`.
`logd` and `mcpd` without it linked with LLD defaults and entered at `_start`
one word off the stack alignment a Rust function expects. Their first
aligned SSE store raised #GP before `main`.

Checks:
  source   no linker script files in userspace or the SDK, one cargo config
           in userspace, and exactly the three shared target specs, each
           declaring `_azos_entry` through its script. The release profile and SDK
           enable overflow checks, and each binary asserts its own compiler setting.
  image    the first instruction of each x86_64 ELF named is `_azos_entry`'s
           (`[endbr64] xor ebp, ebp; and rsp, -16`), read from the bytes at
           `e_entry`, or at the target of the one `jmp` a system-image client
           enters through (in the client or in a system image), so it needs
           no symbol table

  user_entry_lint.py [--root DIR]    the source check
  user_entry_lint.py --image [--sysimage=SYSIMG.ELF ...] ELF...
                                     check native images (exclude static Linux
                                     `lxhello`, which has its own `_start`)
  user_entry_lint.py --self-test     mutations and a host link on each ISA
"""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from host_cfg_features import strip_comments  # noqa: E402

ONE_CONFIG = os.path.join("userspace", ".cargo", "config.toml")
SPEC_DIR = os.path.join("sdk", "targets")
SPECS = {
    "riscv64": "riscv64imac-unknown-azos.json",
    "aarch64": "aarch64-unknown-azos.json",
    "x86_64": "x86_64-unknown-azos.json",
}
# riscv64's other calling convention: the layout of its first spec (test_rv_user_abi.py).
OTHER_SPECS = ("riscv64gc-unknown-azos.json",)
# The kernel's own, with no script and no entry of a program (tools/build/kconfig_to_cargo.py A53_835769_TARGET).
KERNEL_SPECS = (os.path.join("arch", "aarch64", "boot", "aarch64-unknown-none-softfloat.json"),)
# Not walked: build output, the vendored crates (their own `.cargo-checksum.json`
# and configs), version control, agent worktrees.
SKIP_DIRS = {"target", "third_party", "node_modules"}
ENTRY_SYMBOL = "_azos_entry"
ENTRY_SCRIPT = f"ENTRY({ENTRY_SYMBOL})"
ENDBR64 = b"\xf3\x0f\x1e\xfa"
# xor ebp, ebp; and rsp, -16
REALIGN = b"\x31\xed\x48\x83\xe4\xf0"
# A system-image client enters through one `jmp rel32` to `_azos_entry`.
JMP_REL32 = b"\xe9"


def image_sources(crate, manifest):
    src = crate / "src"
    package = manifest.get("package")
    if not package:
        return []
    discovered = {p.stem: p for p in src.glob("bin/*.rs")}
    discovered.update((p.parent.name, p) for p in src.glob("bin/*/main.rs"))
    if (src / "main.rs").is_file():
        discovered[package["name"]] = src / "main.rs"
    bins = discovered.copy() if package.get("autobins", True) else {}
    for binary in manifest.get("bin", []):
        name = binary["name"]
        bins[name] = crate / binary["path"] if "path" in binary else discovered[name]
    return sorted(set(bins.values()))


def image_manifests(root):
    for base in ("userspace", "third_party/ports"):
        for directory, dirs, names in os.walk(root / base):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith((".", "target-"))]
            if "Cargo.toml" in names:
                yield Path(directory) / "Cargo.toml"


def overflow_findings(root):
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # System Python before 3.11.
    root = Path(root)
    config = tomllib.loads((root / ONE_CONFIG).read_text())
    release = config.get("profile", {}).get("release", {})
    if release.get("overflow-checks") is not True:
        yield ONE_CONFIG, "ring-3 release builds require overflow-checks = true"
    sdk = Path("tools/build/sdk_cargo.py")
    if 'flags.append("-Coverflow-checks=yes")' not in map(str.strip, (root / sdk).read_text().splitlines()):
        yield str(sdk), "SDK target rustflags must enable overflow checks"
    profiles = [(ONE_CONFIG, release)]
    for path in image_manifests(root):
        manifest = tomllib.loads(path.read_text())
        profiles.append((str(path.relative_to(root)), manifest.get("profile", {}).get("release", {})))
        for src in image_sources(path.parent, manifest):
            target = 'target_os = "azos"'
            if path.parent.name == "lxrt":
                target = f'any({target}, target_os = "none")'
            guard = f'#![cfg_attr({target}, feature(cfg_overflow_checks))]'
            assertion = f'#[cfg({target})]\nconst _: () = assert!(cfg!(overflow_checks),'
            code = strip_comments(src.read_text())
            if not re.search(re.escape(guard) + r'\s+' + re.escape(assertion), code):
                yield str(src.relative_to(root)), "image must assert its own cfg!(overflow_checks)"
    for path, profile in profiles:
        for name, override in profile.get("package", {}).items():
            if override.get("overflow-checks") is False:
                yield path, f"unchecked release arithmetic in {name}"


def is_target_spec(path):
    """Is the JSON file at `path` a rustc target spec?"""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return False
    return isinstance(d, dict) and "llvm-target" in d and "arch" in d


def overrides_script(args, i):
    """Does `args[i]` replace the shared script's entry or layout? The entry
    the script names, spelled `-e _azos_entry`, repeats it and is allowed."""
    arg = args[i]
    if arg in ("-e", "--entry"):
        return args[i + 1:i + 2] != [ENTRY_SYMBOL]
    if arg.startswith("--entry="):
        return arg != f"--entry={ENTRY_SYMBOL}"
    if arg == ENTRY_SYMBOL:
        return False
    return arg.startswith(("-e", "-T", "--script", "-dT", "--default-script"))


def source_findings(root):
    """[(path, what is wrong)] in the tree at `root`."""
    out = []
    spec_paths = {os.path.join(SPEC_DIR, s) for s in (*SPECS.values(), *OTHER_SPECS)}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith("target-") and (d == ".cargo" or not d.startswith("."))]
        rel = os.path.relpath(dirpath, root)
        in_user = rel == "userspace" or rel.startswith("userspace" + os.sep)
        for n in filenames:
            p = os.path.normpath(os.path.join(rel, n))
            if (in_user or p.startswith("sdk" + os.sep)) and n.endswith((".ld", ".lds")):
                out.append((p, "a linker script: use the ISA's shared script in sdk/targets"))
            if in_user and os.path.basename(dirpath) == ".cargo" and n in ("config.toml", "config") \
                    and p != ONE_CONFIG:
                out.append((p, f"a cargo config of its own: {ONE_CONFIG} is the one for every image"))
            if n.endswith(".json") and p not in spec_paths and p not in KERNEL_SPECS \
                    and is_target_spec(os.path.join(dirpath, n)):
                out.append((p, f"an extra target spec: use the one spec per ISA in {SPEC_DIR}"))
    for p in spec_paths:
        try:
            with open(os.path.join(root, p), encoding="utf-8") as f:
                spec = json.load(f)
        except (OSError, ValueError) as e:
            out.append((p, f"unreadable ({e})"))
            continue
        script = spec.get("link-script")
        if not isinstance(script, str) or script.strip() != ENTRY_SCRIPT:
            out.append((p, "expected the shared script ENTRY(_azos_entry)"))
        for key in ("pre-link-args", "late-link-args", "late-link-args-dynamic",
                    "late-link-args-static", "post-link-args"):
            for args in spec.get(key, {}).values():
                if any(overrides_script(args, i) for i in range(len(args))):
                    out.append((p, f"{key} overrides the shared linker script"))
                    break
    return sorted([*out, *overflow_findings(root)])


def code_at(data, addr):
    """The bytes at virtual address `addr` of a 64-bit little-endian ELF (as
    many as the segment holds, at most 16); None when `data` is not one."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p_type, _fl, off, vaddr, _pa, filesz, _ms, _al = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        if p_type == 1 and vaddr <= addr < vaddr + filesz:
            start = off + (addr - vaddr)
            return data[start:start + min(16, vaddr + filesz - addr)]
    return b""


def entry(data):
    return struct.unpack_from("<Q", data, 24)[0] if len(data) >= 32 else 0


def realigns(head):
    return head.removeprefix(ENDBR64).startswith(REALIGN)


def image_finding(data, sysimages=()):
    """None when the image enters through `_azos_entry`, else why not."""
    head = code_at(data, entry(data))
    if head is None:
        return "not a 64-bit little-endian ELF"
    if head[:1] == JMP_REL32 and len(head) >= 5:
        target = entry(data) + 5 + struct.unpack_from("<i", head, 1)[0]
        heads = [code_at(image, target) or b"" for image in (data, *sysimages)]
        head = next(filter(realigns, heads), b"")
    if not realigns(head):
        return "e_entry is not `_azos_entry` (xor ebp, ebp; and rsp, -16): linked without the ISA's shared entry script?"
    return None


def crafted(entry_code):
    """A one-segment ELF whose entry holds `entry_code`."""
    hdr = bytearray(64 + 56)
    hdr[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", hdr, 24, 0x10000)
    struct.pack_into("<Q", hdr, 32, 64)
    struct.pack_into("<HH", hdr, 54, 56, 1)
    code = entry_code + b"\xcc" * 16
    struct.pack_into("<IIQQQQQQ", hdr, 64, 1, 5, 120, 0x10000, 0x10000, len(code), len(code), 4096)
    return bytes(hdr) + code


def link_test(expect):
    root = Path(azos_tools.ROOT)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=root, text=True).strip()
    version = subprocess.check_output(["rustc", "-vV"], cwd=root, text=True)
    host = next(line.split()[1] for line in version.splitlines() if line.startswith("host: "))
    llvm = Path(sysroot, "lib", "rustlib", host, "bin")
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        source = work / "probe.rs"
        source.write_text("#![feature(no_core)]\n#![no_core]\n#![no_main]\n")
        # Give LLD's fallback entry a different address from the SDK entry.
        ir = b"define void @_start() { ret void }\ndefine void @_azos_entry() { ret void }\n"
        for isa, target in SPECS.items():
            spec = root / SPEC_DIR / target
            obj = work / f"{isa}.o"
            triple = json.loads(spec.read_text())["llvm-target"]
            subprocess.run([llvm / "llc", f"-mtriple={triple}", "-filetype=obj", "-o", obj], input=ir, check=True)
            out = work / isa / "release" / "deps"
            out.mkdir(parents=True)
            env = dict(os.environ, AZOS_SYSIMG_RECORD=str(work / "record"), AZOS_RUST_LLD=str(llvm / "rust-lld"))
            rust_elf = out / "probe-hash"
            subprocess.run(["rustc", "-Zunstable-options", "--target", spec, source, "-o", rust_elf,
                            "-Clink-dead-code", f"-Clink-arg={obj}", f"-Clinker={root / 'tools/build/sysimage_ld.py'}"],
                           cwd=root, env=env, check=True)
            asm_elf = out / "asm"
            subprocess.run([sys.executable, root / "tools/build/user_link_args.py", isa, "--",
                            llvm / "rust-lld", "-flavor", "gnu", "-o", asm_elf, obj], cwd=work, check=True)
            for image in (rust_elf, asm_elf):
                nm = subprocess.check_output([llvm / "llvm-nm", "--defined-only", image], text=True)
                symbols = {name: int(addr, 16) for addr, _kind, name in map(str.split, nm.splitlines())}
                entry, = struct.unpack_from("<Q", image.read_bytes(), 24)
                expect(entry == symbols["_azos_entry"] != symbols["_start"], f"{isa} {image.name} entry")
            record = json.loads((work / "record" / isa / "probe" / "link.json").read_text())
            expect("--script" not in record, f"{isa} system-image recipe retains rustc's temporary script")


def self_test():
    ok = True

    def expect(cond, what):
        nonlocal ok
        if not cond:
            ok = False
            print(f"self-test FAIL: {what}")

    expect(image_finding(crafted(REALIGN + b"\xe8\0\0\0\0\x0f\x0b")) is None, "a realigning entry is refused")
    expect(image_finding(crafted(ENDBR64 + REALIGN)) is None, "an endbr64-prefixed realigning entry is refused")
    expect(image_finding(crafted(ENDBR64 + b"\x50\x48\x89\xf7")) is not None, "a bare `_start` (push rax) is accepted")
    expect(image_finding(b"MZ") is not None, "a non-ELF is accepted")
    expect(image_finding(crafted(JMP_REL32 + struct.pack("<i", 2) + b"\xcc\xcc" + REALIGN)) is None,
           "a system-image client jumping to `_azos_entry` is refused")
    expect(image_finding(crafted(JMP_REL32 + struct.pack("<i", 2) + REALIGN)) is not None,
           "a jump into the middle of `_azos_entry` is accepted")
    expect(image_finding(crafted(JMP_REL32 + struct.pack("<i", -5))) is not None, "a jump to itself is accepted")
    client = crafted(JMP_REL32 + struct.pack("<i", 0x100000 - 5))
    window = bytearray(crafted(REALIGN))
    struct.pack_into("<QQ", window, 64 + 16, 0x110000, 0x110000)
    expect(image_finding(client, [crafted(b"\x90"), bytes(window)]) is None, "a client entering the system image's `_azos_entry` is refused")
    expect(image_finding(client) is not None, "a client jumping out of its own image is accepted without the system image")
    struct.pack_into("<QQ", window, 64 + 16, 0x110010, 0x110010)
    expect(image_finding(client, [bytes(window)]) is not None, "a client jumping outside the system image is accepted")
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, SPEC_DIR))
        for n in (*SPECS.values(), *OTHER_SPECS):
            with open(os.path.join(root, SPEC_DIR, n), "w", encoding="utf-8") as f:
                json.dump({"arch": "x", "llvm-target": "x", "linker-flavor": "gnu-lld",
                           "link-script": ENTRY_SCRIPT}, f)
        crate = os.path.join(root, "userspace", "services", "x")
        os.makedirs(os.path.join(crate, ".cargo"))
        os.makedirs(os.path.join(root, "userspace", ".cargo"))
        config = Path(root) / ONE_CONFIG
        sdk = Path(root) / "tools/build/sdk_cargo.py"
        sdk.parent.mkdir(parents=True)
        config.write_text("[profile.release]\noverflow-checks = true\n")
        sdk.write_text('flags.append("-Coverflow-checks=yes")\n')
        expect(not source_findings(root), "a clean tree is refused")
        config.write_text("[profile.dev]\noverflow-checks = true\n")
        expect(any(p == ONE_CONFIG for p, _ in overflow_findings(root)), "unchecked release profile is accepted")
        sdk.write_text('# flags.append("-Coverflow-checks=yes")\n')
        expect(any(p == "tools/build/sdk_cargo.py" for p, _ in overflow_findings(root)), "unchecked SDK is accepted")
        (Path(crate) / "Cargo.toml").write_text('[package]\nname="x"\n[[bin]]\nname="extra"\npath="extra.rs"\n'
                                               '[profile.release.package.aead]\noverflow-checks=false\n')
        (Path(crate) / "extra.rs").write_text("fn main() {}\n")
        expect(any(p.endswith("/extra.rs") for p, _ in overflow_findings(root)), "unguarded explicit binary is accepted")
        expect(any("unchecked release arithmetic in aead" == w for _, w in overflow_findings(root)),
               "unchecked dependency override is accepted")
        for copy in (Path(crate, "user.ld"), Path(crate, "user.lds"), Path(root, "sdk", "user.ld")):
            copy.touch()
            expect(any("a linker script:" in w for _d, w in source_findings(root)), f"{copy.name} is accepted")
            copy.unlink()
        open(os.path.join(crate, ".cargo", "config.toml"), "w").close()
        expect(any("cargo config" in w for _d, w in source_findings(root)), "a crate's cargo config is accepted")
        os.remove(os.path.join(crate, ".cargo", "config.toml"))
        kernel_spec = Path(root, KERNEL_SPECS[0])
        kernel_spec.parent.mkdir(parents=True)
        kernel_spec.write_text(json.dumps({"arch": "aarch64", "llvm-target": "aarch64-unknown-none"}))
        expect(not any("extra target spec" in w for _d, w in source_findings(root)), "the kernel's target spec is refused")
        for directory in (Path(crate), Path(root, SPEC_DIR), kernel_spec.parent):
            copy = directory / "x86_64-user.json"
            copy.write_text(json.dumps({"arch": "x86_64", "llvm-target": "x86_64-unknown-none-elf"}))
            expect(any("extra target spec" in w for _d, w in source_findings(root)), "an extra target spec is accepted")
            copy.unlink()
        target = Path(root, SPEC_DIR, SPECS["x86_64"])
        spec = json.loads(target.read_text())
        spec.pop("link-script")
        target.write_text(json.dumps(spec))
        expect(any("ENTRY(_azos_entry)" in w for _d, w in source_findings(root)), "a spec missing its script is accepted")
        spec["link-script"] = "ENTRY(_start)"
        target.write_text(json.dumps(spec))
        expect(any("ENTRY(_azos_entry)" in w for _d, w in source_findings(root)), "a script entering at _start is accepted")
        spec["link-script"] = ENTRY_SCRIPT
        for override in (["-e", "_start"], ["--entry=_start"], ["-e_start"], ["-e"], ["--script=local.ld"]):
            spec["pre-link-args"] = {"gnu-lld": override}
            target.write_text(json.dumps(spec))
            expect(any("overrides" in w for _d, w in source_findings(root)), f"{override} is accepted")
        for same in (["-e", "_azos_entry"], ["--entry=_azos_entry"]):
            spec["pre-link-args"] = {"gnu-lld": ["--image-base=0x200000", *same]}
            target.write_text(json.dumps(spec))
            expect(not any("overrides" in w for _d, w in source_findings(root)), f"{same} is refused")
    link_test(expect)
    print("self-test " + ("ok" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--image"]:
        if len(argv) == 1:
            print("user_entry_lint: --image requires at least one ELF", file=sys.stderr)
            return 2
        bad = 0
        sysimages = []
        while argv[1:2] and argv[1].startswith("--sysimage="):
            sysimage = Path(argv[1].split("=", 1)[1])
            if sysimage.is_file():
                sysimages.append(sysimage.read_bytes())
            argv = argv[1:]
        for path in argv[1:]:
            with open(path, "rb") as f:
                why = image_finding(f.read(), sysimages)
            if why:
                bad += 1
                print(f"{path}: {why}")
        return 1 if bad else 0
    root = azos_tools.ROOT
    if argv[:1] == ["--root"] and len(argv) == 2:
        root = argv[1]
    found = source_findings(root)
    for d, why in found:
        print(f"{d}: {why}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
