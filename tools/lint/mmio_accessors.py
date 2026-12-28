#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""mmio_accessors.py: a device register is reached through one named accessor,
on every ISA: azos_arch_api::mmio (arch/api/src/mmio.rs) underneath, and
azos_drvkit::Mmio (crates/drivers/kit) for a driver, so one source of a driver's
chip logic runs in the kernel, in ring 3 and against a host model.

Three ratchets over arch/, kernel/src, crates/ and userspace/, each against a
baseline edited by hand:

1. Raw volatile accesses (tools/lint/mmio_accessors.tsv, per file: the count and
   what they touch). `read_volatile`/`write_volatile` leave the addressing mode
   to the compiler (a writeback or pair form on a device aborts the VM under
   HVF, arch/api/src/mmio.rs) and bypass the accessor a driver is tested
   through. Memory is counted with what memory; the few device registers an
   ISA crate or the hypervisor monitor still reaches this way are named.
2. Register traits (tools/lint/mmio_register_traits.tsv, per file and trait).
   Outside crates/drivers/kit and arch/, a trait with a read-shaped method
   (`fn f(&self, off: <int>) -> u8..u64`) and a write-shaped one
   (`fn g(&self, off: <int>, v: u8..u64)`) is a second access layer next to
   the kit's. A driver's own typed layer is built on `Mmio`, not beside it.
   An interface of something else can hold two methods of that shape (a charge
   by Domain key, a feature word by number). It is told apart by two facts,
   and it takes both to pass: less than half of its methods are accesses, and
   no read and write of it both name their first parameter as a location.
3. Direct azos_arch_api::mmio calls in driver crates
   (tools/lint/mmio_direct.tsv, per file: the count): a driver goes through
   the kit's `Window`, so its chip logic is not tied to the kernel's map.

A new site, trait or call fails until it uses the kit or someone counts it by
hand; a row the tree no longer matches fails until it is dropped.

  mmio_accessors.py              check the tree; prints what it scanned
  mmio_accessors.py --self-test  the lint's own canaries
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402
from arch_cfg_lint import strip_rust  # noqa: E402

REPO = azos_tools.ROOT
RAW_BASELINE = "tools/lint/mmio_accessors.tsv"
TRAIT_BASELINE = "tools/lint/mmio_register_traits.tsv"
DIRECT_BASELINE = "tools/lint/mmio_direct.tsv"
ACCESSOR = "arch/api/src/mmio.rs"
SCAN_ROOTS = ("arch", "kernel/src", "crates", "userspace")
# Where an access trait may be defined: the kit, and the ISA side under it.
TRAIT_HOMES = ("crates/drivers/kit/", "arch/")
# Where a direct azos_arch_api::mmio call is a driver bypassing the kit.
DRIVER_ROOTS = ("crates/drivers/", "userspace/drivers/")
SKIP_DIRS = {"target", "build", ".git", "third_party"}
# Fewer files than this means the walk went wrong, not that the tree shrank.
MIN_SCANNED = 1400
RAW = re.compile(r"\b(?:read|write)_volatile\b")
DIRECT = re.compile(r"\bmmio::(?:read|write)(?:8|16|32|64)\b")
INT = r"(?:usize|u16|u32|u64)"
VAL = r"(?:u8|u16|u32|u64)"
READ_FN = re.compile(r"\bfn\s+\w+\s*\(\s*&(?:mut\s+)?self\s*,\s*\w+\s*:\s*" + INT + r"\s*\)\s*->\s*" + VAL + r"\b")
WRITE_FN = re.compile(r"\bfn\s+\w+\s*\(\s*&(?:mut\s+)?self\s*,\s*\w+\s*:\s*" + INT + r"\s*,\s*\w+\s*:\s*" + VAL
                      + r"\s*,?\s*\)\s*[;{]")
# The first parameter of an access is a location by its name.
LOCATION = re.compile(r"self\s*,\s*_?(?:off|offset|reg|register|addr|address|port|at|pa|va)\s*:")
METHOD = re.compile(r"\bfn\s+\w+")
TRAIT = re.compile(r"\btrait\s+(\w+)[^{;]*\{")
FORMS = re.compile(r'"(?:ldr|str)[bh]? \{v:[wx]\}, \[\{a\}\]"')
ALL_ASM = re.compile(r'"(?:ldr|str)[^"]*"')
WIDTHS = 8  # read and write of four widths


def braced(src, open_at):
    """The text between the brace at `open_at` and its match."""
    depth = 0
    for i in range(open_at, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[open_at + 1:i]
    return src[open_at + 1:]


def signatures(body):
    """`body` without what is inside its methods."""
    out, depth = [], 0
    for c in body:
        if c == "}":
            depth -= 1
        if depth == 0:
            out.append(c)
        if c == "{":
            depth += 1
    return "".join(out)


def is_access_layer(body):
    """Does the trait of this body read and write by location?"""
    methods = signatures(body)
    reads = [m.group() for m in READ_FN.finditer(methods)]
    writes = [m.group() for m in WRITE_FN.finditer(methods)]
    if not reads or not writes:
        return False
    if any(map(LOCATION.search, reads)) and any(map(LOCATION.search, writes)):
        return True
    return 2 * (len(reads) + len(writes)) >= len(METHOD.findall(methods))


def register_traits(src):
    """The traits of `src` (comments and strings blanked) that are an access layer."""
    return [m.group(1) for m in TRAIT.finditer(src) if is_access_layer(braced(src, m.end() - 1))]


def scan(repo):
    """{file: raw sites}, {(file, trait)}, {file: direct calls}, files read."""
    raw, traits, direct, scanned = {}, set(), {}, 0
    for root in SCAN_ROOTS:
        for dirpath, dirnames, filenames in os.walk(os.path.join(repo, root)):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in filenames:
                if not name.endswith(".rs"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, repo)
                scanned += 1
                with open(path, encoding="utf-8", errors="replace") as f:
                    src = strip_rust(f.read())
                if rel != ACCESSOR:
                    n = len(RAW.findall(src))
                    if n:
                        raw[rel] = n
                if not rel.startswith(TRAIT_HOMES):
                    traits.update((rel, t) for t in register_traits(src))
                if rel.startswith(DRIVER_ROOTS) and not rel.startswith(TRAIT_HOMES):
                    n = len(DIRECT.findall(src))
                    if n:
                        direct[rel] = n
    return raw, traits, direct, scanned


def rows(path, fields):
    """The rows of a baseline: `fields` tab-separated columns, the last a
    non-empty reason."""
    out = []
    for lineno, line in enumerate(area_tables.lines(path), 1):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != fields or not parts[-1].strip():
            raise ValueError(f"{path}:{lineno}: want {fields} tab-separated fields, the last why")
        out.append((lineno, parts))
    return out


def load_counts(path):
    counts = {}
    for lineno, (n, rel, _) in rows(path, 3):
        if not n.isdigit():
            raise ValueError(f"{path}:{lineno}: the first field is a count")
        counts[rel] = int(n)
    return counts


def load_traits(path):
    return {(rel, name) for _, (rel, name, _) in rows(path, 3)}


def compare(found, counted, baseline, what, fix):
    errors = []
    for rel, n in sorted(found.items()):
        want = counted.get(rel, 0)
        if n != want:
            errors.append(f"{rel}: {n} {what}, {baseline} counts {want}: {fix}")
    for rel, want in sorted(counted.items()):
        if rel not in found:
            errors.append(f"{baseline}: {rel} counts {want}, the tree has none: drop the row")
    return errors


def check(repo, raw_counted, traits_counted, direct_counted, min_scanned=MIN_SCANNED):
    """The list of errors, and what was scanned."""
    raw, traits, direct, scanned = scan(repo)
    errors = []
    if scanned < min_scanned:
        errors.append(f"scanned only {scanned} files (expected at least {min_scanned}): the walk is broken")
    errors += compare(raw, raw_counted, RAW_BASELINE, "raw volatile access(es)",
                      "a device register goes through azos_arch_api::mmio (a driver: azos_drvkit::Mmio); "
                      "memory is counted there by hand")
    for rel, name in sorted(traits - traits_counted):
        errors.append(f"{rel}: trait {name} reads and writes registers by offset: a driver's registers go "
                      f"through azos_drvkit::Mmio, and a typed layer of its own is built on it; "
                      f"or name it in {TRAIT_BASELINE} with why")
    for rel, name in sorted(traits_counted - traits):
        errors.append(f"{TRAIT_BASELINE}: {rel} {name} is no register trait in the tree: drop the row")
    errors += compare(direct, direct_counted, DIRECT_BASELINE, "direct azos_arch_api::mmio call(s)",
                      "a driver reaches its window through azos_drvkit::Window")
    return errors, (scanned, sum(raw.values()), len(traits), sum(direct.values()))


def check_accessor(path):
    with open(path, encoding="utf-8") as f:
        src = f.read()
    forms = FORMS.findall(src)
    if len(forms) != WIDTHS or len(ALL_ASM.findall(src)) != WIDTHS:
        return [f"{ACCESSOR}: want {WIDTHS} ldr/str templates with a bare base register, "
                f"found {len(forms)} of {len(ALL_ASM.findall(src))}"]
    return []


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        def put(rel, text):
            path = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

        put("crates/drivers/x/src/good.rs", "// read_volatile, mmio::read32 and trait R { fn r(&self, o: usize)"
            " -> u32; fn w(&self, o: usize, v: u32); } in a comment\nfn f() {}\n")
        errors, (scanned, *_) = check(tmp, {}, set(), {}, 2)
        if scanned != 1 or len(errors) != 1 or "scanned only" not in errors[0]:
            return f"a tree of one file: scanned {scanned}, errors {errors}"

        rel = "crates/drivers/x/src/planted.rs"
        put(rel, "unsafe fn f(b: usize) { core::ptr::write_volatile((b + 4) as *mut u32, 1) }\n")
        errors, _ = check(tmp, {}, set(), {}, 1)
        if len(errors) != 1 or "planted.rs: 1 raw" not in errors[0]:
            return f"a planted raw site was not flagged: {errors}"
        if check(tmp, {rel: 1}, set(), {}, 1)[0]:
            return "a counted raw site was flagged"
        if not check(tmp, {rel: 2}, set(), {}, 1)[0]:
            return "a raw count above the tree passed"
        errors, _ = check(tmp, {rel: 1, "crates/drivers/x/src/gone.rs": 1}, set(), {}, 1)
        if len(errors) != 1 or "gone.rs" not in errors[0]:
            return f"a stale raw row passed: {errors}"

        put(rel, "pub trait Regs {\n    fn rd(&self, off: usize) -> u32;\n"
            "    fn wr(&mut self, off: usize, val: u32) { let _ = (off, val); }\n}\n")
        errors, _ = check(tmp, {}, set(), {}, 1)
        if len(errors) != 1 or "trait Regs" not in errors[0]:
            return f"a planted register trait was not flagged: {errors}"
        if check(tmp, {}, {(rel, "Regs")}, {}, 1)[0]:
            return "a counted register trait was flagged"
        errors, _ = check(tmp, {}, {(rel, "Regs"), (rel, "Gone")}, {}, 1)
        if len(errors) != 1 or "Gone" not in errors[0]:
            return f"a stale trait row passed: {errors}"
        put(rel, "pub trait Clock {\n    fn now(&self) -> u64;\n    fn get(&self, i: usize) -> u32;\n}\n"
            "pub trait Cfg {\n    fn read8(&self, bdf: u16, off: u16) -> u8;\n"
            "    fn write8(&self, bdf: u16, off: u16, v: u8);\n}\n")
        errors, _ = check(tmp, {}, set(), {}, 1)
        if errors:
            return f"a trait without both accessor shapes was flagged: {errors}"
        other = "    fn live(&self, key: u32) -> bool;\n    fn wake(&self, key: u32);\n    fn now(&self) -> u64;\n"
        pair = "    fn held(&self, {0}: u32) -> u64;\n    fn give(&self, {0}: u32, n: u64) {{ if n > 0 {{ self.wake({0}) }} }}\n"
        for name, methods, flagged in (
            ("an interface with two methods of the shape", pair.format("key") + other, False),
            ("a trait that is half accesses, whatever it calls them", pair.format("key") + other[:other.index("    fn now")], True),
            ("offsets among many other methods", pair.format("off") + other * 3, True),
            ("a read at an offset and a write of a numbered word", "    fn word(&self, off: u32) -> u32;\n"
             "    fn set(&self, n: u32, v: u32);\n" + other, False),
        ):
            put(rel, "pub trait Host {\n" + methods + "}\n")
            errors, _ = check(tmp, {}, set(), {}, 1)
            if bool(errors) != flagged:
                return f"{name}: {errors}"
        put("crates/drivers/kit/src/lib.rs", "pub trait PortIo {\n    fn inb(&self, port: u16) -> u8;\n"
            "    fn outb(&self, port: u16, v: u8);\n}\n")
        put("arch/x/src/io.rs", "pub trait Io {\n    fn in8(&self, p: u16) -> u8;\n    fn out8(&self, p: u16, v: u8);\n}\n")
        errors, _ = check(tmp, {}, set(), {}, 1)
        if errors:
            return f"an access trait in the kit or arch/ was flagged: {errors}"

        put(rel, "fn f(b: usize) -> u32 { unsafe { azos_arch_api::mmio::read32(b) } }\n")
        errors, _ = check(tmp, {}, set(), {}, 1)
        if len(errors) != 1 or "planted.rs: 1 direct" not in errors[0]:
            return f"a planted direct accessor call was not flagged: {errors}"
        if check(tmp, {}, set(), {rel: 1}, 1)[0]:
            return "a counted direct call was flagged"
        put("kernel/src/boot/x.rs", "fn f(b: usize) -> u32 { unsafe { azos_arch_api::mmio::read32(b) } }\n")
        if check(tmp, {}, set(), {rel: 1}, 1)[0]:
            return "a direct call outside the driver crates was flagged"

        put(rel, 'asm!("str {v:w}, [{a}], #4")\n')
        if not check_accessor(os.path.join(tmp, rel)):
            return "a writeback template passed the accessor check"
    errors = check_accessor(os.path.join(REPO, ACCESSOR))
    if errors:
        return f"the real accessor fails its own check: {errors}"
    return None


def main():
    if "--self-test" in sys.argv[1:]:
        why = self_test()
        if why:
            print(f"mmio_accessors self-test FAILED: {why}")
            return 1
        print("mmio_accessors self-test: ok (planted raw site, register trait and direct call flagged; an interface "
              "of something else is no register trait; counted "
              "ones pass; stale rows and a writeback form flagged; the kit and arch/ may define access traits)")
        return 0
    try:
        baselines = (load_counts(os.path.join(REPO, RAW_BASELINE)), load_traits(os.path.join(REPO, TRAIT_BASELINE)),
                     load_counts(os.path.join(REPO, DIRECT_BASELINE)))
    except ValueError as e:
        print(f"ERROR {e}")
        return 1
    errors, (scanned, raw, traits, direct) = check(REPO, *baselines)
    errors += check_accessor(os.path.join(REPO, ACCESSOR))
    for e in errors:
        print(f"ERROR {e}")
    if errors:
        return 1
    print(f"mmio_accessors: ok, {scanned} files scanned: {raw} raw volatile sites, {traits} register traits "
          f"and {direct} direct accessor calls, all counted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
