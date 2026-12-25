#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""lx_limits.py: the Linux leaf-driver layer stays inside the ceilings of
Documentation/lx-limits.md.

  * line ceilings: crates/drivers/lx/emul/src, and userspace/services/lxsrv/src
    plus userspace/services/lxrt/src, against tools/lint/lx_limits.tsv;
  * the number of symbols in crates/drivers/lx/HOST_ABI against its ceiling;
  * the number of symbols lxbase.ko exports (the `EXPORT_SYMBOL*` lines of the
    glue Kbuild builds, crates/drivers/lx/glue, bench modules apart), which with
    HOST_ABI is the whole surface a module sees, against its ceiling, and none
    of them a DMA or bus-master symbol: no leaf driver masters the bus;
  * the server's `host_abi` table (lxsrv main.rs) names exactly the HOST_ABI
    symbols, and no emul source names an `lxh_` symbol HOST_ABI lacks. (The emul
    crate is Rust and does not import C symbols, so `lxh_` is the only
    host-ABI prefix a grep can judge reliably; the libc names are not checked there.)
  * every `#define LXH_HWCAP_<X>` in the glue has a `pub const HWCAP_<X>` with
    the same value in crates/core/abi/src/vdso.rs, the one numbering lxh_hwcap returns.

  lx_limits.py              check the tree
  lx_limits.py --self-test  the lint's own canaries
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import driver_envs  # noqa: E402
from arch_cfg_lint import strip_rust  # noqa: E402

REPO = azos_tools.ROOT
TSV = "tools/lint/lx_limits.tsv"
LX = driver_envs.row(REPO, "lx")
HOST_ABI = LX["host_abi"]
EMUL = LX["emul"] + "/src"
GLUE = "crates/drivers/lx/glue"
GLUE_SKIP = ("bench",)
SERVER = ("userspace/services/lxsrv/src", "userspace/services/lxrt/src")
TABLE = LX["server_crate"] + "/src/main.rs"
VDSO = "crates/core/abi/src/vdso.rs"
C_HWCAP = re.compile(r"^[ \t]*#[ \t]*define[ \t]+LXH_HWCAP_([A-Z0-9_]+)[ \t]+([^\n]+)$", re.M)
RS_HWCAP = re.compile(r"^[ \t]*pub const HWCAP_([A-Z0-9_]+)[ \t]*:[ \t]*u64[ \t]*=[ \t]*([^;]+);", re.M)
SHIFT = re.compile(r"^\(?\s*1(?:ULL|UL|U|LL|L)?\s*<<\s*(\d+)\s*\)?$")
LITERAL = re.compile(r"^\(?\s*(0x[0-9a-fA-F_]+|[0-9_]+)(?:ULL|UL|U|LL|L|u64)?\s*\)?$")
EXPORT = re.compile(r"^[ \t]*EXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?[ \t]*\([ \t]*(\w*)", re.M)
# Linux symbols only a driver of a bus master uses: the DMA API and what wraps it, PCI, virtio.
# A physical address is what a device is given to master the bus with. `i2c_get_dma_safe_msg_buf` and its pair
# copy a buffer and map nothing.
DMA_SYMBOL = re.compile(r"(?:^|_)(?:dma|dmam|dmaengine)_(?!safe_)|^usb_(?:alloc|free)_coherent$"
                        r"|^_*(?:pci[me]?|swiotlb|iommu|virtio|virtqueue|vring)_|^_*(?:un)?register_virtio_"
                        r"|^_*(?:slow_)?(?:virt|page|pfn)_to_phys|^_*(?:virt|page|vmalloc)_to_pfn$|^__pa(?:_|$)|^__phys_addr")
C_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
LXH = re.compile(r"\blxh_[A-Za-z0-9_]+")
ARM = re.compile(r'\bb"([A-Za-z0-9_]+)"\s*=>')


def rs_files(repo, root):
    out = []
    for dirpath, _, names in os.walk(os.path.join(repo, root)):
        out += [os.path.join(dirpath, n) for n in names if n.endswith(".rs")]
    return sorted(out)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def line_count(repo, roots):
    return sum(read(p).count("\n") for r in roots for p in rs_files(repo, r))


def bit_value(expr):
    """`1 << N` or a plain literal, as either language writes it; None for anything else."""
    expr = expr.strip()
    m = SHIFT.match(expr)
    if m:
        return 1 << int(m.group(1))
    m = LITERAL.match(expr)
    return int(m.group(1).replace("_", ""), 0) if m else None


def glue_sources(repo):
    out = []
    for dirpath, _, names in os.walk(os.path.join(repo, GLUE)):
        out += [os.path.join(dirpath, n) for n in names if n.endswith((".c", ".h"))]
    return sorted(out)


def hwcap_copies(repo):
    """Each LXH_HWCAP_<X> the glue copies equals azos_abi's HWCAP_<X>; one without a pair or unreadable fails."""
    errors = []
    native = dict(RS_HWCAP.findall(strip_rust(read(os.path.join(repo, VDSO)))))
    for p in glue_sources(repo):
        rel = os.path.relpath(p, repo)
        for name, expr in C_HWCAP.findall(C_COMMENT.sub("", read(p))):
            got = bit_value(expr)
            want = bit_value(native[name]) if name in native else None
            if name not in native:
                errors.append(f"{rel}: LXH_HWCAP_{name} has no HWCAP_{name} in {VDSO}")
            elif got is None or want is None:
                errors.append(f"{rel}: LXH_HWCAP_{name} or HWCAP_{name} is not a `1 << N` or literal value")
            elif got != want:
                errors.append(f"{rel}: LXH_HWCAP_{name} is {got:#x}, {VDSO} HWCAP_{name} is {want:#x}")
    return errors


def glue_exports(repo):
    """Symbols lxbase.ko exports: one per EXPORT_SYMBOL* line of the glue's C, comments dropped."""
    out = []
    for dirpath, dirs, names in os.walk(os.path.join(repo, GLUE)):
        if dirpath == os.path.join(repo, GLUE):
            dirs[:] = [d for d in dirs if d not in GLUE_SKIP]
        for name in names:
            if name.endswith((".c", ".h")):
                out += EXPORT.findall(C_COMMENT.sub("", read(os.path.join(dirpath, name))))
    return out


def host_abi(repo):
    return [l.strip() for l in read(os.path.join(repo, HOST_ABI)).split("\n")
            if l.strip() and not l.lstrip().startswith("#")]


def load_ceilings(path):
    ceilings = {}
    for line in read(path).split("\n"):
        if line.strip() and not line.startswith("#"):
            name, value = line.split("\t")
            ceilings[name] = int(value)
    return ceilings


def check(repo, ceilings):
    errors = []
    abi, exports = host_abi(repo), glue_exports(repo)
    measured = {
        "emul_lines": line_count(repo, [EMUL]),
        "host_abi_symbols": len(abi),
        "glue_exports": len(exports),
        "server_lines": line_count(repo, SERVER),
    }
    for name, got in measured.items():
        if name not in ceilings:
            errors.append(f"{TSV}: no ceiling for {name}")
        elif got > ceilings[name]:
            errors.append(f"{name}: {got} is over the ceiling {ceilings[name]} (Documentation/lx-limits.md)")
    for name in ceilings:
        if name not in measured:
            errors.append(f"{TSV}: unknown ceiling {name}")
    if len(set(abi)) != len(abi):
        errors.append(f"{HOST_ABI}: a symbol is listed twice")
    arms = set(ARM.findall(host_abi_fn(read(os.path.join(repo, TABLE)))))
    for s in sorted(arms - set(abi)):
        errors.append(f"{TABLE}: host_abi exports {s}, which {HOST_ABI} does not list")
    for s in sorted(set(abi) - arms):
        errors.append(f"{HOST_ABI}: {s} is not in the server's host_abi table")
    for p in rs_files(repo, EMUL):
        for s in sorted(set(LXH.findall(strip_rust(read(p)))) - set(abi)):
            errors.append(f"{os.path.relpath(p, repo)}: names {s}, which {HOST_ABI} does not list")
    for s in sorted(s for s in set(exports) | set(abi) if DMA_SYMBOL.search(s)):
        errors.append(f"{s} is exported to modules: a leaf driver is never given DMA (Documentation/lx-limits.md)")
    errors += hwcap_copies(repo)
    return errors, measured


def host_abi_fn(src):
    """The body of `fn host_abi`, comments dropped (strip_rust would blank its byte strings)."""
    at = src.find("fn host_abi(")
    end = src.find("_ => return None", at)
    return re.sub(r"//[^\n]*", "", src[at:end]) if at >= 0 and end >= 0 else ""


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        for d in (EMUL, *SERVER):
            os.makedirs(os.path.join(tmp, d))
        with open(os.path.join(tmp, HOST_ABI), "w") as f:
            f.write("# c\nlxh_a\nmemcpy\n")
        with open(os.path.join(tmp, TABLE), "w") as f:
            f.write('fn host_abi(n:&[u8]) { match n { b"lxh_a" => 1, b"memcpy" => 2, _ => return None } }\n')
        emul = os.path.join(tmp, EMUL, "x.rs")
        with open(emul, "w") as f:
            f.write("// lxh_ghost in a comment\nfn f() { lxh_a(); }\n")
        os.makedirs(os.path.join(tmp, GLUE, "bench"))
        os.makedirs(os.path.dirname(os.path.join(tmp, VDSO)))
        with open(os.path.join(tmp, VDSO), "w") as f:
            f.write("/// HWCAP_A64_CRC32\npub const HWCAP_A64_CRC32: u64 = 1 << 0;\npub const HWCAP_RV_ZBC: u64 = 1 << 1;\n"
                    "// pub const HWCAP_GHOST: u64 = 1 << 3;\n")
        glue = os.path.join(tmp, GLUE, "lxbase.c")
        with open(glue, "w") as f:
            f.write("/* EXPORT_SYMBOL(in_a_comment); */\n// EXPORT_SYMBOL(also_not);\n"
                    "EXPORT_SYMBOL(kfree);\nEXPORT_SYMBOL_GPL(crc32_le);\nint x; EXPORT_SYMBOL(not_at_line_start);\n")
        with open(os.path.join(tmp, GLUE, "bench", "b.c"), "w") as f:
            f.write("EXPORT_SYMBOL(a_bench_module);\n")
        ok = {"emul_lines": 10, "host_abi_symbols": 2, "glue_exports": 2, "server_lines": 10}
        errors, m = check(tmp, ok)
        if errors:
            return f"a tree inside its ceilings failed: {errors}"
        errors, _ = check(tmp, {**ok, "emul_lines": m["emul_lines"] - 1})
        if not any("emul_lines" in e and "over" in e for e in errors):
            return f"a lowered line ceiling passed: {errors}"
        errors, _ = check(tmp, {**ok, "host_abi_symbols": 1})
        if not any("host_abi_symbols" in e for e in errors):
            return f"a lowered symbol ceiling passed: {errors}"
        errors, m = check(tmp, ok)
        if m["glue_exports"] != 2:
            return f"the glue count is {m['glue_exports']}, want 2 (comments and bench modules do not count)"
        errors, _ = check(tmp, {**ok, "glue_exports": 1})
        if not any("glue_exports" in e and "over" in e for e in errors):
            return f"a lowered glue ceiling passed: {errors}"
        with open(glue, "a") as f:
            f.write("EXPORT_SYMBOL(one_more);\n")
        errors, _ = check(tmp, ok)
        if not any("glue_exports" in e and "over" in e for e in errors):
            return f"an export added past the ceiling passed: {errors}"
        with open(glue, "w") as f:
            f.write("EXPORT_SYMBOL(kfree);\nEXPORT_SYMBOL_GPL(crc32_le);\n")
        for sym, master in (("dma_alloc_coherent", True), ("dmam_alloc_attrs", True), ("snd_dmaengine_pcm_trigger", True),
                            ("usb_alloc_coherent", True), ("__pci_register_driver", True), ("virtqueue_add_sgs", True),
                            ("__register_virtio_driver", True), ("__virt_to_phys_nodebug", True),
                            ("vmalloc_to_pfn", True), ("__phys_addr", True), ("vmalloc_to_page", False), ("i2c_get_dma_safe_msg_buf", False), ("i2c_transfer", False)):
            with open(glue, "w") as f:
                f.write(f"EXPORT_SYMBOL_GPL({sym});\n")
            errors, _ = check(tmp, ok)
            if any(sym in e for e in errors) != master:
                return f"an export {sym} gave {errors}"
        with open(glue, "w") as f:
            f.write("EXPORT_SYMBOL(kfree);\nEXPORT_SYMBOL_GPL(crc32_le);\n")
        hwcap = os.path.join(tmp, GLUE, "hwcap.h")
        with open(hwcap, "w") as f:
            f.write("#define LXH_HWCAP_A64_CRC32\t(1ULL << 0)\n#define LXH_HWCAP_RV_ZBC 2\n/* #define LXH_HWCAP_GHOST 1 */\n")
        errors, _ = check(tmp, ok)
        if errors:
            return f"hwcap copies equal to vdso.rs failed: {errors}"
        for copy, why in (("(1ULL << 2)", "a moved"), ("(1ULL < 0)", "an unreadable")):
            with open(hwcap, "w") as f:
                f.write(f"#define LXH_HWCAP_A64_CRC32\t{copy}\n")
            errors, _ = check(tmp, ok)
            if not any("LXH_HWCAP_A64_CRC32" in e for e in errors):
                return f"{why} hwcap copy passed: {errors}"
        with open(hwcap, "w") as f:
            f.write("#define LXH_HWCAP_GHOST (1ULL << 3)\n")
        errors, _ = check(tmp, ok)
        if not any("LXH_HWCAP_GHOST" in e and "no HWCAP_GHOST" in e for e in errors):
            return f"a hwcap copy without a vdso.rs pair passed: {errors}"
        os.remove(hwcap)
        errors, _ = check(tmp, {**ok, "server_lines": 0})
        if not any("server_lines" in e for e in errors):
            return f"a lowered server ceiling passed: {errors}"
        with open(emul, "w") as f:
            f.write("fn f() { lxh_ghost(); }\n")
        errors, _ = check(tmp, ok)
        if not any("lxh_ghost" in e for e in errors):
            return f"an unlisted lxh_ symbol passed: {errors}"
        with open(emul, "w") as f:
            f.write("fn f() {}\n")
        with open(os.path.join(tmp, TABLE), "w") as f:
            f.write('fn host_abi(n:&[u8]) { match n { b"lxh_a" => 1, b"extra" => 3, _ => return None } }\n')
        errors, _ = check(tmp, ok)
        if len(errors) != 2:
            return f"a table that differs from HOST_ABI gave {errors}"
    return None


def main():
    if "--self-test" in sys.argv[1:]:
        why = self_test()
        if why:
            print(f"lx_limits self-test FAILED: {why}")
            return 1
        print("lx_limits self-test: ok (lowered ceilings, an export past the glue ceiling, a DMA export, unlisted lxh_ symbol, table drift and hwcap copy drift flagged)")
        return 0
    errors, m = check(REPO, load_ceilings(os.path.join(REPO, TSV)))
    for e in errors:
        print(f"ERROR {e}")
    if errors:
        return 1
    print("lx_limits: ok, " + ", ".join(f"{k} {v}" for k, v in m.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
