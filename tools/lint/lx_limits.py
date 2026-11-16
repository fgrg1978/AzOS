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
    HOST_ABI is the whole surface a module sees, against its ceiling;
  * the server's `host_abi` table (lxsrv main.rs) names exactly the HOST_ABI
    symbols, and no emul source names an `lxh_` symbol HOST_ABI lacks. (The emul
    crate is Rust and does not import C symbols, so `lxh_` is the only
    host-ABI prefix a grep can judge reliably; the libc names are not checked there.)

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
EXPORT = re.compile(r"^[ \t]*EXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?[ \t]*\(", re.M)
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


def glue_exports(repo):
    """Symbols lxbase.ko exports: one per EXPORT_SYMBOL* line of the glue's C, comments dropped."""
    n = 0
    for dirpath, dirs, names in os.walk(os.path.join(repo, GLUE)):
        if dirpath == os.path.join(repo, GLUE):
            dirs[:] = [d for d in dirs if d not in GLUE_SKIP]
        for name in names:
            if name.endswith((".c", ".h")):
                n += len(EXPORT.findall(C_COMMENT.sub("", read(os.path.join(dirpath, name)))))
    return n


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
    abi = host_abi(repo)
    measured = {
        "emul_lines": line_count(repo, [EMUL]),
        "host_abi_symbols": len(abi),
        "glue_exports": glue_exports(repo),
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
        print("lx_limits self-test: ok (lowered ceilings, an export past the glue ceiling, unlisted lxh_ symbol and table drift flagged)")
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
