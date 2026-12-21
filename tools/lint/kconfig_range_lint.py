#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The values an int or hex Kconfig symbol with a literal `range` gets agree with it.

  kconfig_range_lint.py              the mismatches, one per line; exit 1 when any
  kconfig_range_lint.py --self-test  the canary: each seeded mismatch is reported, the fixed tree is clean

Checked: a literal `default` outside the ranges; a `CONFIG_<SYM>=` line of a .config, .frag or
.fragment file outside them; a Rust `const`/`static` named after the symbol (azos_limits' own
copies aside) and a build script's `"<SYM>").unwrap_or(N)` fallback, outside the ranges or equal
to no literal default: a hand copy of a value the configuration owns. A range bound that names a
symbol leaves its symbol out.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

LIMITS = "crates/core/limits/"
FRAG = (".config", ".frag", ".fragment")
LINE = re.compile(r"^CONFIG_(\w+)=(\S+)", re.M)
NUM = r"(-?(?:0x[0-9a-fA-F_]+|\d[\d_]*))"
COPY = re.compile(r"\b(?:const|static)\s+([A-Z][A-Z0-9_]*)\s*:\s*[\w:]+\s*=\s*" + NUM + r"[a-z0-9]*\s*;"
                  r"|\"([A-Z][A-Z0-9_]*)\"\s*\)\s*\.unwrap_or\(\s*" + NUM)


def ranged(root):
    """{symbol: ([(low, high)], [literal defaults], base)} of the int and hex symbols with literal ranges."""
    import kconfiglib
    cwd, saved = os.getcwd(), {k: os.environ.pop(k, None) for k in ("srctree", "KCONFIG_CONFIG")}
    os.chdir(root)
    try:
        kconf = kconfiglib.Kconfig("Kconfig", warn=False)
    finally:
        os.chdir(cwd)
        os.environ.update({k: v for k, v in saved.items() if v is not None})

    def num(sym, base):
        try:
            return None if sym.nodes else int(sym.name, base)
        except ValueError:
            return None
    out = {}
    for s in kconf.unique_defined_syms:
        if s.orig_type in (kconfiglib.INT, kconfiglib.HEX) and s.ranges:
            base = 16 if s.orig_type == kconfiglib.HEX else 10
            spans = list(dict.fromkeys((num(lo, base), num(hi, base)) for lo, hi, _ in s.ranges))
            if all(None not in r for r in spans):
                out[s.name] = (spans, [d for d in (num(v, base) for v, _ in s.defaults) if d is not None], base)
    return out


def inside(v, spans):
    return any(lo <= v <= hi for lo, hi in spans)


def findings(root, paths):
    syms = ranged(root)
    out = [f"Kconfig: {name} default {d} is outside {spans}"
           for name, (spans, defaults, _) in sorted(syms.items()) for d in defaults if not inside(d, spans)]
    for p in paths:
        if p.startswith("third_party/") or re.search(r"(^|/)tests?/", p) or not p.endswith(FRAG + (".rs",)):
            continue
        with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
            text = f.read()
        if p.endswith(FRAG):
            for m in LINE.finditer(text):
                if m.group(1) in syms:
                    spans, _, base = syms[m.group(1)]
                    try:
                        v = int(m.group(2), base)
                    except ValueError:
                        continue
                    if not inside(v, spans):
                        out.append(f"{p}: {m.group(0)} is outside {spans}")
        elif not p.startswith(LIMITS):
            for m in COPY.finditer(text):
                name, raw = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                if name in syms:
                    spans, defaults, _ = syms[name]
                    v, line = int(raw.replace("_", ""), 0), text.count("\n", 0, m.start()) + 1
                    if not inside(v, spans):
                        out.append(f"{p}:{line}: {name} = {raw} copies Kconfig {name} outside {spans}")
                    elif defaults and v not in defaults:
                        out.append(f"{p}:{line}: {name} = {raw} copies Kconfig {name}, whose defaults are {defaults}")
    return out


FIXTURE = {
    "Kconfig": "config A\n\tint \"a\"\n\trange 1 8\n\tdefault 16\n"
               "config B\n\thex \"b\"\n\trange 0x10 0x20\n\tdefault 0x10\n"
               "config N\n\tint \"n\"\n\tdefault 4\n"
               "config C\n\tint \"c\"\n\trange 1 N\n\tdefault 99\n",
    "config/defconfigs/x.config": "CONFIG_B=0x30\nCONFIG_C=99\n",
    "crates/x/src/lib.rs": "pub const B: u64 = 0x18;\nconst C: u32 = 99;\n",
    "crates/x/build.rs": "fn f() { get(cfg, \"A\").unwrap_or(9); }\n",
    "crates/core/limits/src/lib.rs": "pub const A: u32 = 99;\n",
}
FIXED = {"Kconfig": ("default 16", "default 4"), "config/defconfigs/x.config": ("0x30", "0x18"),
         "crates/x/src/lib.rs": ("0x18", "0x10"), "crates/x/build.rs": ("(9)", "(4)")}


def self_test():
    with tempfile.TemporaryDirectory() as root:
        for rel, text in FIXTURE.items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                f.write(text)
        bad = findings(root, list(FIXTURE))
        for rel, (old, new) in FIXED.items():
            with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                f.write(FIXTURE[rel].replace(old, new))
        fixed = findings(root, list(FIXTURE))
    want = ["Kconfig: A default 16 is outside [(1, 8)]",
            "config/defconfigs/x.config: CONFIG_B=0x30 is outside [(16, 32)]",
            "crates/x/src/lib.rs:1: B = 0x18 copies Kconfig B, whose defaults are [16]",
            "crates/x/build.rs:1: A = 9 copies Kconfig A outside [(1, 8)]"]
    if bad != want or fixed:
        print(f"kconfig_range_lint: self-test FAILED: {bad} / {fixed}")
        return 1
    print("kconfig_range_lint: self-test: ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    root = azos_tools.ROOT
    paths = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    out = findings(root, paths)
    print("\n".join(out) or "kconfig_range_lint: every ranged value is inside its range")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
