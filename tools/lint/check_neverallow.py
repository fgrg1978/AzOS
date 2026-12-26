#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""check_neverallow.py — no preset's topology breaks a neverallow rule
(`make check-neverallow`).

The rules are `azos_topology::neverallow::RULES` (crates/core/topology/src/neverallow.rs).
This script builds the topology each configuration would run and has the host
checker (tests/host/topology-tests/src/bin/topo_neverallow.rs) apply them:

  * every PRESET_* of config/axes/Kconfig.preset on every ISA (the way
    tools/lint/check_presets.py expands them);
  * every config/defconfigs/*.config as it stands (the board images);
  * the micro kernel's topology (tools/build/micro_topology.py --unsigned), parsed under
    config/defconfigs/generic-embedded-riscv64-dev+board-generic+micro.config.

Each configuration is expanded with kconfiglib, as `olddefconfig` does. The
cargo features of the kernel it asks for (tools/build/kconfig_to_cargo.py) are
followed through kernel/Cargo.toml to the `azos_topology/...` features they
turn on, which is what `make topology-files` does with `cargo tree`; the rows
only a kernel of one ISA declares come with `emit-target-<isa>`. The checker
(built `verdict-only`: it signs nothing, so it stands in for a program that
is not built) runs under that configuration's `.config` (the image's domain, the limits).
`azos_limits` refuses a configuration whose sizes cannot be a kernel (a heap
as large as the RAM, say); the topology does not read those sizes, so such a
configuration is checked under the same `.config` with the failing size symbols
raised (see `relax_sizes`), never skipped. A configuration that still does not
build, other than those on the `UNBUILDABLE_OK` list (empty), fails the run.
Two configurations that agree on the ISA, the topology features and every
Kconfig value the topology crate reads get one run.

A built checker is kept in a content-keyed cache in the directory
`NEVERALLOW_BIN_CACHE` names (unset or `off`: no cache). A directory that cannot
be written is read only: the run builds and goes on. Its key is the cargo
features, the bytes of the expanded `.config`, the toolchain and the build
environment; the entry records every file cargo's dep-info names (plus the
manifests and the lock) with its hash, and a lookup that finds one changed
rebuilds. A run that changed none of those builds nothing.

`--canary` is the other half: the same checker, built with the topology
feature `neverallow-row-canary` (a ring-3 row that is not an actuation row
holding a PWM write grant), must REFUSE, naming rule 0. A checker that passed
it would be one that checks nothing. Three outcomes, never conflated: refused
(the canary discriminates), admitted (it does not: FAIL), did not build (FAIL).
It also has `parse_pair`, which tools/sign/gen_config_sig.py asks before it signs a
CAPS.TOM, read the micro pair, and refuse it with `mem_pages = 0x4000` in a row.

    python3 tools/lint/check_neverallow.py [--list] [--canary] [--only SUBSTRING]
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../gate"))
import azos_tools  # noqa: E402
ROOT = azos_tools.ROOT
from ci_cargo import deps_of, sha_file  # noqa: E402
from out_dir import out_root  # noqa: E402

HOST_CRATE = os.path.join(ROOT, "tests", "host", "topology-tests")
TOPOLOGY_SRC = os.path.join(ROOT, "crates", "core", "topology", "src")
DEFCONFIGS = os.path.join(ROOT, "config", "defconfigs")
MICRO_DEFCONFIG = "generic-embedded-riscv64-dev+board-generic+micro.config"
TARGET_DIR = os.path.join(out_root(), "target", "neverallow-check")
# Configurations live at stable paths: a build script that watches its config by path (azos_limits)
# reruns for every new path, and the same content at the same path is a cache hit.
CONFIG_DIR = os.path.join(out_root(), "build", "neverallow")
BIN_CACHE_KEEP = 310
# Variables a build script or rustc reads that change the checker.
BUILD_ENV = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET", "RUSTC", "RUSTC_WRAPPER",
             "RUSTC_BOOTSTRAP", "TOPOLOGY_PUBKEY_PATH", "PROD_PUBKEY_PATH")

# Configurations (by name) that may fail azos_limits validation even with the
# size symbols relaxed, and be left unchecked. Empty: a configuration that
# cannot be checked is a configuration whose topology could ship unchecked.
UNBUILDABLE_OK = frozenset()

ISA_FEATURE = {"CONFIG_ARCH_RISCV64": "emit-target-riscv64", "CONFIG_ARCH_AARCH64": "emit-target-aarch64",
               "CONFIG_ARCH_X86_64": "emit-target-x86_64"}


def cargo():
    return shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")


def limits_read_by_topology():
    """Kconfig symbols the topology crate reads as `azos_limits::NAME`, plus the
    ones a rule depends on: the values that decide what the topology is."""
    def scan_error(error):
        raise error

    names = {"USE_DESKTOP", "TOPOLOGY_DRIVETRAIN"}
    for dirpath, dirs, files in os.walk(TOPOLOGY_SRC, onerror=scan_error):
        dirs[:] = [name for name in dirs if not re.search(r" [0-9]", name)]
        for fn in files:
            if fn.endswith(".rs") and not re.search(r" [0-9]", fn):
                with open(os.path.join(dirpath, fn), encoding="utf-8") as fh:
                    names.update(re.findall(r"azos_limits::([A-Z][A-Z0-9_]*)", fh.read()))
    return sorted(names)


def topology_features(kernel_features, table):
    """The `azos_topology` features that building the kernel with
    `kernel_features` turns on: `azos_topology/F` and `azos_topology?/F` edges,
    followed through the kernel's own features."""
    out, seen, todo = set(), set(), list(kernel_features)
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        if "/" in f:
            crate, feat = f.split("/", 1)
            if crate.rstrip("?") == "azos_topology":
                out.add(feat)
            continue
        for entry in table.get(f, []):
            if not entry.startswith("dep:"):
                todo.append(entry)
    return sorted(out)


def kernel_features(cfg_path):
    """`--features a,b,c` of tools/build/kconfig_to_cargo.py for an expanded config."""
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/kconfig_to_cargo.py"), cfg_path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"kconfig_to_cargo.py: {r.stderr.strip()[:200]}")
    m = re.search(r"--features (\S+)", r.stdout)
    return m.group(1).split(",") if m else []


_TABLE = None


def kernel_table():
    """kernel/Cargo.toml's `[features]`, read once."""
    global _TABLE
    if _TABLE is None:
        import kconfig_to_cargo as k2c
        _TABLE = k2c.cargo_features(k2c.KERNEL_CARGO_TOML)
    return _TABLE


class Config:
    """One configuration to check: a name, its expanded .config, and what the
    topology of that image is built from."""

    def __init__(self, name, path, cfg, micro=False):
        self.name, self.path, self.cfg, self.micro = name, path, cfg, micro
        arch = next((k for k in ISA_FEATURE if cfg.get(k) == "y"), "CONFIG_ARCH_RISCV64")
        self.isa_feature = ISA_FEATURE.get(arch)
        self.features = ["dev-key"] if micro else sorted(set(
            topology_features(kernel_features(path), kernel_table()) + ["dev-key"]))
        self.key = (micro, self.isa_feature, tuple(self.features),
                    tuple((n, cfg.get("CONFIG_" + n, "n")) for n in limits_read_by_topology()))


def expand(kconf, text, path):
    """Write `text` as a config, expand it as `olddefconfig` does, return the
    parsed result and the warnings the expansion raised."""
    import kconfig_to_cargo as k2c
    scratch = path + ".new"
    with open(scratch, "w", encoding="utf-8") as fh:
        fh.write(text)
    before = len(kconf.warnings)
    kconf.load_config(scratch)
    kconf.write_config(scratch)
    replace_if_changed(scratch, path)
    return k2c.read_dot_config(path), list(kconf.warnings[before:])


def replace_if_changed(scratch, path):
    """Move `scratch` over `path` unless the content is the same (keeps the mtime cargo watches)."""
    try:
        with open(scratch, "rb") as a, open(path, "rb") as b:
            same = a.read() == b.read()
    except OSError:
        same = False
    if same:
        os.unlink(scratch)
    else:
        os.replace(scratch, path)


def configs(only):
    from kconfiglib import Kconfig

    os.chdir(ROOT)
    kconf = Kconfig("Kconfig", warn_to_stderr=False)
    # Kconfig creates Kconfig.userspace, which these modules read on import.
    import check_presets
    import kconfig_to_cargo as k2c

    out = []
    os.makedirs(CONFIG_DIR, exist_ok=True)

    def add(name, text, micro=False):
        if only and only not in name:
            return
        path = os.path.join(CONFIG_DIR, re.sub(r"[^A-Za-z0-9_.+-]", "_", name) + ".config")
        cfg, warns = expand(kconf, text, path)
        if warns:
            raise RuntimeError(f"{name}: the expansion warns: {warns[0]}")
        out.append(Config(name, path, cfg, micro))

    for preset in check_presets.presets(kconf):
        for arch in sorted(k2c.ARCH_TO_TARGET):
            add(f"{preset} on {arch.removeprefix('CONFIG_ARCH_').lower()}",
                f"CONFIG_{preset}=y\n{arch}=y\n")
    for fn in sorted(os.listdir(DEFCONFIGS)):
        if fn.endswith(".config"):
            with open(os.path.join(DEFCONFIGS, fn), encoding="utf-8") as fh:
                add(f"defconfig {fn[:-len('.config')]}", fh.read(), micro=(fn == MICRO_DEFCONFIG))
    return out


def relax_sizes(cfg_path, why):
    """The path of a copy of `cfg_path` whose size symbols satisfy the
    `azos_limits` validation that failed with `why`, or None when `why` is not
    about the sizes. Only KERNEL_HEAP_SIZE and RAM_SIZE change: the topology
    crate reads neither (limits_read_by_topology() holds the symbols it reads,
    and this function refuses to run if either were in it)."""
    assert not {"KERNEL_HEAP_SIZE", "RAM_SIZE"} & set(limits_read_by_topology()), \
        "the topology reads a size symbol: relaxing it would change what is checked"
    with open(cfg_path, encoding="utf-8") as fh:
        text = fh.read()
    vals = {m.group(1): int(m.group(2)) for m in re.finditer(r"^CONFIG_(\w+)=(\d+)$", text, re.M)}
    heap = vals.get("KERNEL_HEAP_SIZE")
    if heap is None:
        return None
    new = {}
    if "KERNEL_HEAP_SIZE" in why and "RAM_SIZE" in why:
        new["RAM_SIZE"] = heap // 1024 * 2 + 1
    else:
        m = re.search(r"estimated minimum (\d+) bytes", why)
        if not m:
            return None
        new["KERNEL_HEAP_SIZE"] = int(m.group(1)) // 1024 + 1
        ram = vals.get("RAM_SIZE")
        if ram is not None and new["KERNEL_HEAP_SIZE"] >= ram * 1024:
            new["RAM_SIZE"] = new["KERNEL_HEAP_SIZE"] // 1024 * 2 + 1
    for name, v in new.items():
        line = f"CONFIG_{name}={v}"
        if re.search(rf"^CONFIG_{name}=", text, re.M):
            text = re.sub(rf"^CONFIG_{name}=.*$", line, text, flags=re.M)
        else:
            text += line + "\n"
    out = cfg_path + ".relaxed"
    with open(out + ".new", "w", encoding="utf-8") as fh:
        fh.write(text)
    replace_if_changed(out + ".new", out)
    return out


def target_dir(key):
    """With NEVERALLOW_PER_KEY_TARGETS=1, one target dir per distinct topology key: a persistent output
    dir then reruns nothing for an unchanged topology. A cold dir builds the checker once per key, so
    the default is the one shared dir."""
    if key is None or os.environ.get("NEVERALLOW_PER_KEY_TARGETS") != "1":
        return TARGET_DIR
    return os.path.join(TARGET_DIR, hashlib.sha1(repr(key).encode()).hexdigest()[:12])


def bin_cache():
    v = os.environ.get("NEVERALLOW_BIN_CACHE", "")
    return None if v in ("", "0", "off") else v


_TOOLCHAIN = None


def toolchain():
    global _TOOLCHAIN
    if _TOOLCHAIN is None:
        _TOOLCHAIN = subprocess.run(["rustc", "-vV"], cwd=HOST_CRATE, capture_output=True, text=True).stdout
    return _TOOLCHAIN


def cache_key(cfg_path, feats):
    parts = [feats, toolchain(), sha_file(cfg_path).hexdigest()]
    parts += [f"{n}={os.environ.get(n, '')}" for n in BUILD_ENV]
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def package_dir(path, root):
    """The directory of the nearest Cargo.toml above `path` inside `root`, or None."""
    d = os.path.dirname(path)
    while d.startswith(root + os.sep):
        if os.path.exists(os.path.join(d, "Cargo.toml")):
            return d
        d = os.path.dirname(d)
    return None


def manifest(deps, skip):
    """Every file the checker was built from, as paths: the files in `deps` except those under `skip`,
    the Cargo.toml and build.rs of each package they sit in, and the host crate's lock and cargo config."""
    root = os.path.realpath(ROOT)
    skip = [os.path.realpath(s) for s in skip]
    host = os.path.realpath(HOST_CRATE)
    files = {os.path.join(host, n) for n in ("Cargo.lock", ".cargo/config.toml", "rust-toolchain.toml")}
    for dep in deps:
        path = os.path.realpath(dep)
        if any(path == s or path.startswith(s + os.sep) for s in skip):
            continue
        files.add(path)
        pkg = package_dir(path, root)
        if pkg:
            files.update(os.path.join(pkg, n) for n in ("Cargo.toml", "build.rs"))
    return sorted(os.path.relpath(f, root) if f.startswith(root + os.sep) else f for f in files)


def file_hashes(paths):
    root = os.path.realpath(ROOT)
    return [(sha_file(os.path.join(root, p)).hexdigest(), p) for p in paths]


def cache_lookup(cache, key):
    """The cached checker of `key`, when every file it was built from still hashes as recorded."""
    ent = os.path.join(cache, key)
    exe = os.path.join(ent, "topo_neverallow")
    try:
        with open(os.path.join(ent, "inputs.tsv"), encoding="utf-8") as fh:
            rows = [line.rstrip("\n").split("\t", 1) for line in fh]
    except OSError:
        return None
    if not os.path.isfile(exe) or [h for h, _ in file_hashes([p for _, p in rows])] != [h for h, _ in rows]:
        return None
    try:
        os.utime(os.path.join(ent, "inputs.tsv"))
    except OSError:
        pass
    return exe


def cache_store(cache, key, exe, deps, skip):
    """The cached copy of `exe`, or `exe` itself when the cache cannot be written."""
    tmp = None
    try:
        os.makedirs(cache, exist_ok=True)
        tmp = tempfile.mkdtemp(dir=cache, prefix=".new-")
        shutil.copy2(exe, os.path.join(tmp, "topo_neverallow"))
        with open(os.path.join(tmp, "inputs.tsv"), "w", encoding="utf-8") as fh:
            fh.writelines(f"{h}\t{p}\n" for h, p in file_hashes(manifest(deps, skip)))
        dest = os.path.join(cache, key)
        shutil.rmtree(dest, ignore_errors=True)
        os.rename(tmp, dest)
        entries = sorted((os.path.getmtime(os.path.join(cache, e, "inputs.tsv")), e) for e in os.listdir(cache)
                         if os.path.exists(os.path.join(cache, e, "inputs.tsv")))
        for _, e in entries[:-BIN_CACHE_KEEP]:
            shutil.rmtree(os.path.join(cache, e), ignore_errors=True)
        return os.path.join(dest, "topo_neverallow")
    except OSError:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        return exe


def build_checker(feats, env):
    """`(executable, None)` after a build, `(None, (rc, output))` when cargo failed."""
    cmd = [cargo(), "build", "-q", "--release", "--bin", "topo_neverallow", "--features", feats,
           "--message-format=json-render-diagnostics"]
    r = subprocess.run(cmd, cwd=HOST_CRATE, env=env, capture_output=True, text=True)
    if r.returncode:
        return None, (r.returncode, r.stderr.strip())
    for line in r.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("reason") == "compiler-artifact" and msg["target"]["name"] == "topo_neverallow" \
                and msg.get("executable"):
            return msg["executable"], None
    return None, (1, "cargo built no topo_neverallow executable")


def checker_binary(cfg_path, feats, env):
    """`(executable, None)` for this configuration, from the cache or a build; `(None, (rc, output))` on a failed build."""
    cache = bin_cache()
    key = cache_key(cfg_path, feats) if cache else None
    exe = cache_lookup(cache, key) if cache else None
    if exe:
        return exe, None
    exe, failure = build_checker(feats, env)
    deps = None if failure or not cache else deps_of(exe)
    if not deps:
        return exe, failure
    return cache_store(cache, key, exe, deps, [env["CARGO_TARGET_DIR"], cfg_path]), None


def run_checker(cfg_path, features, files=(), key=None):
    """`(returncode, output)` of topo_neverallow built for this configuration."""
    env = dict(os.environ, KCONFIG_CONFIG=os.path.abspath(cfg_path), CARGO_TARGET_DIR=target_dir(key))
    feats = " ".join(f if f in ("dev-key",) or f.startswith("emit-target-") else f"azos_topology/{f}"
                     for f in (*features, "verdict-only"))
    exe, failure = checker_binary(cfg_path, feats, env)
    if failure:
        return failure
    r = subprocess.run([exe, *files], cwd=HOST_CRATE, env=env, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def parse_pair(cfg_path, caps, sched):
    """`(0, output)` when the loader of the image built from `cfg_path` parses this CAPS.TOM and SCHED.TOM,
    else a code that is not 0 and the refusal, with its row and key, or why the parser could not be built."""
    import kconfig_to_cargo as k2c
    cfg = k2c.read_dot_config(cfg_path)
    c = Config("pair", cfg_path, cfg, micro=cfg.get("CONFIG_MICRO") == "y")
    files = [os.path.abspath(f) for f in (caps, sched)]
    return run_checker(cfg_path, c.features + [c.isa_feature], ("--parse", *files), c.key)


def micro_pair():
    """The micro kernel's CAPS.TOM and SCHED.TOM, unsigned."""
    micro_dir = os.path.join(CONFIG_DIR, "micro-topology")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/micro_topology.py"), micro_dir, "--unsigned"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if r.returncode:
        lines = r.stderr.decode("utf-8", errors="replace").strip().splitlines()
        if len(lines) > 2:
            lines = [lines[0], lines[-1]]
        why = "\n".join(line[:300] for line in lines) or "no stderr output"
        sys.exit(f"check-neverallow: micro_topology.py failed (rc {r.returncode})\n{why}")
    return os.path.join(micro_dir, "CAPS.TOM"), os.path.join(micro_dir, "SCHED.TOM")


def parse_canary(cs):
    """`parse_pair` reads the micro pair, and refuses it by row and key once a number of it is written in hex."""
    c = next((c for c in cs if c.micro), None)
    if c is None:
        print("check-neverallow: FAIL no micro configuration to parse a pair under")
        return 1
    caps, sched = micro_pair()
    hexed = caps + ".hex"
    with open(caps, encoding="utf-8") as src, open(hexed, "w", encoding="utf-8") as dst:
        dst.write(src.read() + "\n[task.HEX.ELF]\nmem_pages = 0x4000\n")
    good, bad = parse_pair(c.path, caps, sched), parse_pair(c.path, hexed, sched)
    if good[0] == 0 and bad[0] == 2 and "row [task.HEX.ELF], key mem_pages" in bad[1]:
        print(f"check-neverallow: the parser reads a pair and refuses a hex number: {bad[1].splitlines()[-1][:160]}")
        return 0
    print(f"check-neverallow: FAIL the pair was read with rc {good[0]} and its hex copy with rc {bad[0]}:")
    print("    " + "\n    ".join((good[1] + "\n" + bad[1]).splitlines()[-8:]))
    return 1


def canary(cs):
    """The checker must refuse the canary topology."""
    c = next((c for c in cs if not c.micro and "+qemu" in c.name), cs[0])
    feats = c.features + ["neverallow-row-canary"]
    if c.isa_feature:
        feats.append(c.isa_feature)
    rc, out = run_checker(c.path, feats, key=c.key + ("canary",))
    if rc == 1 and "REFUSED rule 0 (actuation-outside-actuation-row)" in out and "NEVERALLOW.ELF" in out:
        print(f"check-neverallow: canary refused: {out.splitlines()[-1][:160]}")
        return 0
    if rc == 0:
        print("check-neverallow: FAIL the canary topology was ADMITTED: the checker checks nothing")
    else:
        print(f"check-neverallow: FAIL the canary did not build or run (rc {rc}):")
        print("    " + "\n    ".join(out.splitlines()[-8:]))
    return 1


def main():
    argv = sys.argv[1:]
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    if True:
        cs = configs(only)
        if "--list" in argv:
            for c in cs:
                print(f"{c.name}: {' '.join(c.features)} {c.isa_feature or ''}".rstrip())
            return 0
        if "--canary" in argv:
            return canary(cs) | parse_canary(cs)
        groups = {}
        for c in cs:
            groups.setdefault(c.key, []).append(c)
        failures, unbuildable = [], []
        for key, members in groups.items():
            c = members[0]
            feats = c.features + ([c.isa_feature] if c.isa_feature else [])
            files = micro_pair() if c.micro else ()
            rc, out = run_checker(c.path, feats, files, c.key)
            names = ", ".join(m.name for m in members)
            # `azos_limits` refuses a configuration whose sizes no kernel
            # could be built from (a heap as large as the RAM, say). That is
            # that build's refusal, not a neverallow rule's, and the topology
            # does not read those sizes: check it under the same config with
            # the sizes raised, so the preset is never left unchecked.
            why = re.search(r"validation FAIL: (.*)", out)
            if rc != 0 and why and "neverallow: REFUSED" not in out:
                relaxed = relax_sizes(c.path, why.group(1))
                if relaxed:
                    print(f"check-neverallow: {names}: sizes relaxed ({why.group(1)[:90]}...)")
                    rc, out = run_checker(relaxed, feats, files, c.key)
                    why = re.search(r"validation FAIL: (.*)", out)
            if rc != 0 and why and "neverallow: REFUSED" not in out:
                unbuildable.append((names, why.group(1)[:140], all(m.name in UNBUILDABLE_OK for m in members)))
            elif rc != 0:
                failures.append((names, rc, out))
        for names, why, allowed in unbuildable:
            print(f"check-neverallow: {'skipped (allowed)' if allowed else 'FAIL not checked'} {names}: {why}")
        for names, rc, out in failures:
            print(f"check-neverallow: FAIL {names}")
            print("    " + ("\n    ".join(out.splitlines()[-8:]) or f"rc {rc}, no output"))
        if failures or any(not allowed for _, _, allowed in unbuildable):
            return 1
        print(f"check-neverallow: ok ({len(cs)} configurations, {len(groups)} distinct topologies, "
              f"{len(unbuildable)} allowed unchecked)")
        return 0


if __name__ == "__main__":
    sys.exit(main())
