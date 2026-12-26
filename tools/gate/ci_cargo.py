#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The gate's `cargo`: times every call, and builds each distinct kernel once.

`tools/gate/ci_check.sh` points `$CARGO` here. Every call runs the real cargo
(`CI_REAL_CARGO`, default `cargo`) unless it is a kernel build this gate run has
already done with the same inputs, and appends one line to `CI_BUILD_ACC`
(`<seconds>\t<hit|miss|run>\t<argv>`): the row's build time, which the gate
subtracts from the row's wall time to split build from boot.

The kernel has no cargo `default` features: Kconfig is the only source. So a
`cargo build|check` of the kernel (the same predicate as the cache's, plus
`check`) gets `--features <the features of its configuration>` appended, from
`tools/build/kconfig_to_cargo.py` on `KCONFIG_CONFIG` (else the workspace `.config`).
What a row builds beyond its configuration is its selection, `--select
TOKENS` (this wrapper's flag, never cargo's): Kconfig lines, features a
Kconfig symbol owns (applied to a copy of the configuration, which
KCONFIG_CONFIG then names) and test hooks (tools/build/kconfig_to_cargo.py
`select`). A kernel call's own `--features` is refused unless every name
restates its configuration (a script passing kconfig_to_cargo.py's output on).
The rewritten argv is what the cache keys on and `CI_BUILD_ACC` logs.

A kernel whose selection names a feature that closes over `use-robot` builds from the
robot cell: when `CI_ROBOT_FEATS` (",f1,f2,...,", tools/gate/gate_rows.py
--robot-features) names one of them and `KCONFIG_CONFIG` is a generic gate
config listed in `CI_ROBOT_KCONFIG` ("<generic>=<robot>;..."), the call reads
the robot one instead (tools/gate/ci_check.sh sets both; the gate runs on the
generic image and a robot row on the robot cell). One that closes over the Linux
personality (`CI_LX_FEATS`, gate_rows.py --linux-features, `CI_LX_KCONFIG`) reads
the cell with the personality the same way: the gate's cells have none.

The kernel cache (`CI_KCACHE_DIR`; unset means off). A call is cacheable when it
is `cargo build --release` of the kernel package (no `-p`, or `-p azos_kernel`)
without `--keep-going`. Its KEY is the whole argv (features, target, flags), the
working directory, the toolchain (`rustc -vV`), the environment variables a
build can read (below), the content of the file `KCONFIG_CONFIG` names and of
the workspace `.config`, the content of `TOPOLOGY_PUBKEY_PATH` and
`PROD_PUBKEY_PATH`, and the source state: HEAD's tree, `git diff HEAD`, and the
names and content of untracked, non-ignored files. An entry also records every
file the kernel's dep-info names (`<artifact>.d`: every source rustc read, the
`include_bytes!` inputs such as $AZOS_OUT/build/*.elf that git ignores, and every
`rerun-if-changed` input of a build script, such as the .config and the key
files) with its content hash; a lookup is a hit only if the key matches AND
every one of those files still hashes the same.

The environment in the key is not all of it: the variables a session sets
(terminal, agent and ssh-agent ids) would make a cache kept between runs miss
for no reason. It is every variable whose name matches KEY_ENV_RE (cargo's,
rustc's, rustup's, the C toolchain's, python's, PATH, HOME) plus every name the
tree itself reads: `env!`, `option_env!`, `env::var[_os]` and
`rerun-if-env-changed=` with a literal name in any .rs file (git grep, per
source state). A build that reads a variable some other way is the gap; there
is none in the tree today.

A hit replays the exit status and the exact stdout/stderr of the build that
filled the entry (so a zero-warning row still sees that build's warnings) and
puts the stored ELF back at the path cargo writes it to, after unlinking that
path first: cargo hard-links it to `deps/kernel-<hash>`, and copying through
the link would rewrite cargo's own artifact for another feature set. Only
successful builds are stored, so a canary that must fail to build always runs
cargo. Every miss of a cacheable build appends to `<cache>/misses.log` what
differed from the last build with the same argv (a key part, or the deps
whose content changed). The gate (tools/gate/ci_check.sh) keeps one run's cache by default, and
under CI_TIER=rows a cache in $AZOS_OUT/build/kcache that persists between runs, bounded
by CI_KCACHE_MAX_MB (least recently used entries go first).

The ring-3 image cache (`CI_UCACHE_DIR`; unset means off): a `cargo build
--release --target <spec>.json` in a standalone crate (mk/userspace.mk) whose
inputs hash the same as a stored build's gets that build's binaries back. Its
KEY is the argv, the crate's place, the toolchain, the build environment, and
the content of the Kconfig file, the rustc wrapper, the target spec, the cargo
config files, the crate's Cargo.lock and every file of every package it
reaches by `path =`. An entry also records the files its dep-info names outside
those packages, the target dir and the toolchain (a `#[path]` source, a config
under the output root), rehashed at lookup. The repository top and the output
root are written as placeholders, so an entry serves another worktree; a
binary that holds either path is never stored, as its bytes name its tree.
`ci_cargo.py --self-test` checks that each of those inputs, edited, rebuilds.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import out_dir  # noqa: E402
import step_timeout  # noqa: E402
import table_cell  # noqa: E402

REAL = os.environ.get("CI_REAL_CARGO", "cargo")
ACC = os.environ.get("CI_BUILD_ACC", "")
CACHE = os.environ.get("CI_KCACHE_DIR", "")
UCACHE = os.environ.get("CI_UCACHE_DIR", "")
# The gate's own bookkeeping: per-row, per-job values that do not reach cargo.
# The variables a build can read whatever the tree says (see the docstring).
KEY_ENV_RE = re.compile(r"^(__CARGO|CARGO|RUST|PYTHON|CC|CXX|CFLAGS|CXXFLAGS|CPPFLAGS|"
                        r"LDFLAGS|AR|LD|NM|OBJCOPY|SDKROOT|MACOSX_|DEVELOPER_DIR|PATH$|HOME$)")
ENV_READ_RE = r'(env!|option_env!|env::var(_os)?)\("[A-Za-z_0-9]+"|rerun-if-env-changed=[A-Za-z_0-9]+'
ENV_NAME_RE = re.compile(r'(?:env!|option_env!|env::var(?:_os)?)\("([A-Za-z_0-9]+)"|rerun-if-env-changed=([A-Za-z_0-9]+)')
BIN = "kernel"


def log(seconds, kind, argv):
    if not ACC:
        return
    try:
        with open(ACC, "a") as f:
            f.write("%.1f\t%s\t%s\n" % (seconds, kind, " ".join(argv)))
    except OSError:
        pass


def sha_file(path, h=None):
    h = h or hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        h.update(b"\0missing\0")
    return h


def git(args, cwd):
    try:
        return subprocess.run(["git"] + args, cwd=cwd, capture_output=True,
                              check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None


def source_state(cwd):
    top = git(["rev-parse", "--show-toplevel"], cwd)
    if top is None:
        return None
    top = top.decode().strip()
    h = hashlib.sha256()
    for part in (git(["rev-parse", "HEAD^{tree}"], top),
                 git(["diff", "HEAD", "--binary"], top)):
        if part is None:
            return None
        h.update(part)
    untracked = git(["ls-files", "-o", "--exclude-standard", "-z"], top)
    if untracked is None:
        return None
    for name in sorted(n for n in untracked.split(b"\0") if n):
        h.update(name)
        sha_file(os.path.join(top, name.decode()), h)
    return h.hexdigest()


def cacheable(argv):
    args = argv[1:] if argv and argv[0].startswith("+") else argv
    if not args or args[0] != "build" or "--release" not in args:
        return None
    if "--keep-going" in args:
        return None
    pkg = None
    triple = None
    tdir = os.environ.get("CARGO_TARGET_DIR")
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a in ("-p", "--package"):
            pkg = nxt
        elif a.startswith("--package="):
            pkg = a.split("=", 1)[1]
        elif a == "--target":
            triple = nxt
        elif a.startswith("--target="):
            triple = a.split("=", 1)[1]
        elif a == "--target-dir":
            tdir = nxt
        elif a in ("--bin", "--example", "--lib", "--bins", "--all", "--workspace",
                   "--manifest-path"):
            return None
    if pkg not in (None, "azos_kernel"):
        return None
    top = git(["rev-parse", "--show-toplevel"], os.getcwd())
    if top is None:
        return None
    top = top.decode().strip()
    if os.path.realpath(os.getcwd()) != os.path.realpath(top):
        return None  # a host crate's own workspace: not the kernel
    triple = triple or "riscv64imac-unknown-none-elf"
    tdir = os.path.join(top, tdir or out_dir.target_dir(os.getcwd()))
    return os.path.join(tdir, triple, "release", BIN)


def kernel_call(argv):
    """True for a `cargo build|check` of the kernel package from the
    workspace root: the calls whose features come from Kconfig."""
    i = 1 if argv and argv[0].startswith("+") else 0
    args = argv[i:]
    if not args or args[0] not in ("build", "check"):
        return False
    pkg = None
    for j, a in enumerate(args):
        if a in ("-p", "--package"):
            pkg = args[j + 1] if j + 1 < len(args) else None
        elif a.startswith("--package="):
            pkg = a.split("=", 1)[1]
        elif a in ("--bin", "--example", "--lib", "--bins", "--all", "--workspace",
                   "--manifest-path", "--no-default-features"):
            return False
    if pkg not in (None, "azos_kernel"):
        return False
    top = git(["rev-parse", "--show-toplevel"], os.getcwd())
    return top is not None and os.path.realpath(os.getcwd()) == os.path.realpath(top.decode().strip())


def take_selection(argv):
    """(argv without `--select TOKENS`, the tokens): the gate's own flag, the
    build selection of tools/build/kconfig_to_cargo.py `select`."""
    out, toks, j = [], [], 0
    while j < len(argv):
        a = argv[j]
        if a == "--select" and j + 1 < len(argv):
            toks += argv[j + 1].replace(",", " ").split()
            j += 2
            continue
        if a.startswith("--select="):
            toks += a.split("=", 1)[1].replace(",", " ").split()
        else:
            out.append(a)
        j += 1
    return out, toks


def take_features(argv):
    """(the names a `--features`/`-F` list gives, argv without it)."""
    out, names, j = [], [], 0
    while j < len(argv):
        a = argv[j]
        if a in ("--features", "-F") and j + 1 < len(argv):
            names += argv[j + 1].replace(",", " ").split()
            j += 2
            continue
        if a.startswith("--features="):
            names += a.split("=", 1)[1].replace(",", " ").split()
        else:
            out.append(a)
        j += 1
    return names, out


def route_cell(tokens):
    """KCONFIG_CONFIG -> the robot cell for a kernel that asks for a robot feature, then
    the cell with the Linux personality for one that asks for a Linux feature."""
    for feats, table in (("CI_ROBOT_FEATS", "CI_ROBOT_KCONFIG"), ("CI_LX_FEATS", "CI_LX_KCONFIG")):
        wanted = set(f for f in os.environ.get(feats, "").split(",") if f)
        pairs = dict(p.split("=", 1) for p in os.environ.get(table, "").split(";") if "=" in p)
        cfg = os.environ.get("KCONFIG_CONFIG")
        if wanted and cfg in pairs and wanted & set(tokens):
            os.environ["KCONFIG_CONFIG"] = pairs[cfg]


def table_of_own_cell(argv, asked, routed):
    """A kernel is built with the table of the programs its row boots (table_cell.py). A row makes them from the
    configuration it asks for (`asked`), before that or its own shell routes the build to another cell (`routed`)."""
    if "build" not in argv[:2] or not kernel_call(argv):
        return
    table = table_cell.of_kernel(argv, os.path.join(out_dir.out_root(os.getcwd()), "build"))
    pairs = [p.split("=", 1) for t in ("CI_ROBOT_KCONFIG", "CI_LX_KCONFIG") for p in os.environ.get(t, "").split(";") if "=" in p]
    t0 = time.time()
    said = table and table_cell.ensure(table, [asked, routed] + [src for src, cell in pairs if cell in (asked, routed)],
                                       ["CARGO=" + os.path.abspath(__file__)] if UCACHE else [])
    if said:
        sys.stderr.write("  [table] %s\n" % said)
        log(time.time() - t0, "table", ["make", table])


FAST_HOOK = "image-digest-skip-canary"


def fast_features(feats):
    """The features of a fast repeat's kernel (CI_FAST): one that starts a program its table does not
    know under the row of its name. Only a QEMU kernel with the test keys has that feature."""
    if not {"qemu", "qemu-dev-keys"} <= set(feats.split(",")):
        sys.stderr.write("ci_cargo: CI_FAST=1 cannot build this kernel: it is no QEMU build with the test keys, and it "
                         "checks the digest of every program; run its row without CI_FAST\n")
        sys.exit(2)
    return feats + "," + FAST_HOOK


def with_kconfig_features(argv):
    """argv with the kernel's features: those of the configuration the build
    reads (KCONFIG_CONFIG, else the workspace .config), with the row's
    selection (`--select`) applied to it first (tools/build/kconfig_to_cargo.py
    `select`: a copy of the configuration under $AZOS_OUT/build/kselect/,
    which KCONFIG_CONFIG then names). A kernel call's own `--features` is
    refused unless each name is one the configuration gives: Kconfig is the
    only source of the kernel's features."""
    argv, toks = take_selection(argv)
    if not kernel_call(argv):
        if toks:
            sys.stderr.write("ci_cargo: --select is for a kernel build or check: %s\n" % " ".join(argv))
            sys.exit(2)
        return argv
    named, argv = take_features(argv)
    asked = os.environ.get("KCONFIG_CONFIG")
    route_cell(toks)
    routed = os.environ.get("KCONFIG_CONFIG")
    top = git(["rev-parse", "--show-toplevel"], os.getcwd()).decode().strip()
    cfg = os.environ.get("KCONFIG_CONFIG") or os.path.join(top, ".config")
    # A kernel built without its Kconfig features does not compile (or, worse,
    # compiles into something nobody asked for), and the row that follows boots
    # the previous binary. So a config that cannot be read is an error here.
    if not os.path.isfile(cfg):
        sys.stderr.write("ci_cargo: the kernel's config %s does not exist; no features can be derived\n" % cfg)
        sys.exit(2)
    k2c = [sys.executable, os.path.join(top, "tools/build/kconfig_to_cargo.py")]
    if toks:
        h = sha_file(cfg)
        h.update(",".join(toks).encode())
        sel = os.path.join(out_dir.out_root(top), "build", "kselect", h.hexdigest()[:16] + ".config")
        os.makedirs(os.path.dirname(sel), exist_ok=True)
        k2c += ["--select", ",".join(toks), "--out", sel]
    try:
        r = subprocess.run(k2c + [cfg], capture_output=True, text=True)
    except OSError as e:
        sys.stderr.write("ci_cargo: tools/build/kconfig_to_cargo.py %s failed: %s\n" % (cfg, e))
        sys.exit(2)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit(2)
    # A selection that sets nothing (the board the cell is, test hooks only)
    # builds from the cell's own file: one path per configuration, so
    # azos_limits does not rebuild for an identical copy.
    if toks and sha_file(sel).digest() != sha_file(cfg).digest():
        os.environ["KCONFIG_CONFIG"] = sel
    out = r.stdout.split()
    feats = out[out.index("--features"):][:2] if "--features" in out else []
    # `--features` of a caller that restates its configuration (a script that
    # passes `kconfig_to_cargo.py <its .config>` on): accepted only when every
    # name is one the configuration (with the selection) already gives.
    extra = sorted(set(named) - set(feats[1].split(",") if feats else []))
    if extra:
        sys.stderr.write("ci_cargo: a kernel build names its features through --select "
                         "(tools/build/kconfig_to_cargo.py), never --features; not in its configuration: %s\n"
                         % ",".join(extra))
        sys.exit(2)
    if os.environ.get("CI_FAST") == "1":
        feats = ["--features", fast_features(feats[1] if feats else "")]
    at = argv.index("--") if "--" in argv else len(argv)
    argv = argv[:at] + feats + argv[at:]
    table_of_own_cell(argv, asked, routed)
    return argv


def tree_env_names(top, state):
    """The variable names the tree's .rs files read, by literal (cached per state)."""
    memo = os.path.join(CACHE, "env-names.%s" % state) if CACHE else None
    if memo and os.path.exists(memo):
        return open(memo).read().split()
    out = git(["grep", "-hoE", ENV_READ_RE, "--", "*.rs"], top)
    if out is None:
        out = b""  # git grep exits 1 when nothing matches
    names = sorted(set(re.findall(r'[A-Za-z_0-9]+(?="?$)', l)[0]
                       for l in out.decode().splitlines() if l))
    if memo:
        try:
            for old in os.listdir(CACHE):
                if old.startswith("env-names."):
                    os.unlink(os.path.join(CACHE, old))
            open(memo, "w").write("\n".join(names) + "\n")
        except OSError:
            pass
    return names


def toolchain(argv):
    cmd = ["rustc"] + ([argv[0]] if argv and argv[0].startswith("+") else []) + ["-vV"]
    try:
        return subprocess.run(cmd, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None


def key_of(argv):
    """(key, parts): the key, and the hash of each thing in it (for misses.log)."""
    state = source_state(os.getcwd())
    tc = toolchain(argv)
    if state is None or tc is None:
        return None, None
    top = git(["rev-parse", "--show-toplevel"], os.getcwd()).decode().strip()
    parts = {"argv": json.dumps(argv), "cwd": os.getcwd(),
             "toolchain": hashlib.sha256(tc).hexdigest()}
    names = set(tree_env_names(top, state))
    for k in sorted(os.environ):
        if KEY_ENV_RE.match(k) or k in names:
            parts["env " + k] = hashlib.sha256(os.environ[k].encode()).hexdigest()
    for var in ("KCONFIG_CONFIG", "TOPOLOGY_PUBKEY_PATH", "PROD_PUBKEY_PATH", "ROOT_PUBKEY_PATH"):
        p = os.environ.get(var)
        parts["file $" + var] = sha_file(p).hexdigest() if p else "unset"
    parts["file .config"] = sha_file(os.path.join(top, ".config")).hexdigest()
    parts["source state"] = state
    h = hashlib.sha256()
    for k in sorted(parts):
        h.update(("%s=%s\0" % (k, parts[k])).encode())
    return h.hexdigest(), parts


def note_miss(argv, parts, why):
    """CACHE/misses.log: why a cacheable build missed, against the last one."""
    last = os.path.join(CACHE, "last-%s.json" % hashlib.sha256(
        (parts["argv"] + parts["cwd"]).encode()).hexdigest()[:24])
    if not why:
        try:
            old = json.load(open(last))
            why = sorted(k for k in set(old) | set(parts) if old.get(k) != parts.get(k)) or ["?"]
        except (OSError, ValueError):
            why = ["first build of this argv"]
    log_path = os.path.join(CACHE, "misses.log")
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > (1 << 20):
            os.replace(log_path, log_path + ".old")
        with open(log_path, "a") as f:
            f.write("%s\t%s\t%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), " ".join(argv), "; ".join(why)))
        json.dump(parts, open(last, "w"))
    except OSError:
        pass


def deps_of(artifact):
    """Paths in cargo's dep-info for the artifact (`<artifact>.d`)."""
    try:
        text = open(artifact + ".d").read()
    except OSError:
        return None
    text = text.replace("\\\n", " ")
    out = set()
    for line in text.splitlines():
        if ":" not in line:
            continue
        rest = line.split(":", 1)[1]
        # dep-info escapes spaces as "\ "
        for p in rest.replace("\\ ", "\0").split():
            out.add(p.replace("\0", " "))
    return sorted(out)


def clone(src, dst):
    """APFS copy-on-write clone (`cp -c`); a plain copy where there is none."""
    if subprocess.call(["cp", "-c", src, dst], stderr=subprocess.DEVNULL) != 0:
        shutil.copy2(src, dst)


def evict(keep, cache=CACHE, limit_var="CI_KCACHE_MAX_MB"):
    """Drop the least recently used entries past the limit (MiB) the variable names."""
    limit = int(os.environ.get(limit_var, "16384")) << 20
    ents = []
    for e in os.listdir(cache):
        d = os.path.join(cache, e)
        m = os.path.join(d, "meta.json")
        if e == keep or not os.path.exists(m):
            continue
        try:
            size = sum(os.path.getsize(os.path.join(d, f)) for f in os.listdir(d))
            ents.append((os.path.getmtime(m), size, d))
        except FileNotFoundError:  # dropped by another gate that shares the cache
            continue
    total = sum(x[1] for x in ents)
    for _, size, d in sorted(ents):
        if total <= limit:
            break
        shutil.rmtree(d, ignore_errors=True)
        total -= size


def run_real(argv, capture):
    if not capture and "test" in argv[:2]:
        return step_timeout.run([REAL] + argv), b"", b""
    if not capture:
        return subprocess.call([REAL] + argv), b"", b""
    p = subprocess.run([REAL] + argv, capture_output=True)
    return p.returncode, p.stdout, p.stderr


def default_target_dir(argv):
    """No target dir named: the build goes to the output root, never into the checkout."""
    if os.environ.get("CARGO_TARGET_DIR") or any(a == "--target-dir" or a.startswith("--target-dir=") for a in argv):
        return
    td = out_dir.target_dir(os.getcwd())
    if td:
        os.environ["CARGO_TARGET_DIR"] = td


def user_bins(argv):
    """The binaries a ring-3 image build writes, or None when it is not one."""
    args = argv[1:] if argv and argv[0].startswith("+") else argv
    tdir = os.environ.get("CARGO_TARGET_DIR")
    if not UCACHE or not tdir or not args or args[0] != "build" or "--release" not in args \
            or os.environ.get("AZOS_SYSIMG_RECORD") or not os.path.isfile("Cargo.toml"):
        return None
    if any(a.split("=")[0] in ("-p", "--package", "--bin", "--bins", "--example", "--manifest-path",
                               "--target-dir", "--keep-going", "--message-format") for a in args):
        return None
    spec = args[args.index("--target") + 1] if "--target" in args[:-1] else ""
    if not spec.endswith(".json"):
        return None
    # One binary, the package's own: a crate with more could leave one of them stale on a hit.
    toml = open("Cargo.toml").read()
    pkg = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', toml, re.M | re.S)
    if not pkg or not os.path.isfile("src/main.rs") or os.path.isdir("src/bin") \
            or re.search(r"^\[\[bin\]\]|^autobins", toml, re.M):
        return None
    return [os.path.join(tdir, os.path.basename(spec)[:-5], "release", pkg.group(1))]


def path_packages(start):
    """The crate's dir and every package dir it reaches through `path = "..."`."""
    seen, todo = [], [os.path.realpath(start)]
    while todo:
        d = todo.pop()
        if d not in seen:
            seen.append(d)
            for q in re.findall(r'\bpath\s*=\s*"([^"]+)"', open(os.path.join(d, "Cargo.toml")).read()):
                q = os.path.realpath(os.path.join(d, q))
                if os.path.isfile(os.path.join(q, "Cargo.toml")):
                    todo.append(q)
    return sorted(seen)


def user_key(argv, norm, pkgs):
    h, names = hashlib.sha256(), set()
    for d in pkgs:
        for root, dirs, files in os.walk(d):
            dirs[:] = sorted(x for x in dirs if not x.startswith(".") and x != "target")
            for f in sorted(files):
                data = open(os.path.join(root, f), "rb").read()
                h.update(norm(os.path.join(root, f)).encode() + b"\0" + hashlib.sha256(data).digest())
                if f.endswith(".rs"):
                    names.update(a or b for a, b in ENV_NAME_RE.findall(data.decode(errors="replace")))
    env = {k: norm(v) for k, v in os.environ.items() if (KEY_ENV_RE.match(k) or k in names)
           and k not in ("PATH", "HOME", "CARGO_TARGET_DIR", "RUSTC_WRAPPER")}
    files = [os.environ.get("KCONFIG_CONFIG", ""), os.environ.get("RUSTC_WRAPPER", ""),
             argv[argv.index("--target") + 1], "Cargo.lock",
             os.path.join(os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo")), "config.toml")]
    d = os.getcwd()
    while d != os.path.dirname(d):
        files += [os.path.join(d, ".cargo", "config"), os.path.join(d, ".cargo", "config.toml")]
        d = os.path.dirname(d)
    tc = toolchain(argv)
    if tc is None:
        return None
    for part in [json.dumps([norm(a) for a in argv]), norm(os.getcwd()), json.dumps(sorted(env.items())),
                 hashlib.sha256(tc).hexdigest()] + [sha_file(f).hexdigest() if f else "unset" for f in files]:
        h.update(part.encode() + b"\0")
    return h.hexdigest()


def user_extra_deps(argv, bins, pkgs):
    """Dep-info files outside the packages, the target dir, the toolchain and the registry."""
    sysroot = subprocess.run(["rustc"] + [a for a in argv[:1] if a.startswith("+")] + ["--print", "sysroot"],
                             capture_output=True, text=True).stdout.strip()
    inside = pkgs + [os.path.realpath(x) for x in (os.environ["CARGO_TARGET_DIR"], sysroot,
                                                    os.path.expanduser("~/.cargo/registry"))]
    out = set()
    for b in bins:
        deps = deps_of(b)
        if deps is None or not sysroot:
            return None
        out.update(p for p in deps if not any(os.path.realpath(p).startswith(d + os.sep) for d in inside))
    return sorted(out)


def store(tmp, ent):
    """Puts the entry built in tmp in its place; several gates may store the same one at once, and one of them wins."""
    shutil.rmtree(ent, ignore_errors=True)
    try:
        os.rename(tmp, ent)
    except OSError:
        shutil.rmtree(tmp, ignore_errors=True)


def store_race(t):
    """Several writers of one entry: what fails, or None."""
    import threading
    ent, bad = os.path.join(t, "entry"), []

    def write(who):
        for n in range(60):
            tmp = "%s.tmp.%d.%d" % (ent, who, n)
            os.makedirs(tmp)
            open(os.path.join(tmp, "meta.json"), "w").close()
            try:
                store(tmp, ent)
            except OSError as e:
                bad.append(str(e))
    writers = [threading.Thread(target=write, args=(w,)) for w in range(6)]
    for w in writers:
        w.start()
    for w in writers:
        w.join()
    left = [n for n in os.listdir(t) if n.startswith("entry.tmp.")]
    return bad[0] if bad else "left behind: %s" % left[0] if left else None


def user_cached(argv, bins, t0):
    top, out = os.path.realpath(out_dir.repo_root()), os.path.realpath(out_dir.out_root())
    pairs = sorted([(top, "<top>"), (out, "<out>")], key=lambda x: -len(x[0]))
    norm = lambda v: v.replace(*pairs[0]).replace(*pairs[1])
    real = lambda v: v.replace("<top>", top).replace("<out>", out)
    try:
        pkgs = path_packages(os.getcwd())
        key = user_key(argv, norm, pkgs)
    except (OSError, ValueError):
        key = None
    ent = os.path.join(UCACHE, key or "-")
    try:
        m = json.load(open(os.path.join(ent, "meta.json")))
        if key and all(sha_file(real(p)).hexdigest() == hsh for p, hsh in m["extra"].items()):
            for b in bins:
                if os.path.lexists(b):
                    os.unlink(b)
                os.makedirs(os.path.dirname(b), exist_ok=True)
                clone(os.path.join(ent, "bin." + os.path.basename(b)), b)
            os.utime(os.path.join(ent, "meta.json"))
            log(time.time() - t0, "uhit", argv)
            return 0
    except (OSError, ValueError, KeyError):
        pass
    rc = subprocess.call([REAL] + argv)
    extra = user_extra_deps(argv, bins, pkgs) if key and rc == 0 and all(map(os.path.isfile, bins)) else None
    if extra is not None and not any(x.encode() in open(b, "rb").read() for b in bins for x in (top, out)):
        tmp = "%s.tmp.%d" % (ent, os.getpid())
        os.makedirs(tmp, exist_ok=True)
        for b in bins:
            clone(b, os.path.join(tmp, "bin." + os.path.basename(b)))
        json.dump({"extra": {norm(p): sha_file(p).hexdigest() for p in extra}}, open(os.path.join(tmp, "meta.json"), "w"))
        store(tmp, ent)
        evict(key, UCACHE, "CI_UCACHE_MAX_MB")
    log(time.time() - t0, "umiss", argv)
    return rc


def self_test():
    import tempfile
    bad, t = [], os.path.realpath(tempfile.mkdtemp())
    crate, dep, extra, cfg = (os.path.join(t, n) for n in ("crate", "dep", "extra.rs", "k.config"))
    files = {crate + "/Cargo.toml": '[package]\nname = "app"\n[dependencies]\nd = { path = "../dep" }\n',
             crate + "/src/main.rs": "fn main() {}\n", crate + "/Cargo.lock": "# lock\n",
             dep + "/Cargo.toml": '[package]\nname = "d"\n', dep + "/src/lib.rs": "pub fn f() {}\n",
             extra: "// a #[path] source\n", cfg: "CONFIG_X=y\n", t + "/u.json": "{}",
             t + "/cargo": "#!/bin/sh\necho run >>%s/runs\nd=$CARGO_TARGET_DIR/u/release; mkdir -p $d\n"
                           "cat src/main.rs >$d/app\necho \"$d/app: $PWD/src/main.rs %s\" >$d/app.d\n" % (t, extra)}
    for f, text in files.items():
        os.makedirs(os.path.dirname(f), exist_ok=True)
        open(f, "w").write(text)
    os.chmod(t + "/cargo", 0o755)
    env = dict(os.environ, CI_REAL_CARGO=t + "/cargo", CI_UCACHE_DIR=t + "/cache", CARGO_TARGET_DIR=t + "/tgt",
               KCONFIG_CONFIG=cfg, CI_BUILD_ACC="")
    os.makedirs(t + "/cache")
    runs = lambda: len(open(t + "/runs").read().split()) if os.path.exists(t + "/runs") else 0

    def build(what, edit, want_run, extra_args=()):
        if edit:
            open(edit[0], "a").write(edit[1])
        if os.path.exists(t + "/tgt/u/release/app"):
            os.unlink(t + "/tgt/u/release/app")
        n = runs()
        subprocess.call([sys.executable, os.path.abspath(__file__), "build", "--release", "--target", t + "/u.json"]
                        + list(extra_args), cwd=crate, env=env)
        got = open(t + "/tgt/u/release/app").read() if os.path.exists(t + "/tgt/u/release/app") else None
        if (runs() > n) != want_run or got != open(crate + "/src/main.rs").read():
            bad.append("%s: cargo %s, binary %r" % (what, "ran" if runs() > n else "skipped", got))
    build("first build", None, True)
    build("same inputs (a hit, the binary put back)", None, False)
    build("edited crate source", (crate + "/src/main.rs", "// x\n"), True)
    build("edited path dependency", (dep + "/src/lib.rs", "// x\n"), True)
    build("new file in a package", (dep + "/src/new.rs", "\n"), True)
    build("edited dep-info source outside the packages", (extra, "// x\n"), True)
    build("edited Cargo.lock", (crate + "/Cargo.lock", "# x\n"), True)
    build("edited Kconfig", (cfg, "CONFIG_Y=y\n"), True)
    build("other features", None, True, ("--features", "f"))
    build("unchanged again", None, False, ("--features", "f"))
    build("a binary naming the tree is never stored", (crate + "/src/main.rs", "// %s\n" % out_dir.repo_root()), True)
    build("so it builds again", None, True)
    open(crate + "/src/main.rs", "w").write("fn main() {}\n")
    build("a crate with a second binary is never served", (crate + "/Cargo.toml", '[[bin]]\nname = "two"\n'), True)
    build("not even unchanged", None, True)
    raced = store_race(t)
    if raced:
        bad.append("writers of one entry: " + raced)
    shutil.rmtree(t, ignore_errors=True)
    for b in bad:
        print("ci_cargo self-test: FAIL " + b)
    if not bad:
        print("ci_cargo self-test: ok (ring-3 image cache: 14 builds, every input edit rebuilds)")
    return 1 if bad else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    default_target_dir(sys.argv[1:])
    argv = with_kconfig_features(sys.argv[1:])
    t0 = time.time()
    bins = user_bins(argv)
    if bins:
        return user_cached(argv, bins, t0)
    artifact = cacheable(argv) if CACHE else None
    key, parts = key_of(argv) if artifact else (None, None)
    why = None
    if key:
        ent = os.path.join(CACHE, key)
        meta = os.path.join(ent, "meta.json")
        if os.path.exists(meta):
            m = json.load(open(meta))
            dh = m.get("dep_hashes", {})
            changed = [p for p in m["deps"] if sha_file(p).hexdigest() != dh.get(p)]
            why = ["dep " + p for p in changed[:5]]
            if not changed:
                try:
                    os.unlink(artifact)
                except FileNotFoundError:
                    pass
                os.makedirs(os.path.dirname(artifact), exist_ok=True)
                clone(os.path.join(ent, "elf"), artifact)
                os.utime(meta)
                shutil.copy2(os.path.join(ent, "elf.d"), artifact + ".d")
                sys.stdout.buffer.write(open(os.path.join(ent, "out"), "rb").read())
                sys.stdout.flush()
                sys.stderr.buffer.write(open(os.path.join(ent, "err"), "rb").read())
                sys.stderr.flush()
                log(time.time() - t0, "hit", argv)
                return m["rc"]
    rc, out, err = run_real(argv, capture=bool(key))
    if key:
        note_miss(argv, parts, why)
        sys.stdout.buffer.write(out); sys.stdout.flush()
        sys.stderr.buffer.write(err); sys.stderr.flush()
        deps = deps_of(artifact) if rc == 0 else None
        if deps is not None and os.path.exists(artifact):
            tmp = os.path.join(CACHE, key + ".tmp.%d" % os.getpid())
            os.makedirs(tmp, exist_ok=True)
            clone(artifact, os.path.join(tmp, "elf"))
            shutil.copy2(artifact + ".d", os.path.join(tmp, "elf.d"))
            open(os.path.join(tmp, "out"), "wb").write(out)
            open(os.path.join(tmp, "err"), "wb").write(err)
            json.dump({"rc": rc, "deps": deps,
                       "dep_hashes": {p: sha_file(p).hexdigest() for p in deps}},
                      open(os.path.join(tmp, "meta.json"), "w"))
            ent = os.path.join(CACHE, key)
            shutil.rmtree(ent, ignore_errors=True)
            os.rename(tmp, ent)
            evict(key)
        log(time.time() - t0, "miss", argv)
    else:
        log(time.time() - t0, "run", argv)
    return rc


if __name__ == "__main__":
    sys.exit(main())
