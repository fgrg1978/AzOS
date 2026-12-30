#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""pkgd_recipe_lint.py: the images that trust the topology key are built for the kernel they run under.

PKGD.ELF parses the signed topology its kernel parses: with other features, limits or key it stages what
the kernel refuses at boot, or refuses what the kernel would run. MLSRV.ELF verifies its models with the
same key. What is checked:

  lists    (--lists, this file only) every feature the signed-file parser reads is in mk/images.mk
           `pkgd_parser_features` and forwarded by the Cargo.toml of pkgd and of its host suite; every pkgd
           recipe of mk/userspace.mk takes its features and its environment from one configuration; the
           ring-3 programs with a `dev-key` feature are the ones of TRUSTING, and no makefile asks for
           `dev-key` but through `image_test_key`;
  classes  (default, lists included) for each configuration of CLASSES, the command line `make -n` prints
           for each image is run with a recorder in the place of cargo: the features are the kernel's
           (`cargo tree`) that the parser reads (the ML service has none), KCONFIG_CONFIG is the kernel's
           configuration, and the key is the test key where the kernel takes it (Kconfig QEMU_DEV_KEYS), else
           the named one, else none; a board's `BUILD_TYPE=DEV` make with no key named takes the test pair it
           signs the volume with. The key choice that rebuilds an image says the same. The kernel of any other
           build has no `dev-key` either.
  signers  (default) the micro image's topology and the microcode image are signed with the test key for
           QEMU alone; for another target make asks for the key by name and refuses the test key.

  --self-test   a seeded fault of each kind is reported and a matching build is clean
  --record      internal: the recorder

Nothing is compiled. Exit 0 clean, 1 with one line a fault, 2 when a command failed.
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402

ROOT = azos_tools.ROOT
PARSER = "crates/core/topology/src"
# The rows a kernel or a host emitter writes, which an installer never does.
WRITERS = re.compile(r"^(builder|emit)(\.rs$|/)")
# pkgd is built before the image table exists.
NOT_FOR_PKGD = {"builtin-images"}
MANIFESTS = ("userspace/services/pkgd/Cargo.toml", "tests/host/pkg-tests/Cargo.toml")
KEY = "TOPOLOGY_PUBKEY_PATH"
# A cargo line's runner: the SDK's for a std program, the build queue and the cargo wrapper for a no_std one.
RUNNER = re.compile(r'(?:"?\S*/buildq"? )?\S*/cargo_lto\.sh(?= \+)|tools/build/sdk_cargo\.py')
# Ring-3 program -> what its cargo line names it by, its file, whether it parses the topology.
TRUSTING = {
    "userspace/services/pkgd": ("--manifest-path userspace/services/pkgd/Cargo.toml", "pkgd.elf", True),
    "userspace/services/infsrv": ("cd userspace/services/infsrv ", "mlsrv.elf", False),
}

QEMU = {"riscv64": ("qemu-dev", ""), "aarch64": ("aarch64", "aarch64"), "x86_64": ("x86_64", "x86_64")}
# label, defconfig (tools/build/gen_defconfigs.py names it), its ISA or its board's goal, extra lines, make variables.
CLASSES = (
    ("development riscv64", "generic-sbc-riscv64-dev+qemu", "riscv64", "", ()),
    ("development aarch64, Linux and robot", "robot-sbc-aarch64-dev+qemu+linux+gui", "aarch64", "", ()),
    ("development x86_64, desktop", "desktop-desktop-x86_64-dev+qemu+gui", "x86_64", "", ()),
    ("microvm x86_64", "microvm-sbc-x86_64-dev+qemu", "x86_64", "", ()),
    ("VM guest aarch64", "generic-sbc-aarch64-dev+qemu+hv-guest", "aarch64", "", ()),
    ("release riscv64", "generic-sbc-riscv64+qemu", "riscv64", "", ()),
    ("release aarch64", "generic-sbc-aarch64+qemu", "aarch64", "", ()),
    ("release x86_64", "generic-sbc-x86_64+qemu", "x86_64", "", ()),
    ("fresh effects riscv64", "robot-sbc-riscv64-dev+qemu+native+gui", "riscv64",
     "CONFIG_EFFECT_WRITE_AHEAD=y\nCONFIG_EFFECT_FRESHNESS=y\n", ()),
    ("board vf2", "robot-sbc-riscv64+vf2", "vf2", "", ()),
    ("board vf2, development", "robot-sbc-riscv64+vf2", "vf2", "CONFIG_BUILD_TYPE_DEV=y\n", ("BUILD_TYPE=DEV",)),
    ("development vf2 as the .config", "robot-sbc-riscv64+vf2", "riscv64", "CONFIG_BUILD_TYPE_DEV=y\n", ()),
    ("board k1", "robot-sbc-riscv64+k1", "k1", "", ()),
    ("board fleet", "generic-server-riscv64+board-generic", "build-fleet", "", ()),
    ("board rpi5", "robot-sbc-aarch64+rpi5", "rpi5", "", ()),
)
BOARD_CONFIG = {"vf2": "vf2", "k1": "k1", "build-fleet": "fleet", "rpi5": "rpi5"}


class CommandFailed(Exception):
    pass


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def parser_sources():
    base, out = os.path.join(ROOT, PARSER), {}
    for folder, _, names in os.walk(base):
        for name in names:
            rel = os.path.relpath(os.path.join(folder, name), base)
            if name.endswith(".rs") and not WRITERS.match(rel):
                out[rel] = codestrip.strip_c(read(os.path.join(PARSER, rel)))
    return out


def test_hooks():
    """The kernel's compile-time test hooks (tools/lint/areas/*/compile_time_hooks.tsv): no product selects one."""
    areas, out = os.path.join(ROOT, "tools/lint/areas"), set()
    for area in sorted(os.listdir(areas)):
        path = os.path.join(areas, area, "compile_time_hooks.tsv")
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                out |= {ln.split("\t", 1)[0] for ln in f if ln.strip() and not ln.startswith("#")}
    return out


def features_read(sources, hooks=frozenset()):
    """The features the parser reads that pkgd must share with its kernel. A test hook only adds what a gate topology
    needs, so pkgd built without it is the stricter parser."""
    seen = {f for text in sources.values() for f in re.findall(r'\bfeature\s*=\s*"([^"]+)"', text)}
    return seen - NOT_FOR_PKGD - set(hooks)


def features_listed(images_mk):
    m = re.search(r"^pkgd_parser_features := (\S+)$", images_mk, re.M)
    return set(m.group(1).split("|")) if m else set()


def key_faults(programs, makefiles):
    """`programs`: {ring-3 program: its Cargo.toml}; `makefiles`: {path: text}."""
    asking = {p for p, text in programs.items() if re.search(r"^dev-key = ", text, re.M)}
    out = [f"{p} has a dev-key feature and is not in TRUSTING: nothing checks which key it is built with" for p in sorted(asking - set(TRUSTING))]
    out += [f"{p} is in TRUSTING and has no dev-key feature" for p in sorted(set(TRUSTING) - asking)]
    for path, text in makefiles.items():
        for n, ln in enumerate(text.splitlines(), 1):
            code = ln if ln.startswith("\t") else ln.split("#", 1)[0]
            if "dev-key" in code and not re.search(r"\$\(if \$\(call image_test_key,[^)]*(?:\)[^)]*)*\),[^,]*dev-key", code):
                out.append(f"{path}:{n}: dev-key without image_test_key: {code.strip()[:90]}")
    return out


def list_faults(sources, images_mk, manifests, userspace_mk, hooks=frozenset()):
    seen, listed, out = features_read(sources, hooks), features_listed(images_mk), []
    if not seen or not listed:
        return ["nothing scanned: the parser reads no feature, or mk/images.mk has no pkgd_parser_features"]
    out += [f"{PARSER} reads feature {f}, which mk/images.mk pkgd_parser_features leaves out"
            for f in sorted(seen - listed) if "canary" not in f]
    out += [f"mk/images.mk pkgd_parser_features names {f}, which {PARSER} does not read" for f in sorted(listed - seen)]
    for path, text in manifests.items():
        out += [f"{path} does not forward {f} to azos_topology" for f in sorted(listed)
                if not re.search(rf'^{re.escape(f)} = \["azos_topology/{re.escape(f)}"\]$', text, re.M)]
    recipes = [ln for ln in userspace_mk.splitlines() if ln.startswith("\t") and "$(PKGD_CARGO)" in ln]
    if len(recipes) != len(QEMU) + 1:
        out.append(f"mk/userspace.mk has {len(recipes)} pkgd recipes, not one an ISA and the board's")
    for ln in recipes:
        m = re.match(r"\t\$\(call pkgd_features,(.+?)\) && \$\(call image_env,(.+?)\) \$\(SDK_CARGO_", ln)
        if not m or m.group(1) != m.group(2) or not ln.endswith('--features "$$feats"') or "dev-key" in ln:
            out.append(f"mk/userspace.mk: a pkgd recipe does not take features and environment from one configuration: {ln.strip()[:90]}")
    return out


def build_faults(label, got, want):
    """`got` and `want`: {"config", "key", "features"}; a key is a path, "" for none, None for unset."""
    out = []
    if got["config"] != want["config"]:
        out.append(f"{label} takes its limits from {got['config']}, its kernel from {want['config']}")
    if got["key"] != want["key"]:
        out.append(f"{label}: {KEY} is {got['key']!r}, expected {want['key']!r}")
    for f in sorted(want["features"] - got["features"]):
        out.append(f"{label} is built without {f}")
    for f in sorted(got["features"] - want["features"]):
        out.append(f"{label} is built with {f}, which its kernel does not have")
    return out


def run(cmd, **kw):
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)
    if r.returncode != 0:
        raise CommandFailed(f"{' '.join(cmd)[:120]}: rc {r.returncode}: {r.stderr.strip()[-400:]}")
    return r.stdout


def clean_env(**also):
    drop = ("MAKE", "MFLAGS", "KCONFIG_", "TOPOLOGY_", "BUILD_TYPE", "VF2_TEST", "PKGD_", "CARGO_TARGET_DIR", "TABLE_KCONFIG",
            "RV_USER_KCONFIG", "AARCH64_", "X86_64_", "BOARD_")
    return dict({k: v for k, v in os.environ.items() if not k.startswith(drop)}, **also)


def expand(defconfig, extra, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(run([sys.executable, "tools/build/gen_defconfigs.py", "--print", defconfig]) + extra)
    run([sys.executable, "-m", "olddefconfig"], env=clean_env(KCONFIG_CONFIG=path))
    with open(path, encoding="utf-8") as f:
        text = f.read().splitlines()
    lost = [ln for ln in extra.split() if ln not in text]
    if lost:
        raise CommandFailed(f"{defconfig}: the expansion lost {' '.join(lost)}")
    return "CONFIG_QEMU_DEV_KEYS=y" in text


def kernel_features(config):
    args = shlex.split(run([sys.executable, "tools/build/kconfig_to_cargo.py", config]))
    tree = run(["cargo", "tree", "-q", "-p", "azos_kernel", "-e", "features", "-i", "azos_topology", "--prefix", "none", *args])
    return set(re.findall(r'^azos_topology feature "(.*)"$', tree, re.M))


def image_lines(goals, out, *variables):
    """[(program, its cargo line)] of what make would run, and the key choices it writes."""
    text = run(["make", "-n", *goals, *variables], env=clean_env(AZOS_OUT=out, KCONFIG_CONFIG=os.path.join(out, "k.config")))
    lines = [(p, ln) for ln in text.splitlines() if RUNNER.search(ln) and " build --release" in ln
             for p, (name, _, _) in TRUSTING.items() if name in ln + " "]
    return lines, [ln for ln in text.splitlines() if ln.startswith("printf ") and ".elf.choice" in ln]


def choice_faults(label, choices, dev):
    """A QEMU make's key choices: `dev-key` exactly where the images take the test key."""
    if not choices:
        return [f"{label}: make -n writes no key choice"]
    return [f"{label}: the key choice says {'another key' if dev else 'dev-key'}: {c[:90]}"
            for c in choices if (' dev-key"' in c) != dev]


def record(line):
    here = shlex.quote(os.path.abspath(__file__))

    def recorder(m):
        return f"{here} --record" if m.group(0).endswith(".py") else f"{shlex.quote(sys.executable)} {here} --record"
    out = run(["bash", "-c", RUNNER.sub(recorder, line, count=1)], env=clean_env())
    return json.loads(out.splitlines()[-1])


def recorded(argv, env):
    feats = {f for i, a in enumerate(argv) if a == "--features" for f in argv[i + 1].split() if "/" not in f}
    target = argv[argv.index("--target-dir") + 1] if "--target-dir" in argv else env.get("CARGO_TARGET_DIR", "")
    return {"config": env.get("KCONFIG_CONFIG"), "key": env.get(KEY), "features": sorted(feats), "board": target.endswith("-board")}


def class_faults(label, defconfig, where, extra, variables, seen):
    """A board's make builds each image twice with a riscv64 .config, QEMU's and its own; each follows its configuration."""
    out = tempfile.mkdtemp(prefix="pkgd-recipe-")
    try:
        build, key = os.path.join(out, "build"), os.path.join(out, "fleet_pub.bin")  # out-dir-lint: ok (a scratch tree)
        os.mkdir(build)
        with open(key, "wb") as f:
            f.write(os.urandom(32))
        board = BOARD_CONFIG.get(where)
        name = board + ("-dev" if variables else "") if board else QEMU[where][0]
        config = os.path.join(build, name + ".config")
        dev = expand(defconfig, extra, config)
        for copy in (os.path.join(out, "k.config"), os.path.join(build, "qemu-dev.config")):
            if copy != config:
                shutil.copy(config, copy)
        kernel, faults = kernel_features(config), []
        if not dev and "dev-key" in kernel:
            faults.append(f"{label}: the kernel is built with dev-key")
        # With a key named and with none: a development build for QEMU ignores it, any other names it or has none; a
        # board's BUILD_TYPE=DEV make that names none signs with the test pair and embeds its public half.
        runs = [(key, key)] if board else [(key, key), ("", "")]
        if board and variables:
            runs.append(("", os.path.join(ROOT, "tools/keys/test_pub.bin")))
        for given, named in runs:
            goals = [where] if board else [os.path.join(build, QEMU[where][1], elf) for _, elf, _ in TRUSTING.values()]
            lines, choices = image_lines(goals, out, *variables, *([f"{KEY}={given}"] if given else []))
            got = [(p, record(ln)) for p, ln in lines]
            if not board:
                faults += choice_faults(f"{label}, key {named!r}", choices, dev)
            for program, (_, _, parses) in TRUSTING.items():
                feats = kernel & seen if parses else set()
                wants = {True: {"config": config, "key": named, "features": feats}}
                wants[False] = wants[True] if where == "rpi5" else {
                    "config": os.path.join(build, "qemu-dev.config") if board else config,
                    "key": None if dev else named, "features": feats | ({"dev-key"} if dev else set())}
                builds = [g for p, g in got if p == program]
                kinds = sorted(g["board"] for g in builds)
                if kinds != ([False, True] if board and where != "rpi5" else [False]):
                    faults.append(f"{label}: make -n builds {program} {len(builds)} times (for a board: {kinds})")
                for g in builds:
                    faults += build_faults(f"{label}: {program}", dict(g, features=set(g["features"])), wants[g["board"]])
        return faults
    finally:
        shutil.rmtree(out, ignore_errors=True)


def signer_faults():
    """`make -n` of the micro topology and of the microcode image: the test key for QEMU, a named key or a refusal else."""
    out = tempfile.mkdtemp(prefix="pkgd-signers-")
    try:
        env = clean_env(AZOS_OUT=out, KCONFIG_CONFIG=os.path.join(out, "k.config"))
        build = os.path.join(out, "build")  # out-dir-lint: ok (a scratch tree)
        os.mkdir(build)
        run(["make", "-s", os.path.join(build, "micro.config")], env=env)
        x86, pc = os.path.join(build, "x86.config"), os.path.join(build, "pc.config")
        expand("generic-sbc-x86_64-dev+qemu", "", x86)
        expand("robot-sbc-riscv64+vf2", "", pc)
        named = os.path.join(out, "fleet_priv.bin")
        with open(named, "wb") as f:
            f.write(os.urandom(32))
        test = "tools/keys/test_priv.bin"
        cases = (
            ("micro on QEMU", ["micro-topology"], (), test),
            ("micro on another board", ["micro-topology"], ("MICRO_BOARD=esp32",), ""),
            ("micro on another board, key named", ["micro-topology"], ("MICRO_BOARD=esp32", f"MICRO_PRIV={named}"), named),
            ("microcode for QEMU", ["ucode"], (f"X86_64_KCONFIG={x86}", "UCODE_INTEL=/dev/null"), test),
            ("microcode for another board", ["ucode"], (f"X86_64_KCONFIG={pc}", "UCODE_INTEL=/dev/null"), ""),
            ("microcode, key named", ["ucode"], (f"X86_64_KCONFIG={pc}", "UCODE_INTEL=/dev/null", f"UCODE_PRIV={named}"), named),
        )
        faults = []
        for label, goals, variables, want in cases:
            text = run(["make", "-n", "-B", *goals, *variables], env=env)
            signs = re.findall(r"--priv ([^\s\\]+)", text)
            if signs != ([want] if want else []):
                faults.append(f"signers: {label}: signs with {signs}, expected {want or 'nothing'}")
            refuses = re.search(r'\[ -n "" \] \|\| \{ echo "\[\w+\] refusing: no signing key', text) is not None
            if refuses == bool(want):
                faults.append(f"signers: {label}: {'refuses a named key' if refuses else 'does not ask for the key by name'}")
        return faults
    finally:
        shutil.rmtree(out, ignore_errors=True)


def self_test():
    src = {"parser.rs": '#[cfg(any(feature = "effect-freshness", feature = "x-canary"))]\ncfg!(feature = "energy")'}
    images = "pkgd_parser_features := effect-freshness|energy\n"
    toml = 'energy = ["azos_topology/energy"]\neffect-freshness = ["azos_topology/effect-freshness"]\n'
    recipe = '\t$(call pkgd_features,$(C),b) && $(call image_env,$(C),b) $(SDK_CARGO_r) $(PKGD_CARGO) --features "$$feats"\n' * 4
    programs = {p: "dev-key = []\n" for p in TRUSTING}
    guarded = {"m": "F = $(if $(call image_test_key,$(A),$(B)),--features dev-key) # dev-key\n# dev-key\n"}
    good = {"config": "/k", "key": "/fleet", "features": {"energy"}}
    seeded = (
        ("a parser feature left out", list_faults(src, "pkgd_parser_features := energy\n", {"p": toml}, recipe)),
        ("a feature nothing reads", list_faults({"parser.rs": 'feature = "energy"'}, images, {"p": toml}, recipe)),
        ("a feature not forwarded", list_faults(src, images, {"p": toml.splitlines()[0]}, recipe)),
        ("a recipe of two configurations", list_faults(src, images, {"p": toml}, recipe.replace("env,$(C)", "env,$(D)", 1))),
        ("a recipe with the test key", list_faults(src, images, {"p": toml}, recipe.replace("$(PKGD", "--features dev-key $(PKGD", 1))),
        ("a recipe gone", list_faults(src, images, {"p": toml}, recipe[: len(recipe) // 2])),
        ("nothing scanned", list_faults({}, images, {"p": toml}, recipe)),
        ("a program nobody checks", key_faults(dict(programs, x="dev-key = []\n"), guarded)),
        ("a program without the feature", key_faults(dict(programs, **{"userspace/services/infsrv": ""}), guarded)),
        ("the test key always", key_faults(programs, {"m": "F := --features dev-key\n"})),
        ("the test key in a recipe", key_faults(programs, {"m": "\t$(USPACE_BUILD) --features dev-key\n"})),
        ("another configuration", build_faults("t", dict(good, config="/other"), good)),
        ("the key not named", build_faults("t", dict(good, key=None), good)),
        ("the test key in a release build", build_faults("t", dict(good, features={"energy", "dev-key"}), good)),
        ("a choice of the test key for a named one", choice_faults("t", ['printf x "h dev-key" | cmp -s - a.elf.choice'], False)),
        ("a choice of a named key for the test one", choice_faults("t", ['printf x "h key /k" | cmp -s - a.elf.choice'], True)),
        ("no choice written", choice_faults("t", [], False)),
        ("a kernel feature lost", build_faults("t", dict(good, features=set()), good)),
    )
    hooked =dict(src, **{"rows.rs": '#[cfg(feature = "x-row")]'})
    seeded += (("a test hook the kernel's tables do not list", list_faults(hooked, images, {"p": toml}, recipe)),)
    bad = [f"self-test: not reported: {what}" for what, faults in seeded if not faults]
    clean = list_faults(src, images, {"p": toml}, recipe) + build_faults("t", dict(good), good) + key_faults(programs, guarded)
    clean += list_faults(hooked, images, {"p": toml}, recipe, {"x-row"})
    return bad + [f"self-test: a matching build is reported: {c}" for c in clean]


def ring3_manifests():
    out = {}
    for kind in sorted(os.listdir(os.path.join(ROOT, "userspace"))):
        for name in sorted(os.listdir(os.path.join(ROOT, "userspace", kind))) if os.path.isdir(os.path.join(ROOT, "userspace", kind)) else ():
            if os.path.isfile(os.path.join(ROOT, "userspace", kind, name, "Cargo.toml")):
                out[f"userspace/{kind}/{name}"] = read(f"userspace/{kind}/{name}/Cargo.toml")
    return out


def main(argv):
    if argv[:1] == ["--record"]:
        print(json.dumps(recorded(argv, os.environ)))
        return 0
    if argv not in ([], ["--lists"], ["--self-test"]):
        sys.stderr.write(__doc__)
        return 2
    if argv == ["--self-test"]:
        faults, done = self_test(), "self-test"
    else:
        sources, hooks = parser_sources(), test_hooks()
        faults, done = list_faults(sources, read("mk/images.mk"), {p: read(p) for p in MANIFESTS}, read("mk/userspace.mk"), hooks), "lists"
        faults += key_faults(ring3_manifests(), {f"mk/{m}": read(f"mk/{m}") for m in sorted(os.listdir(os.path.join(ROOT, "mk"))) if m.endswith(".mk")})
        if not argv:
            done = f"{len(CLASSES)} configurations and the signers"
            for c in CLASSES:
                try:
                    faults += class_faults(*c, features_read(sources, hooks))
                except CommandFailed as e:
                    print(f"pkgd recipe: {c[0]}: {e}")
                    return 2
            try:
                faults += signer_faults()
            except CommandFailed as e:
                print(f"pkgd recipe: signers: {e}")
                return 2
    for f in faults:
        print(f"pkgd recipe: {f}")
    print(f"pkgd recipe: {done}, {len(faults)} faults")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
