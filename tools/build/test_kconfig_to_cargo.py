#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""test_kconfig_to_cargo.py — bridge-script unit tests.

Verifies that tools/build/kconfig_to_cargo.py:
  1. Emits a valid --target triple for every defconfig.
  2. Emits ONLY cargo features that exist in kernel/Cargo.toml [features] OR
     in a named sub-crate as a "crate/feat" token.
  3. Does NOT emit phantom features (companion-l1, companion-l2, companion-l3, etc.).
  4. Emits the correct target triple per architecture.

Run with:
    python3 tools/build/test_kconfig_to_cargo.py
    python3 tools/build/test_kconfig_to_cargo.py --update-golden   (rewrite
        tools/build/kconfig_to_cargo.golden: what every defconfig builds)
    python3 tools/build/test_kconfig_to_cargo.py --golden   (only the golden
        file's check, for the n0 lints tier)

Or via pytest:
    python3 -m pytest tools/build/test_kconfig_to_cargo.py -v
"""

import json
import os
import re
import sys
import subprocess
from pathlib import Path
from typing import Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

# ---------------------------------------------------------------------------
# Locate repo root relative to this script.
# ---------------------------------------------------------------------------

REPO_ROOT = Path(azos_tools.ROOT).resolve()
TOOLS_DIR = REPO_ROOT / "tools/build"
DEFCONFIGS_DIR = REPO_ROOT / "config" / "defconfigs"
KERNEL_CARGO_TOML = REPO_ROOT / "kernel" / "Cargo.toml"

# ---------------------------------------------------------------------------
# Parse kernel/Cargo.toml to get the valid bare feature names.
# ---------------------------------------------------------------------------

def parse_kernel_features(cargo_toml_path: Path) -> frozenset[str]:
    """Extract feature names from the [features] block of kernel/Cargo.toml.

    Uses a regex; no toml dependency needed.  Returns a frozenset of bare
    feature names (e.g. {'vf2', 'k1', 'qemu', ...}).
    """
    text = cargo_toml_path.read_text(encoding="utf-8")
    # Find the [features] block: everything between [features] and the next [...]
    features_block_match = re.search(
        r"^\[features\](.*?)^(?=\[)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not features_block_match:
        raise RuntimeError(f"No [features] block found in {cargo_toml_path}")

    features_block = features_block_match.group(1)
    # Each feature line starts with an identifier (may contain hyphens/underscores).
    names = re.findall(r"^([a-zA-Z][a-zA-Z0-9_\-]+)\s*=", features_block, re.MULTILINE)
    return frozenset(names)


# ---------------------------------------------------------------------------
# Known valid sub-crate feature tokens (crate/feat form).
# These are verified manually against the crate Cargo.toml files.
# ---------------------------------------------------------------------------

VALID_CRATE_FEATURES: frozenset[str] = frozenset({
    # None today. `azos_mm/small-mem` was the last one; the bridge no
    # longer emits it (see test_no_config_emits_small_mem).
})

# ---------------------------------------------------------------------------
# Valid target triples
# ---------------------------------------------------------------------------

VALID_TARGETS: frozenset[str] = frozenset({
    "riscv64imac-unknown-none-elf",
    "aarch64-unknown-none-softfloat",
    "x86_64-unknown-none",
})

# ---------------------------------------------------------------------------
# Known phantom features that must NEVER appear in output.
# These existed in the C1 script's generic _ENABLED path.
# ---------------------------------------------------------------------------

PHANTOM_FEATURES: frozenset[str] = frozenset({
    "companion-l1",
    "companion-l2",
    "companion-l3",
    "auto-reconnect",
})

# ---------------------------------------------------------------------------
# Expected outputs per defconfig (target, features subset that must be present)
# ---------------------------------------------------------------------------

# Each entry: (defconfig_stem, expected_target, must_include_features,
#              must_exclude_features)
DEFCONFIG_EXPECTATIONS: list[tuple[str, str, set[str], set[str]]] = [
    # generic-sbc-riscv64-dev — all defaults, riscv64 QEMU, no features override
    (
        "generic-sbc-riscv64-dev",
        "riscv64imac-unknown-none-elf",
        set(),                              # no features required
        {"starfive", "spacemit"},  # must not appear
    ),
    # the riscv64 gate kernel (robot)
    (
        "robot-sbc-riscv64-dev+qemu+linux+gui",
        "riscv64imac-unknown-none-elf",
        set(),
        {"starfive", "spacemit", "no-bitmanip"},
    ),
    # vf2 — the StarFive driver set, no B instruction, the JH7110 frameworks
    (
        "robot-sbc-riscv64+vf2",
        "riscv64imac-unknown-none-elf",
        {"starfive", "no-bitmanip", "i2c-dw", "soc", "soc-jh7110"},
        {"spacemit", "soc-k1", "rvv", "vf2", "iommu-riscv"},  # the JH7110 has no IOMMU unit
    ),
    # k1 — the SpacemiT driver set, the vector unit, the K1 frameworks
    (
        "robot-sbc-riscv64+k1",
        "riscv64imac-unknown-none-elf",
        {"spacemit", "rvv", "soc", "soc-k1"},
        {"starfive", "soc-jh7110", "no-bitmanip", "i2c-dw", "k1"},
    ),
    # embedded — no cargo feature at all: its sizing is constants only, and
    # small-mem (PMM capped at 128 pages) must not come back
    (
        "generic-embedded-riscv64+board-generic",
        "riscv64imac-unknown-none-elf",
        set(),
        {"azos_mm/small-mem", "starfive", "spacemit", "qemu"},
    ),
    # fleet — all defaults, large caps via constants (no cargo features)
    (
        "generic-server-riscv64+board-generic",
        "riscv64imac-unknown-none-elf",
        set(),
        {"starfive", "spacemit"},
    ),
    # qemu-aarch64 — must emit aarch64 target
    (
        "robot-sbc-aarch64-dev+qemu+linux+gui",
        "aarch64-unknown-none-softfloat",
        set(),
        {"starfive", "spacemit", "soc", "soc-jh7110", "soc-k1"},  # no aarch64 board enables the SoC frameworks
    ),
]


# ---------------------------------------------------------------------------
# Helper: run the bridge script against a defconfig path
# ---------------------------------------------------------------------------

def run_bridge(defconfig_path: Path) -> str:
    """Run kconfig_to_cargo.py against the given defconfig and return stdout."""
    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    result = subprocess.run(
        [sys.executable, str(script), str(defconfig_path)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"kconfig_to_cargo.py exited {result.returncode} for {defconfig_path}:\n"
        f"{result.stderr}"
    )
    return result.stdout.strip()


def parse_output(output: str) -> tuple[Optional[str], list[str]]:
    """Split bridge output into (target_triple, feature_list).

    Returns (None, []) when output is empty (no .config present).
    Returns (target, [feat, ...]) otherwise.
    """
    if not output:
        return None, []

    target: Optional[str] = None
    features: list[str] = []

    # Split on whitespace tokens
    parts = output.split()
    i = 0
    while i < len(parts):
        if parts[i] == "--target" and i + 1 < len(parts):
            target = parts[i + 1]
            i += 2
        elif parts[i] == "--features" and i + 1 < len(parts):
            features = parts[i + 1].split(",")
            i += 2
        else:
            i += 1

    return target, features


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

def test_kernel_features_parseable() -> None:
    """Smoke test: we can parse kernel/Cargo.toml features block."""
    feats = parse_kernel_features(KERNEL_CARGO_TOML)
    # Known features that must be present
    for expected in ("starfive", "spacemit", "no-bitmanip", "qemu",
                     "rvv", "dhcp-smoke",
                     "secure-boot-enforced"):
        assert expected in feats, f"Expected feature '{expected}' missing from kernel/Cargo.toml"


def test_no_phantom_features() -> None:
    """Phantom features (companion-l1/l2/l3) must never appear in any output."""
    KERNEL_FEATURES = parse_kernel_features(KERNEL_CARGO_TOML)

    for defconfig_name, _expected_target, _must_include, _must_exclude in DEFCONFIG_EXPECTATIONS:
        defconfig_path = DEFCONFIGS_DIR / f"{defconfig_name}.config"
        assert defconfig_path.exists(), f"defconfig not found: {defconfig_path}"

        output = run_bridge(defconfig_path)
        _target, features = parse_output(output)

        for feat in features:
            assert feat not in PHANTOM_FEATURES, (
                f"defconfig={defconfig_name}: phantom feature '{feat}' emitted"
            )


def test_all_emitted_features_are_valid() -> None:
    """Every emitted feature must be in kernel/Cargo.toml or a known crate/feat token."""
    KERNEL_FEATURES = parse_kernel_features(KERNEL_CARGO_TOML)

    for defconfig_name, _expected_target, _must_include, _must_exclude in DEFCONFIG_EXPECTATIONS:
        defconfig_path = DEFCONFIGS_DIR / f"{defconfig_name}.config"
        output = run_bridge(defconfig_path)
        _target, features = parse_output(output)

        for feat in features:
            is_bare_valid = feat in KERNEL_FEATURES
            is_crate_valid = feat in VALID_CRATE_FEATURES
            assert is_bare_valid or is_crate_valid, (
                f"defconfig={defconfig_name}: feature '{feat}' is not in "
                f"kernel/Cargo.toml [features] and is not a known crate/feat token"
            )


def test_target_triples_are_valid() -> None:
    """Every defconfig must emit one of the 3 valid target triples."""
    for defconfig_name, expected_target, _must_include, _must_exclude in DEFCONFIG_EXPECTATIONS:
        defconfig_path = DEFCONFIGS_DIR / f"{defconfig_name}.config"
        output = run_bridge(defconfig_path)
        target, _features = parse_output(output)

        assert target is not None, (
            f"defconfig={defconfig_name}: no --target in output: '{output}'"
        )
        assert target in VALID_TARGETS, (
            f"defconfig={defconfig_name}: invalid target '{target}'"
        )
        assert target == expected_target, (
            f"defconfig={defconfig_name}: expected target '{expected_target}', "
            f"got '{target}'"
        )


def test_expected_features_present_and_absent() -> None:
    """For each defconfig, verify must_include and must_exclude feature sets."""
    import tempfile

    # Every build expands a defconfig before the bridge reads it (make's rules,
    # the gate's): so does this test, and a board line that only repeats its
    # board's default stays out of the board's fragment.
    with tempfile.TemporaryDirectory() as td:
        for defconfig_name, _target, must_include, must_exclude in DEFCONFIG_EXPECTATIONS:
            _expected_features_one(Path(td), defconfig_name, must_include, must_exclude)


def _expected_features_one(t: Path, defconfig_name: str, must_include: set, must_exclude: set) -> None:
    _expand((DEFCONFIGS_DIR / f"{defconfig_name}.config").read_text(encoding="utf-8").splitlines(),
            t, "expected.config")
    _target_triple, features = parse_output(run_bridge(t / "expected.config"))
    feat_set = set(features)
    for feat in must_include:
        assert feat in feat_set, (
            f"defconfig={defconfig_name}: required feature '{feat}' not emitted. "
            f"Got: {sorted(feat_set)}"
        )
    for feat in must_exclude:
        assert feat not in feat_set, (
            f"defconfig={defconfig_name}: excluded feature '{feat}' was emitted. "
            f"Got: {sorted(feat_set)}"
        )


def test_missing_dot_config_emits_nothing() -> None:
    """When .config is absent, script must emit nothing (exit 0)."""
    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    result = subprocess.run(
        [sys.executable, str(script), "/nonexistent/path/.config"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "", (
        f"Expected empty output for absent .config; got: '{result.stdout.strip()}'"
    )


def test_aarch64_target_selection() -> None:
    """The aarch64 gate defconfig must select aarch64-unknown-none-softfloat.

    The aarch64 KERNEL is FP-free (lazy user FP); userspace stays hard-float
    and is not built through this bridge.
    """
    defconfig_path = DEFCONFIGS_DIR / "robot-sbc-aarch64-dev+qemu+linux+gui.config"
    output = run_bridge(defconfig_path)
    target, _features = parse_output(output)
    assert target == "aarch64-unknown-none-softfloat", (
        f"Expected aarch64 target; got '{target}'"
    )


def _bridge_features_for(lines: list[str], tmp_dir: Path) -> list[str]:
    """Write `lines` as a .config under tmp_dir and return the bridge's features."""
    cfg = tmp_dir / "synthetic.config"
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _target, features = parse_output(run_bridge(cfg))
    return features


def test_no_config_emits_small_mem() -> None:
    """No profile or board combination may emit azos_mm/small-mem.

    small-mem capped the PMM at 128 pages (512 KiB) whatever the RAM; `init`
    reserved the image inside those pages and was left with none free. The
    PMM manages all the RAM the firmware reports on every profile now. The embedded profile
    is checked alone and on each board, since the old row keyed on the profile
    and ignored the board.
    """
    import tempfile

    profiles = ["CONFIG_HWCLASS_EMBEDDED=y", "CONFIG_HWCLASS_SBC=y", "CONFIG_HWCLASS_SERVER=y"]
    boards = [None, "CONFIG_BOARD_GENERIC=y", "CONFIG_BOARD_QEMU=y",
              "CONFIG_BOARD_VF2=y", "CONFIG_BOARD_K1=y"]
    with tempfile.TemporaryDirectory() as td:
        for profile in profiles:
            for board in boards:
                lines = [profile] + ([board] if board else [])
                features = _bridge_features_for(lines, Path(td))
                offending = [f for f in features if "small-mem" in f]
                assert not offending, (
                    f"config {lines}: emitted {offending}; the PMM must manage all the "
                    f"RAM, not be capped by small-mem"
                )


def test_embedded_ram_size_comes_through() -> None:
    """config/defconfigs/generic-embedded-riscv64+board-generic.config expands to RAM_SIZE=64 and the embedded profile.

    RAM_SIZE is the RAM the board is expected to have (the build checks the heap
    against it). The generic board's default is 256 (config/arch/Kconfig.platform), so the value has to
    survive olddefconfig from the defconfig itself. The expansion runs in a
    temporary directory through KCONFIG_CONFIG, the way the gate expands the
    fleet defconfig, and never touches the workspace .config.
    """
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "embedded.config"
        shutil.copyfile(DEFCONFIGS_DIR / "generic-embedded-riscv64+board-generic.config", cfg)
        env = dict(os.environ, KCONFIG_CONFIG=str(cfg))
        result = subprocess.run(
            [sys.executable, "-m", "olddefconfig"],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True,
        )
        assert result.returncode == 0, (
            f"olddefconfig failed on config/defconfigs/generic-embedded-riscv64+board-generic.config "
            f"(kconfiglib is required, as for the gate's fleet row):\n{result.stderr}"
        )
        expanded = cfg.read_text(encoding="utf-8").splitlines()
        assert "CONFIG_HWCLASS_EMBEDDED=y" in expanded, "embedded profile lost in expansion"
        ram = [l for l in expanded if l.startswith("CONFIG_RAM_SIZE=")]
        assert ram == ["CONFIG_RAM_SIZE=64"], (
            f"expanded embedded config carries {ram}, expected ['CONFIG_RAM_SIZE=64']"
        )
        _target, features = parse_output(run_bridge(cfg))
        # The embedded profile is Generic: no board
        # feature, the always-on base features and no robot one. A small board
        # starts only the drivers its topology names: no virtio-input and no
        # virtio-snd. A
        # board is a release build: secure boot is enforced by default, and the
        # update key set is on with the boot slots.
        want = sorted([f for f in ALWAYS_BASE if f not in ("virtio-input", "virtio-snd", "rtc")]
                      + ["secure-boot-enforced", "fw-device-tree", "key-rotation"])
        assert sorted(features) == want, (
            f"expanded embedded config emitted features {features}; expected {want}"
        )


def test_fleet_ram_size_holds_the_heap() -> None:
    """config/defconfigs/generic-server-riscv64+board-generic.config expands to RAM_SIZE=1024.

    The limits build refuses a heap that is not smaller than RAM_SIZE, and the
    fleet heap (256 MiB) is taken from RAM after a ~134 MiB image. At the generic board's default of 256 the
    boot stopped at "[MM] Heap FAILED:". Expanded the same way as the embedded
    defconfig above, in a temporary directory.
    """
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "fleet.config"
        shutil.copyfile(DEFCONFIGS_DIR / "generic-server-riscv64+board-generic.config", cfg)
        env = dict(os.environ, KCONFIG_CONFIG=str(cfg))
        result = subprocess.run(
            [sys.executable, "-m", "olddefconfig"],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True,
        )
        assert result.returncode == 0, (
            f"olddefconfig failed on config/defconfigs/generic-server-riscv64+board-generic.config:\n{result.stderr}"
        )
        expanded = cfg.read_text(encoding="utf-8").splitlines()
        assert "CONFIG_HWCLASS_SERVER=y" in expanded, "fleet profile lost in expansion"
        ram = [l for l in expanded if l.startswith("CONFIG_RAM_SIZE=")]
        assert ram == ["CONFIG_RAM_SIZE=1024"], (
            f"expanded fleet config carries {ram}, expected ['CONFIG_RAM_SIZE=1024']"
        )
        heap = [l for l in expanded if l.startswith("CONFIG_KERNEL_HEAP_SIZE=")]
        assert len(heap) == 1 and int(heap[0].split("=")[1]) < 1024 * 1024, (
            f"expanded fleet heap {heap} does not fit below RAM_SIZE"
        )


def test_limits_that_do_not_fit_the_ram_are_refused() -> None:
    """The server preset's limits build with its RAM_SIZE; each RAM check refuses on its own.

    The kernel heap (KERNEL_HEAP_SIZE, a ceiling the heap takes pages under on
    demand) above RAM_SIZE is refused, and so are kernel stacks for MAX_TASKS
    tasks (4096 x 32 KiB = 128 MiB) that reach RAM_SIZE, each with its message.
    The tmpfs data of every instance plus one instance's growth copy (TMPFS_TOTAL_KB + TMPFS_MAX_KB)
    may take 3/4 of the heap: the bound itself builds, one KiB over is refused.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        server = Path(td) / "server.config"
        made = subprocess.run(
            ["make", "-s", "defconfig", "ARCH=riscv64", "PRESET=server"], cwd=REPO_ROOT,
            env=dict(os.environ, KCONFIG_CONFIG=str(server), AZOS_OUT=td),
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
        )
        assert made.returncode == 0, f"make defconfig PRESET=server failed:\n{made.stderr[-500:]}"
        base = server.read_text(encoding="utf-8").splitlines()
        assert "CONFIG_RAM_SIZE=1024" in base, "the server preset lost its RAM_SIZE"

        def build_limits(ram_mib: int, heap_kib: Optional[int], name: str,
                         **set_kib: int) -> subprocess.CompletedProcess:
            set_kib.update(RAM_SIZE=ram_mib, **({} if heap_kib is None else {"KERNEL_HEAP_SIZE": heap_kib}))
            keep = [l for l in base if l.split("=")[0] not in {f"CONFIG_{k}" for k in set_kib}]
            keep += [f"CONFIG_{k}={v}" for k, v in set_kib.items()]
            cfg = Path(td) / name
            cfg.write_text("\n".join(keep) + "\n", encoding="utf-8")
            env = dict(os.environ, KCONFIG_CONFIG=str(cfg), CARGO_TARGET_DIR=str(Path(td) / "target"),
                       CARGO_NET_OFFLINE="true")
            return subprocess.run(["cargo", "build", "--release", "-p", "azos_limits"],
                                  cwd=REPO_ROOT, env=env, capture_output=True, text=True)

        fits = build_limits(1024, None, "fits.config")
        assert fits.returncode == 0, f"the server preset's limits do not build:\n{fits.stderr[-800:]}"
        heap = build_limits(200, None, "heap.config")
        assert heap.returncode != 0 and "a heap ceiling above the RAM bounds nothing" in heap.stderr, (
            f"a 256 MiB heap ceiling with RAM_SIZE 200 was not refused:\n{heap.stderr[-800:]}"
        )
        stacks = build_limits(120, 65536, "stacks.config", TMPFS_TOTAL_KB=1024, TMPFS_MAX_KB=1024)
        assert stacks.returncode != 0 and "128 MiB of kernel stacks" in stacks.stderr, (
            f"MAX_TASKS 4096 x 32 KiB of stacks with RAM_SIZE 120 was not refused:\n{stacks.stderr[-800:]}"
        )
        heap_max = int(next(l for l in base if l.startswith("CONFIG_KERNEL_HEAP_SIZE=")).split("=")[1])
        tmpfs_max = int(next(l for l in base if l.startswith("CONFIG_TMPFS_MAX_KB=")).split("=")[1])
        edge = heap_max * 3 // 4 - tmpfs_max
        assert build_limits(1024, None, "edge.config", TMPFS_TOTAL_KB=edge).returncode == 0, "tmpfs exactly at 3/4 of the heap was refused"
        over = build_limits(1024, None, "over.config", TMPFS_TOTAL_KB=edge + 1)
        assert over.returncode != 0 and "pass 3/4 of KERNEL_HEAP_SIZE" in over.stderr, (
            f"tmpfs one KiB over 3/4 of the heap was not refused:\n{over.stderr[-800:]}"
        )


def test_a_kept_heap_size_gets_a_tmpfs_default_that_fits() -> None:
    """An expanded .config keeps its KERNEL_HEAP_SIZE and TMPFS_MAX_KB when a newer tree adds TMPFS_TOTAL_KB.

    A desktop-class .config that kept the 32 MiB heap and 2 MiB mount ceiling of an older tree must get a
    TMPFS_TOTAL_KB that passes the limits validation, not the 32 MiB a 128 MiB desktop heap takes.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "kept.config"
        made = subprocess.run(
            ["make", "-s", "defconfig", "ARCH=riscv64", "PRESET=desktop"], cwd=REPO_ROOT,
            env=dict(os.environ, KCONFIG_CONFIG=str(cfg), AZOS_OUT=td),
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
        )
        assert made.returncode == 0, f"make defconfig PRESET=desktop failed:\n{made.stderr[-500:]}"
        kept = {"CONFIG_KERNEL_HEAP_SIZE": "32768", "CONFIG_TMPFS_MAX_KB": "2048"}
        old = [l for l in cfg.read_text(encoding="utf-8").splitlines()
               if l.split("=")[0] not in kept and not l.startswith("CONFIG_TMPFS_TOTAL_KB=")]
        cfg.write_text("\n".join(old + [f"{k}={v}" for k, v in kept.items()]) + "\n", encoding="utf-8")
        env = dict(os.environ, KCONFIG_CONFIG=str(cfg), CARGO_TARGET_DIR=str(Path(td) / "target"),
                   CARGO_NET_OFFLINE="true")
        expanded = subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=REPO_ROOT, env=env,
                                  capture_output=True, text=True)
        assert expanded.returncode == 0, f"olddefconfig failed:\n{expanded.stderr[-500:]}"
        total = int(next(l for l in cfg.read_text(encoding="utf-8").splitlines()
                         if l.startswith("CONFIG_TMPFS_TOTAL_KB=")).split("=")[1])
        assert (total + 2048) * 4 <= 32768 * 3, f"TMPFS_TOTAL_KB {total} does not fit a 32 MiB heap with 2 MiB mounts"
        built = subprocess.run(["cargo", "build", "--release", "-p", "azos_limits"],
                               cwd=REPO_ROOT, env=env, capture_output=True, text=True)
        assert built.returncode == 0, f"the kept-heap configuration's limits do not build:\n{built.stderr[-800:]}"


def test_the_ota_crate_embeds_a_key_only_a_dev_build_may_trust() -> None:
    """crates/core/ota/build.rs: no rebuild without a key file, and no TEST key in a release image.

    Without tools/keys/prod_pub.bin a second build of azos_ota must be fresh
    (a rerun-if-changed on a missing file rebuilt it, and the kernel, on every
    `make build`). A release configuration refuses PROD_PUBKEY_PATH naming the
    TEST key by its bytes, a dev one embeds it, and a release one takes any
    other key.
    """
    import tempfile

    test_pub = REPO_ROOT / "tools" / "keys" / "test_pub.bin"
    if not test_pub.exists():
        return
    with tempfile.TemporaryDirectory() as td:
        server = Path(td) / "server.config"
        made = subprocess.run(
            ["make", "-s", "defconfig", "ARCH=riscv64", "PRESET=server"], cwd=REPO_ROOT,
            env=dict(os.environ, KCONFIG_CONFIG=str(server), AZOS_OUT=td),
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
        )
        assert made.returncode == 0, f"make defconfig PRESET=server failed:\n{made.stderr[-500:]}"
        dev = server.read_text(encoding="utf-8")
        release = Path(td) / "release.config"
        release.write_text(dev.replace("# CONFIG_BUILD_TYPE_RELEASE is not set\n", "")
                           .replace("CONFIG_BUILD_TYPE_DEV=y",
                                    "# CONFIG_BUILD_TYPE_DEV is not set\nCONFIG_BUILD_TYPE_RELEASE=y"),
                           encoding="utf-8")
        other = Path(td) / "other_pub.bin"
        other.write_bytes(bytes(range(32)))

        def build(config: Path, key: Optional[Path]) -> subprocess.CompletedProcess:
            env = dict(os.environ, KCONFIG_CONFIG=str(config), CARGO_TARGET_DIR=str(Path(td) / "target"),
                       CARGO_NET_OFFLINE="true")
            env.pop("PROD_PUBKEY_PATH", None)
            if key:
                env["PROD_PUBKEY_PATH"] = str(key)
            return subprocess.run(["cargo", "build", "--release", "-p", "azos_ota"], cwd=REPO_ROOT, env=env,
                                  capture_output=True, text=True)

        if not (REPO_ROOT / "tools" / "keys" / "prod_pub.bin").exists():
            build(server, None)
            again = build(server, None)
            assert again.returncode == 0 and "Compiling azos_ota" not in again.stderr, (
                f"azos_ota rebuilt with nothing changed and no prod_pub.bin:\n{again.stderr[-600:]}"
            )
        refused = build(release, test_pub)
        assert refused.returncode != 0 and "refuses this key" in refused.stderr \
            and "tools/keys/test_pub.bin" in refused.stderr, (
            f"a release build embedded the TEST key:\n{refused.stderr[-600:]}"
        )
        if not (REPO_ROOT / "tools" / "keys" / "prod_pub.bin").exists():
            unkeyed = build(release, None)
            assert unkeyed.returncode != 0 and "needs the fleet's public key" in unkeyed.stderr, (
                f"a release build with no key embedded the zero key:\n{unkeyed.stderr[-600:]}"
            )
        for config, key, what in ((server, test_pub, "a dev build with the TEST key"),
                                  (release, other, "a release build with another key")):
            built = build(config, key)
            assert built.returncode == 0, f"{what} did not build:\n{built.stderr[-600:]}"


def test_default_target_is_riscv64() -> None:
    """Any defconfig without an explicit ARCH_ key defaults to riscv64."""
    riscv64_defconfigs = ["generic-sbc-riscv64-dev", "robot-sbc-riscv64-dev+qemu+linux+gui",
                          "generic-embedded-riscv64+board-generic", "generic-server-riscv64+board-generic",
                          "robot-sbc-riscv64+vf2", "robot-sbc-riscv64+k1"]
    for name in riscv64_defconfigs:
        defconfig_path = DEFCONFIGS_DIR / f"{name}.config"
        output = run_bridge(defconfig_path)
        target, _features = parse_output(output)
        assert target == "riscv64imac-unknown-none-elf", (
            f"defconfig={name}: expected riscv64 target; got '{target}'"
        )


# ---------------------------------------------------------------------------
# Application domain, robot type, threat model, driver switches
# ---------------------------------------------------------------------------

def _expand(lines: list[str], tmp_dir: Path, name: str = "w11.config") -> list[str]:
    """olddefconfig a synthetic .config in tmp_dir; return its lines."""
    cfg = tmp_dir / name
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = dict(os.environ, KCONFIG_CONFIG=str(cfg))
    result = subprocess.run(
        [sys.executable, "-m", "olddefconfig"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, f"olddefconfig failed on {lines}:\n{result.stderr}"
    return cfg.read_text(encoding="utf-8").splitlines()


def test_domain_defaults_to_generic_and_robot_type_is_wired() -> None:
    """Generic is the default domain; ROBOT_TYPE_ID follows the robot type only
    in the Robot domain (a hidden choice keeps no user value), and does not
    exist anywhere else."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        out = _expand([], t)
        assert "CONFIG_USE_GENERIC=y" in out, "Generic is not the default domain"
        assert "CONFIG_ROBOT_TYPE_ID" not in out, "Generic must carry no robot type"
        out = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_ROBOT_DRONE=y"], t)
        assert "CONFIG_ROBOT_TYPE_ID=1" in out, "Robot + Drone must give ROBOT_TYPE_ID=1"
        out = _expand(["CONFIG_PRESET_ROBOT=y"], t)
        assert "CONFIG_ROBOT_NONE=y" in out and "CONFIG_ROBOT_TYPE_ID=0" in out, (
            "Robot domain must default to robot type None, ROBOT_TYPE_ID=0"
        )
        out = _expand(["CONFIG_ROBOT_DRONE=y"], t)
        assert "CONFIG_ROBOT_TYPE_ID" not in out, (
            "a robot type set outside the Robot domain must not reach the build"
        )


def test_drone_names_its_stall_bound() -> None:
    """A drone has no default for the flight stall bound (0 stops the
    build, limits/build.rs); every other robot type keeps its default, and a value set is kept."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        out = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_ROBOT_DRONE=y"], t)
        assert "CONFIG_ESTOP_STALL_FLIGHT_MS=0" in out, \
            "a drone took a default for an airframe limit"
        out = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_ROBOT_DRONE=y", "CONFIG_ESTOP_STALL_FLIGHT_MS=40"], t, "set.config")
        assert "CONFIG_ESTOP_STALL_FLIGHT_MS=40" in out
        out = _expand(["CONFIG_PRESET_ROBOT=y"], t, "wheels.config")
        assert "CONFIG_ESTOP_STALL_FLIGHT_MS=50" in out, \
            "a robot that is not a drone lost its default"


def test_board_drone_says_unproven() -> None:
    """FLIGHT_CONTROL_UNPROVEN is offered to a drone on a real board only, off until the builder
    sets it (limits/build.rs refuses the build without it)."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        opt = "CONFIG_FLIGHT_CONTROL_UNPROVEN"
        drone = ["CONFIG_PRESET_ROBOT=y", "CONFIG_ROBOT_DRONE=y"]
        out = _expand(drone + ["CONFIG_BOARD_VF2=y"], t, "board.config")
        assert "CONFIG_BOARD_VF2=y" in out and f"# {opt} is not set" in out, "a board drone is offered no choice, or takes one"
        out = _expand(drone + ["CONFIG_BOARD_VF2=y", f"{opt}=y"], t, "said.config")
        assert f"{opt}=y" in out, "the builder's word was dropped"
        for name, lines in (("qemu", drone), ("wheels", ["CONFIG_PRESET_ROBOT=y", "CONFIG_BOARD_VF2=y"])):
            out = _expand(lines + [f"{opt}=y"], t, f"{name}.config")
            assert not any(opt in line for line in out), f"{name}: no such option there"


def test_threat_profile_implies_never_forces() -> None:
    """The physical-access security posture (separation-static: the threat
    model is the SECURITY axis) turns CONSOLE_LOCKDOWN on by default, a
    hand-set n still wins, and the base posture changes no default.
    Confidential needs ARCH_HAS_HYP_MONITOR, which no ISA sets: it is refused
    and implies nothing."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        base = _expand([], t, "a.config")
        assert "CONFIG_SECURITY_GENERAL=y" in base
        assert "CONFIG_CONSOLE_LOCKDOWN=y" in base, "a release image has the console lockdown by default"
        assert "CONFIG_MITIGATION_SPECTRE_V1_INDEX=y" in base
        phys = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_SECURITY_SEPARATION_STATIC=y"], t, "b.config")
        for sym in ("CONSOLE_LOCKDOWN", "SECURE_BOOT_ENFORCED", "OTA_SIG_MANDATORY",
                    "LINK_PROVISIONING_ENFORCED", "MITIGATION_SPECTRE_V1_INDEX"):
            assert f"CONFIG_{sym}=y" in phys, f"SECURITY_SEPARATION_STATIC did not imply {sym}"
        conf = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_SECURITY_CONFIDENTIAL=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "k.config")
        assert "CONFIG_SECURITY_CONFIDENTIAL=y" not in conf, "confidential was selectable without a monitor"
        assert "CONFIG_CONSOLE_LOCKDOWN=y" not in conf, "a refused posture implied the lockdown"
        hard = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_SECURITY_HARDENED=y"], t, "h.config")
        hard_dev = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_SECURITY_HARDENED=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "h2.config")
        for sym in ("SECURE_BOOT_ENFORCED", "OTA_SIG_MANDATORY", "LINK_PROVISIONING_ENFORCED", "KEY_ROTATION"):
            assert f"CONFIG_{sym}=y" in hard and f"CONFIG_{sym}=y" in hard_dev, f"the build type decided {sym} in a Hardened image"
        assert "CONFIG_DEV_RELAXED_ACCESS=y" not in hard
        # The companion-link switch exists only in the Robot domain.
        gen = _expand(["CONFIG_SECURITY_SEPARATION_STATIC=y"], t, "g.config")
        assert not any(l.startswith("CONFIG_LINK_PROVISIONING_ENFORCED") for l in gen), (
            "LINK_PROVISIONING_ENFORCED reached a Generic image, which has no companion link"
        )
        off = _expand(["CONFIG_SECURITY_SEPARATION_STATIC=y",
                       "# CONFIG_CONSOLE_LOCKDOWN is not set"], t, "c.config")
        assert "# CONFIG_CONSOLE_LOCKDOWN is not set" in off, (
            "a security posture forced a mitigation the user turned off"
        )


def test_access_defaults_are_secure_and_dev_relaxes_them() -> None:
    """A release image meets an attacker with the doors shut: the console
    lockdown and login on, the SSH server off but in the server preset, no operator warrant on the
    console. The development profile (BUILD_TYPE_DEV with the general posture)
    opens them, with a banner; Hardened and above, and a release or certifiable
    image, never have it. Canary: drop `!DEV_RELAXED_ACCESS` from a default and
    the release lines below go red."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        rel = _expand(["CONFIG_PRESET_ROBOT=y"], t, "rel.config")
        assert "CONFIG_CONSOLE_LOCKDOWN=y" in rel and "CONFIG_CONSOLE_LOGIN=y" in rel, "a release console is open"
        assert "CONFIG_DEV_RELAXED_ACCESS=y" not in rel, "a release image carries the development profile"
        assert "CONFIG_SSHD=y" not in rel, "the SSH server is on in a release image nobody asked it of"
        assert "CONFIG_SSHD=y" in _expand(["CONFIG_PRESET_SERVER=y"], t, "srv.config"), "the server preset has no SSH server"
        assert "CONFIG_SSHD=y" not in _expand(["CONFIG_PRESET_SERVER=y", "# CONFIG_CONSOLE_FIRST_USER is not set"], t, "nouser.config"), (
            "an SSH server for a device that takes no user's key")
        assert "CONFIG_SSHD=y" not in _expand(["CONFIG_PRESET_DESKTOP=y"], t, "desk.config"), "the desktop has an SSH server nobody asked for"
        assert "CONFIG_MCP_OPERATOR_WARRANT_CONSOLE=y" not in _expand(["CONFIG_MCP_BRIDGE=y"], t, "mcp.config")
        dev = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "dev.config")
        assert "CONFIG_DEV_RELAXED_ACCESS=y" in dev and "# CONFIG_CONSOLE_LOCKDOWN is not set" in dev
        assert "# CONFIG_CONSOLE_LOGIN is not set" in dev and "CONFIG_SSHD=y" not in dev, "the development profile opened the SSH door"
        assert "CONFIG_MCP_OPERATOR_WARRANT_CONSOLE=y" in _expand(
            ["CONFIG_MCP_BRIDGE=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "mcpd.config")
        hard = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BUILD_TYPE_DEV=y", "CONFIG_SECURITY_HARDENED=y"], t, "hd.config")
        assert "CONFIG_DEV_RELAXED_ACCESS=y" not in hard and "CONFIG_CONSOLE_LOCKDOWN=y" in hard, "Hardened got the dev profile"
        cert = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BUILD_TYPE_CERTIFIABLE=y"], t, "cert.config")
        assert "CONFIG_DEV_RELAXED_ACCESS=y" not in cert and "CONFIG_CONSOLE_LOCKDOWN=y" in cert


def test_a_canary_is_refused_outside_a_dev_build() -> None:
    """`--select` builds a cargo canary feature only into a BUILD_TYPE_DEV
    configuration. Canary: drop the check in `select` and the release line
    below stops refusing."""
    import tempfile

    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)

        def sel(base: Path, tokens: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(script), "--select", tokens,
                                   "--out", str(t / "s.config"), str(base)], capture_output=True, text=True)

        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "d.config")
        r = sel(t / "d.config", "nvme-prp-canary")
        assert r.returncode == 0, r
        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_RELEASE=y"], t, "r.config")
        r = sel(t / "r.config", "nvme-prp-canary")
        assert r.returncode == 1 and "BUILD_TYPE_DEV" in r.stderr, r
        r = sel(t / "r.config", "azos_pci/msix-enable-canary")
        assert r.returncode == 1 and "BUILD_TYPE_DEV" in r.stderr, r
        r = sel(t / "r.config", "reflex-smoke")
        assert "BUILD_TYPE_DEV" not in r.stderr, "a non-canary hook was refused for its type"


def test_companion_link_fails_closed_outside_dev() -> None:
    """The companion link fails closed. Every shipped
    robot defconfig that is not BUILD_TYPE_DEV builds `link-provisioning-
    enforced` (no boot without a link key, the UART bridge down), every
    BUILD_TYPE_DEV one does not, CERTIFIABLE cannot turn it off, and Kconfig
    is the only source: no board cargo feature turns it on behind the
    .config's back (vf2 and k1 did until this decision).

    Canary: `default n` in place of `default y if !BUILD_TYPE_DEV` on
    LINK_PROVISIONING_ENFORCED fails the release rows; the cargo feature put
    back into `vf2` fails the Kconfig-only check."""
    import shutil
    import tempfile

    feat = "link-provisioning-enforced"
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        release, dev = [], []
        for d in sorted(DEFCONFIGS_DIR.glob("*.config")):
            cfg = t / d.name
            shutil.copyfile(d, cfg)
            lines = _expand(cfg.read_text(encoding="utf-8").splitlines(), t, d.name)
            if "CONFIG_USE_ROBOT=y" not in lines:
                assert not any(l.startswith("CONFIG_LINK_PROVISIONING_ENFORCED") for l in lines), d.name
                continue
            feats = _bridge_args(cfg)
            if "CONFIG_BUILD_TYPE_DEV=y" in lines:
                dev.append(d.stem)
                assert "# CONFIG_LINK_PROVISIONING_ENFORCED is not set" in lines, d.name
                assert feat not in feats, f"{d.name} (BUILD_TYPE_DEV) enforces the link: {feats}"
            else:
                release.append(d.stem)
                assert "CONFIG_LINK_PROVISIONING_ENFORCED=y" in lines, \
                    f"{d.name} (not BUILD_TYPE_DEV) leaves the companion link fail-open"
                assert feat in feats, f"{d.name}: no {feat} in {feats}"
        # The generated cell names (F4): robot-<form>-<arch>[-dev][+<axis>...].
        for want in ("+vf2", "+k1", "+rpi5", "robot-embedded-", "robot-server-"):
            assert any(want in r for r in release), f"no release robot defconfig names {want}: {release}"
        for arch in ("riscv64", "aarch64", "x86_64"):
            assert any(f"-{arch}-dev+qemu" in d for d in dev), f"no {arch} QEMU dev robot cell: {dev}"
        # The Kconfig default with nothing else set is a release robot build.
        r = _expand(["CONFIG_PRESET_ROBOT=y"], t, "r.config")
        assert "CONFIG_BUILD_TYPE_RELEASE=y" in r and "CONFIG_LINK_PROVISIONING_ENFORCED=y" in r, \
            "the default robot build does not enforce the companion link"
        # Certifiable: on, and a hand-set n does not take it off.
        c = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BOARD_VF2=y", "CONFIG_BUILD_TYPE_CERTIFIABLE=y",
                     "# CONFIG_LINK_PROVISIONING_ENFORCED is not set"], t, "c.config")
        assert "CONFIG_BUILD_TYPE_CERTIFIABLE=y" in c and "CONFIG_LINK_PROVISIONING_ENFORCED=y" in c, \
            "CERTIFIABLE let the companion link fail open"
        # A development build may still turn it on by hand (the gate's rows do).
        h = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BUILD_TYPE_DEV=y",
                     "CONFIG_LINK_PROVISIONING_ENFORCED=y"], t, "h.config")
        assert "CONFIG_LINK_PROVISIONING_ENFORCED=y" in h, "a hand-set y lost on a dev build"
    # Each `name = [ ... ]` of kernel/Cargo.toml's [features] (no toml module
    # on the gate's python3): a quoted member equal to the feature.
    text = KERNEL_CARGO_TOML.read_text(encoding="utf-8")
    block = re.search(r"^\[features\](.*?)^(?=\[)", text, re.MULTILINE | re.DOTALL).group(1)
    block = re.sub(r"#[^\n]*", "", block)
    for name, members in re.findall(r"^([a-zA-Z][\w-]*)\s*=\s*\[(.*?)\]", block, re.MULTILINE | re.DOTALL):
        if name != feat:
            assert f'"{feat}"' not in members, f"kernel feature `{name}` turns on {feat}: Kconfig is its only source"


def test_driver_switches_follow_their_board() -> None:
    """DRV_PCI / DRV_DISPLAY_* reach --features only on the boards they are for."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        _expand(["CONFIG_DRV_PCI=y", "CONFIG_DRV_DISPLAY_RAMFB=y"], t, "q.config")
        _t, feats = parse_output(run_bridge(t / "q.config"))
        assert "pci" in feats and "ramfb" in feats, f"QEMU: got {feats}"
        _expand(["CONFIG_BOARD_VF2=y", "CONFIG_DRV_DISPLAY_HDMI=y", "CONFIG_DRV_PCI=y"],
                t, "v.config")
        _t, feats = parse_output(run_bridge(t / "v.config"))
        # The VisionFive 2 is a PCI board (its PLDA root port is brought up
        # by PCI_SOC_HOST); a board without a host-bridge flow is not.
        assert "hdmi" in feats and "pci" in feats, f"VF2: got {feats}"
        _expand(["CONFIG_BOARD_K1=y", "CONFIG_DRV_PCI=y"], t, "k.config")
        _t, feats = parse_output(run_bridge(t / "k.config"))
        assert "pci" not in feats, f"K1: got {feats}"
        _expand(["CONFIG_DRV_DISPLAY_HDMI=y"], t, "h.config")
        _t, feats = parse_output(run_bridge(t / "h.config"))
        assert "hdmi" not in feats, f"hdmi emitted on QEMU: {feats}"


def test_the_vf2_drives_no_iommu() -> None:
    """The JH7110 has no IOMMU unit: the VF2 defconfig builds neither the
    RISC-V IOMMU nor storage translation through it, while a riscv64 PCI
    machine still gets both, and a hand-set IOMMU_RISCV on the VF2 is kept."""
    import tempfile

    def on(out: list[str], sym: str) -> bool:
        return f"CONFIG_{sym}=y" in out

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        vf2 = (DEFCONFIGS_DIR / "robot-sbc-riscv64+vf2.config").read_text(encoding="utf-8").splitlines()
        out = _expand(vf2, t, "vf2.config")
        assert on(out, "BOARD_VF2") and on(out, "DRV_PCI"), "the VF2 defconfig lost its board or PCI"
        for sym in ("IOMMU_RISCV", "IOMMU_STORAGE_TRANSLATE"):
            assert not on(out, sym), f"the VF2 defconfig enables {sym}"
        out = _expand(["CONFIG_ARCH_RISCV64=y", "CONFIG_DRV_PCI=y"], t, "rv.config")
        for sym in ("IOMMU_RISCV", "IOMMU_STORAGE_TRANSLATE"):
            assert on(out, sym), f"a riscv64 PCI machine lost {sym}"
        out = _expand(vf2 + ["CONFIG_IOMMU_RISCV=y"], t, "vf2-hand.config")
        assert on(out, "IOMMU_RISCV"), "a hand-set IOMMU_RISCV on the VF2 was dropped"


def test_the_rpi5_drives_no_smmuv3() -> None:
    """The BCM2712 has no SMMUv3: the Pi 5 defconfig builds neither the SMMUv3
    flavour nor storage translation through it, while an aarch64 PCI machine
    still gets both, and a hand-set IOMMU_SMMUV3 on the Pi 5 is kept."""
    import tempfile

    def on(out: list[str], sym: str) -> bool:
        return f"CONFIG_{sym}=y" in out

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        rpi5 = (DEFCONFIGS_DIR / "robot-sbc-aarch64+rpi5.config").read_text(encoding="utf-8").splitlines()
        out = _expand(rpi5, t, "rpi5.config")
        assert on(out, "BOARD_RPI5") and on(out, "DRV_PCI"), "the Pi 5 defconfig lost its board or PCI"
        for sym in ("IOMMU_SMMUV3", "IOMMU_STORAGE_TRANSLATE"):
            assert not on(out, sym), f"the Pi 5 defconfig enables {sym}"
        out = _expand(["CONFIG_ARCH_AARCH64=y", "CONFIG_DRV_PCI=y"], t, "a64.config")
        for sym in ("IOMMU_SMMUV3", "IOMMU_STORAGE_TRANSLATE"):
            assert on(out, sym), f"an aarch64 PCI machine lost {sym}"
        out = _expand(rpi5 + ["CONFIG_IOMMU_SMMUV3=y"], t, "rpi5-hand.config")
        assert on(out, "IOMMU_SMMUV3"), "a hand-set IOMMU_SMMUV3 on the Pi 5 was dropped"


def test_no_defconfig_enables_unimplemented_options() -> None:
    """No shipped defconfig turns on a Linux-compatibility option (they fail
    the build in crates/core/limits/build.rs until their code exists)."""
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        for d in sorted(DEFCONFIGS_DIR.glob("*.config")):
            cfg = Path(td) / d.name
            shutil.copyfile(d, cfg)
            out = _expand(cfg.read_text(encoding="utf-8").splitlines(), Path(td), d.name)
            on = [l for l in out if l.startswith("CONFIG_LX_") and l.endswith("=y")]
            assert not on, f"{d.name} enables {on}"


def _isa(cfg: Path, *flags: str) -> str:
    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    r = subprocess.run([sys.executable, str(script), *flags, str(cfg)],
                       capture_output=True, text=True, check=True)
    return r.stdout.strip()


BP = " -Z branch-protection=bti,pac-ret"   # aarch64 with BTI and PAuth not `n`
CF = " -Z cf-protection=branch"            # x86_64 with CET IBT not `n`
LOC = " -Z location-detail=none"          # every ring-3 image's flags (never the kernel's)
KCF = CF + " -C jump-tables=no"           # its kernel: no `notrack jmp` (IA32_S_CET.NO_TRACK_EN clear)
# The position-independent kernel of a KASLR policy that is not `n` (kernel only):
# the codegen half; the `-pie` link itself is kernel/build.rs's.
KASLR_PIE = " -C relocation-model=static"
# The tests below judge the codegen flags alone, so their configs pin the policy: KASLR
# probes by default on every build type (test_kaslr_links_position_independent).
NO_SLIDE = "CONFIG_KASLR_NEVER=y"
KASLR_PIE_X86 = " -C relocation-model=pie -Z relax-elf-relocations=yes -Z direct-access-external-data=yes -Z plt=yes"


def _pie(isa: str) -> str:
    """The position-independent kernel link of `isa` (`pie` code on x86_64)."""
    return KASLR_PIE_X86 if isa == "X86_64" else KASLR_PIE


def _tf(flags: str) -> list[str]:
    """The `-C target-feature=+a,+b` list inside a flag string."""
    tok = next(w for w in flags.split() if w.startswith("target-feature="))
    return tok.split("=", 1)[1].replace("+", "").split(",")


def test_isa_level_and_require_reach_the_codegen() -> None:
    """config/arch/Kconfig.isa's hardware-support model: the level and every
    `require` extension become target features (kernel and user images),
    `probe` and `n` never do, the soft-float aarch64 kernel never gets a
    feature that needs the SIMD registers, and the per-board defaults
    (QEMU: today's flags; K1: Zba/Zbb/Zbs; Raspberry Pi 5: Armv8.2 + LSE,
    no PAuth/BTI/MTE/SVE) come out of the defconfigs."""
    import tempfile

    simd = {"rdm", "dotprod", "fp16", "jsconv", "fcma", "frintts", "aes", "sha2", "sve", "neon"}
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        _expand(["CONFIG_ARCH_RISCV64=y", NO_SLIDE], t, "rv.config")
        assert _isa(t / "rv.config", "--rustflags") == "-C target-feature=+zaamo,+zalrsc"
        assert _isa(t / "rv.config", "--rustflags", "--skip-base") == ""
        _expand(["CONFIG_ARCH_RISCV64=y", NO_SLIDE, "CONFIG_RV_ZBB_REQUIRE=y", "CONFIG_RV_ZICBOZ_REQUIRE=y"], t, "rvb.config")
        assert _isa(t / "rvb.config", "--rustflags", "--skip-base") == "-C target-feature=+zbb"
        assert "require=zaamo,zalrsc,zbb" in _isa(t / "rvb.config", "--target-features")
        for level in ("RVA22S64", "RVA23S64"):
            _expand(["CONFIG_ARCH_RISCV64=y", NO_SLIDE, f"CONFIG_RISCV64_LEVEL_{level}=y"], t, "rva.config")
            assert _isa(t / "rva.config", "--rustflags", "--skip-base") == "-C target-feature=+zba,+zbb,+zbs"
            text = (t / "rva.config").read_text()
            for ext in ("ZICBOM", "ZICBOZ", "ZIHINTPAUSE", "SVPBMT", "SVINVAL"):
                assert f"CONFIG_RV_{ext}_REQUIRE=y" in text, (level, ext)
            for ext in ("V", "ZAWRS", "SVNAPOT", "SSTC", "SSCOFPMF"):
                assert (f"CONFIG_RV_{ext}_REQUIRE=y" in text) == (level == "RVA23S64"), (level, ext)
        _expand((DEFCONFIGS_DIR / "robot-sbc-riscv64+k1.config").read_text().splitlines(), t, "k1.config")
        # A product config (not BUILD_TYPE_DEV) slides its kernel: the PIE link
        # flags follow the target features (test_kaslr_links_position_independent).
        assert _isa(t / "k1.config", "--rustflags").replace(KASLR_PIE, "").endswith("+zba,+zbb,+zbs")
        _expand((DEFCONFIGS_DIR / "robot-sbc-riscv64+vf2.config").read_text().splitlines(), t, "vf2.config")
        assert "zb" not in _isa(t / "vf2.config", "--rustflags")
        _expand(["CONFIG_ARCH_AARCH64=y", NO_SLIDE], t, "a.config")
        # No `require`, so no target feature; BTI and PAuth are `probe`, whose
        # landing pads and signed returns are no-ops on a core without them.
        assert _isa(t / "a.config", "--rustflags") == BP.strip() == _isa(t / "a.config", "--user-rustflags").replace(LOC, "")
        rpi = [l for l in (DEFCONFIGS_DIR / "robot-sbc-aarch64-dev+qemu+linux+gui.config").read_text().splitlines()
               if "BOARD_" not in l] + ["CONFIG_BOARD_RPI5=y"]
        out = _expand(rpi, t, "rpi5.config")
        assert "CONFIG_AARCH64_LEVEL_8_2=y" in out and "CONFIG_A64_LSE_REQUIRE=y" in out
        for ext in ("PAUTH", "BTI", "MTE", "SVE"):
            assert f"CONFIG_A64_{ext}_NEVER=y" in out, ext
        # PAuth and BTI are `n` there (the Cortex-A76 has neither): no pads at all.
        assert "branch-protection" not in _isa(t / "rpi5.config", "--rustflags")
        assert "branch-protection" not in _isa(t / "rpi5.config", "--user-rustflags")
        k = _tf(_isa(t / "rpi5.config", "--rustflags"))
        u = _tf(_isa(t / "rpi5.config", "--user-rustflags"))
        assert "lse" in k and "dpb" in k and not {"paca", "bti", "mte", "rcpc"} & set(k), k
        assert "rdm" in u and not simd & set(k), (k, u)
        _expand(["CONFIG_ARCH_AARCH64=y", "CONFIG_AARCH64_LEVEL_8_5=y", "CONFIG_A64_SHA2_REQUIRE=y"], t, "a85.config")
        k = _tf(_isa(t / "a85.config", "--rustflags"))
        u = _tf(_isa(t / "a85.config", "--user-rustflags"))
        assert {"lse", "rcpc", "paca", "bti"} <= set(k) and not simd & set(k), k
        assert {"sha2", "dotprod", "frintts"} <= set(u), u
        assert "control=lse,rcpc" in _isa(t / "a85.config", "--target-features")


RT = " -Z retpoline -Z retpoline-external-thunk"
# The x86_64 kernel's portable chacha20, poly1305 and aes backends (kernel only).
SOFT = " --cfg chacha20_force_soft --cfg poly1305_force_soft --cfg aes_force_soft"


def test_ring3_images_drop_panic_locations_and_the_kernel_keeps_them() -> None:
    """Ring-3 codegen carries `-Z location-detail=none` (no file/line/column
    record per checked operation); the kernel's flags never do."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for isa in ("RISCV64", "AARCH64", "X86_64"):
            _expand([f"CONFIG_ARCH_{isa}=y", NO_SLIDE], t, "l.config")
            assert "-Z location-detail=none" in _isa(t / "l.config", "--user-rustflags"), isa
            assert "location-detail" not in _isa(t / "l.config", "--rustflags"), isa


def test_aarch64_user_relro_ends_on_the_configured_granule() -> None:
    """aarch64 ring-3 images end PT_GNU_RELRO on the kernel's granule, not on the
    spec's 64 KiB; the kernel and the other ISAs carry no such flag."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for gran, page in (("4K", 4096), ("16K", 16384), ("64K", 65536)):
            _expand(["CONFIG_ARCH_AARCH64=y", f"CONFIG_AARCH64_PAGE_{gran}=y", NO_SLIDE], t, "g.config")
            assert f"link-arg=-zcommon-page-size={page}" in _isa(t / "g.config", "--user-rustflags"), gran
            assert "common-page-size" not in _isa(t / "g.config", "--rustflags"), gran
        for isa in ("RISCV64", "X86_64"):
            _expand([f"CONFIG_ARCH_{isa}=y", NO_SLIDE], t, "o.config")
            assert "common-page-size" not in _isa(t / "o.config", "--user-rustflags"), isa


def test_cfi_pads_follow_each_isas_extension_choices() -> None:
    """Hardware control-flow integrity (plan item I4): the landing pads and
    signed returns are built into the kernel AND the user images whenever the
    ISA's extension choice is not `n` (probe and require build the same code:
    the pads are no-ops on a CPU without the extension), per mode on aarch64;
    riscv64 has no CFI symbol yet (tests/host/cfi-tests covers the same rows
    through the Rust suite)."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        _expand(["CONFIG_ARCH_AARCH64=y", NO_SLIDE, "CONFIG_A64_BTI_NEVER=y"], t, "a.config")
        for which in ("--rustflags", "--user-rustflags"):
            assert _isa(t / "a.config", which) == "-Z branch-protection=pac-ret", which
        for pol in ("PROBE", "REQUIRE"):
            _expand(["CONFIG_ARCH_X86_64=y", f"CONFIG_X86_CET_IBT_{pol}=y"], t, f"x{pol}.config")
            assert KCF in _isa(t / f"x{pol}.config", "--rustflags"), pol
            u = _isa(t / f"x{pol}.config", "--user-rustflags")
            assert CF in u and "jump-tables" not in u, (pol, u)
        _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_X86_CET_IBT_NEVER=y"], t, "x.config")
        for which in ("--rustflags", "--user-rustflags"):
            f = _isa(t / "x.config", which)
            assert "cf-protection" not in f and "jump-tables" not in f, (which, f)
        _expand(["CONFIG_ARCH_RISCV64=y"], t, "r.config")
        assert "zicfilp" not in _isa(t / "r.config", "--rustflags")


def test_x86_64_level_and_require_reach_the_codegen() -> None:
    """x86_64: the level is `-C target-cpu`; a `require` integer extension
    reaches the kernel and the user images, a `require` SIMD one only the
    user images (the kernel is soft-float); the QEMU defconfig is v2 with
    every other extension on `probe` but LA57 (`n`); a level forces `require` on its
    extensions and an `n` prerequisite forces `n` on its dependants."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        out = _expand((DEFCONFIGS_DIR / "robot-sbc-x86_64-dev+qemu+linux+gui.config").read_text().splitlines(), t, "q.config")
        assert "CONFIG_X86_64_LEVEL_V2=y" in out
        assert "CONFIG_X86_SSE4_2_REQUIRE=y" in out and "CONFIG_X86_POPCNT_REQUIRE=y" in out
        for ext in ("AVX2", "AVX512F", "AES", "SHA_NI", "RDSEED", "CET_SHSTK", "INVARIANT_TSC"):
            assert f"CONFIG_X86_{ext}_PROBE=y" in out, ext
        # LA57 is `n` by default since the 5-level walk is real (1732f943):
        # a probe would put every TLB miss on a 5-level walk on any CPU
        # that has it, for VA nobody here needs.
        assert "CONFIG_X86_LA57_NEVER=y" in out
        # The development defconfig slides (KASLR probe), so its flags end in the PIE link.
        assert _isa(t / "q.config", "--rustflags") == "-C target-cpu=x86-64-v2" + KCF + RT + KASLR_PIE_X86 + SOFT
        assert _isa(t / "q.config", "--target-features").startswith("require=cmpxchg16b,lahfsahf,popcnt\n")
        _expand(["CONFIG_ARCH_X86_64=y", NO_SLIDE, "CONFIG_X86_64_LEVEL_V4=y", "CONFIG_X86_ADX_REQUIRE=y",
                 "CONFIG_X86_AES_REQUIRE=y", "CONFIG_X86_XSAVES_REQUIRE=y"], t, "v4.config")
        assert _isa(t / "v4.config", "--rustflags") == \
            "-C target-cpu=x86-64-v4 -C target-feature=+adx,+xsaves" + KCF + RT + SOFT
        assert _isa(t / "v4.config", "--user-rustflags") == \
            "-C target-cpu=x86-64-v4 -C target-feature=+aes,+adx,+xsaves" + CF + LOC
        tf = _isa(t / "v4.config", "--target-features")
        assert "require=cmpxchg16b,lahfsahf,popcnt,bmi1,bmi2,lzcnt,movbe,xsave,adx,xsaves" in tf, tf
        assert "aes" not in tf and "avx" not in tf, tf
        out = _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_X86_64_LEVEL_V3=y", "CONFIG_X86_AVX2_NEVER=y"],
                      t, "v3.config")
        assert "CONFIG_X86_AVX2_REQUIRE=y" in out, "v3 left AVX2 at n"
        out = _expand(["CONFIG_ARCH_X86_64=y", NO_SLIDE, "CONFIG_X86_64_LEVEL_V1=y", "CONFIG_X86_XSAVE_NEVER=y",
                       "CONFIG_X86_AVX2_REQUIRE=y"], t, "v1.config")
        assert "CONFIG_X86_AVX_NEVER=y" in out and "CONFIG_X86_AVX2_NEVER=y" in out, "AVX2 without XSAVE"
        # XSAVE `n` takes XSAVES and with it CET IBT to `n`: no ENDBR64 pads.
        assert "CONFIG_X86_CET_IBT_NEVER=y" in out
        assert _isa(t / "v1.config", "--rustflags") == "-C target-cpu=x86-64" + RT + SOFT
        # X86_MIT_SPECTRE_V2: the thunk is built only under probe, and only into the kernel.
        for pol, flags in (("NEVER", ""), ("REQUIRE", ""), ("PROBE", RT)):
            _expand(["CONFIG_ARCH_X86_64=y", NO_SLIDE, f"CONFIG_X86_MIT_SPECTRE_V2_{pol}=y"], t, f"m{pol}.config")
            assert _isa(t / f"m{pol}.config", "--rustflags") == "-C target-cpu=x86-64-v2" + KCF + flags + SOFT, pol
        assert RT not in _isa(t / "mPROBE.config", "--user-rustflags")


def test_kaslr_links_position_independent() -> None:
    """Kconfig KASLR (config/kernel/Kconfig.hardening): any policy but `n`, where the
    choice exists, builds the KERNEL's code for a static position-independent
    link (`pie` code on x86_64, whose `-mcmodel=kernel` absolute operands
    cannot be slid; the `-pie` link itself is kernel/build.rs's, so no build
    command line can drop it); `n` leaves the flags as they were; the choice is hidden,
    and so the flags absent, on a small riscv64 board and on the Limine image;
    user images never get them."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for isa, model in (("AARCH64", "static"), ("RISCV64", "static"), ("X86_64", "pie")):
            pie = KASLR_PIE_X86 if isa == "X86_64" else f" -C relocation-model={model}"
            out = _expand([f"CONFIG_ARCH_{isa}=y", "CONFIG_KASLR_PROBE=y"], t, "p.config")
            assert "CONFIG_KASLR_PROBE=y" in out and "CONFIG_KASLR_AVAILABLE=y" in out, isa
            assert pie in _isa(t / "p.config", "--rustflags"), isa
            assert "relocation-model" not in _isa(t / "p.config", "--user-rustflags"), isa
            _expand([f"CONFIG_ARCH_{isa}=y", "CONFIG_KASLR_REQUIRE=y"], t, "r.config")
            assert pie in _isa(t / "r.config", "--rustflags"), isa
            _expand([f"CONFIG_ARCH_{isa}=y", "CONFIG_KASLR_NEVER=y"], t, "n.config")
            assert "relocation-model" not in _isa(t / "n.config", "--rustflags"), isa
            assert "direct-access-external-data" not in _isa(t / "n.config", "--rustflags"), isa
            assert "plt=yes" not in _isa(t / "n.config", "--rustflags"), isa
        out = _expand(["CONFIG_ARCH_RISCV64=y", "CONFIG_HWCLASS_EMBEDDED=y", "CONFIG_KASLR_PROBE=y"], t, "e.config")
        assert "CONFIG_KASLR_AVAILABLE=y" not in out and "CONFIG_KASLR_PROBE=y" not in out
        assert "relocation-model" not in _isa(t / "e.config", "--rustflags")
        out = _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_X86_BOOT_LIMINE=y", "CONFIG_KASLR_PROBE=y"], t, "l.config")
        assert "CONFIG_KASLR_AVAILABLE=y" not in out
        assert "relocation-model" not in _isa(t / "l.config", "--rustflags")
        # Defaults: probe on every build type, the development defconfigs
        # included (they slide, with exactly the flags a probe asks for);
        # require on a Hardened posture and on a certifiable build.
        for name, isa in (("robot-sbc-riscv64-dev+qemu+linux+gui.config", "RISCV64"),
                          ("robot-sbc-aarch64-dev+qemu+linux+gui.config", "AARCH64"),
                          ("robot-sbc-x86_64-dev+qemu+linux+gui.config", "X86_64")):
            out = _expand((DEFCONFIGS_DIR / name).read_text().splitlines(), t, name)
            assert "CONFIG_KASLR_PROBE=y" in out, name
            assert _pie(isa) in _isa(t / name, "--rustflags"), name
            assert "relocation-model" not in _isa(t / name, "--user-rustflags"), name
        for isa in ("AARCH64", "RISCV64", "X86_64"):
            # A certifiable build is not offered on the QEMU board.
            for extra, want in ((["CONFIG_BUILD_TYPE_RELEASE=y"], "PROBE"), (["CONFIG_BUILD_TYPE_DEV=y"], "PROBE"),
                                (["CONFIG_BOARD_GENERIC=y", "CONFIG_BUILD_TYPE_CERTIFIABLE=y"], "REQUIRE"),
                                (["CONFIG_SECURITY_HARDENED=y"], "REQUIRE"), (["CONFIG_SECURITY_GENERAL=y"], "PROBE")):
                out = _expand([f"CONFIG_ARCH_{isa}=y", *extra], t, "d.config")
                assert f"CONFIG_KASLR_{want}=y" in out, (isa, extra)
                assert _pie(isa) in _isa(t / "d.config", "--rustflags"), (isa, extra)
        # Where the choice is hidden the default does not apply, and a posture
        # that asks for `require` does not turn it on: no flags, no policy.
        for extra in (["CONFIG_SECURITY_HARDENED=y"], []):
            out = _expand(["CONFIG_ARCH_RISCV64=y", "CONFIG_HWCLASS_EMBEDDED=y", *extra], t, "eh.config")
            assert "CONFIG_KASLR_AVAILABLE=y" not in out and "CONFIG_KASLR_REQUIRE=y" not in out, extra
            assert "relocation-model" not in _isa(t / "eh.config", "--rustflags"), extra
            out = _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_X86_BOOT_LIMINE=y", *extra], t, "lh.config")
            assert "CONFIG_KASLR_AVAILABLE=y" not in out and "CONFIG_KASLR_REQUIRE=y" not in out, extra
            assert "relocation-model" not in _isa(t / "lh.config", "--rustflags"), extra


def test_used_disk_rule_follows_the_level() -> None:
    """BLK_INSTALL_USED: its default comes from SECURITY, a value set by hand wins, and one weaker than the default is marked."""
    import tempfile

    values = ["SEPARATE", "ONE_YES", "NEVER"]
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for level, default in (("GENERAL", "SEPARATE"), ("HARDENED", "SEPARATE"), ("SEPARATION_STATIC", "NEVER")):
            for by_hand in [None, *values]:
                lines = [f"CONFIG_SECURITY_{level}=y", "CONFIG_BLK_INSTALL_TARGET=y"]
                lines += [f"CONFIG_BLK_INSTALL_USED_{by_hand}=y"] if by_hand else []
                got = _expand(lines, t, "u.config")
                want = by_hand or default
                for v in values:
                    assert (f"CONFIG_BLK_INSTALL_USED_{v}=y" in got) == (v == want), f"{level}, by hand {by_hand}: {v}"
                weaker = ["ONE_YES", "SEPARATE", "NEVER"].index(want) < ["ONE_YES", "SEPARATE", "NEVER"].index(default)
                assert ("CONFIG_BLK_INSTALL_USED_WEAKER=y" in got) == weaker, f"{level}, by hand {by_hand}: weaker"


def test_x86_user_guards_default_to_require_on_the_strict_postures() -> None:
    """SMEP is `require` everywhere; SMAP and UMIP are `require` on Hardened and Separation and `probe` on
    General, and an explicit choice still wins on a strict posture (the boot refusal itself is a host test of
    tests/host/x86-platform-tests `guard_tests` and the QEMU rows `x86_64: Hardened refuses without ...`)."""
    import tempfile

    def chosen(out: list[str], guard: str) -> str:
        got = [m for m in ("NEVER", "PROBE", "REQUIRE") if f"CONFIG_X86_{guard}_{m}=y" in out]
        assert len(got) == 1, (guard, got)
        return got[0]

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for posture, want in (("HARDENED", "REQUIRE"), ("SEPARATION_STATIC", "REQUIRE"), ("GENERAL", "PROBE")):
            out = _expand(["CONFIG_ARCH_X86_64=y", f"CONFIG_SECURITY_{posture}=y"], t, "g.config")
            assert chosen(out, "SMEP") == "REQUIRE", posture
            assert [chosen(out, "SMAP"), chosen(out, "UMIP")] == [want, want], posture
        out = _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_SECURITY_HARDENED=y", "CONFIG_X86_SMAP_PROBE=y"], t, "o.config")
        assert [chosen(out, "SMAP"), chosen(out, "UMIP")] == ["PROBE", "REQUIRE"]


def test_page_size_reaches_the_build() -> None:
    """config/arch/Kconfig.isa's aarch64 granule choice emits `page-16k`/`page-64k`
    and PAGE_SHIFT 14/16; 4 KiB emits neither (it is their absence), and a
    riscv64 config has no granule choice at all (PAGE_SHIFT 12, no feature)."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for gran, feat, shift in (("4K", None, "12"), ("16K", "page-16k", "14"), ("64K", "page-64k", "16")):
            name = f"a{gran}.config"
            out = _expand(["CONFIG_ARCH_AARCH64=y", f"CONFIG_AARCH64_PAGE_{gran}=y"], t, name)
            assert f"CONFIG_PAGE_SHIFT={shift}" in out, f"{gran}: PAGE_SHIFT not {shift}"
            _t, feats = parse_output(run_bridge(t / name))
            pages = [f for f in feats if f.startswith("page-")]
            assert pages == ([feat] if feat else []), f"{gran}: got {pages}"
        for lines, want in ((["CONFIG_A64_VA_48=y"], ["va-48"]), ([], []),
                            (["CONFIG_AARCH64_PAGE_64K=y", "CONFIG_A64_VA_48=y"], []),
                            (["CONFIG_A64_VA_48=y", "CONFIG_VIRT_SPLIT=y"], [])):
            _expand(["CONFIG_ARCH_AARCH64=y", *lines], t, "va.config")
            _t, feats = parse_output(run_bridge(t / "va.config"))
            if "hyp-monitor" in feats or "CONFIG_VIRT_SPLIT=y" not in lines:
                assert [f for f in feats if f == "va-48"] == want, f"{lines}: got {feats}"
        out = _expand(["CONFIG_AARCH64_PAGE_16K=y"], t, "rv.config")
        assert "CONFIG_PAGE_SHIFT=12" in out, "riscv64 must stay at a 4 KiB base page"
        _t, feats = parse_output(run_bridge(t / "rv.config"))
        assert not [f for f in feats if f.startswith("page-")], f"riscv64 emitted {feats}"


# ---------------------------------------------------------------------------
# Application domains (DOMAIN)
# ---------------------------------------------------------------------------

# The features no domain turns off: the scheduler options, the refusal
# receipts, the introspection tree, the network bring-up and the autorun task
# (`base` tags on symbols that default y everywhere; INSPECT is y on embedded
# too since the tree replaced procfs: the native services have no other view).
ALWAYS_BASE = ("sched-o1-placement", "sched-ipc-affinity", "decisions-durable",
               "inspect", "net", "autorun", "virtio-input", "virtio-snd", "rtc", "boot-slots")
# Base features of every hardware class but embedded (`default n if HWCLASS_EMBEDDED`).
FULL_PROFILE_BASE = ("crashdump", "decisions", "pkg-boot-apply")


def _bridge_args(cfg: Path) -> list[str]:
    out = run_bridge(cfg)
    assert "--no-default-features" not in out.split(), out  # the kernel has no `default`
    _t, feats = parse_output(out)
    return feats


# The Generic profile defconfigs (the edge, embedded and fleet tiers).
PROFILE_DEFCONFIGS = ("generic-sbc-riscv64-dev", "generic-embedded-riscv64+board-generic",
                      "generic-server-riscv64+board-generic")
# AzOS-micro (`make micro`) is another kernel, which no main-kernel feature
# set is built from: neither a profile nor a robot image.
OTHER_KERNEL_DEFCONFIGS = ("generic-embedded-riscv64-dev+board-generic+micro",)

# The base features a non-robot .config builds without: the domain feature
# and the robot subsystems it owns (`base` tags in config/*/Kconfig.*).
ROBOT_ONLY_DEFAULTS = ("use-robot", "rc-input", "geofence", "estop-legacy-uart")


def test_profile_defconfigs_generic_robot_variants_robot() -> None:
    """The profile defconfigs are Generic, and the
    robot twin of each (`robot-` in place of `generic-`, assembled from the
    same fragments by tools/build/gen_defconfigs.py) differs from it in the preset
    line only. A committed defconfig links the robot crates exactly when its
    name says so: a robot- cell does, a cell of any other preset does not."""
    import shutil
    import tempfile

    sys.path.insert(0, str(TOOLS_DIR))
    import gen_defconfigs

    presets = {p.stem for p in (REPO_ROOT / "config/fragments/presets").glob("*.frag")}
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        expanded = {}
        for d in sorted(DEFCONFIGS_DIR.glob("*.config")):
            cfg = t / d.name
            shutil.copyfile(d, cfg)
            expanded[d.stem] = _expand(cfg.read_text(encoding="utf-8").splitlines(), t, d.name)
            if d.stem in OTHER_KERNEL_DEFCONFIGS:
                continue
            feats = _bridge_args(cfg)
            assert d.stem.split("-")[0] in presets, f"{d.name}: no preset of config/fragments/presets"
            if d.stem.startswith("robot-"):
                assert "use-robot" in feats, f"{d.name}: no use-robot in {feats}"
            else:
                assert "use-robot" not in feats, f"{d.name}: {feats}"
        # "Differs in the domain only" is a property of what each file SETS,
        # plus: the domain switch alone explains every expanded value. It is
        # not "no expanded value outside the Robot menu changes": a symbol may
        # take a per-domain default anywhere (FS_WRITEBACK_MAX_AGE_MS: 1 s in
        # the robot domain, 5 s elsewhere), as CONFIGURABILITY asks of every
        # symbol, and a list of Robot-menu name prefixes misses the menu's own
        # new symbols (MOTOR_COMMANDER_EXIT_STOP).
        settings = lambda ls: [l for l in ls if l.startswith("CONFIG_")
                               or re.fullmatch(r"# CONFIG_\w+ is not set", l)]
        for p in PROFILE_DEFCONFIGS:
            twin = "robot-" + p[len("generic-"):]
            g = settings((DEFCONFIGS_DIR / f"{p}.config").read_text(encoding="utf-8").splitlines())
            r = settings(gen_defconfigs.assemble(twin).splitlines())
            diff = [l for l in r if l not in g] + [l for l in g if l not in r]
            assert sorted(diff) == ["CONFIG_PRESET_GENERIC=y", "CONFIG_PRESET_ROBOT=y"], \
                f"{twin} sets more than the preset beyond {p}: {diff}"
            switched = _expand([l for l in g if l != "CONFIG_PRESET_GENERIC=y"]
                               + ["CONFIG_PRESET_ROBOT=y"], t, f"switched-{p}.config")
            g2 = [l for l in switched if l.startswith("CONFIG_")]
            r2 = [l for l in _expand(r, t, f"{twin}.config") if l.startswith("CONFIG_")]
            diff = [l for l in r2 if l not in g2] + [l for l in g2 if l not in r2]
            assert not diff, f"{twin} differs from {p} + PRESET_ROBOT: {diff}"


def test_generic_drops_only_the_domain_feature() -> None:
    """`make config` from scratch is Generic: the bridge emits the always-on
    base features and none of the robot ones."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        out = _expand([], t, "g.config")
        assert "CONFIG_USE_GENERIC=y" in out
        feats = _bridge_args(t / "g.config")
        for f in ROBOT_ONLY_DEFAULTS:
            assert f not in feats, f"Generic emitted the robot feature {f}: {feats}"
        for f in ALWAYS_BASE + FULL_PROFILE_BASE:
            assert f in feats, f"Generic lost the base feature {f}: {feats}"
        # The other non-robot domains build the same way.
        for dom in ("IOT_HMI", "GATEWAY", "INDUSTRIAL"):
            _expand([f"CONFIG_PRESET_{dom}=y"], t, f"{dom}.config")
            feats = _bridge_args(t / f"{dom}.config")
            assert "use-robot" not in feats, f"{dom}: {feats}"
        _expand(["CONFIG_PRESET_ROBOT=y"], t, "r.config")
        feats = _bridge_args(t / "r.config")
        assert all(f in feats for f in ROBOT_ONLY_DEFAULTS + ALWAYS_BASE), f"Robot: {feats}"


def test_scheduler_options_follow_their_symbols() -> None:
    """SCHED_O1_PLACEMENT / SCHED_IPC_AFFINITY are y by default and each, set n, drops exactly its own feature."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for sym, feat in (("SCHED_O1_PLACEMENT", "sched-o1-placement"),
                          ("SCHED_IPC_AFFINITY", "sched-ipc-affinity")):
            _expand([f"# CONFIG_{sym} is not set"], t, f"{sym}.config")
            feats = _bridge_args(t / f"{sym}.config")
            assert feat not in feats, f"{sym}=n kept {feat}: {feats}"
            assert [f for f in ALWAYS_BASE if f != feat and f not in feats] == [], feats


def test_refusal_receipts_follow_their_symbol() -> None:
    """DECISION_REFUSALS_DURABLE is y by default on every preset and builds
    `decisions-durable`; n drops it. The ring's symbol, DECISION_RECORDS_DEV,
    is the `decisions` feature and is separate: y by default on every preset
    but a small board (receipts on), a `base` tag, and n
    drops it alone.
    Canary: remove the `# cargo-feature:` tag from a symbol -> the y case
    loses the feature."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for dom in ("ROBOT", "GENERIC"):
            _expand([f"CONFIG_PRESET_{dom}=y"], t, f"{dom}.config")
            feats = _bridge_args(t / f"{dom}.config")
            assert "decisions-durable" in feats and "decisions" in feats, f"{dom}: {feats}"
        _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_DECISION_REFUSALS_DURABLE=n"], t, "off.config")
        feats = _bridge_args(t / "off.config")
        assert "decisions-durable" not in feats and "decisions" in feats, f"n kept or dropped: {feats}"
        _expand(["CONFIG_PRESET_ROBOT=y", "# CONFIG_DECISION_RECORDS_DEV is not set"], t, "dev.config")
        feats = _bridge_args(t / "dev.config")
        assert "decisions" not in feats and "decisions-durable" in feats, feats
        for small in (["CONFIG_PRESET_FIRMWARE=y"], ["CONFIG_PRESET_ROBOT=y", "CONFIG_HWCLASS_EMBEDDED=y"]):
            exp = _expand(small, t, "small.config")
            assert "# CONFIG_DECISION_RECORDS_DEV is not set" in exp, f"{small}: the ring is on a small board"


def test_the_estop_ingress_defaults() -> None:
    """ESTOP_INGRESS and its neighbours: without the ingress the UART line's
    CRC8 `PKT_ESTOP` frame latches as it always did (ESTOP_LEGACY_UART); with
    it that keyless frame does not, and once a transport is selected the
    dead-man latches on silence. Each stays the owner's choice."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        robot = ["CONFIG_PRESET_ROBOT=y"]
        exp = _expand(robot, t, "r.config")
        assert "CONFIG_ESTOP_LEGACY_UART=y" in exp
        assert "estop-legacy-uart" in _bridge_args(t / "r.config")
        exp = _expand(robot + ["CONFIG_ESTOP_INGRESS=y"], t, "i.config")
        feats = _bridge_args(t / "i.config")
        assert "estop-ingress" in feats and "estop-legacy-uart" not in feats, feats
        assert "CONFIG_ESTOP_DEADMAN_OFF=y" in exp, "no transport, nothing to fall silent"
        for tr in ("ETH", "UDP", "UART"):
            exp = _expand(robot + ["CONFIG_ESTOP_INGRESS=y", f"CONFIG_ESTOP_INGRESS_{tr}=y"], t, f"{tr}.config")
            assert f"CONFIG_ESTOP_INGRESS_{tr}=y" in exp, tr
            assert "CONFIG_ESTOP_DEADMAN_LATCH=y" in exp, f"{tr}: silence does not latch by default"
        exp = _expand(robot + ["CONFIG_ESTOP_INGRESS=y", "CONFIG_ESTOP_INGRESS_UDP=y", "CONFIG_ESTOP_DEADMAN_OFF=y",
                               "CONFIG_ESTOP_LEGACY_UART=y"], t, "own.config")
        assert "CONFIG_ESTOP_DEADMAN_OFF=y" in exp
        assert "estop-legacy-uart" in _bridge_args(t / "own.config")
        _expand(robot + ["# CONFIG_ESTOP_LEGACY_UART is not set"], t, "none.config")
        assert "estop-legacy-uart" not in _bridge_args(t / "none.config")
        _expand(["CONFIG_ESTOP_LEGACY_UART=y"], t, "g.config")
        assert "estop-legacy-uart" not in _bridge_args(t / "g.config"), "robot domain only"


def test_the_geofence_breach_choice() -> None:
    """A drone lands on a geofence breach and every other robot latches; a drone
    that asks for the latch is refused by name, not mended in silence.
    Canary: drop `depends on !ROBOT_DRONE` -> the refusal goes away."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        drone = ["CONFIG_PRESET_ROBOT=y", "CONFIG_ROBOT_DRONE=y"]
        exp = _expand(drone, t, "d.config")
        assert "CONFIG_GEOFENCE_BREACH_LAND=y" in exp, "a drone lands by default"
        assert "CONFIG_GEOFENCE_BREACH_LATCH=y" not in exp
        for robot in ("NONE", "WHEELED", "HUMANOID", "ACKERMANN"):
            exp = _expand(["CONFIG_PRESET_ROBOT=y", f"CONFIG_ROBOT_{robot}=y"], t, f"{robot}.config")
            assert "CONFIG_GEOFENCE_BREACH_LATCH=y" in exp, f"{robot} does not latch"
            assert "CONFIG_GEOFENCE_BREACH_LAND=y" not in exp, robot
        asks = t / "l.config"
        for robot, refused in (("DRONE", True), ("WHEELED", False)):
            asks.write_text(f"CONFIG_PRESET_ROBOT=y\nCONFIG_ROBOT_{robot}=y\nCONFIG_GEOFENCE_BREACH_LATCH=y\n", encoding="utf-8")
            r = subprocess.run([sys.executable, "tools/build/kconfig_dropped.py", str(asks)], cwd=REPO_ROOT,
                               capture_output=True, text=True)
            said = "CONFIG_GEOFENCE_BREACH_LATCH=y is refused" in r.stderr
            assert (r.returncode != 0, said) == (refused, refused), f"{robot}: {r.stderr}"
        exp = _expand(drone + ["# CONFIG_GEOFENCE is not set"], t, "n.config")
        assert "CONFIG_GEOFENCE_BREACH_LAND=y" not in exp, "no fence, no breach choice"
        assert "CONFIG_GEOFENCE_BREACH_LATCH=y" not in exp


def test_virtio_input_follows_its_symbol() -> None:
    """DRV_VIRTIO_INPUT is y by default on every board and domain and builds
    `virtio-input` (a `base` tag); n drops it and nothing else.
    Canary: remove the tag from the symbol -> the y cases lose the feature."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for name, lines in (("robot", ["CONFIG_PRESET_ROBOT=y"]), ("generic", ["CONFIG_PRESET_GENERIC=y"]),
                            ("k1", ["CONFIG_BOARD_K1=y"]), ("a64", ["CONFIG_ARCH_AARCH64=y"]),
                            ("x86", ["CONFIG_ARCH_X86_64=y"])):
            exp = _expand(lines, t, f"{name}.config")
            assert "CONFIG_DRV_VIRTIO_INPUT=y" in exp, f"{name}: the symbol is not y by default"
            feats = _bridge_args(t / f"{name}.config")
            assert "virtio-input" in feats, f"{name}: {feats}"
        _expand(["CONFIG_PRESET_ROBOT=y", "# CONFIG_DRV_VIRTIO_INPUT is not set"], t, "off.config")
        feats = _bridge_args(t / "off.config")
        assert "virtio-input" not in feats, f"n kept the feature: {feats}"
        assert "use-robot" in feats and "rc-input" in feats, f"n dropped more than itself: {feats}"


def test_virtio_snd_follows_its_symbol() -> None:
    """DRV_VIRTIO_SND is y by default off the embedded profile and builds
    `virtio-snd` (a `base` tag); n drops it and nothing else, and the embedded
    profile (a small board with no virtual hardware) does not have it.
    Canary: remove the tag from the symbol -> the y cases lose the feature."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for name, lines in (("robot", ["CONFIG_PRESET_ROBOT=y"]), ("generic", ["CONFIG_PRESET_GENERIC=y"]),
                            ("a64", ["CONFIG_ARCH_AARCH64=y"]), ("x86", ["CONFIG_ARCH_X86_64=y"])):
            exp = _expand(lines, t, f"{name}.config")
            assert "CONFIG_DRV_VIRTIO_SND=y" in exp, f"{name}: the symbol is not y by default"
            feats = _bridge_args(t / f"{name}.config")
            assert "virtio-snd" in feats, f"{name}: {feats}"
        _expand(["CONFIG_PRESET_ROBOT=y", "# CONFIG_DRV_VIRTIO_SND is not set"], t, "off.config")
        feats = _bridge_args(t / "off.config")
        assert "virtio-snd" not in feats, f"n kept the feature: {feats}"
        assert "use-robot" in feats and "virtio-input" in feats, f"n dropped more than itself: {feats}"


def test_console_scrollback_follows_the_hardware_class() -> None:
    """FB_CONSOLE_SCROLLBACK is 200 lines on the desktop, server and sbc
    presets and 0 on HWCLASS_EMBEDDED (the firmware and wearable presets, and
    any preset forced onto a small board); a value set by hand wins inside the
    symbol's range 0..4096 and is refused outside it.
    Canary: drop the HWCLASS_EMBEDDED default -> the firmware row reads 200."""
    import tempfile

    def val(lines: list[str], t: Path, name: str) -> str:
        out = _expand(lines, t, name)
        got = [l for l in out if l.startswith("CONFIG_FB_CONSOLE_SCROLLBACK=")]
        assert len(got) == 1, f"{name}: {got}"
        return got[0].split("=", 1)[1]

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for preset, want in (("DESKTOP", "200"), ("SERVER", "200"), ("GENERIC", "200"), ("ROBOT", "200"),
                             ("IOT_HMI", "200"), ("FIRMWARE", "0"), ("WEARABLE", "0")):
            got = val([f"CONFIG_PRESET_{preset}=y"], t, f"{preset}.config")
            assert got == want, f"PRESET_{preset}: scrollback {got}, expected {want}"
        assert val(["CONFIG_PRESET_ROBOT=y", "CONFIG_HWCLASS_EMBEDDED=y"], t, "re.config") == "0", \
            "a robot preset forced onto a small board drops the scrollback ring"
        assert val(["CONFIG_PRESET_FIRMWARE=y", "CONFIG_FB_CONSOLE_SCROLLBACK=64"], t, "hand.config") == "64", \
            "a hand-set value lost to the preset"
        assert val(["CONFIG_PRESET_DESKTOP=y", "CONFIG_FB_CONSOLE_SCROLLBACK=4096"], t, "max.config") == "4096"
        assert val(["CONFIG_PRESET_DESKTOP=y", "CONFIG_FB_CONSOLE_SCROLLBACK=4097"], t, "hi.config") == "200", \
            "the symbol accepted a value above its range"


def test_ps2_is_x86_only_and_follows_the_domain() -> None:
    """DRV_PS2 (the i8042 keyboard and mouse) exists on x86_64 only, is y for
    the Generic and Desktop domains and n for Robot and Industrial, and builds
    `ps2` (a `base` tag) exactly when it is y.
    Canary: drop `depends on ARCH_X86_64` -> the riscv64/aarch64 cases get it."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for use, want in (("GENERIC", True), ("DESKTOP", True), ("ROBOT", False), ("INDUSTRIAL", False)):
            name = f"x86-{use}.config"
            exp = _expand(["CONFIG_ARCH_X86_64=y", f"CONFIG_PRESET_{use}=y"], t, name)
            assert ("CONFIG_DRV_PS2=y" in exp) == want, f"x86 {use}: DRV_PS2 default is not {want}"
            assert ("ps2" in _bridge_args(t / name)) == want, f"x86 {use}: feature `ps2` does not follow the symbol"
        for arch in ("RISCV64", "AARCH64"):
            name = f"{arch}.config"
            exp = _expand([f"CONFIG_ARCH_{arch}=y", "CONFIG_PRESET_DESKTOP=y"], t, name)
            assert "CONFIG_DRV_PS2=y" not in exp, f"{arch}: DRV_PS2 is y off x86_64"
            assert "ps2" not in _bridge_args(t / name), f"{arch}: the build got `ps2`"
        _expand(["CONFIG_ARCH_X86_64=y", "CONFIG_PRESET_DESKTOP=y", "# CONFIG_DRV_PS2 is not set"], t, "off.config")
        assert "ps2" not in _bridge_args(t / "off.config"), "n kept the feature"


def test_robot_subsystem_off_drops_its_feature() -> None:
    """RC_INPUT=n / GEOFENCE=n on a Robot .config builds without
    that one feature, keeping `use-robot` and
    the other subsystem: off compiles it out."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for sym, feat, other in (("RC_INPUT", "rc-input", "geofence"),
                                 ("GEOFENCE", "geofence", "rc-input")):
            _expand(["CONFIG_PRESET_ROBOT=y", f"# CONFIG_{sym} is not set"], t, f"{sym}.config")
            feats = _bridge_args(t / f"{sym}.config")
            assert feat not in feats, f"{sym}=n still emitted {feat}: {feats}"
            assert "use-robot" in feats and other in feats, f"{sym}=n: {feats}"


def test_iot_hmi_implies_display() -> None:
    """IoT-HMI turns on the board's display by default; it can still be turned
    off, and another domain does not turn it on."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        q = _expand(["CONFIG_PRESET_IOT_HMI=y"], t, "q.config")
        assert "CONFIG_DRV_DISPLAY_RAMFB=y" in q, "QEMU riscv64"
        feats = _bridge_args(t / "q.config")
        assert "ramfb" in feats, f"QEMU riscv64: {feats}"
        v = _expand(["CONFIG_PRESET_IOT_HMI=y", "CONFIG_BOARD_VF2=y"], t, "v.config")
        assert "CONFIG_DRV_DISPLAY_HDMI=y" in v, "VF2"
        a = _expand(["CONFIG_PRESET_IOT_HMI=y", "CONFIG_ARCH_AARCH64=y"], t, "a.config")
        assert not any(l.startswith("CONFIG_DRV_DISPLAY_RAMFB=y") for l in a), (
            "ramfb implied on aarch64, where it does not build")
        off = _expand(["CONFIG_PRESET_IOT_HMI=y", "# CONFIG_DRV_DISPLAY_RAMFB is not set"], t, "o.config")
        assert "# CONFIG_DRV_DISPLAY_RAMFB is not set" in off, "imply forced the display on"
        g = _expand([], t, "g.config")
        assert "# CONFIG_DRV_DISPLAY_RAMFB is not set" in g


def _value(lines: list[str], sym: str) -> Optional[str]:
    for l in lines:
        if l.startswith(f"CONFIG_{sym}="):
            return l.split("=", 1)[1]
    return None


GATEWAY_EDGE = {"TCP_MAX_CONNS": "64", "TCP_BUF_SIZE": "16384", "MAX_SOCKETS": "128",
                "ARP_CACHE_SIZE": "64", "ARP_PENDING_SIZE": "16", "DNS_CACHE_SIZE": "16",
                "UDP_RX_SLOTS": "16"}
EDGE = {"TCP_MAX_CONNS": "8", "TCP_BUF_SIZE": "131072", "MAX_SOCKETS": "16",
        "ARP_CACHE_SIZE": "16", "ARP_PENDING_SIZE": "8", "DNS_CACHE_SIZE": "4",
        "UDP_RX_SLOTS": "4"}


def test_gateway_raises_network_defaults_on_edge() -> None:
    """Gateway on the Edge profile starts with the larger network tables;
    a hand-set value wins; Fleet keeps its own; other domains keep Edge's."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        g = _expand(["CONFIG_PRESET_GATEWAY=y"], t, "g.config")
        for sym, val in GATEWAY_EDGE.items():
            assert _value(g, sym) == val, f"Gateway/Edge {sym}={_value(g, sym)}, want {val}"
        e = _expand([], t, "e.config")
        for sym, val in EDGE.items():
            assert _value(e, sym) == val, f"Generic/Edge {sym}={_value(e, sym)}, want {val}"
        h = _expand(["CONFIG_PRESET_GATEWAY=y", "CONFIG_TCP_MAX_CONNS=12"], t, "h.config")
        assert _value(h, "TCP_MAX_CONNS") == "12", "a hand-set TCP_MAX_CONNS lost to the domain"
        f = _expand(["CONFIG_PRESET_GATEWAY=y", "CONFIG_HWCLASS_SERVER=y"], t, "f.config")
        assert _value(f, "TCP_MAX_CONNS") == "1024", "Gateway overrode the Fleet profile"
        # The limits crate's own checks accept the Gateway values.
        assert int(GATEWAY_EDGE["MAX_SOCKETS"]) >= int(GATEWAY_EDGE["TCP_MAX_CONNS"]) + 4
        n = int(GATEWAY_EDGE["UDP_RX_SLOTS"])
        assert n & (n - 1) == 0


def test_industrial_preset_starts_with_the_physical_access_threat_model() -> None:
    """The industrial preset sets SECURITY separation-static, the physical-access
    threat model (and so its implied mitigations); the user can still pick
    another posture."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        i = _expand(["CONFIG_PRESET_INDUSTRIAL=y"], t, "i.config")
        assert "CONFIG_USE_INDUSTRIAL=y" in i and "CONFIG_SECURITY_SEPARATION_STATIC=y" in i
        for sym in ("CONSOLE_LOCKDOWN", "SECURE_BOOT_ENFORCED", "OTA_SIG_MANDATORY"):
            assert f"CONFIG_{sym}=y" in i, f"Industrial did not get {sym}"
        feats = _bridge_args(t / "i.config")
        assert "secure-boot-enforced" in feats, f"Industrial: {feats}"
        back = _expand(["CONFIG_PRESET_INDUSTRIAL=y", "CONFIG_SECURITY_GENERAL=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "b.config")
        assert "CONFIG_SECURITY_GENERAL=y" in back, "the domain forced the security posture"
        assert "# CONFIG_CONSOLE_LOCKDOWN is not set" in back, "the general posture kept the lockdown"
        g = _expand([], t, "g.config")
        assert "CONFIG_SECURITY_GENERAL=y" in g


def test_microkernel_implies_ring3_placement() -> None:
    """The structure implies the same placements as selecting DRV_RING3_DEFAULT by hand."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        for arch in ("RISCV64", "AARCH64", "X86_64"):
            def expand(*settings: str) -> set[str]:
                lines = _expand([f"CONFIG_ARCH_{arch}=y", "CONFIG_BOARD_IO=y", *settings], Path(td))
                return {line for line in lines if "CONFIG_STRUCTURE_" not in line}

            structure = "CONFIG_STRUCTURE_RING3_DRIVERS=y"
            generic = expand()
            ring3 = expand(structure)
            assert "# CONFIG_DRV_RING3_DEFAULT is not set" in generic, arch
            assert "CONFIG_DRV_RING3_DEFAULT=y" in ring3, arch
            assert ring3 == expand("CONFIG_DRV_RING3_DEFAULT=y"), arch
            assert generic == expand(structure, "# CONFIG_DRV_RING3_DEFAULT is not set"), arch

            assert "CONFIG_DRV_USB_HID_PLACEMENT_KERNEL=y" in generic, arch
            assert "CONFIG_DRV_USB_HID_PLACEMENT_RING3=y" in ring3, arch
            rtc = "KERNEL" if arch == "X86_64" else "RING3"
            assert f"CONFIG_DRV_RTC_PLACEMENT_{rtc}=y" in ring3, arch
            assert "CONFIG_DRV_BUZZER_PLACEMENT_RING3=y" in ring3, arch
            assert "CONFIG_DRV_INA219_PLACEMENT_RING3=y" in ring3, arch
            override = "CONFIG_DRV_INA219_PLACEMENT_KERNEL=y"
            assert override in expand(structure, override), arch


def test_presets_set_the_axes_and_certifiable_forces_signing() -> None:
    """D1: a preset sets the axes through defaults only (a hand-set axis wins);
    CERTIFIABLE forces secure boot and signed OTA on, cannot be had on QEMU,
    and RT hard refuses demand paging without the RT pre-commit."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        r = _expand(["CONFIG_PRESET_ROBOT=y"], t, "r.config")
        for want in ("CONFIG_USE_ROBOT=y", "CONFIG_RT_HARD=y", "CONFIG_HWCLASS_SBC=y",
                     "CONFIG_SECURITY_GENERAL=y", "CONFIG_VIRT_NONE=y",
                     "CONFIG_DECISION_REFUSALS_DURABLE=y"):
            assert want in r, f"PRESET_ROBOT: {want} missing"
        s = _expand(["CONFIG_PRESET_SERVER=y", "CONFIG_ARCH_X86_64=y"], t, "s.config")
        for want in ("CONFIG_USE_SERVER=y", "CONFIG_HWCLASS_SERVER=y",
                     "CONFIG_SECURITY_HARDENED=y", "CONFIG_VIRT_HOSTED=y",
                     "CONFIG_OTA_SIG_MANDATORY=y"):
            assert want in s, f"PRESET_SERVER: {want} missing"
        i = _expand(["CONFIG_PRESET_INDUSTRIAL=y"], t, "i.config")
        assert "CONFIG_VIRT_STATIC=y" in i and "# CONFIG_MM_DEMAND_PAGING is not set" in i, i
        hand = _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_RT_SOFT=y"], t, "h.config")
        assert "CONFIG_RT_SOFT=y" in hand, "a hand-set RT lost to the preset"
        c = _expand(["CONFIG_BOARD_VF2=y", "CONFIG_BUILD_TYPE_CERTIFIABLE=y",
                     "# CONFIG_SECURE_BOOT_ENFORCED is not set",
                     "# CONFIG_OTA_SIG_MANDATORY is not set"], t, "c.config")
        assert "CONFIG_BUILD_TYPE_CERTIFIABLE=y" in c
        assert "CONFIG_SECURE_BOOT_ENFORCED=y" in c and "CONFIG_OTA_SIG_MANDATORY=y" in c, \
            "CERTIFIABLE did not force secure boot and signed OTA"
        assert "secure-boot-enforced" in _bridge_args(t / "c.config")
        q = _expand(["CONFIG_BUILD_TYPE_CERTIFIABLE=y"], t, "q.config")
        assert "CONFIG_BUILD_TYPE_CERTIFIABLE=y" not in q, "CERTIFIABLE on the QEMU board"
        n = _expand(["CONFIG_PRESET_ROBOT=y", "# CONFIG_MM_PRECOMMIT_RT is not set"], t, "n.config")
        assert "CONFIG_RT_HARD=y" not in n, "RT hard with demand paging and no RT pre-commit"


def test_ia_profile_sets_the_desktop_class_axes() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        ia = _expand(["CONFIG_PRESET_IA=y", "CONFIG_ARCH_X86_64=y"], t, "ia.config")
        for want in ("CONFIG_PRESET_IA=y", "CONFIG_HWCLASS_DESKTOP=y", "CONFIG_SECURITY_HARDENED=y",
                     "CONFIG_VIRT_HOSTED=y", "CONFIG_RT_SOFT=y", "CONFIG_USERLAND_NATIVE=y"):
            assert want in ia, f"PRESET_IA: {want} missing"
        assert "CONFIG_PRESET_DESKTOP=y" not in ia, "PRESET_IA is exclusive of the other presets"


def test_ia_profile_refuses_embedded_hwclass() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        out = _expand(["CONFIG_PRESET_IA=y", "CONFIG_HWCLASS_EMBEDDED=y"], Path(td), "emb.config")
        assert "CONFIG_HWCLASS_EMBEDDED=y" not in out, "the IA profile was built on a small board"


IA_OPTION_PREFIXES = ("IA_", "AGENT")


def _ia_options_visible_outside_ia(root: Path, filename: str = "Kconfig") -> list[str]:
    """IA_*/AGENT* symbols of the Kconfig at root/filename that a preset other than PRESET_IA can see."""
    from kconfiglib import Kconfig

    saved, here = os.environ.pop("KCONFIG_CONFIG", None), os.getcwd()
    os.chdir(root)
    try:
        kconf = Kconfig(filename, warn=False)
    finally:
        os.chdir(here)
        if saved is not None:
            os.environ["KCONFIG_CONFIG"] = saved
    ia = [s for s in kconf.unique_defined_syms if s.name.startswith(IA_OPTION_PREFIXES)]
    presets = [s for s in kconf.syms["PRESET_IA"].nodes[0].parent.item.syms if s.name != "PRESET_IA"]
    leaked = []
    for preset in presets:
        assert preset.set_value("y"), f"{preset.name} cannot be selected in {filename}"
        leaked += [f"{s.name} under {preset.name}" for s in ia if s.visibility]
    return leaked


def test_ia_options_exist_only_under_ia() -> None:
    assert _ia_options_visible_outside_ia(REPO_ROOT) == []


def test_the_ia_rule_catches_an_option_outside_the_ia_block() -> None:
    import tempfile

    fixture = (
        'choice\n\tprompt "preset"\n\tdefault PRESET_A\n\tconfig PRESET_A\n\t\tbool "a"\n'
        '\tconfig PRESET_IA\n\t\tbool "ia"\nendchoice\n'
        'if PRESET_IA\nconfig IA_INSIDE\n\tbool "inside"\nconfig AGENT_INSIDE\n\tbool "inside"\nendif\n'
    )
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "inside.kconfig").write_text(fixture, encoding="utf-8")
        assert _ia_options_visible_outside_ia(t, "inside.kconfig") == [], "options under PRESET_IA were refused"
        (t / "outside.kconfig").write_text(fixture + 'config IA_OUTSIDE\n\tbool "outside"\n', encoding="utf-8")
        assert _ia_options_visible_outside_ia(t, "outside.kconfig") == ["IA_OUTSIDE under PRESET_A"]
        (t / "agent.kconfig").write_text(fixture + 'config AGENT_OUTSIDE\n\tbool "outside"\n\tdepends on PRESET_IA || PRESET_A\n',
                                         encoding="utf-8")
        assert _ia_options_visible_outside_ia(t, "agent.kconfig") == ["AGENT_OUTSIDE under PRESET_A"]


def test_driver_placement_reaches_the_build() -> None:
    """DRV_INA219_PLACEMENT: `kernel` is the kernel feature `ina219-kernel`;
    `ring3` (the default) is no feature."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        d = _expand(["CONFIG_BOARD_IO=y"], t, "d.config")
        assert "CONFIG_DRV_INA219_PLACEMENT_RING3=y" in d, "the default placement is not ring3"
        feats = _bridge_args(t / "d.config")
        assert "ina219-kernel" not in feats, feats
        for dom in ([], ["CONFIG_PRESET_ROBOT=y"]):
            _expand(dom + ["CONFIG_BOARD_IO=y", "CONFIG_DRV_INA219_PLACEMENT_KERNEL=y"], t, "k.config")
            feats = _bridge_args(t / "k.config")
            assert "ina219-kernel" in feats, (dom, feats)
        # The buzzer's choice, the same way.
        assert "CONFIG_DRV_BUZZER_PLACEMENT_RING3=y" in d, "the buzzer's default is not ring3"
        assert "buzzer-kernel" not in feats or "CONFIG_DRV_BUZZER_PLACEMENT_KERNEL=y" in d, feats
        _expand(["CONFIG_BOARD_IO=y", "CONFIG_DRV_BUZZER_PLACEMENT_KERNEL=y"], t, "b.config")
        feats = _bridge_args(t / "b.config")
        assert "buzzer-kernel" in feats and "ina219-kernel" not in feats, feats
        # The placements are the board I/O's: without BOARD_IO neither is offered.
        n = _expand([], t, "n.config")
        assert not [l for l in n if l.startswith("CONFIG_DRV_BUZZER_PLACEMENT_") or l.startswith("CONFIG_DRV_INA219_PLACEMENT_")], n


def test_a_safety_read_driver_is_never_placed_in_ring3() -> None:
    """A .config that places a driver a safety decision reads in ring 3 is
    refused (exit 1, nothing on stdout), not built."""
    import tempfile

    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    with tempfile.TemporaryDirectory() as td:
        c = Path(td) / "bad.config"
        c.write_text("CONFIG_ARCH_RISCV64=y\nCONFIG_DRV_ADS1115_PLACEMENT_RING3=y\n")
        r = subprocess.run([sys.executable, str(script), str(c)], capture_output=True, text=True)
        assert r.returncode == 1 and r.stdout == "" and "ADS1115" in r.stderr, r
        c.write_text("CONFIG_ARCH_RISCV64=y\nCONFIG_DRV_INA219_PLACEMENT_RING3=y\n")
        r = subprocess.run([sys.executable, str(script), str(c)], capture_output=True, text=True)
        assert r.returncode == 0, r
        # The list is the `# safety-read:` lines of Kconfig.drivers, so every
        # name on them is refused the same way, and only those names.
        sys.path.insert(0, str(TOOLS_DIR))
        import kconfig_to_cargo
        names = kconfig_to_cargo.parse_safety_read()
        assert "ADS1115" in names and "INA219" not in names and "BUZZER" not in names, names
        cfg = {f"CONFIG_DRV_{n}_PLACEMENT_RING3": "y" for n in names}
        cfg["CONFIG_DRV_BUZZER_PLACEMENT_RING3"] = "y"
        assert sorted(kconfig_to_cargo.placement_violations(cfg)) == sorted(
            f"CONFIG_DRV_{n}_PLACEMENT_RING3" for n in names), cfg
        assert kconfig_to_cargo.placement_violations({"CONFIG_DRV_GPIO_PLACEMENT_KERNEL": "y"}) == []


def test_the_safety_read_list_has_one_home_and_every_entry_a_reason() -> None:
    """A `# safety-read:` line outside config/subsys/Kconfig.drivers, one with
    no reason, or a name listed twice stops the build script."""
    import shutil
    import tempfile

    sys.path.insert(0, str(TOOLS_DIR))
    import kconfig_to_cargo
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for f in kconfig_to_cargo.kconfig_files():
            dst = root / os.path.relpath(f, kconfig_to_cargo.REPO_ROOT)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dst)
        home = root / kconfig_to_cargo.SAFETY_READ_FILE
        good = home.read_text()
        assert kconfig_to_cargo.parse_safety_read(str(root)) == kconfig_to_cargo.parse_safety_read()

        def refused(text: str, other: str = "") -> str:
            home.write_text(text)
            (root / "Kconfig").write_text((REPO_ROOT / "Kconfig").read_text() + other)
            try:
                kconfig_to_cargo.parse_safety_read(str(root))
            except SystemExit as e:
                return str(e)
            return ""

        assert "belongs in" in refused(good, "# safety-read: STRAY  read by nothing here\n")
        assert "<what reads it>" in refused(good + "# safety-read: LONELY\n")
        assert "<what reads it>" in refused(good + "# safety-read: LONELY hwbus=uart\n")
        assert "listed twice" in refused(good + "# safety-read: WDT  again\n")
        assert "lists no" in refused(good.replace("# safety-read:", "# was:"))
        assert refused(good) == ""


def test_select_applies_a_selection_through_kconfig() -> None:
    """`--select`: a feature a symbol owns is that symbol set in a copy of the
    configuration (so the constants agree), a test hook rides along, a Kconfig
    line sets a symbol another derives from, and anything else is refused."""
    import tempfile

    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "g.config")
        base = t / "g.config"

        def sel(tokens: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(script), "--select", tokens,
                                   "--out", str(t / "s.config"), str(base)],
                                  capture_output=True, text=True)

        r = sel("qemu,pci,nvme-prp-canary")
        assert r.returncode == 0, r
        feats = r.stdout.split("--features ", 1)[1].split()[0].split(",")
        assert "pci" in feats and feats[-1] == "nvme-prp-canary" and "qemu" in feats, feats
        assert "CONFIG_DRV_PCI=y" in (t / "s.config").read_text().splitlines()
        assert "CONFIG_DRV_PCI=y" not in base.read_text().splitlines()
        # A derived symbol is refused by its feature, and reached by its source line.
        r = sel("hv")
        assert r.returncode == 1 and "CONFIG_HV=y does not hold" in r.stderr, r
        r = sel("CONFIG_VIRT_HOSTED=y")
        assert r.returncode == 0 and "hv" in r.stdout.split("--features ", 1)[1].split()[0].split(","), r
        # A choice member's feature moves its choice to it (MM_RECLAIM: off to
        # reclaim+compress).
        r = sel("mm-reclaim")
        feats = r.stdout.split("--features ", 1)[1].split()[0].split(",")
        assert r.returncode == 0 and "mm-reclaim" in feats and "qemu" in feats, r
        assert "CONFIG_MM_RECLAIM_COMPRESS=y" in (t / "s.config").read_text().splitlines()
        r = sel("no-such-feature")
        assert r.returncode == 1 and "not a feature" in r.stderr, r
        # Nothing to apply: the configuration's own features, copied unchanged.
        r = sel("")
        assert r.returncode == 0 and (t / "s.config").read_text() == base.read_text(), r
        # A test hook that turns on a symbol's feature sets the symbol, so its
        # constants are there (`supall-smoke` turns on `board-io`).
        assert "CONFIG_BOARD_IO=y" not in base.read_text().splitlines()
        r = sel("supall-smoke")
        assert r.returncode == 0, r
        feats = r.stdout.split("--features ", 1)[1].split()[0].split(",")
        assert "board-io" in feats and "CONFIG_BOARD_IO=y" in (t / "s.config").read_text().splitlines(), r
        # The robot hooks reach the extension's symbol, not the derived USE_ROBOT,
        # and only a robot configuration can hold it.
        r = sel("reflex-smoke")
        assert r.returncode == 1 and "CONFIG_EXT_ROBOT=y" in r.stderr, r
        _expand(["CONFIG_PRESET_ROBOT=y", "CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "r.config")
        r = subprocess.run([sys.executable, str(script), "--select", "reflex-smoke",
                            "--out", str(t / "s.config"), str(t / "r.config")],
                           capture_output=True, text=True)
        assert r.returncode == 0 and "CONFIG_USE_ROBOT=y" in (t / "s.config").read_text().splitlines(), r
        # A symbol with no prompt (HYP_MONITOR, derived from VIRT_SPLIT) cannot be
        # set by a line: its hook builds the feature as before, not refused.
        r = sel("hyp-monitor-row")
        assert r.returncode == 0, r
        feats = r.stdout.split("--features ", 1)[1].split()[0].split(",")
        assert feats[-1] == "hyp-monitor-row" and "CONFIG_HYP_MONITOR=y" not in (t / "s.config").read_text().splitlines(), r
        # The symbol turned off by the selection itself: refused, never built against.
        r = sel("supall-smoke,CONFIG_BOARD_IO=n")
        assert r.returncode == 1 and "CONFIG_BOARD_IO (for `supall-smoke`)" in r.stderr, r
        # A hook never switches a choice: off QEMU, a QEMU hook is refused.
        _expand(["CONFIG_BOARD_VF2=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "v.config")
        r = subprocess.run([sys.executable, str(script), "--select", "supall-smoke",
                            "--out", str(t / "s.config"), str(t / "v.config")], capture_output=True, text=True)
        assert r.returncode == 1 and "CONFIG_BOARD_QEMU=y, a choice member" in r.stderr, r


def test_without_boot_slots_nothing_judges_by_an_untrusted_floor() -> None:
    """BOOT_SLOTS off: BOOTMETA's epoch floor is never raised, so what judges an
    epoch by it is not offered without a floor that rises: LIVEPATCH and the
    boot-time package apply (whose trial also reads the boot counter) need
    the slots, even with the TPM floor, and the slot image checks
    (OTA_SIG_MANDATORY, SECURE_BOOT_ENFORCED) the slots. Canary: drop a
    `depends on` and its symbol survives here."""
    import tempfile

    base = ["CONFIG_BOARD_QEMU=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_BUILD_TYPE_DEV=y", "CONFIG_TPM=y",
            "CONFIG_LIVEPATCH=y", "CONFIG_LIVEPATCH_POOL_KIB=64", "CONFIG_LIVEPATCH_ENTRY_NOPS=3",
            "CONFIG_PKG_BOOT_APPLY=y", "CONFIG_OTA_SIG_MANDATORY=y",
            "CONFIG_SECURE_BOOT_ENFORCED=y"]
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        on = _expand(base, t, "on.config")
        for sym in ("BOOT_SLOTS", "LIVEPATCH", "PKG_BOOT_APPLY", "OTA_SIG_MANDATORY", "SECURE_BOOT_ENFORCED"):
            assert f"CONFIG_{sym}=y" in on, (sym, "the slots on hold it")
        off = _expand(base + ["# CONFIG_BOOT_SLOTS is not set"], t, "off.config")
        for sym in ("LIVEPATCH", "PKG_BOOT_APPLY", "OTA_SIG_MANDATORY", "SECURE_BOOT_ENFORCED"):
            assert f"CONFIG_{sym}=y" not in off, (sym, "kept without the slots")
        # A TPM floor nothing raises is no floor either.
        tpm = _expand(base + ["# CONFIG_BOOT_SLOTS is not set", "CONFIG_OTA_FLOOR_TPM_NV=y"], t, "tpm.config")
        assert "CONFIG_LIVEPATCH=y" not in tpm and "CONFIG_PKG_BOOT_APPLY=y" not in tpm, tpm


def test_a_release_without_slots_says_who_vouches_for_the_image() -> None:
    """A build that is not BUILD_TYPE_DEV with BOOT_SLOTS off has no in-kernel
    image check: kconfig_to_cargo refuses it unless IMAGE_TRUST_LOADER says the
    loader vouches (PRESET_MICROVM's default). Canary: drop
    `image_trust_violation` and the first case builds."""
    import tempfile

    script = REPO_ROOT / "tools/build/kconfig_to_cargo.py"
    run = lambda c: subprocess.run([sys.executable, str(script), str(c)], capture_output=True, text=True)
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        rel = ["CONFIG_BOARD_QEMU=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_BUILD_TYPE_RELEASE=y", "# CONFIG_BOOT_SLOTS is not set"]
        _expand(rel, t, "a.config")
        r = run(t / "a.config")
        assert r.returncode == 1 and "IMAGE_TRUST_LOADER" in r.stderr, r
        _expand(rel + ["CONFIG_IMAGE_TRUST_LOADER=y"], t, "b.config")
        assert run(t / "b.config").returncode == 0
        _expand(["CONFIG_PRESET_MICROVM=y", "CONFIG_ARCH_AARCH64=y", "CONFIG_BUILD_TYPE_RELEASE=y"], t, "c.config")
        assert run(t / "c.config").returncode == 0
        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_BUILD_TYPE_DEV=y", "# CONFIG_BOOT_SLOTS is not set"],
                t, "d.config")
        assert run(t / "d.config").returncode == 0


def test_driver_swap_is_off_by_default_and_needs_the_recovery_console() -> None:
    """DRIVER_SWAP (the recovery console's `swap` and the live update behind
    it) is built only when chosen: off by default, `driver-swap` reaches
    --features only when on, and with no recovery console it cannot be on.
    Canary: drop the `# cargo-feature:` tag or the `depends on` and a case
    here fails."""
    import tempfile

    base = ["CONFIG_BOARD_QEMU=y", "CONFIG_ARCH_RISCV64=y", "CONFIG_BUILD_TYPE_DEV=y"]
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        off = _expand(base, t, "off.config")
        assert "# CONFIG_DRIVER_SWAP is not set" in off, "DRIVER_SWAP on by default"
        assert "driver-swap" not in _bridge_features_for(off, t)
        on = _expand(base + ["CONFIG_DRIVER_SWAP=y"], t, "on.config")
        assert "CONFIG_DRIVER_SWAP=y" in on
        assert "driver-swap" in _bridge_features_for(on, t)
        lone = _expand(base + ["CONFIG_DRIVER_SWAP=y", "# CONFIG_RECOVERY_CONSOLE is not set"], t, "lone.config")
        assert "CONFIG_DRIVER_SWAP=y" not in lone, "the swap kept without its console"
        assert "driver-swap" not in _bridge_features_for(lone, t)


GOLDEN = TOOLS_DIR / "kconfig_to_cargo.golden"


def _golden_lines() -> list[str]:
    import tempfile

    script = TOOLS_DIR / "kconfig_to_cargo.py"
    out = []
    with tempfile.TemporaryDirectory() as td:
        for d in sorted(DEFCONFIGS_DIR.glob("*.config")):
            _expand(d.read_text(encoding="utf-8").splitlines(), Path(td), d.name)
            r = subprocess.run([sys.executable, str(script), str(Path(td) / d.name)],
                               capture_output=True, text=True, check=True)
            out.append(f"{d.stem}: {r.stdout.strip()}")
    return out


# The tagged features that are self-tests or broken-on-purpose kernels.
SELF_TEST_FEATURES = ("ktest", "chaos", "revoke-chain-canary", "wake-preempt-canary")


def _self_tests_in(lines: list[str]) -> list[str]:
    sys.path.insert(0, str(TOOLS_DIR))
    import kconfig_to_cargo as k2c
    out = []
    for line in lines:
        feats = line.split("--features ", 1)[1].split()[0].split(",") if "--features " in line else []
        out += [f"{line.split(':', 1)[0]}: {f}" for f in feats
                if f in SELF_TEST_FEATURES or k2c.TEST_HOOK_RE.search(f.rsplit("/", 1)[-1])]
    return out


def test_no_defconfig_builds_a_self_test() -> None:
    """A default image boots no self-test: no defconfig turns on ktest, chaos, a
    canary symbol, or any test hook (a hook has no Kconfig symbol, so only a
    build selection can add one). Canary: the same check on a line that
    carries one must find it."""
    canary = ["x: --target t --features qemu,ktest", "y: --target t --features qemu,azos_pci/msix-enable-canary"]
    assert len(_self_tests_in(canary)) == 2, _self_tests_in(canary)
    bad = _self_tests_in(GOLDEN.read_text(encoding="utf-8").splitlines())
    assert not bad, "defconfigs that build a self-test: " + ", ".join(bad)


def test_a_non_dev_image_carries_no_demo_grants() -> None:
    """Nothing a development image needs reaches a release one: the demo grants (`pwm.0`/`gpio.0`,
    `endpoint.demo`/`endpoint.bench`), the TEST keys (`dev-key`, `dev-module-key`), a simulated GPS fix
    and, on a QEMU board, the drivetrain and the ring-3 driver starts. They come only through
    QEMU_DEMO_GRANTS, QEMU_DEV_KEYS and QEMU_DEV_SCENARIOS, which need BUILD_TYPE_DEV and BOARD_QEMU.
    Every shipped defconfig, as it is and with its build type turned to release, is expanded and its
    features followed through kernel/Cargo.toml: a non-DEV image reaches no canary or test-key entry
    (and a QEMU one no scenario entry), a development QEMU image of the General posture reaches all of them,
    one above it the TEST keys alone, and a selection
    cannot add any of the three features to a release build.
    Canary: put any of those entries back into `qemu` in kernel/Cargo.toml and the release QEMU cells fail."""
    import tempfile

    sys.path.insert(0, str(TOOLS_DIR))
    import kconfig_to_cargo as k2c

    feats = k2c.cargo_features(str(KERNEL_CARGO_TOML))
    needed = {"azos_topology/cap-refusal-canary", "azos_topology/ipc-endpoint-canary", "azos_topology/dev-key",
              "azos_ota/dev-module-key", "azos_topology/profile-actuation", "azos_topology/ring3-driver-start",
              "azos_ipc/profile-actuation"}
    symbols = ("qemu-demo-grants", "qemu-dev-keys", "qemu-dev-scenarios")
    scenario = k2c.TEST_ENTRY_LEAVES | k2c.SCENARIO_LEAVES
    script = TOOLS_DIR / "kconfig_to_cargo.py"
    bad, non_dev, release_qemu, dev_qemu = [], 0, 0, 0
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        for d in sorted(DEFCONFIGS_DIR.glob("*.config")):
            text = d.read_text(encoding="utf-8")
            cells = {"as shipped": text}
            if "CONFIG_BUILD_TYPE_DEV=y" in text:
                cells["as release"] = text.replace("CONFIG_BUILD_TYPE_DEV=y", "CONFIG_BUILD_TYPE_RELEASE=y")
            for how, body in cells.items():
                _expand(body.splitlines(), t, "cell.config")
                cfg = k2c.read_dot_config(str(t / "cell.config"))
                on = k2c.enabled_features(cfg)
                qemu = cfg.get("CONFIG_BOARD_QEMU") == "y"
                reached = k2c.test_entries(on, feats, scenario if qemu else k2c.TEST_ENTRY_LEAVES)
                cell = f"{d.stem} {how}"
                if cfg.get("CONFIG_BUILD_TYPE_DEV") != "y":
                    non_dev += 1
                    release_qemu += qemu
                    if reached or set(symbols) & set(on):
                        bad.append(f"{cell}: {sorted(reached) or sorted(set(symbols) & set(on))}")
                elif qemu:
                    dev_qemu += 1
                    # Above General the posture decides: the TEST keys alone, no demo grant and no scenario.
                    general = cfg.get("CONFIG_SECURITY_GENERAL") == "y"
                    want = needed if general else {"azos_topology/dev-key", "azos_ota/dev-module-key"}
                    if not want <= reached or (not general and reached & (needed - want)):
                        bad.append(f"{cell}: a development QEMU image reaches {sorted(reached & needed)}, not {sorted(want)}")
    assert not bad, "test machinery in a non-DEV image (or missing in a DEV QEMU one):\n  " + "\n  ".join(bad)
    assert non_dev > 0 and release_qemu > 0 and dev_qemu > 0, (non_dev, release_qemu, dev_qemu)

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)

        def sel(base: Path, feature: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, str(script), "--select", feature,
                                   "--out", str(t / "s.config"), str(base)], capture_output=True, text=True)

        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_RELEASE=y"], t, "r.config")
        _expand(["CONFIG_BOARD_QEMU=y", "CONFIG_BUILD_TYPE_DEV=y"], t, "d.config")
        for feature, symbol in zip(symbols, ("QEMU_DEMO_GRANTS", "QEMU_DEV_KEYS", "QEMU_DEV_SCENARIOS")):
            r = sel(t / "r.config", feature)
            assert r.returncode == 1 and symbol in r.stderr, (feature, r)
            assert sel(t / "d.config", feature).returncode == 0, feature


def test_a53_target_only_where_asked() -> None:
    """The kernel's own aarch64 target is the built-in one plus one feature, and only A64_ERRATUM_835769 selects it."""
    import kconfig_to_cargo as k2c
    spec = json.loads((TOOLS_DIR.parent.parent / k2c.A53_835769_TARGET).read_text())
    assert spec["features"] == "+v8a,+strict-align,-neon,+fix-cortex-a53-835769" and spec["abi"] == "softfloat"
    assert Path(k2c.A53_835769_TARGET).stem == k2c.ARCH_TO_TARGET["CONFIG_ARCH_AARCH64"], "another name is another output directory"
    a64 = {"CONFIG_ARCH_AARCH64": "y"}
    assert k2c.target_args(a64) == "--target aarch64-unknown-none-softfloat"
    assert k2c.target_args({**a64, "CONFIG_A64_ERRATUM_835769": "y"}).endswith(f"--target {k2c.A53_835769_TARGET}")
    assert k2c.target_args({"CONFIG_ARCH_RISCV64": "y", "CONFIG_A64_ERRATUM_835769": "y"}) == "--target riscv64imac-unknown-none-elf"


def test_defconfig_features_match_the_golden_file() -> None:
    """What each defconfig builds, in one reviewed file: a Kconfig change that
    moves a defconfig's cargo features shows up as a diff of
    tools/build/kconfig_to_cargo.golden (`--update-golden` rewrites it)."""
    want = GOLDEN.read_text(encoding="utf-8").splitlines()
    got = _golden_lines()
    diff = [l for l in got if l not in want] + [f"(gone) {l}" for l in want if l not in got]
    assert not diff, "tools/build/kconfig_to_cargo.golden is stale (run tools/build/test_kconfig_to_cargo.py --update-golden):\n  " + "\n  ".join(diff)


def test_a_missing_generated_kconfig_names_its_generator() -> None:
    import tempfile

    sys.path.insert(0, str(TOOLS_DIR))
    import kconfig_to_cargo as k2c

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "config").mkdir()
        (root / "Kconfig").write_text('source "config/Kconfig.userspace"\n', encoding="utf-8")
        try:
            k2c.kconfig_files(td)
        except SystemExit as e:
            assert "gen_userspace_kconfig.py" in str(e), e
        else:
            raise AssertionError("a tree without config/Kconfig.userspace was read")
        (root / "config/Kconfig.userspace").write_text("", encoding="utf-8")
        assert len(k2c.kconfig_files(td)) == 2


# ---------------------------------------------------------------------------
# Simple self-runner (also works with pytest)
# ---------------------------------------------------------------------------

def _run_all_tests() -> int:
    """Run all test_* functions and report results."""
    tests = [
        test_a_module_has_every_kernel_defence,
        test_kernel_lto_choice_reaches_cargo,
        test_camera_needs_no_robot,
        test_camera_feature_chain,
        test_thermal_without_energy,
        test_kernel_features_parseable,
        test_no_phantom_features,
        test_all_emitted_features_are_valid,
        test_target_triples_are_valid,
        test_a53_target_only_where_asked,
        test_expected_features_present_and_absent,
        test_missing_dot_config_emits_nothing,
        test_aarch64_target_selection,
        test_no_config_emits_small_mem,
        test_embedded_ram_size_comes_through,
        test_fleet_ram_size_holds_the_heap,
        test_limits_that_do_not_fit_the_ram_are_refused,
        test_the_ota_crate_embeds_a_key_only_a_dev_build_may_trust,
        test_default_target_is_riscv64,
        test_domain_defaults_to_generic_and_robot_type_is_wired,
        test_threat_profile_implies_never_forces,
        test_access_defaults_are_secure_and_dev_relaxes_them,
        test_a_canary_is_refused_outside_a_dev_build,
        test_companion_link_fails_closed_outside_dev,
        test_driver_switches_follow_their_board,
        test_the_vf2_drives_no_iommu,
        test_the_rpi5_drives_no_smmuv3,
        test_no_defconfig_enables_unimplemented_options,
        test_page_size_reaches_the_build,
        test_isa_level_and_require_reach_the_codegen,
        test_ring3_images_drop_panic_locations_and_the_kernel_keeps_them,
        test_aarch64_user_relro_ends_on_the_configured_granule,
        test_x86_64_level_and_require_reach_the_codegen,
        test_profile_defconfigs_generic_robot_variants_robot,
        test_generic_drops_only_the_domain_feature,
        test_refusal_receipts_follow_their_symbol,
        test_virtio_input_follows_its_symbol,
        test_virtio_snd_follows_its_symbol,
        test_ps2_is_x86_only_and_follows_the_domain,
        test_iot_hmi_implies_display,
        test_gateway_raises_network_defaults_on_edge,
        test_industrial_preset_starts_with_the_physical_access_threat_model,
        test_microkernel_implies_ring3_placement,
        test_presets_set_the_axes_and_certifiable_forces_signing,
        test_driver_placement_reaches_the_build,
        test_a_safety_read_driver_is_never_placed_in_ring3,
        test_the_safety_read_list_has_one_home_and_every_entry_a_reason,
        test_scheduler_options_follow_their_symbols,
        test_kaslr_links_position_independent,
        test_select_applies_a_selection_through_kconfig,
        test_without_boot_slots_nothing_judges_by_an_untrusted_floor,
        test_driver_swap_is_off_by_default_and_needs_the_recovery_console,
        test_a_release_without_slots_says_who_vouches_for_the_image,
        test_a_non_dev_image_carries_no_demo_grants,
        test_defconfig_features_match_the_golden_file,
        test_a_missing_generated_kconfig_names_its_generator,
        test_no_defconfig_builds_a_self_test,
    ]

    passed = 0
    failed = 0
    for test_fn in tests:
        try:
            test_fn()
            print(f"  PASS  {test_fn.__name__}")
            passed += 1
        except AssertionError as exc:
            print(f"  FAIL  {test_fn.__name__}: {exc}")
            failed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"  ERROR {test_fn.__name__}: {type(exc).__name__}: {exc}")
            failed += 1

    print(f"\n{passed + failed} tests: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def test_a_module_has_every_kernel_defence() -> None:
    """A `.az` is built with every defence a kernel of its ISA may be built
    with (tools/build/az_module.py), or a ring-0 host of that kernel refuses
    it (kernel/src/az_ring0.rs HARDENING): the kernel's flags with every
    choice at probe, read by the module tool's own reading of flags."""
    sys.path.insert(0, str(REPO_ROOT / "tools/build"))
    import az_module
    import kconfig_to_cargo as k2c
    for isa, arch in (("riscv64", "RISCV64"), ("aarch64", "AARCH64"), ("x86_64", "X86_64")):
        cfg = {f"CONFIG_ARCH_{arch}": "y", "CONFIG_X86_MIT_SPECTRE_V2_PROBE": "y"}
        kernel = az_module.hardening_of(k2c.cfi_rustflags(cfg) + k2c.x86_mitigation_rustflags(cfg))
        flags, bits = az_module.BUILD[isa]
        assert bits == az_module.hardening_of(flags), isa
        assert kernel & ~bits == 0, f"{isa}: the kernel may have {kernel:#x}, a module is built with {bits:#x}"
        pairs = lambda fl: set(zip(fl[::2], fl[1::2]))
        assert pairs(k2c.cfi_rustflags(cfg)) <= pairs(flags), f"{isa}: a module lacks a kernel CFI flag: {flags}"
        want = {"riscv64": 0, "aarch64": az_module.LANDING_PADS | az_module.RETURN_SIGNED,
                "x86_64": az_module.LANDING_PADS | az_module.INDIRECT_THUNK}[isa]
        assert kernel == want, f"{isa}: kernel defences {kernel:#x}, az_ring0.rs HARDENING reads {want:#x}"


def _expanded(defconfig: str, tmp: Path, extra: str = "") -> Path:
    """A defconfig expanded the way `make` does (olddefconfig), with `extra` lines appended first."""
    out = tmp / (defconfig.replace("+", "_") + extra.strip().replace("=", "_").replace("\n", "_") + ".config")
    out.write_text((DEFCONFIGS_DIR / f"{defconfig}.config").read_text() + extra, encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=REPO_ROOT, env={**os.environ, "KCONFIG_CONFIG": str(out)},
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[:300]
    return out


def test_thermal_without_energy() -> None:
    """The board watch defaults on independently of energy scheduling and can be disabled."""
    import tempfile

    boards = ("robot-sbc-riscv64+vf2", "robot-sbc-riscv64+k1", "robot-sbc-aarch64+rpi5",
              "generic-sbc-x86_64-dev+qemu")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        for board in boards:
            for enabled in (True, False):
                extra = "\n# CONFIG_ENERGY is not set\n"
                if not enabled:
                    extra += "# CONFIG_THERMAL is not set\n"
                cfg = _expanded(board, tmp, extra)
                features = set(parse_output(run_bridge(cfg))[1])
                assert "energy" not in features, (board, features)
                assert ("thermal" in features) == enabled, (board, enabled, features)


def test_camera_needs_no_robot() -> None:
    """CAMERA_PIPELINE emits `camera` and no `use-robot`; USB_UVC rides on it; the robot extension
    brings `camera` along; without either a build has no camera feature."""
    import tempfile

    desktop, robot = "generic-sbc-aarch64-dev+qemu+linux+gui", "robot-sbc-aarch64-dev+qemu+linux+gui"
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)

        def feats(name: str, extra: str = "") -> set:
            return set(parse_output(run_bridge(_expanded(name, tmp, extra)))[1])

        plain = feats(desktop)
        assert not plain & {"camera", "usb-uvc", "use-robot"}, f"a desktop turned the camera on by itself: {sorted(plain)}"
        cam = feats(desktop, "CONFIG_CAMERA_PIPELINE=y\nCONFIG_USB_XHCI=y\n")
        assert {"camera", "usb-uvc"} <= cam and "use-robot" not in cam, f"camera on a desktop: {sorted(cam)}"
        assert {"camera", "use-robot", "usb-uvc"} <= feats(robot), "the robot extension lost the camera"
        no_cam = feats(desktop, "CONFIG_USB_XHCI=y\nCONFIG_USB_UVC=y\n")
        assert "usb-uvc" not in no_cam, "USB_UVC took effect without CAMERA_PIPELINE"


def test_camera_feature_chain() -> None:
    """`camera` reaches azos_syscall and azos_devhost from the kernel, and `use-robot` implies it in each,
    so the syscall/devhost build-time assert on `camera` can never see a half-turned chain."""
    def members(manifest: str, feature: str) -> str:
        text = (REPO_ROOT / manifest).read_text(encoding="utf-8")
        m = re.search(rf"^{re.escape(feature)}\s*=\s*\[(.*?)\]", text, re.M | re.S)
        assert m, f"{manifest}: no feature {feature}"
        return m.group(1)

    assert '"azos_syscall/camera"' in members("kernel/Cargo.toml", "camera")
    assert '"azos_devhost/camera"' in members("crates/core/syscall/Cargo.toml", "camera")
    for manifest in ("kernel/Cargo.toml", "crates/core/syscall/Cargo.toml", "crates/core/devhost/Cargo.toml"):
        assert '"camera"' in members(manifest, "use-robot"), f"{manifest}: use-robot does not imply camera"
    assert '"camera"' in members("kernel/Cargo.toml", "usb-uvc"), "usb-uvc does not imply camera"


def test_kernel_lto_choice_reaches_cargo() -> None:
    """Each KERNEL_LTO choice changes what cargo is told: the default per build type, cargo_lto.sh's
    CARGO_PROFILE_RELEASE_LTO, and the profile cargo resolves for azos_kernel."""
    import json
    import tempfile
    wrapper = TOOLS_DIR / "cargo_lto.sh"

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        fake = tmp / "fake_cargo.sh"
        fake.write_text('#!/bin/sh\necho "lto=${CARGO_PROFILE_RELEASE_LTO-unset}"\n')
        fake.chmod(0o755)
        base = {k: v for k, v in os.environ.items() if k != "CARGO_PROFILE_RELEASE_LTO"}

        def via(cfg: Path, args: list, **env) -> str:
            e = {**base, "AZOS_REAL_CARGO": str(fake), "KCONFIG_CONFIG": str(cfg), **env}
            return subprocess.run([str(wrapper), *args], env=e, capture_output=True, text=True).stdout.strip()

        def lto(cfg: Path) -> str:
            return via(cfg, ["build", "--release", "-p", "azos_kernel"]).removeprefix("lto=")

        assert lto(_expanded("generic-sbc-riscv64-dev", tmp)) == "false", "a development .config defaults to LTO off"
        assert lto(_expanded("generic-server-riscv64+board-generic", tmp)) == "thin", "a release .config defaults to thin"
        cfgs = {mode: _expanded("generic-sbc-riscv64-dev", tmp, f"CONFIG_KERNEL_LTO_{sym}=y\n")
                for mode, sym in (("false", "OFF"), ("thin", "THIN"), ("fat", "FAT"))}
        for mode, cfg in cfgs.items():
            assert lto(cfg) == mode, (mode, lto(cfg))
        assert via(cfgs["thin"], ["build", "--release", "-p", "azos_libsys"]) == "lto=unset", "only the kernel build is touched"
        assert via(cfgs["thin"], ["check", "-p", "azos_kernel"]) == "lto=unset", "only a build is touched"
        assert via(cfgs["thin"], ["build", "-p", "azos_kernel"], CARGO_PROFILE_RELEASE_LTO="fat") == "lto=fat", "an explicit override wins"

        for mode, cfg in cfgs.items():
            r = subprocess.run([str(wrapper), "build", "--release", "-p", "azos_kernel", "--unit-graph", "-Z", "unstable-options",
                                "--target", "riscv64imac-unknown-none-elf"],
                               env={**base, "KCONFIG_CONFIG": str(cfg), "AZOS_REAL_CARGO": "cargo", "CARGO_NET_OFFLINE": "true"},
                               cwd=REPO_ROOT, capture_output=True, text=True)
            assert r.returncode == 0, r.stderr[:300]
            units = [u for u in json.loads(r.stdout)["units"] if u["target"]["name"] == "kernel"]
            assert units and all(u["profile"]["lto"] == mode for u in units), (mode, [u["profile"]["lto"] for u in units])


if __name__ == "__main__":
    if "--update-golden" in sys.argv[1:]:
        GOLDEN.write_text("\n".join(_golden_lines()) + "\n", encoding="utf-8")
        print(f"wrote {GOLDEN.relative_to(REPO_ROOT)}")
        sys.exit(0)
    if "--golden" in sys.argv[1:]:
        try:
            test_defconfig_features_match_the_golden_file()
        except AssertionError as exc:
            print(f"FAIL {exc}")
            sys.exit(1)
        print("kconfig_to_cargo.golden: every defconfig builds what it records")
        sys.exit(0)
    sys.exit(_run_all_tests())
