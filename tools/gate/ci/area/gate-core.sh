# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# qgrep: `grep -q` at the end of a pipe, made safe under pipefail. grep -q
# exits on its first match; if the writer still has bytes to send it takes
# SIGPIPE and the pipeline reports 141, so a match reads as "absent". The
# writer has bytes left whenever its output outgrows the pipe, and a macOS
# pipe is as small as 512 B while the host is short of pipe memory (many
# builds): `printf "$PAR_SEEN" | grep -qxF` (20 KiB) then missed 300 of 300
# and "kept rows exist" failed a row that ran. qgrep keeps the pipe open
# and drains it after grep, so the writer never sees a closed reader.
qgrep() { local rc; grep "$@"; rc=$?; cat >/dev/null; return "$rc"; }

# Refuse to run on a tree carrying iCloud duplicates.
#
# The repository lives under iCloud Drive, which resolves a sync conflict by
# writing a second copy named `<stem> <digit>.<ext>` (`build 2.rs`,
# `Cargo 2.toml`) or `<name> <digit>`. Cargo and `include!` then pick the copy up
# as a real module: gate 194 failed with E0428 in crates/core/wcet/build.rs
# because of one, and the rows after it reported verdicts about a tree nobody
# wrote. Only UNTRACKED, non-ignored paths are considered, so a tracked file
# that legitimately has such a name never trips this. Any path component counts
# (a duplicated directory `src 2/` shows up through the files inside it).
# `CI_DUP_CHECK_ONLY=1` runs just this check, for testing it.
refuse_icloud_duplicates() {
    local dups
    dups="$(cd "$REPO_ROOT" && git ls-files --others --exclude-standard 2>/dev/null \
        | grep -E '(^|/)[^/]* [0-9]{1,2}(\.[^/ ]*)?(/|$)')"
    if [ -n "$dups" ]; then
        echo "ci_check: refusing to run, the tree has untracked iCloud duplicate(s):"
        printf '%s\n' "$dups" | sed 's/^/    /'
        echo "  A copy named '<name> <digit>.<ext>' is a sync-conflict artefact; cargo"
        echo "  compiles it as a second module and every row after it tests the wrong"
        echo "  tree. Delete or reconcile the file(s) above and run the gate again."
        exit 2
    fi
}

gate_disk_free_gb() { df -k "$REPO_ROOT" | awk 'NR == 2 {printf "%d", $4 / 1048576}'; }

kconf_val() { # kconf_val <resolved .config> <symbol without CONFIG_>
    awk -v key="CONFIG_$2" '
        index($0, key "=") == 1 { print substr($0, length(key) + 2); found = 1; exit }
        $0 == "# " key " is not set" { print "n"; found = 1; exit }
        END { if (!found) exit 1 }
    ' "$1"
}

# Build the kernel for a scenario, and FAIL LOUDLY instead of leaving whatever
# binary is already on disk for the next `qemu_run` to boot.
#
# **This existed 37 times as `"$CARGO" build ... >/dev/null 2>&1`, with the
# result discarded, and exactly once with a check.** Gate 116 is what it costs:
# `topology: infeasible deadlines` went red reporting that the kernel ADMITTED
# an infeasible topology. It had not — the build of its `deadline-refusal-canary`
# feature failed (iCloud was returning "Operation not permitted" on target/
# that afternoon), so the row booted the PREVIOUS kernel, which of course has no
# canary tasks to refuse. A row that reports a verdict about a kernel nobody
# asked for is worse than one that does not run.
#
# Deliberately does NOT `return` non-zero into its caller: the 37 sites sit in
# two different control-flow contexts (inside scenario functions and at the top
# level of the QEMU section), and a bare `|| return` would be wrong in half of
# them. It marks the gate failed and says why; the row that follows then fails
# with its own message, now explained rather than mysterious.
# A selection's test hook that turns on a feature a Kconfig symbol owns sets
# that symbol (tools/build/kconfig_to_cargo.py `select`), so the constants
# agree with the features; tools/lint/gate_select_lint.py checks every
# selection here is one `select` accepts. Rows whose kernel moved when that
# rule landed (to re-run in the arm phase): the energy and thermal rows
# (ENERGY, THERMAL and CPU_IDLE_POWERDOWN now set), the mmc rows (DRV_PCI
# now set, and with it IOMMU_RISCV), the lat masked-window, irq-off, FAT and
# virtio-blk canaries (LAT_TRACE, KTRACE_CLASS_LAT, LAT_FAT_SMOKE), the
# sched-rt-util canaries (SCHED_RT_UTIL_SMOKE) and the lx tamper and W^X
# canaries (LX_SERVER_SKELETON). The robot hooks build from the robot cell,
# where nothing moved.
kbuild() { # kbuild <comma-separated-features> [extra cargo args...]
    local feats="$1"; shift
    # Deferred here, before the cell routing: the routed build runs under another
    # KCONFIG_CONFIG, which the deferral refuses, and the flush replays this call.
    if [ $# -eq 0 ] && [ -z "${KB_ROBOT_DONE:-}${KB_LX_DONE:-}" ] && ci_kb_defer rv "$feats"; then return 0; fi
    # A robot kernel builds from the robot cell unless the row named its own.
    if [ -z "${KB_ROBOT_DONE:-}" ] && [ "${KCONFIG_CONFIG:-}" = "$PRIMARY_CONFIG" ] && ci_robot_feats "$feats"; then
        KB_ROBOT_DONE=1 KCONFIG_CONFIG="$ROBOT_PRIMARY_CONFIG" kbuild "$feats" "$@"; return
    fi
    # A kernel that hosts Linux programs builds from the cell with the personality.
    if [ -z "${KB_LX_DONE:-}" ] && ci_lx_feats "$feats"; then
        case "${KCONFIG_CONFIG:-}" in
        "$PRIMARY_CONFIG") KB_LX_DONE=1 KCONFIG_CONFIG="$LX_PRIMARY_CONFIG" kbuild "$feats" "$@"; return ;;
        "$ROBOT_PRIMARY_CONFIG") KB_LX_DONE=1 KCONFIG_CONFIG="$LX_ROBOT_PRIMARY_CONFIG" kbuild "$feats" "$@"; return ;;
        esac
    fi
    KB_FEATS="$feats"  # the selection of the kernel being built, for `companion_pin_topology`
    # Kconfig KASAN: the sanitizer's codegen flags join the target's rustflags of .cargo/config.toml.
    if grep -qs '^CONFIG_KASAN=y$' "${KCONFIG_CONFIG:-}"; then
        set -- "$@" --config "target.riscv64imac-unknown-none-elf.rustflags=[$(python3 tools/build/kconfig_to_cargo.py --kasan-rustflags --toml "$KCONFIG_CONFIG")]"
    fi
    par_shared "kbuild $feats" || return 1
    # Built now (a row's own build, or an environment the deferral does not
    # cover, e.g. secure boot's PROD_PUBKEY_PATH): it supersedes a pending
    # deferred build, which a later `par` would otherwise flush OVER it and
    # boot instead (the three secure-boot rows booted `qemu` under
    # CI_TIER=rows). `.features` names what the binary was built with, for
    # `ci_kernel_check`.
    [ -z "$PAR_JOB" ] && [ -z "${CI_KFLUSHING:-}" ] && [ $# -eq 0 ] && unset CI_KPEND_RV
    rm -f "${KERNEL}.features"
    local out
    if out="$("$CARGO" build --release --select "$feats" "$@" 2>&1)"; then
        [ $# -eq 0 ] && [ -z "${CARGO_TARGET_DIR:-}" ] && builtin printf '%s\n' "$feats" >"${KERNEL}.features"
        return 0
    fi
    printf "  %-26s" "build --features ${feats}..."
    bad
    echo "      the kernel did NOT build"
    printf '%s\n' "$out"
    return 1
}

# ── Builds ──────────────────────────────────────────────────────────────────
#
# Warnings count as failures: the header has always claimed "zero
# errors/warnings" while only ever grepping for errors.
build() {
    local label="$1"; shift
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    local out rc
    out="$("$CARGO" build "$@" 2>&1)"; rc=$?
    # cargo's exit status fails a row as well as an `^error` line does. A cargo
    # that never ran (not found, not executable) prints no `^error`, and the row
    # used to read `ok` with nothing compiled. Every row calling this expects a
    # successful build, so none relies on a nonzero exit being ignored.
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | qgrep -qE "^error"; then
        bad; printf '%s\n' "$out"
        if [ "$rc" -ne 0 ]; then echo "      cargo exited $rc"; fi
        return
    fi
    # ANY rustc warning fails the build, not an allowlist of five spellings.
    #
    # This used to read `^warning: (unused|function|variable|field|constant)`.
    # An allowlist of message prefixes measures the allowlist, not the tree: it
    # let `type WaitQueueInner is more private than the item WaitQueue::inner`
    # through all three kernel builds while reporting clean, and it would have
    # let through every lint rustc gains from here on. The host-suite half of
    # this same file already used the broad pattern, so the two halves of one
    # gate disagreed — and the permissive one was the half that compiles the
    # kernel.
    #
    # Measured before widening, since the note that flagged this warned that a
    # wider pattern would surface pre-existing warnings: across all fifteen
    # feature combinations the tree emits exactly one `^warning:` line, and it
    # is not a lint. `cargo` prefixes build-script output as
    # `warning: <pkg>@<version>: ...` — `crates/core/ota`'s script announces which
    # public key it embedded, which is information worth printing and not a
    # defect. That one shape is excluded by pattern, not by name, so a second
    # build script gets the same treatment without editing this line.
    if printf '%s\n' "$out" | grep -E "^warning:" \
         | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]"; then
        bad
        printf '%s\n' "$out" | grep -E "^warning:" \
          | grep -vE "^warning: [A-Za-z0-9_-]+@[0-9]" | head -5
        return
    fi
    ok
}

# vf2/k1 must be built exactly as the Makefile ships them — with their linker
# script. Without it CI validates a binary nobody ever runs.
# The ISA extensions each board's build compiles with, DERIVED, never copied:
# the board's Kconfig (config/arch/Kconfig.isa-riscv64: the K1's RV_ZBA/ZBB/ZBS default to
# `require`) through tools/build/kconfig_to_cargo.py --rustflags, the emitter the
# Makefile's `k1` rule uses too. A board built here without the flags it ships
# with is a different binary from the one that ships, and the guard rows below
# would then be checking something nobody flashes; crates/core/limits/build.rs
# also refuses a kernel build whose target features disagree with its Kconfig.
# (The expanded K1 config is only the source of those flags; `board_config` expands
# its own copy for the build row.) The Raspberry Pi 5's likewise: the A76's
# LSE and the other ARMv8.2 features its level requires.
board_isa() { # board_isa <defconfig name> <tag>: the ISA rustflags its expanded config gives
    local kc="$AZOS_OUT/target/ci-$2-isa.config"
    mkdir -p "$AZOS_OUT/target"
    cp "$REPO_ROOT/config/defconfigs/$1.config" "$kc" \
        && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$kc" python3 -m olddefconfig >/dev/null 2>&1) \
        && python3 "$REPO_ROOT/tools/build/kconfig_to_cargo.py" --rustflags "$kc"
}

build_board() { # build_board <label> <board> [<rustflags>] [<target> <linker>]
    local label="$1" feat="$2" ld="arch/${5:-riscv}/boot/linker${5:+-$5}.ld" isa="${3:-}" target="${4:-}"
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    if ! board_config "$feat"; then
        bad; echo "      could not expand config/defconfigs/robot-sbc-<arch>+${feat}.config (one, with CONFIG_BOARD_${feat}) with python3 -m olddefconfig"
        return
    fi
    local out rc
    BOARD_BUILT=""
    # The features are the board config's (tools/gate/ci_cargo.py takes them from
    # KCONFIG_CONFIG, as `make vf2`/`make k1` do).
    # A board of another ISA (`<target>`) builds in its own target dir, so it
    # neither rebuilds nor overwrites the shared triple the QEMU rows boot.
    local tflags=() tenv=()
    # `-p azos_kernel` as `make rpi5` and a64_kbuild: the workspace's other
    # ISA crates do not build for it.
    if [ -n "$target" ]; then
        tflags=(--target "$target" -p azos_kernel); tenv=("CARGO_TARGET_DIR=$AZOS_OUT/target/board-${feat}")
    fi
    out="$(env ${tenv[@]+"${tenv[@]}"} TOPOLOGY_PUBKEY_PATH="$GATE_RELEASE_PUB" PROD_PUBKEY_PATH="$GATE_RELEASE_PUB" ROOT_PUBKEY_PATH="$GATE_RELEASE_ROOT_PUB" KCONFIG_CONFIG="$AZOS_OUT/target/board-${feat}/${feat}.config" \
           RUSTFLAGS="-C link-arg=-T$ld $isa" "$CARGO" build --release ${tflags[@]+"${tflags[@]}"} \
           --config "build.rustflags=['-C','link-arg=-T$ld']" 2>&1)"; rc=$?
    # The exit status counts here too, as in `build`. Warnings do too, as of
    # This used to check `^error` only, so vf2/k1 — the only two rows
    # that build a kernel that actually ships — passed with any number of
    # warnings while every other feature combination's build was held to zero.
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | qgrep -qE "^error"; then
        bad; printf '%s\n' "$out"
        if [ "$rc" -ne 0 ]; then echo "      cargo exited $rc"; fi
    # The aarch64 softfloat target's cargo notice for `core` alone is noise
    # (A64_KNOWN_NOISE), as in every aarch64 kernel build.
    elif printf '%s\n' "$out" | grep -E "^warning:" \
         | qgrep -qvE "^warning: [A-Za-z0-9_-]+@[0-9]|future version of Rust: core v0\.0\.0 \([^,]*\)$"; then
        bad
        printf '%s\n' "$out" | grep -E "^warning:" \
          | grep -vE "^warning: [A-Za-z0-9_-]+@[0-9]|future version of Rust: core v0\.0\.0 \([^,]*\)$" | head -5
    else
        ok; BOARD_BUILT="$feat"
    fi
}

# The profile defaults to the warn log level (crates/core/trace/Kconfig.trace);
# the gate builds it at debug, as it builds every kernel it boots, because its
# boot rows wait for an info line ("Starting scheduler on boot CPU"). The
# release level is built by the board rows (vf2) and booted by vsbench.
fleet_config() {
    local tmp rc
    mkdir -p "$FLEET_DIR" || return 1
    tmp="$(mktemp -d)" || return 1
    cp "${REPO_ROOT}/config/defconfigs/robot-server-riscv64+board-generic.config" "$tmp/fleet.config" \
      && echo "CONFIG_LOG_LEVEL_DEBUG=y" >>"$tmp/fleet.config" \
      && echo "# CONFIG_SECURE_BOOT_ENFORCED is not set" >>"$tmp/fleet.config" \
      && echo "# CONFIG_LINK_PROVISIONING_ENFORCED is not set" >>"$tmp/fleet.config" \
      && echo "CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN=y" >>"$tmp/fleet.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/fleet.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q '^CONFIG_HWCLASS_SERVER=y$' "$tmp/fleet.config" \
      && { cmp -s "$tmp/fleet.config" "$FLEET_CONFIG" || cp "$tmp/fleet.config" "$FLEET_CONFIG"; }
    rc=$?
    rm -rf "$tmp"
    return $rc
}

# Arguments, both optional: the row label, and the cargo profile directory whose
# `build/azos_limits-*` to search (the kernel build's by default; the host
# net-tests run in [2/4] passes its own).
fleet_config_applied() {
    local label="${1:-fleet config applied}"
    ci_tier_skips "$label" && return 0
    local rel="${2:-${FLEET_DIR}/riscv64imac-unknown-none-elf/release}"
    printf "  %-26s" "${label}..."
    local sha gen key val
    sha="$(shasum -a 256 "$FLEET_CONFIG" | cut -c1-12)"
    gen="$(grep -l "Config SHA-256 prefix: ${sha} " \
        "$rel"/build/azos_limits-*/out/generated.rs \
        2>/dev/null | sed -n 1p)"
    if [ -z "$gen" ]; then
        bad; echo "      no generated.rs under $rel was built from $FLEET_CONFIG ($sha)"
        return
    fi
    for key in HWCLASS_SERVER TCP_MAX_CONNS TCP_BUF_SIZE RAM_SIZE; do
        val="$(sed -n "s/^CONFIG_${key}=//p" "$FLEET_CONFIG")"
        [ "$val" = "y" ] && val="true"
        if ! grep -qE "^pub const ${key}: [a-z0-9]+ = ${val};$" "$gen"; then
            bad; echo "      $gen does not carry ${key} = ${val} from $FLEET_CONFIG"
            return
        fi
    done
    ok
}

# Debug log level in the gate, as `fleet_config` says. The gate also builds these
# release profiles with SECURE_BOOT_ENFORCED off (`default y if !BUILD_TYPE_DEV`
# since the key rows) and the built-in topology allowed (the signed-required
# source is the non-QEMU board default): their rows boot an unsigned kernel
# with no signed topology on QEMU, which an enforced build halts on ("no trusted
# signing key embedded", "TOPOLOGY_SOURCE_SIGNED_REQUIRED"). The
# enforced path has its own rows (secure boot ..., aarch64 secboot ...), and the
# board rows (vf2) keep the profile default. The same holds for the companion
# link (LINK_PROVISIONING_ENFORCED, `default y if !BUILD_TYPE_DEV`): on QEMU
# these profiles bind no disk (HWBUS_AUTOBIND_TOPOLOGY, no `qemu-devices`
# rows), so no link key can reach them and an enforced build halts at the key
# gate; its rows are `link: release build ...`, on the QEMU board.
embedded_config() {
    local tmp rc
    mkdir -p "$EMBEDDED_DIR" || return 1
    tmp="$(mktemp -d)" || return 1
    cp "${REPO_ROOT}/config/defconfigs/robot-embedded-riscv64+board-generic.config" "$tmp/embedded.config" \
      && echo "CONFIG_LOG_LEVEL_DEBUG=y" >>"$tmp/embedded.config" \
      && echo "# CONFIG_SECURE_BOOT_ENFORCED is not set" >>"$tmp/embedded.config" \
      && echo "# CONFIG_LINK_PROVISIONING_ENFORCED is not set" >>"$tmp/embedded.config" \
      && echo "CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN=y" >>"$tmp/embedded.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/embedded.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q '^CONFIG_HWCLASS_EMBEDDED=y$' "$tmp/embedded.config" \
      && { cmp -s "$tmp/embedded.config" "$EMBEDDED_CONFIG" || cp "$tmp/embedded.config" "$EMBEDDED_CONFIG"; }
    rc=$?; rm -rf "$tmp"; return $rc
}

embedded_config_applied() {
    ci_tier_skips "embedded config applied" && return 0
    printf "  %-26s" "embedded config applied..."
    local rel="${EMBEDDED_DIR}/riscv64imac-unknown-none-elf/release" sha gen key val
    sha="$(shasum -a 256 "$EMBEDDED_CONFIG" | cut -c1-12)"
    gen="$(grep -l "Config SHA-256 prefix: ${sha} " "$rel"/build/azos_limits-*/out/generated.rs 2>/dev/null | sed -n 1p)"
    if [ -z "$gen" ]; then bad; echo "      no generated.rs under $rel was built from $EMBEDDED_CONFIG ($sha)"; return 1; fi
    for key in HWCLASS_EMBEDDED RAM_SIZE KERNEL_HEAP_SIZE; do
        val="$(sed -n "s/^CONFIG_${key}=//p" "$EMBEDDED_CONFIG")"; [ "$val" = "y" ] && val="true"
        if ! grep -qE "^pub const ${key}: [a-z0-9]+ = ${val};$" "$gen"; then
            bad; echo "      $gen does not carry ${key} = ${val} from $EMBEDDED_CONFIG"; return 1; fi
    done
    ok
}

ci_robot_feats() { # ci_robot_feats <features>: 0 when they close over use-robot
    local f IFS=,
    for f in $1; do case "$CI_ROBOT_FEATS" in *",$f,"*) return 0 ;; esac; done
    return 1
}

ci_lx_feats() { # ci_lx_feats <features>: 0 when they close over the Linux personality
    local f IFS=,
    for f in $1; do case "$CI_LX_FEATS" in *",$f,"*) return 0 ;; esac; done
    return 1
}

gate_defc() { # gate_defc rv|a64|x86 <features>: the defconfig a kernel with these features builds from
    local lx="" robot=""
    ci_lx_feats "$2" && lx=LX_
    ci_robot_feats "$2" && robot=ROBOT_
    case "$1" in rv) eval "echo \$GATE_${lx}${robot}DEFC_RV" ;; a64) eval "echo \$GATE_${lx}${robot}DEFC_A64" ;; x86) eval "echo \$GATE_${lx}${robot}DEFC_X86" ;; esac
}

gate_hardened_defconfig() { # gate_hardened_defconfig <defconfig name> <file>: that cell in the Hardened posture
    # The gate's own volumes hold no signed slot and no link key, and canary= needs secure boot off: relaxed by hand, and the
    # boot says so (`[SECURITY] WEAKER THAN ITS LEVEL`).
    { cat "${REPO_ROOT}/config/defconfigs/$1.config"
      printf '%s\n' CONFIG_SECURITY_HARDENED=y '# CONFIG_SECURE_BOOT_ENFORCED is not set' '# CONFIG_LINK_PROVISIONING_ENFORCED is not set'
    } >"$2"
}

primary_config() {
    local tmp rc
    mkdir -p "$PRIMARY_DIR" || return 1
    tmp="$(mktemp -d)" || return 1
    { cat "${REPO_ROOT}/config/defconfigs/${GATE_DEFC_RV}.config"; echo "$GATE_KCONFIG_EXTRA"; } >"$tmp/qemu.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/qemu.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q '^CONFIG_BOARD_QEMU=y$' "$tmp/qemu.config" \
      && grep -q '^CONFIG_BOOT_SELFTESTS=y$' "$tmp/qemu.config" \
      && { cmp -s "$tmp/qemu.config" "$PRIMARY_CONFIG" || cp "$tmp/qemu.config" "$PRIMARY_CONFIG"; }
    rc=$?
    rm -rf "$tmp"
    return $rc
}

aarch64_config() {
    local tmp rc
    mkdir -p "$AARCH64_DIR" || return 1
    tmp="$(mktemp -d)" || return 1
    { cat "${REPO_ROOT}/config/defconfigs/${GATE_DEFC_A64}.config"; echo "$GATE_KCONFIG_EXTRA"; } >"$tmp/qemu-aarch64.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/qemu-aarch64.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q '^CONFIG_ARCH_AARCH64=y$' "$tmp/qemu-aarch64.config" \
      && grep -q '^CONFIG_BOOT_SELFTESTS=y$' "$tmp/qemu-aarch64.config" \
      && { cmp -s "$tmp/qemu-aarch64.config" "$AARCH64_CONFIG" || cp "$tmp/qemu-aarch64.config" "$AARCH64_CONFIG"; }
    rc=$?
    rm -rf "$tmp"
    return $rc
}

# Expand a normal gate cell with a reproducible mask enabled.
cap_mask_cfg() {
    local input="$1" cfg="$2" seed=0x1
    mkdir -p "${cfg%/*}" || return 1
    sed '/^CONFIG_CAP_HANDLE_MASK[=_]/d; /^# CONFIG_CAP_HANDLE_MASK is not set$/d' "$input" >"$cfg" &&
        printf 'CONFIG_CAP_HANDLE_MASK=y\nCONFIG_CAP_HANDLE_MASK_SEED=%s\n' "$seed" >>"$cfg" &&
        KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1 &&
        grep -qx 'CONFIG_CAP_HANDLE_MASK=y' "$cfg" &&
        grep -qxF "CONFIG_CAP_HANDLE_MASK_SEED=$seed" "$cfg"
}

ipc_group_cfg() { # ipc_group_cfg <config> <expanded file>: the same kernel with four servers for an endpoint
    mkdir -p "${2%/*}" || return 1
    sed '/^CONFIG_IPC_GROUP_MAX=/d' "$1" >"$2" &&
        echo 'CONFIG_IPC_GROUP_MAX=4' >>"$2" &&
        KCONFIG_CONFIG="$2" python3 -m olddefconfig >/dev/null 2>&1 &&
        grep -qx 'CONFIG_IPC_GROUP_MAX=4' "$2"
}

gate_config() { # gate_config <defconfig name> <expanded file> <line it must hold>
    local tmp rc
    mkdir -p "${2%/*}" || return 1
    tmp="$(mktemp -d)" || return 1
    { cat "${REPO_ROOT}/config/defconfigs/$1.config"; echo "$GATE_KCONFIG_EXTRA"; } >"$tmp/c.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/c.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q "^$3\$" "$tmp/c.config" \
      && { cmp -s "$tmp/c.config" "$2" || cp "$tmp/c.config" "$2"; }
    rc=$?
    rm -rf "$tmp"
    return $rc
}

# The board rows (vf2/k1): each expands ITS OWN defconfig the way
# `fleet_config` does, instead of inheriting the primary column's
# `qemu.config` (or the workspace `.config`) via `build_board`. Keyed off
# the board name ("vf2"/"k1", no cargo feature) so `build_board` needs no new parameter —
# `config/defconfigs/robot-sbc-riscv64+$feat.config` exists for both names.
board_config() { # board_config <feat>
    local feat="$1" dir cfg tmp rc marker
    dir="$AZOS_OUT/target/board-${feat}"
    cfg="${dir}/${feat}.config"
    marker="$(printf 'CONFIG_BOARD_%s' "$feat" | tr '[:lower:]' '[:upper:]')=y"
    mkdir -p "$dir" || return 1
    tmp="$(mktemp -d)" || return 1
    # The board's own cell, whatever its ISA (robot-sbc-<arch>+<board>):
    # exactly one defconfig names the board.
    set -- "${REPO_ROOT}"/config/defconfigs/robot-sbc-*+"${feat}".config
    [ "$#" -eq 1 ] && [ -f "$1" ] || { rm -rf "$tmp"; return 1; }
    cp "$1" "$tmp/${feat}.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/${feat}.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q "^${marker}$" "$tmp/${feat}.config" \
      && { cmp -s "$tmp/${feat}.config" "$cfg" || cp "$tmp/${feat}.config" "$cfg"; }
    rc=$?
    rm -rf "$tmp"
    return $rc
}

board_config_applied() { # board_config_applied <label> <feat>
    local label="$1" feat="$2"
    ci_tier_skips "$label" && return 0
    # (split: `${feat}` in the same `local` statement expands before `feat` is
    # assigned — `set -u` aborts the whole gate; gate 182 died here.)
    local cfg="$AZOS_OUT/target/board-${feat}/${feat}.config"
    printf "  %-26s" "${label}..."
    local rel="$AZOS_OUT/target/${TARGET:-riscv64imac-unknown-none-elf}/release" sha gen key val marker
    sha="$(shasum -a 256 "$cfg" | cut -c1-12)"
    gen="$(grep -l "Config SHA-256 prefix: ${sha} " "$rel"/build/azos_limits-*/out/generated.rs 2>/dev/null | sed -n 1p)"
    if [ -z "$gen" ]; then
        bad; echo "      no generated.rs under $rel was built from $cfg ($sha)"; return
    fi
    marker="$(printf 'BOARD_%s' "$feat" | tr '[:lower:]' '[:upper:]')"
    for key in "$marker" RAM_SIZE; do
        val="$(sed -n "s/^CONFIG_${key}=//p" "$cfg")"; [ "$val" = "y" ] && val="true"
        if ! grep -qE "^pub const ${key}: [a-z0-9]+ = ${val};$" "$gen"; then
            bad; echo "      $gen does not carry ${key} = ${val} from $cfg"; return
        fi
    done
    ok
}

par_seg_open() {
    [ -z "$PAR_JOB" ] && [ -z "$PAR_SEG" ] || return 0
    PAR_N=$((PAR_N + 1)); PAR_SEG=$PAR_N; PAR_PID[$PAR_N]=seg
    exec >"$PAR_DIR/$PAR_N.out"
    CI_TIMING="$PAR_DIR/$PAR_N.timing"
}

par_seg_close() {
    [ -n "$PAR_SEG" ] || return 0
    exec >&7
    CI_TIMING="$MAIN_TIMING"
    PAR_PID[$PAR_SEG]=""
    PAR_SEG=""
}

# par_shared <what>: may this shell touch target/ and build/ now?
par_shared() {
    [ -n "$PAR_JOB" ] && [ "$PAR_READY" = 1 ] || return 0
    printf "  %-26s" "${PAR_KEY}: $1 after par_ready..."
    bad
    echo "      a parallel row touched the shared $AZOS_OUT/target or $AZOS_OUT/build after par_ready;"
    echo "      refused. Move the step before par_ready in the row."
    return 1
}

ci_clone() { cp -c "$1" "$2" 2>/dev/null || cp "$1" "$2" 2>/dev/null; }

par_ready() { # the row's prep is done: let the gate run on
    [ -n "$PAR_JOB" ] && [ "$PAR_READY" = 0 ] && [ "$PAR_HOLD" = 0 ] || return 0
    # The kernels as the prep left them, for the boots that follow: what a
    # serial run would boot, since nothing may rebuild them in between.
    # (The aarch64 names are defined after the first rows that run here.)
    # Clones (`cp -c`, APFS copy-on-write): no disk and no copy time for a
    # kernel the job only reads; a plain copy where the filesystem has none.
    local k="$PAR_DIR/$PAR_JOB"
    # The build's `.features` travels with its clone: `ci_kernel_check` reads
    # `${KERNEL}.features`, and without it every boot of the job after the
    # first read "unknown" (`unfit slot survives reboot` failed under
    # CI_JOBS>1, the second boot of a two-boot job, with nothing rebuilt).
    rm -f "$k.kernel.features"
    [ -f "${KERNEL}.features" ] && ci_clone "${KERNEL}.features" "$k.kernel.features"
    ci_clone "$KERNEL" "$k.kernel"; KERNEL="$k.kernel"
    if [ -n "${A64_KERNEL:-}" ]; then
        # Its `.features` likewise, for `a64_kernel_check`.
        rm -f "$k.a64-kernel.img.features"
        [ -f "${A64_IMG}.features" ] && ci_clone "${A64_IMG}.features" "$k.a64-kernel.img.features"
        ci_clone "$A64_KERNEL" "$k.a64-kernel"; A64_KERNEL="$k.a64-kernel"
        ci_clone "$A64_IMG" "$k.a64-kernel.img"; A64_IMG="$k.a64-kernel.img"
    fi
    PAR_READY=1
    CI_PREP_AT=$SECONDS
    : >"$k.ready"
}

par_qemu_count() { # par_qemu_count [mine]: QEMU processes host-wide, or this gate's
    if [ "${1:-}" = mine ]; then
        qemu_count "$PAR_PGID"
    else
        echo $(qemu_count)
    fi
}

par_kill_tree() { # par_kill_tree <pid>: a job and everything it started
    local c
    for c in $(pgrep -P "$1" 2>/dev/null); do par_kill_tree "$c"; done
    kill "$1" 2>/dev/null
}

par_job_running() { # par_job_running <n>
    case "${PAR_PID[$1]:-}" in ""|seg) return 1 ;; esac
    ! par_job_done "$1"
}

# A job is done when its EXIT trap says so, or when its process is gone (or
# a zombie) without having said so: a job that died hard must not hang the gate.
par_job_done() { # par_job_done <n>
    [ -f "$PAR_DIR/$1.done" ] && return 0
    local st
    st="$(ps -o stat= -p "${PAR_PID[$1]}" 2>/dev/null | tr -d ' ')"
    case "$st" in ""|Z*) return 0 ;; esac
    return 1
}

par_abort() {
    local i
    for ((i = PAR_HEAD; i <= PAR_N; i++)); do
        par_job_running "$i" && par_kill_tree "${PAR_PID[$i]}"
    done
    return 0
}

# On any exit: no job outlives the gate, and nothing it printed is lost.
par_exit() {
    gate_pgroup_kill_all
    par_abort
    # And what this shell itself started (a serial row's QEMU): its children only.
    local c
    for c in $(pgrep -P $$ 2>/dev/null); do par_kill_tree "$c"; done
    par_seg_close
    local i
    for ((i = PAR_HEAD; i <= PAR_N; i++)); do cat "$PAR_DIR/$i.out" >&7 2>/dev/null; done
    PAR_HEAD=$((PAR_N + 1))
    # The kernel cache is one run's: up to CI_KCACHE_MAX_MB of it would
    # otherwise sit in the log dir until the next run.
    if [ -z "$PAR_JOB" ] && [ -n "${CI_LOG_ABS:-}" ]; then rm -rf "$CI_LOG_ABS/kcache"; fi
}

# Print, in order, every finished job at the head of the queue.
par_reap() {
    local n pid p f
    while [ "$PAR_HEAD" -le "$PAR_N" ]; do
        n=$PAR_HEAD; pid="${PAR_PID[$n]:-}"
        [ "$pid" = seg ] && return 0
        if [ -n "$pid" ]; then
            par_job_done "$n" || return 0
            wait "$pid" 2>/dev/null
        fi
        cat "$PAR_DIR/$n.out" >&7
        cat "$PAR_DIR/$n.timing" >>"$MAIN_TIMING" 2>/dev/null
        # The job's private kernel copies and disks (`par_ready`, `job_disk`)
        # end with it. Kept, they grew to 17 GiB by the start of [3/4] (a
        # riscv64 kernel with its debug info is ~47 MB, one per job) and the
        # Integration gate died of a full disk at the INA219 rows.
        rm -f "$PAR_DIR/$n.kernel" "$PAR_DIR/$n.kernel.features" "$PAR_DIR/$n.a64-kernel" "$PAR_DIR/$n.a64-kernel.img" \
            "$PAR_DIR/$n.a64-kernel.img.features" \
            "$PAR_DIR/$n.disk."* "$PAR_DIR/$n.bacc"
        PAR_HEAD=$((n + 1))
        if [ -n "$pid" ]; then
            if [ ! -f "$PAR_DIR/$n.res" ]; then
                # The job exited before its end: a FATAL (make_disk, fresh_disk)
                # that stops a serial gate stops this one too.
                echo "  FATAL: the parallel row '$(cat "$PAR_DIR/$n.key")' exited early (above); stopping." >&7
                exit 1
            fi
            read -r p f k <"$PAR_DIR/$n.res"
            if [ "$((p + f + ${k:-0}))" -eq 0 ]; then
                printf "  %-26s" "$(cat "$PAR_DIR/$n.key")..."; bad
                echo "      the parallel row ended with no verdict at all (0 passed, 0 failed, 0 skipped)"
            fi
            ci_ledger "$(cat "$PAR_DIR/$n.key")" "$((p + f))" "${k:-0}"
            PASS=$((PASS + p)); FAIL=$((FAIL + f)); SKIP=$((SKIP + ${k:-0}))
        fi
    done
}

par_running() {
    local i c=0
    for ((i = PAR_HEAD; i <= PAR_N; i++)); do
        par_job_running "$i" && c=$((c + 1))
    done
    echo "$c"
}

par_drain() { # wait for every job and print what is left, in order
    [ -n "$PAR_JOB" ] && return 0
    par_seg_close
    while [ "$PAR_HEAD" -le "$PAR_N" ]; do par_reap; [ "$PAR_HEAD" -le "$PAR_N" ] && sleep 0.5; done
    CI_T_LAST=$SECONDS
}

# par_phase_end: the end of a stage ([1/4] -> [2/4], [3/4] -> [3b/4]). The
# full and fast tiers wait there for every job, as they always have. Under
# CI_TIER=rows (GATE_PHASE_OVERLAP=1, its default) the jobs run on into the
# next stage: the few rows a targeted run keeps are spread over the stages,
# and a drain there made a 66 s row in [1/4] and the ktest rows in [3/4] run
# one after the other. Nothing after the boundary reads what a job does after
# `par_ready` (its boots use only its own copies, see above), the output stays
# in written order (the main shell's goes to a segment), and the rows that
# must start after another `par` row say so in tools/gate/gate_needs.tsv
# (par_wait_needs). GATE_PHASE_OVERLAP=0 restores the drain.
par_phase_end() {
    if [ "${CI_TIER:-full}" = rows ] && [ "${GATE_PHASE_OVERLAP:-1}" = 1 ]; then return 0; fi
    par_drain
}

par_wait_needs() {
    case "$GATE_NEEDS_KEYS" in *"
$1
"*) ;; *) return 0 ;; esac
    local needs i
    needs="$(printf '%s\n' "$GATE_NEEDS_TSV" | awk -F'\t' -v k="$1" '$1 == k {print $2}' \
        | tr ';' '\n' | sed 's/^ *//; s/ *$//')"
    for ((i = PAR_HEAD; i <= PAR_N; i++)); do
        par_job_running "$i" || continue
        printf '%s\n' "$needs" | qgrep -qxF -- "$(cat "$PAR_DIR/$i.key")" || continue
        until par_job_done "$i"; do sleep 0.5; done
    done
    return 0
}

ci_kb_env() { # the build environment, as one comparable string
    local v
    for v in $CI_KB_ENV_VARS; do
        if [ -n "${!v+x}" ]; then builtin printf '%s=%q;' "$v" "${!v}"; else builtin printf '%s unset;' "$v"; fi
    done
}

ci_kb_env_snapshot() { # once, after the gate has exported its build environment
    local v
    CI_KB_ENV0="$(ci_kb_env)"; CI_KB_ENV0_SH=""
    for v in $CI_KB_ENV_VARS; do
        if [ -n "${!v+x}" ]; then CI_KB_ENV0_SH="${CI_KB_ENV0_SH}export $v=$(builtin printf '%q' "${!v}");"
        else CI_KB_ENV0_SH="${CI_KB_ENV0_SH}unset $v;"; fi
    done
}

ci_kb_defer() { # ci_kb_defer rv|a64 <features>: 0 when the build is deferred
    [ "${CI_TIER:-full}" = rows ] && [ "${CI_KDEFER:-1}" = 1 ] || return 1
    [ -z "$PAR_JOB" ] && [ -z "$PAR_KEY" ] && [ -z "${CI_IN_ROW:-}" ] && [ -z "${CI_KFLUSHING:-}" ] || return 1
    [ -n "${CI_KB_ENV0:-}" ] && [ "$(ci_kb_env)" = "$CI_KB_ENV0" ] || return 1
    case "$1" in
        rv)  CI_KPEND_RV="$2"; rm -f "$RV_KERNEL_OUT" "${RV_KERNEL_OUT}.features" ;;
        a64) CI_KPEND_A64="$2"; rm -f "$A64_KERNEL_OUT" "$A64_IMG_OUT" "${A64_IMG_OUT}.features" ;;
        *) return 1 ;;
    esac
    CI_KDEFERRED=$((${CI_KDEFERRED:-0} + 1))
    return 0
}

ci_kflush() { # ci_kflush [rv|a64]: build what ci_kb_defer left pending (both ISAs by default)
    [ -n "${CI_KPEND_RV+x}${CI_KPEND_A64+x}" ] || return 0
    [ -z "${CI_KFLUSHING:-}" ] || return 0
    local rv="${CI_KPEND_RV-}" rvset="${CI_KPEND_RV+x}" a64="${CI_KPEND_A64-}" a64set="${CI_KPEND_A64+x}"
    case "${1:-}" in
        rv)  a64set="" ;;
        a64) rvset="" ;;
    esac
    [ -n "$rvset" ] && unset CI_KPEND_RV
    [ -n "$a64set" ] && unset CI_KPEND_A64
    # A subshell, so the environment restored is the deferred call's and goes
    # away after; a failed build prints its own FAIL row and is counted here.
    if [ -n "$rvset" ]; then
        ( CI_KFLUSHING=1; eval "$CI_KB_ENV0_SH"; kbuild "$rv" ) || FAIL=$((FAIL + 1))
        CI_KFLUSHED=$((${CI_KFLUSHED:-0} + 1))
    fi
    if [ -n "$a64set" ]; then
        ( CI_KFLUSHING=1; eval "$CI_KB_ENV0_SH"
          local out
          out="$(a64_kbuild "$a64" 2>&1)" && exit 0
          printf "  %-26s" "aarch64 build --features ${a64}..."; echo "FAIL"
          echo "      the aarch64 kernel did NOT build"
          printf '%s\n' "$out"
          exit 1 ) || FAIL=$((FAIL + 1))
        CI_KFLUSHED=$((${CI_KFLUSHED:-0} + 1))
    fi
    return 0
}

# ci_kernel_gone rv|a64: a skipped group's setup would have built the kernel
# the rows after it boot; with it skipped there is NO kernel, never the
# previous one (and nothing pending stands in for it).
ci_kernel_gone() {
    case "$1" in
        rv)  unset CI_KPEND_RV; rm -f "$RV_KERNEL_OUT" ;;
        a64) unset CI_KPEND_A64; rm -f "$A64_KERNEL_OUT" "$A64_IMG_OUT" "${A64_IMG_OUT}.features" ;;
    esac
}

par_run_row() {
    local -x ROW_DIR
    # Keep failed rows' artifacts with the gate logs until the next run.
    ROW_DIR="$(mktemp -d "$CI_LOG_ABS/par/row.XXXXXX")" || {
        echo "  FATAL: cannot create scratch directory for '$PAR_KEY'" >&2
        exit 1
    }
    "$@"
}

par() { # par [-a] [-h] [-n <qemus>] [-s|-w] <key> <command> [args...]
    local serial=0 hold=0 always=0 host=0 need=1
    while :; do
        case "$1" in
            -n) need="$2"; shift 2 ;;
            -s) serial=1; shift ;;
            -w) hold=1; shift ;;
            -a) always=1; shift ;;
            -h) host=1; shift ;;
            *) break ;;
        esac
    done
    local key="$1"; shift
    PAR_SEEN="${PAR_SEEN}${key}
"
    if { [ "$CI_TIER" = fast ] && [ "$always" = 0 ] || [ "$CI_TIER" = rows ]; } && ! fast_keeps "$key"; then
        SKIP=$((SKIP + 1))
        builtin printf "  %-26s%s\n" "${key}..." "skipped (CI_TIER=${CI_TIER})"
        return 0
    fi
    ci_layer_skips "$key" && return 0
    # A kept row reads the kernels a deferred kbuild left pending, unless its
    # own function builds that ISA's (a row that still reads the pending one
    # then finds no kernel at all: ci_kb_defer deleted it).
    # A row of one ISA reads none of the other's (gate_rows.py --isa).
    if [ "$host" != 1 ] && [ -z "$PAR_JOB" ]; then
        local isa; isa="$(ci_key_isa "$key")"
        case "$isa" in arm|x86) ;; *) printf '%s\n' "${CI_SELF_RV:-}" | qgrep -qxF -- "$key" || ci_kflush rv ;; esac
        case "$isa" in rv|x86) ;; *) printf '%s\n' "${CI_SELF_A64:-}" | qgrep -qxF -- "$key" || ci_kflush a64 ;; esac
    fi
    # Inline: one job at a time, a serial row, or a `par` inside a job.
    if [ "$CI_JOBS" -le 1 ] || [ "$serial" = 1 ] || [ -n "$PAR_JOB" ]; then
        if [ -z "$PAR_JOB" ]; then
            par_drain
            # This shell's own row: it too starts only when the host has a
            # slot for each QEMU it starts at once (`-n`; no job of this gate
            # is running now, so every QEMU counted is foreign).
            while [ $(( $(par_qemu_count) + need )) -gt "$CI_QEMU_MAX" ]; do sleep 2; done
        fi
        local saved_key="$PAR_KEY" v0=$((PASS + FAIL)) s0=$SKIP; PAR_KEY="$key"
        par_run_row "$@"
        PAR_KEY="$saved_key"
        ci_ledger "$key" "$((PASS + FAIL - v0))" "$((SKIP - s0))"
        [ -z "$PAR_JOB" ] && CI_T_LAST=$SECONDS
        return 0
    fi
    # Wait for the `par` rows this one needs, then for a slot, printing what
    # has finished meanwhile.
    par_seg_close
    par_wait_needs "$key"
    local others mine running
    while :; do
        par_reap
        running="$(par_running)"
        if [ "$running" -lt "$CI_JOBS" ]; then
            [ "$host" = 1 ] && break
            mine="$(par_qemu_count mine)"; others=$(( $(par_qemu_count) - mine ))
            [ $((running + others + need - 1)) -lt "$CI_QEMU_MAX" ] && break
        fi
        sleep 0.5
    done
    PAR_N=$((PAR_N + 1))
    local n=$PAR_N
    echo "$key" >"$PAR_DIR/$n.key"
    (
        PAR_JOB=$n; PAR_KEY="$key"; PAR_READY=0; PAR_HOLD=$hold
        trap "echo \$? >'$PAR_DIR/$n.done'" EXIT
        trap - INT TERM
        exec >"$PAR_DIR/$n.out" 2>&1 </dev/null 7>&-
        PASS=0; FAIL=0; SKIP=0; CI_TIMING="$PAR_DIR/$n.timing"; CI_T_LAST=$SECONDS
        export CI_QTAP_REG="$CI_QTAP_DIR/job$n.reg"; : >"$CI_QTAP_REG"
        export CI_BUILD_ACC="$CI_LOG_ABS/par/$n.bacc"; : >"$CI_BUILD_ACC"
        par_run_row "$@"
        echo "$PASS $FAIL $SKIP" >"$PAR_DIR/$n.res"
        exit 0
    ) &
    PAR_PID[$n]=$!
    # The job's prep runs alone, as it would serially (see above).
    until [ -f "$PAR_DIR/$n.ready" ] || par_job_done "$n"; do sleep 0.1; done
    # A job that stopped the gate in its prep stops it here, as serially.
    if par_job_done "$n" && [ ! -f "$PAR_DIR/$n.res" ]; then par_drain; fi
    CI_T_LAST=$SECONDS
    par_seg_open
}

# The impossible marker CI_INJECT_FAIL substitutes for a row's own.
ci_marker() { # ci_marker <marker>
    if [ -n "$CI_INJECT_FAIL" ] && [ "$CI_INJECT_FAIL" = "$PAR_KEY" ]; then
        echo "CI_INJECT_FAIL: this marker is never printed"
    else
        echo "$1"
    fi
}

# ci_kernel_check: 0 when the riscv64 kernel on disk is the build the rows
# being run need (`CI_EXPECT_RV`, set by a group around its rows; no
# expectation, no check). Otherwise the row FAILS naming both feature sets,
# instead of reporting a verdict about some other kernel.
# The same check on the other two ISAs: `a64_kernel_check` (`CI_EXPECT_A64`
# against `${A64_IMG}.features`, the image every aarch64 row boots) and
# `x86_kernel_check <image>` (`CI_EXPECT_X86` against `<image>.features`,
# the row's private copy; X86_64_SELECT terms, so "" is the plain kernel).
ci_kernel_check_file() { # ci_kernel_check_file <kernel> <expected features>
    local k="$1" want="$2" got
    got="$(cat "${k}.features" 2>/dev/null)"
    [ -f "${k}.features" ] && [ "$got" = "$want" ] && return 0
    bad
    if [ ! -f "${k}.features" ]; then
        echo "      no ${k}.features: nothing says what this kernel was built"
        echo "      with; this row needs '${want}'"
    else
        echo "      ${k} was built with --features '${got}';"
        echo "      this row needs '${want}'"
    fi
    return 1
}

ci_kernel_check() {
    [ -n "${CI_EXPECT_RV:-}" ] || return 0
    ci_kernel_check_file "$KERNEL" "$CI_EXPECT_RV"
}

a64_kernel_check() {
    [ -n "${CI_EXPECT_A64+x}" ] || return 0
    ci_kernel_check_file "$A64_IMG" "$CI_EXPECT_A64"
}

x86_kernel_check() { # x86_kernel_check <image>
    [ -n "${CI_EXPECT_X86+x}" ] || return 0
    ci_kernel_check_file "$1" "$CI_EXPECT_X86"
}

qemu_run() { # qemu_run <label> <success-marker> <timeout-s> <qemu-args...>
    local label="$1" marker limit="$3"
    marker="$(ci_marker "$2")"; shift 3
    printf "  %-26s" "${label}..."
    ci_kernel_check || return
    # An empty marker matches the first byte of any log: a row that passes
    # without looking (it happened once, to a whole tier, through an argument
    # shifted away before it was read).
    if [ -z "$marker" ]; then bad; echo "      qemu_run: empty success marker"; return; fi
    # The same hazard on the failure side: an empty QEMU_FAIL_RE
    # matches the first line of any log, so the row reports "scenario
    # reported failure" with no FAIL line and kills QEMU wherever the boot
    # was. A harness that pulled qemu_run out of this file without the
    # global below read that as a kernel that "went silent" in abitest's
    # sleep loop, 3/3 boots (the same kernels pass 3/3 with it set).
    if [ -z "${QEMU_FAIL_RE:-}" ]; then
        bad; echo "      qemu_run: QEMU_FAIL_RE is empty (it would match every log)"; return
    fi
    mkdir -p "$CI_LOG_DIR"
    local slug log
    slug="$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    log="$CI_LOG_DIR/${slug}.log"
    rm -f "$log"
    # Inside a parallel job a `file=build/...` drive is the job's own copy.
    local a path rest args=()
    for a in "$@"; do
        case "$a" in
            *file=$AZOS_OUT/build/*)
                rest="${a#*file=}"; path="${rest%%,*}"
                job_disk "$path" || { echo "      (qemu_run: no private copy of $path)"; return; }
                a="${a%%file=*}file=${JDISK}${rest#"$path"}" ;;
        esac
        args[${#args[@]}]="$a"
    done
    par_ready
    "$QEMU_RV" -machine virt -nographic -bios default -kernel "$KERNEL" ${args[@]+"${args[@]}"} >"$log" 2>&1 &
    local pid=$!
    local i=0
    while [ "$i" -lt "$((limit * 2))" ]; do
        # -a: kernel logs carry stray NUL bytes, and without it grep reports
        # "binary file matches" instead of the lines we need to show.
        if grep -aqiE "panic|\[FATAL\]" "$log" 2>/dev/null; then
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            bad; echo "      kernel panic or fatal exception:"; grep -aiE -m3 "panic|\[FATAL\]|\[PAGE FAULT\]" "$log" | sed 's/^/      /'
            echo "      full log kept: $log"
            return
        fi
        # A scenario that ran to completion and said it failed is a DIFFERENT
        # outcome from one that never got there, and reporting both as a
        # timeout hides which one happened.
        if grep -aqE "$QEMU_FAIL_RE" "$log" 2>/dev/null; then
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            bad; echo "      scenario reported failure:"
            grep -a -m6 "FAIL" "$log" | sed 's/^/      /'
            echo "      full log kept: $log"
            return
        fi
        if grep -aq "$marker" "$log" 2>/dev/null; then
            kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
            # QEMU_KEEP_LOG=1: a later row reads this same boot.
            ok; [ -n "${QEMU_KEEP_LOG:-}" ] || rm -f "$log"; return
        fi
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.5
    done
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    bad; echo "      no '$marker' within ${limit}s and no verdict printed — last lines:"
    tail -5 "$log" | sed 's/^/      /'
    echo "      full log kept: $log"
}

# kq <features> <qemu_run args...>: build a kernel, then boot it: one row, so
# that `par` can run it as one job.
kq() {
    kbuild "$1"; shift
    qemu_run "$@"
}

# ── Per-board ISA extensions, and the guard that keeps them on their board ──
#
# The K1 (SpacemiT X60, RVA22) has Zba/Zbb/Zbs, so its build lets the compiler
# use them ANYWHERE — not only in hand-written `asm!`. The VF2 (SiFive
# U74) is rv64gc and has none of them: one such instruction is an illegal
# instruction on its first execution. Both binaries are called `kernel`.
#
# So the flags are checked from both sides, because either check alone is
# worthless: the negative one (VF2 and QEMU carry no B instruction) is what
# stops a mis-set flag bricking the primary board, and the positive one (the K1
# carries thousands) is its control — without it a detector that matched nothing
# at all would report the VF2 clean for ever.
isa_guard() { # isa_guard <label> <expect: none|some>
    local label="$1" expect="$2" n
    ci_tier_skips "$label" && return 0
    printf "  %-26s" "${label}..."
    local tools; tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
    local kernel="$AZOS_OUT/target/${TARGET:-riscv64imac-unknown-none-elf}/release/kernel"
    if [ ! -f "$kernel" ]; then bad; echo "      no kernel at $kernel"; return; fi
    # The kernel at that path is the board's only if the board row above built
    # it in this run: after a failed board build it is whatever an earlier
    # build left (gate 4d3f71e0 counted 212 bitmanip instructions in such a
    # leftover and blamed the vf2 build that never linked).
    if [ -z "${BOARD_BUILT:-}" ]; then bad
        echo "      the board build row above made no kernel in this run: nothing current to check"
        return; fi
    n=$("$tools/llvm-objdump" -d --mattr=+zba,+zbb,+zbs "$kernel" 2>/dev/null \
        | grep -cE '[[:space:]](sh[123]add|add\.uw|andn|orn|xnor|clz|ctz|cpop|minu|maxu|sext\.b|zext\.h|rev8|orc\.b|bset|bclr|binv|bext)([[:space:]]|$)')
    case "$expect" in
      none) if [ "$n" -eq 0 ]; then ok; else bad
              echo "      $n bitmanip instruction(s) in a binary for a board without them —"
              echo "      this kernel dies with an illegal instruction on its first one."; fi ;;
      some) if [ "$n" -gt 0 ]; then ok; else bad
              echo "      0 bitmanip instructions in the K1 build: either the flags did not"
              echo "      reach the compiler, or the detector above matches nothing."; fi ;;
    esac
}

a64_first_diagnostic() {
    printf '%s\n' "$1" | grep -E '^(error|warning)' | grep -vE "$A64_KNOWN_NOISE" | sed -n '1p' || true
}

# The aarch64 kernel builds, defined before the first row that builds one: a
# deferred build (ci_kb_defer) is made by whichever later row flushes it.
a64_kbuild_out() { # a64_kbuild_out <features>: builds into A64_KERNEL_OUT / A64_IMG_OUT
    local feats="$1"
    rm -f "$A64_KERNEL_OUT" "$A64_IMG_OUT" "${A64_IMG_OUT}.features"
    local out ksan diagnostic
    # Kconfig KASAN: the sanitizer's codegen flags join the linker script in build.rustflags.
    ksan="$(python3 tools/build/kconfig_to_cargo.py --kasan-rustflags --toml "$AARCH64_CONFIG")"
    # KCONFIG_CONFIG pinned to config/defconfigs/${GATE_DEFC_A64}.config: without
    # this override every aarch64 build inherited the exported primary-column
    # KCONFIG_CONFIG above (an ARCH_RISCV64 config before this change existed
    # at all), so `azos_limits` built ARCH_RISCV64's constants for an
    # ARCH_AARCH64 kernel.
    if ! out="$(env -u RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS KCONFIG_CONFIG="$AARCH64_CONFIG" "$CARGO" build --release \
            --target aarch64-unknown-none-softfloat -p azos_kernel --select "$feats" \
            --config "build.rustflags=[\"-C\",\"link-arg=-Tarch/aarch64/boot/linker-aarch64.ld\"${ksan:+,$ksan}]" 2>&1)"; then
        printf '%s\n' "$out"
        return 1
    fi
    diagnostic="$(a64_first_diagnostic "$out")"
    if [ -n "$diagnostic" ]; then
        printf '%s\n' "$diagnostic"
        return 1
    fi
    [ -f "$A64_KERNEL_OUT" ] || return 1
    local a64_objcopy
    a64_objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
    [ -x "$a64_objcopy" ] || return 1
    "$a64_objcopy" -O binary "$A64_KERNEL_OUT" "$A64_IMG_OUT" 2>/dev/null
    [ -f "$A64_IMG_OUT" ] || return 1
    # What the image was built with, for `a64_kernel_check` (as `kbuild`
    # writes `${KERNEL}.features`). Written before the FP-free proof's cached
    # early return below; removed again if that proof fails.
    builtin printf '%s\n' "$feats" >"${A64_IMG_OUT}.features"
    # Same FP-free proof as the "aarch64 kernel FP-free" row, on this feature
    # set's own ELF (more crates are linked in than in the no-feature build).
    # The proof is a function of the ELF's bytes and of the checker: an ELF
    # this run already proved (same SHA-256, same checker) is not re-read
    # (3.3 s each; ~30 repeats of the plain qemu kernel).
    local fpfree fpkey=""
    if [ -n "${CI_LOG_ABS:-}" ]; then
        fpkey="$CI_LOG_ABS/fpfree/$(cat "$A64_KERNEL_OUT" tools/lint/aarch64_fp_free_check.sh | shasum -a 256 | cut -c1-64)"
        [ -f "$fpkey" ] && return 0
    fi
    if ! fpfree="$(bash tools/lint/aarch64_fp_free_check.sh "$A64_KERNEL_OUT" 2>&1)"; then
        printf '%s\n' "$fpfree" | head -8
        rm -f "${A64_IMG_OUT}.features"
        return 1
    fi
    if [ -n "$fpkey" ]; then mkdir -p "${fpkey%/*}"; : >"$fpkey"; fi
}

a64_kbuild() { # a64_kbuild <comma-separated-features>
    if [ -z "${KB_ROBOT_DONE:-}" ] && [ "$AARCH64_CONFIG" = "$GATE_AARCH64_CONFIG" ] && ci_robot_feats "$1"; then
        KB_ROBOT_DONE=1 AARCH64_CONFIG="$ROBOT_AARCH64_CONFIG" a64_kbuild "$@"; return
    fi
    if [ -z "${KB_LX_DONE:-}" ] && ci_lx_feats "$1"; then
        case "$AARCH64_CONFIG" in
        "$GATE_AARCH64_CONFIG") KB_LX_DONE=1 AARCH64_CONFIG="$LX_AARCH64_CONFIG" a64_kbuild "$@"; return ;;
        "$ROBOT_AARCH64_CONFIG") KB_LX_DONE=1 AARCH64_CONFIG="$LX_ROBOT_AARCH64_CONFIG" a64_kbuild "$@"; return ;;
        esac
    fi
    par_shared "a64_kbuild $1" || return 1
    if [ $# -eq 1 ] && ci_kb_defer a64 "$1"; then return 0; fi
    # Built now: it supersedes a pending deferred build, which a later `par`
    # would otherwise flush OVER it (as `kbuild` does for riscv64): the
    # aarch64 secure-boot rows, built with PROD_PUBKEY_PATH and so never
    # deferred, would boot a pending `qemu` kernel instead.
    [ -z "$PAR_JOB" ] && [ -z "${CI_KFLUSHING:-}" ] && unset CI_KPEND_A64
    a64_kbuild_out "$@"
}

linkrel_config() {
    local tmp rc
    mkdir -p "$LINKREL_DIR" || return 1
    tmp="$(mktemp -d)" || return 1
    # The expanded cell says `LINK_PROVISIONING_ENFORCED is not set` (its dev
    # default): dropped with the build type, so the release default decides.
    grep -vE "BUILD_TYPE_|LINK_PROVISIONING_ENFORCED" "$ROBOT_PRIMARY_CONFIG" >"$tmp/link-release.config" \
      && echo "CONFIG_BUILD_TYPE_RELEASE=y" >>"$tmp/link-release.config" \
      && echo "# CONFIG_SECURE_BOOT_ENFORCED is not set" >>"$tmp/link-release.config" \
      && echo "CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN=y" >>"$tmp/link-release.config" \
      && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$tmp/link-release.config" python3 -m olddefconfig >/dev/null 2>&1) \
      && grep -q '^CONFIG_BUILD_TYPE_RELEASE=y$' "$tmp/link-release.config" \
      && grep -q '^CONFIG_LINK_PROVISIONING_ENFORCED=y$' "$tmp/link-release.config" \
      && { cmp -s "$tmp/link-release.config" "$LINKREL_CONFIG" || cp "$tmp/link-release.config" "$LINKREL_CONFIG"; }
    rc=$?; rm -rf "$tmp"; return $rc
}
