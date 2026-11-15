# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Sourced by the build entry points (mk/vars.mk through `rustc_cache_env`,
# tools/gate/gate_tier.sh, tools/gate/ci_check.sh): with AZOS_SCCACHE=1, sccache
# in front of every rustc when it is on PATH; a RUSTC_WRAPPER the caller set is kept. The ring-3 and SDK builds set their own wrapper
# (userspace/rustc_stable_metadata.py), which hands its rewritten command to
# AZOS_RUSTC_CACHE.
#
# sccache keys a Rust unit on its arguments, the source and extern contents,
# the CARGO_* environment, the env! variables the crate reads and the working
# directory, and on the target directory (`-L dependency=`), so a hit only ever
# comes from the same unit at the same source and target paths: never from
# another worktree or another output root, and SCCACHE_BASEDIRS does not apply
# to rustc. What it saves is a rebuild cargo starts for an mtime alone (a
# rebase, a branch switch, a touched file) in one checkout and output root,
# while a cold build costs about a tenth more CPU. Hence opt-in.
#
# The server runs every compile as its own child, at its own niceness: one
# server and one cache per niceness, so a `nice` caller never hands its
# compiles to a server a normal-priority caller started, or the other way
# round, and each server's size cap covers the only cache it writes.
rustc_cache_setup() {
    [ "${AZOS_SCCACHE:-0}" = 1 ] || return 0
    [ -z "${RUSTC_WRAPPER:-}" ] || [ -n "${AZOS_RUSTC_CACHE:-}" ] || return 0
    [ -n "${AZOS_RUSTC_CACHE:-}" ] || AZOS_RUSTC_CACHE="$(command -v sccache 2>/dev/null)" || return 0
    [ -n "$AZOS_RUSTC_CACHE" ] || return 0
    RUSTC_WRAPPER="$AZOS_RUSTC_CACHE"
    SCCACHE_DIR="${SCCACHE_DIR:-${AZOS_SCCACHE_ROOT:-$HOME/azos-out/sccache}/nice$(ps -o nice= -p $$ | tr -d ' ')}"
    SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-10G}"
    SCCACHE_SERVER_UDS="${SCCACHE_SERVER_UDS:-$SCCACHE_DIR/server.sock}"
    mkdir -p "$SCCACHE_DIR"
    export AZOS_RUSTC_CACHE RUSTC_WRAPPER SCCACHE_DIR SCCACHE_CACHE_SIZE SCCACHE_SERVER_UDS
}

# `make` reads the same settings as NAME=value words (no value has a space).
rustc_cache_env() {
    rustc_cache_setup
    [ -n "${AZOS_RUSTC_CACHE:-}" ] || return 0
    printf '%s ' "AZOS_RUSTC_CACHE=$AZOS_RUSTC_CACHE" "RUSTC_WRAPPER=$RUSTC_WRAPPER" "SCCACHE_DIR=$SCCACHE_DIR" \
        "SCCACHE_CACHE_SIZE=$SCCACHE_CACHE_SIZE" "SCCACHE_SERVER_UDS=$SCCACHE_SERVER_UDS"
}
