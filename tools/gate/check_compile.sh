#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The cheap iteration check: `cargo check` of what owns the given paths, nothing else.
#
#   tools/gate/check_compile.sh <path|crate>... [riscv64|aarch64|x86_64]
#   tools/gate/check_compile.sh --self-test
#
# A path (file or dir, relative to the checkout) or a crate name (`name = "<arg>"` in a
# Cargo.toml) is planned by tools/gate/compile_plan.py: the kernel cells (validate profile,
# tools/gate/validate_env.sh) and the host suites (`cargo check --tests`) it reaches; the
# ISA word keeps only that ISA's cells. Never queues for a build slot (BUILDQ=0).
# Exit 0 green, 1 a unit failed, 2 usage, 3 a path no unit reaches.
# CHECK_COMPILE_DRY=1 prints the units and their commands and runs nothing.
set -uo pipefail
usage="usage: tools/gate/check_compile.sh <path|crate>... [riscv64|aarch64|x86_64] | --self-test | -h"
cd "$(dirname "$0")/../.." || exit 2
me="$PWD/tools/gate/$(basename "$0")"

self_test() {
    local bad=0 out rc
    t() { # t <what> <want rc> <grep -E that must match (or "!re" must not)>... -- args
        local what="$1" want="$2" re; shift 2
        local res=(); while [ "$1" != -- ]; do res+=("$1"); shift; done; shift
        out="$(CHECK_COMPILE_DRY=1 bash "$me" "$@" 2>&1)"; rc=$?
        [ "$rc" = "$want" ] || { echo "check_compile self-test: FAIL $what: exit $rc, want $want"; bad=1; }
        for re in "${res[@]}"; do
            case "$re" in
                !*) ! grep -qE -- "${re#!}" <<< "$out" || { echo "check_compile self-test: FAIL $what: has /${re#!}/"; bad=1; } ;;
                *) grep -qE -- "$re" <<< "$out" || { echo "check_compile self-test: FAIL $what: no /$re/"; bad=1; } ;;
            esac
        done
    }
    t "kernel path: three ISAs" 0 '^cell riscv64 generic' '^cell aarch64 generic' '^cell x86_64 generic' -- kernel/src
    t "ISA word restricts" 0 '^cell aarch64 generic' '!^cell (riscv64|x86_64)' -- kernel/src aarch64
    t "arch/riscv: riscv64 only" 0 '^cell riscv64 generic' '!^cell (aarch64|x86_64)' -- arch/riscv
    t "crate name resolves" 0 '^azos_abi -> crates/core/abi/$' '^cell x86_64 generic' -- azos_abi
    t "host suite dir" 0 '^host tests/host/abi-tests: ' '!^cell' -- tests/host/abi-tests
    t "userspace program" 0 '^user aarch64' -- userspace/services/reflex
    t "ISA word restricts user" 0 '!^user ' -- userspace/services/reflex x86_64
    t "docs plan nothing" 3 'nothing type-checked here' -- CHANGELOG.md
    t "unknown arg" 2 '^usage: ' -- no-such-crate-or-path
    t "never queues" 0 '^cell riscv64 generic: make BUILDQ=0 ' '!^cell [a-z0-9_]+ [a-z]+: make ARCH' -- arch/riscv
    [ "$bad" = 0 ] && echo "check_compile self-test: ok"
    return "$bad"
}

case "${1:-}" in -h|--help) echo "$usage"; exit 0 ;; --self-test) self_test; exit ;; "") echo "$usage"; exit 2 ;; esac
isa=""
case "${*: -1}" in riscv64|aarch64|x86_64) isa="${*: -1}"; set -- "${@:1:$#-1}" ;; esac
[ "$#" -gt 0 ] || { echo "$usage"; exit 2; }

units="" empty=0
for a in "$@"; do
    p="${a%/}"
    if [ -d "$p" ]; then p="$p/"
    elif [ ! -e "$p" ]; then
        tomls="$(git grep -l "^name = \"$a\"" -- '*Cargo.toml' 2>/dev/null)"
        [ -n "$tomls" ] || { echo "$usage"; echo "not a path nor a crate name: $a"; exit 2; }
        p="$(printf '%s\n' "$tomls" | sed 's|/\{0,1\}Cargo.toml$|/|; s|^/$|./|' | paste -s -d ' ' -)"
        echo "$a -> $p"
    fi
    # shellcheck disable=SC2086  # p is one path, or the dirs of a crate name
    plan="$(python3 tools/gate/compile_plan.py --files $p)" || exit 2
    [ -n "$plan" ] || { echo "no kernel cell or host suite reaches $a: nothing type-checked here"; empty=1; }
    units="$units$plan"$'\n'
done
units="$(printf '%s' "$units" | awk 'NF && !seen[$0]++' | { if [ -n "$isa" ]; then awk -v i="$isa" '$1 == "host" || $2 == i'; else cat; fi; })"
[ -n "$units" ] || { [ "$empty" = 1 ] || echo "no unit left for $isa: nothing type-checked here"; exit 3; }

. tools/gate/validate_env.sh
AZOS_OUT="${AZOS_OUT:-$(python3 tools/lib/out_dir.py)}"; export AZOS_OUT
. tools/lib/rustc_cache.sh
rustc_cache_setup
if [ "${CHECK_COMPILE_DRY:-0}" != 1 ] && grep -q '^host ' <<< "$units" && [ -z "${KCONFIG_CONFIG:-}" ] && [ ! -f .config ]; then
    echo "host suites need a config: no .config here (tools/dev/wt_prepare.sh $PWD) and no KCONFIG_CONFIG"; exit 2
fi
fail=0
while read -r kind a b; do
    case "$kind" in
        cell) cmd="make BUILDQ=0 ARCH=$a CHECK_PRESET=$b CHECK_PROFILE=validate check"; name="cell $a $b" ;;
        user) cmd="bash tools/build/userspace_check.sh $a"; name="user $a" ;;
        host) cmd="cd $a && AZOS_TYPECHECK=1 CARGO_TARGET_DIR=$AZOS_OUT/tgt/tests/host/shared cargo check --tests --profile validate"; name="host $a" ;;
    esac
    if [ "${CHECK_COMPILE_DRY:-0}" = 1 ]; then echo "$name: $cmd"; continue; fi
    printf "  %-34s" "$name..."
    if out="$(bash -c "$cmd" 2>&1 </dev/null)"; then
        w="$(printf '%s\n' "$out" | grep -c '^warning:')"
        if [ "$w" = 0 ]; then echo ok; else echo "ok ($w warning lines; the gate's zero-warning rule is not applied here)"; fi
    else
        echo FAIL; fail=1
        printf '%s\n' "$out" | grep -E '^(error|warning)' | sed -n 1,5p | sed 's/^/      /'
    fi
done <<< "$units"
[ "$fail" = 1 ] && exit 1
[ "$empty" = 1 ] && exit 3
exit 0
