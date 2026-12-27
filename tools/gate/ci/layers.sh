# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh: skips a closed layer or an opt-in variable decides, and what a row requires of its log.

CI_LAYER_SKIPS="$(python3 "$REPO_ROOT/tools/gate/skip_allow.py" layers)" || { echo "FATAL: tools/gate/skip_allow.tsv or layers.tsv is malformed"; exit 1; }

# ci_layer_skips <key>: a row a closed layer disables (skip_allow.tsv `layer:Ln`, tools/gate/layers.tsv) is recorded
# as skipped with the layer that brings it back, and the caller returns. CI_LAYER_OPEN="L1 ..." runs those rows now.
ci_layer_skips() {
    local rx layer why re
    while IFS=$'\t' read -r rx layer why; do
        [ -n "$rx" ] || continue
        case " ${CI_LAYER_OPEN:-} " in *" $layer "*) continue ;; esac
        re="^(${rx})\$"
        [[ $1 =~ $re ]] || continue
        skip_row "$1"; ci_ledger "$1" 0 1
        builtin printf "  %-26s%s\n" "$1..." "skipped (until $layer: $why)"
        return 0
    done <<<"${CI_LAYER_SKIPS:-}"
    return 1
}

# ci_opt_in <variable> <label>...: does the opt-in variable run these rows (written without a QEMU run)? When not,
# each label is a recorded skip the allowlist names, never a row that is absent. The core tier runs a row it lists.
ci_opt_in() {
    local var="$1" k
    shift
    [ "${!var:-0}" = 1 ] && return 0
    if [ -n "${CI_CORE:-}" ]; then for k; do fast_keeps "$k" && return 0; done; fi
    for k; do
        ci_tier_skips "$k" && continue
        skip_row "$k"; ci_ledger "$k" 0 1
        builtin printf "  %-26s%s\n" "$k..." "skipped ($var=1 runs it)"
    done
    return 1
}

# ktest_isa_absent <log>: the row's KTEST_SKIP_ISA field (`poe=probed-absent`) is on an `[ISA]` line of the
# boot log, so the CPU model cannot run what the row tests.
ktest_isa_absent() {
    [ -n "${KTEST_SKIP_ISA:-}" ] && grep -aqE "^\[ISA\] .* ${KTEST_SKIP_ISA}( |\$)" "$1"
}

# ktest_cpu_skip <log> <cpus>: the first test that skipped for want of CPUs, when the machine has 4 or more:
# a skip no CPU count explains.
ktest_cpu_skip() {
    [ "$2" -ge 4 ] || return 1
    grep -aE '^ok [0-9]+ - [A-Za-z0-9_]+ # SKIP .*needs? (a second|two|[0-9]+) (CPUs?|harts?)' "$1" | sed -n '1p' | grep .
}

# ktest_host_skip <log> <QEMU arguments>: the first test that blames its skip on a host that stopped a CPU
# (kernel/src/smokes/wheel_guard.rs), when no line of the kernel's own shows it, or under -icount, where no host can;
# or on a start latched for its disk, when the row did not attach the blank one (SCRATCH_QEMU) or the kernel does not say so.
ktest_host_skip() {
    local kind skip
    for kind in 'the liveness guard latched|took no timer interrupt either' \
                'an op missed its deadline|took no timer interrupt for [0-9]+ us'; do
        skip="$(grep -aE "^ok [0-9]+ - [A-Za-z0-9_]+ # SKIP the host stopped a CPU: ${kind%%|*}" "$1" | sed -n '1p')"
        [ -n "$skip" ] || continue
        case "${2:-}" in *-icount*) ;; *) grep -aqE "\[SAFETY\] .*${kind#*|}" "$1" && continue ;; esac
        printf '%s\n' "$skip"; return 0
    done
    skip="$(grep -aE '^ok [0-9]+ - [A-Za-z0-9_]+ # SKIP the start is latched: ' "$1" | sed -n '1p')"
    [ -n "$skip" ] || return 1
    case "${2:-}" in *id=scratch,*) grep -aqF '[SAFETY] ESTOP restored: no system volume' "$1" && return 1 ;; esac
    printf '%s\n' "$skip"
}

# estop_deadman_early <log>: the dead-man fired before the last verified release; once the station exits it fires by design.
estop_deadman_early() {
    local dm last
    dm="$(grep -aEn '\[ESTOP-IN\] dead-man: ' "$1" | sed -n '1s/:.*//p')"
    last="$(grep -aFn '[ESTOP-IN] RELEASE verified' "$1" | sed -n '$s/:.*//p')"
    [ -n "$dm" ] && [ "$dm" -lt "${last:-0}" ]
}
