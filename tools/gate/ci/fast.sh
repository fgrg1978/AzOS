# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by ci_check.sh before it writes anything: the fast repeat of named rows.

# CI_FAST=1 CI_TIER=rows CI_ROWS=<rows>: boots the rows again after a repair, for whoever hunts the fault. The rows
# build, boot and are judged by the code of a full run; what differs is before them:
#   * no lint and no host suite runs, listed or not;
#   * the image tables stay as they are, so a changed program does not rebuild the kernel that binds them: every
#     kernel carries `image-digest-skip-canary` (tools/gate/ci_cargo.py, tools/gate/fast_make/make) and starts such a
#     program under the row of its name. A row that tests the digest itself is refused;
#   * the expanded configurations stay while their inputs do.
# Its green is no evidence: it exits 10, never 0, says FAST, keeps its logs and its ledger in build/ci-logs-fast, and
# the kernel's `[FAST]` line turns the console judge of any other run red.
CI_FAST_EXIT=10
CI_FAST_DIGEST_ROWS="seccomp: replaced image is refused
x86_64 image digest canary"

case "${CI_FAST:-0}" in
    0) unset CI_FAST ;;
    1) export CI_FAST
       [ "${CI_TIER:-full}" = rows ] || { echo "ci_check: CI_FAST=1 repeats named rows: it needs CI_TIER=rows, not '${CI_TIER:-full}'"; exit 2; } ;;
    *) echo "ci_check: CI_FAST must be 0 or 1, not '$CI_FAST'"; exit 2 ;;
esac

ci_fast_green() {
    echo "=== FAST: the listed rows booted green; no evidence for a landing, a full run decides (exit $CI_FAST_EXIT) ==="
    exit "$CI_FAST_EXIT"
}

ci_fast() { [ "${CI_FAST:-}" = 1 ]; }

# ci_fast_rows: CI_ROWS without what a fast repeat does not run. CI_ROWS_ISA says what each row is.
ci_fast_rows() {
    local key isa kept="" refused=""
    while IFS=$'\t' read -r isa key; do
        [ -n "$key" ] || continue
        case $'\n'"$CI_FAST_DIGEST_ROWS"$'\n' in *$'\n'"$key"$'\n'*) refused="$refused  $key"$'\n'; continue ;; esac
        case "$isa" in
            host|any) echo "CI_FAST: not run, no boot of its own: $key" ;;
            *) kept="$kept$key"$'\n' ;;
        esac
    done <<<"$CI_ROWS_ISA"
    if [ -n "$refused" ]; then
        printf 'ci_check: CI_FAST does not check the digest of a program, and these rows test that check: run them without it\n%s' "$refused"
        return 1
    fi
    CI_ROWS="${kept%$'\n'}"
    [ -n "$CI_ROWS" ] || { echo "ci_check: CI_FAST: none of the listed rows boots"; return 1; }
}

# A fast repeat expands a configuration only when its inputs changed: the Kconfig files, the defconfigs, the programs'
# metadata, this gate and the call. ci_fast_kept <file> <call's words>...: 0 when <file> stands; ci_fast_note keeps it.
ci_fast_stamp() { printf '%s %s %s' "$CI_FAST_KEY" "$(shasum -a 256 <"$1")" "$(printf '%s\n' "$@" | shasum -a 256)"; }

ci_fast_kept() {
    ci_fast || return 1
    [ -n "${CI_FAST_KEY:-}" ] || CI_FAST_KEY="$( (printf '%s\n' "${GATE_KCONFIG_EXTRA:-}"
        cd "$REPO_ROOT" && git ls-files -z '*Kconfig*' config 'userspace/*Cargo.toml' tools/gate/ci tools/build | xargs -0 cat) 2>/dev/null | shasum -a 256)"
    [ -s "$1" ] && [ "$(cat "$1.fast" 2>/dev/null)" = "$(ci_fast_stamp "$@")" ]
}

ci_fast_note() { if ci_fast; then ci_fast_stamp "$@" >"$1.fast"; fi; return 0; }
