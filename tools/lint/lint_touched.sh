#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The lints of `tools/gate/gate_tier.sh lints` that the branch's paths reach (`make lint-touched`).
#
#   tools/lint/lint_touched.sh   one line per lint (label, ok/RED, seconds), then a total; exit 1 on a red
#   GATE_LINT_JOBS=N             N lints at a time (default 1); the total gives the wall seconds and the sum of the lints' seconds
#
# The paths are the working tree against GATE_BASE (default: `git merge-base main HEAD`), or
# LINT_FILES (space-separated); tools/lint/lint_select.py picks the lints from tools/lint/areas/*/lint_paths.tsv
# (LINT_TABLE: another table, for its self-test). A changed file under tools/, or a .tsv or .baseline,
# that no lint names selects every lint; exit 2 = a row leaves out what its lint reads: run the whole tier.
# GATE_DRY=1 lists the selected lints and why, and runs none.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
key() { printf '%s' "$1" | tr -c 'A-Za-z0-9' _; }
if [ "${1:-}" = --one ]; then
    label="$2"; res="$3"; t=$SECONDS
    out="$(GATE_LINT_ONLY="$label" GATE_BASE="$4" bash tools/gate/gate_tier.sh lints 2>&1)"; rc=$?
    line="$(printf '%s\n' "$out" | grep -F "  $label..." )"
    case "$rc:$line" in
        0:*WARN) v=WARN ;;
        0:*ok) v=ok ;;
        1:*) v=RED ;;
        0:) v="RED (did not run)" ;;
        *) v="RED (exit $rc)" ;;
    esac
    printf '%s\n' "$out" | grep '^      ' >"$res/$(key "$label").out"
    printf '%s\t%d\n' "$v" "$((SECONDS - t))" >"$res/$(key "$label").row"
    exit 0
fi
base="${GATE_BASE:-$(git merge-base main HEAD)}" || { echo "lint-touched: no merge base with main (set GATE_BASE)"; exit 2; }
if [ -n "${LINT_FILES:-}" ]; then
    # shellcheck disable=SC2086
    sel="$(python3 tools/lint/lint_select.py --explain ${LINT_TABLE:+--table "$LINT_TABLE"} --files $LINT_FILES)" || exit 2
else
    sel="$(python3 tools/lint/lint_select.py --explain ${LINT_TABLE:+--table "$LINT_TABLE"} --base "$base")" || exit 2
fi
n="$(printf '%s' "$sel" | grep -c .)"
if [ "${GATE_DRY:-0}" != 1 ]; then
    if [ "$n" != 0 ] && [ -z "${BUILDQ_HELD:-}" ] && [ "${BUILDQ:-1}" != 0 ]; then
        exec bash tools/dev/buildq bash "$PWD/tools/lint/lint_touched.sh" "$@"
    fi
    if [ -n "${LINT_FILES:-}" ]; then
        # shellcheck disable=SC2086
        python3 tools/lint/neg_claims.py --touched --files $LINT_FILES
    else
        python3 tools/lint/neg_claims.py --touched "$base"
    fi || echo "lint-touched: could not list negative claims for re-reading" >&2
fi
if [ "$n" = 0 ]; then
    echo "lint-touched: 0 lints selected (no lint reads the changed paths since ${base:0:12})"
    exit 0
fi
if [ "${GATE_DRY:-0}" = 1 ]; then
    printf '%s\n' "$sel" | awk -F'\t' '{ printf "  %-28s %s\n", $1, $2 }'
    echo "lint-touched: $n lints selected (dry run, none ran)"
    exit 0
fi
jobs="${GATE_LINT_JOBS:-1}"
case "$jobs" in ''|*[!0-9]*|0) echo "lint-touched: GATE_LINT_JOBS must be a positive number"; exit 2 ;; esac
res="$(mktemp -d "${TMPDIR:-/tmp}/lint_touched.XXXXXX")" || exit 2
trap 'rm -rf "${res:?}"' EXIT
t0=$SECONDS
printf '%s\n' "$sel" | cut -f1 | tr '\n' '\0' | xargs -0 -n 1 -P "$jobs" -I '{}' bash "$0" --one '{}' "$res" "$base"
red=0; sum=0
while IFS="$(printf '\t')" read -r label _; do
    v="RED (did not run)"; s=0
    IFS="$(printf '\t')" read -r v s <"$res/$(key "$label").row"
    printf "  %-28s %-5s %4d s\n" "$label" "$v" "$s"
    sum=$((sum + s))
    case "$v" in RED*) red=$((red + 1)); cat "$res/$(key "$label").out" 2>/dev/null ;; esac
done <<EOF
$sel
EOF
echo "lint-touched: $n lints, $red red, $((SECONDS - t0)) s wall, $sum s of lints, $jobs jobs"
[ "$red" = 0 ]
