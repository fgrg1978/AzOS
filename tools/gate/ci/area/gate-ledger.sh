# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

ok() {
    if ! ci_console_judge; then bad; printf '%s\n' "$CI_CONSOLE_OUT" | sed 's/^/      /'; return; fi
    echo "ok"; PASS=$((PASS + 1)); ci_fail_note >/dev/null; ci_time_row ok
}

bad() {
    ci_console_drop; echo "FAIL"; FAIL=$((FAIL + 1)); ci_time_row FAIL
    ci_fail_note
}

# ci_fail_note: prints, once, what the builds that failed for this row left (`logged`).
ci_fail_note() {
    local note="${CI_LOG_ABS:-${CI_LOG_DIR:-}}/build-note${PAR_JOB:-}"
    [ -f "$note" ] || return 0
    sed 's/^/      /' "$note"
    rm -f "${note:?}"
}

# logged <build command...>: its output goes to the row's build log. A failure leaves the errors, the last
# lines and the path of the log for `bad`, in a file because rows also build in subshells.
logged() {
    local dir="${CI_LOG_ABS:-${CI_LOG_DIR:?}}" log at rc
    log="$dir/build-$(builtin printf '%s' "${CI_ROW_LABEL:-setup}" | tr -c 'A-Za-z0-9' '-')${PAR_JOB:+-$PAR_JOB}.log"
    at="$( [ ! -f "$log" ] || awk 'END {print NR}' "$log")"
    "$@" >>"$log" 2>&1 && return 0
    rc=$?
    {
        builtin printf 'build failed (exit %s): %s\n' "$rc" "$*"
        LC_ALL=C awk -v at="${at:-0}" 'NR > at && !/^ *(Compiling|Checking|Fresh)/ {l[++n] = $0}
            END {t = n > 15 ? n - 14 : 1
                 for (i = 1; i < t && e < 20; i++) {if (l[i] ~ /^error|\*\*\* /) k = 5; if (k > 0) {k--; e++; print "| " l[i]}}
                 for (i = t; i <= n; i++) print "| " l[i]}' "$log"
        builtin printf 'build log: %s\n' "$log"
    } >>"$dir/build-note${PAR_JOB:-}"
    return "$rc"
}

# skip_row [label]: a row that did not run. It is counted and recorded; the end of
# the run fails it unless tools/gate/skip_allow.tsv names it. A skip the tier
# chose (CI_TIER) is not a skip_row.
skip_row() {
    SKIP=$((SKIP + 1))
    [ -n "${CI_QTAP_REG:-}" ] && [ -s "$CI_QTAP_REG.accel" ] && : >"$CI_QTAP_REG.accel"
    [ -n "${CI_SKIP_LOG:-}" ] && builtin printf '%s\t\n' "$(builtin printf '%s' "${1:-$CI_ROW_LABEL}" | sed 's/\.\.\.$//')" >>"$CI_SKIP_LOG"
    return 0
}

# ci_ledger <key> <verdicts> <skips>: a `par` row ran (tools/gate/ledger_check.py).
ci_ledger() {
    [ -n "${CI_LEDGER:-}" ] && builtin printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$CI_LEDGER"
    return 0
}

ci_triage_report() { # one triage file per red row (tools/gate/triage.py), its path printed
    [ -s "${CI_ROWS_TSV:-}" ] || return 0
    local label out
    awk -F'\t' '$5 == "FAIL" {print $1}' "$CI_ROWS_TSV" | while IFS= read -r label; do
        out="$CI_LOG_ABS/triage-$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').txt"
        python3 tools/gate/triage.py --row "$label" --logdir "$CI_LOG_ABS" --out "$out" >/dev/null 2>&1 && echo "  triage: $label -> $out"
    done
}
