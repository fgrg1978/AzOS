# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

ci_time_row() { # ci_time_row <verdict>
    local now=$SECONDS
    if [ -n "${CI_QTAP_REG:-}" ] && [ -s "$CI_QTAP_REG.accel" ]; then
        builtin printf '%s\t%s\n' "$(sort -u "$CI_QTAP_REG.accel" | paste -sd, -)" "$CI_ROW_LABEL" >>"$CI_QTAP_DIR/accel.tsv"
        : >"$CI_QTAP_REG.accel"
    fi
    if [ -n "$CI_TIMING" ]; then
        builtin printf '%s\t%s\t%s\n' "$((now - CI_T_LAST))" "$1" "$CI_ROW_LABEL" >>"$CI_TIMING"
    fi
    if [ -n "${CI_ROWS_TSV:-}" ]; then
        # The cargo time tools/gate/ci_cargo.py logged since the last verdict.
        local b=0
        if [ -s "${CI_BUILD_ACC:-}" ]; then
            b="$(awk -F'\t' '{s += $1} END {printf "%d", s + 0.5}' "$CI_BUILD_ACC")"
            awk -v l="$CI_ROW_LABEL" '{print l "\t" $0}' "$CI_BUILD_ACC" >>"$CI_LOG_ABS/cargo-calls.tsv" 2>/dev/null
            : >"$CI_BUILD_ACC"
        fi
        local w=$((now - CI_T_LAST)) p=0; [ "$b" -gt "$w" ] && b=$w
        # prep_s: from the row's start to par_ready (its builds and disks,
        # which the gate runs one at a time); the rest of run_s is its boots.
        if [ -n "${CI_PREP_AT:-}" ] && [ "$CI_PREP_AT" -ge "$CI_T_LAST" ]; then p=$((CI_PREP_AT - CI_T_LAST)); fi
        builtin printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$CI_ROW_LABEL" "${CI_STAGE:-setup}" \
            "$b" "$((w - b))" "$1" "$p" >>"$CI_ROWS_TSV"
    fi
    CI_T_LAST=$now
}

ci_phase() { # ci_phase <name>: the clock of the phase that starts here
    local n=${#CI_PHASE_NAMES[@]}
    # A rows run prints each phase's wall time as it ends: a stopped run still shows where it went.
    if [ "${CI_TIER:-full}" = rows ] && [ "$n" -gt 0 ]; then
        builtin printf "  [time] %-34s %5d s\n" "${CI_PHASE_NAMES[$((n - 1))]}" "$((SECONDS - CI_PHASE_START[$((n - 1))]))"
    fi
    CI_PHASE_NAMES[${#CI_PHASE_NAMES[@]}]="$1"
    CI_PHASE_START[${#CI_PHASE_START[@]}]=$SECONDS
    CI_STAGE="${1%% *}"; CI_STAGE="${CI_STAGE%,}"
}

# The slowest rows of each stage, from rows.tsv (printed with the timing).
ci_slowest() { # ci_slowest <tsv> [n]
    [ -s "$1" ] || return 0
    local st
    for st in $(awk -F'\t' 'NR > 1 && !seen[$2]++ {print $2}' "$1"); do
        echo "  slowest rows of ${st} (wall = build + run, seconds):"
        awk -F'\t' -v st="$st" 'NR > 1 && $2 == st {printf "%d\t%d\t%d\t%s\t%s\n", $3 + $4, $3, $4, $5, $1}' "$1" \
            | sort -t "$(builtin printf '\t')" -k1,1nr | sed -n "1,${2:-20}p" \
            | awk -F'\t' '{printf "    %5d = %5d + %5d  %-4s %s\n", $1, $2, $3, $4, $5}'
    done
}

ci_phase_report() {
    local i n=${#CI_PHASE_NAMES[@]} end
    echo "Timing (wall clock, CI_TIER=${CI_TIER}, CI_JOBS=${CI_JOBS}):"
    for ((i = 0; i < n; i++)); do
        if [ $((i + 1)) -lt "$n" ]; then end=${CI_PHASE_START[$((i + 1))]}; else end=$SECONDS; fi
        builtin printf "  %-34s %5d s\n" "${CI_PHASE_NAMES[$i]}" "$((end - CI_PHASE_START[$i]))"
    done
    builtin printf "  %-34s %5d s\n" "total" "$SECONDS"
    [ -n "$CI_TIMING" ] && echo "  per row: $CI_TIMING"
    if [ -n "${CI_ROWS_TSV:-}" ]; then
        echo "  per row, build and run split: $CI_ROWS_TSV"
        ci_kcache_report
        if [ "$CI_TIER" = rows ]; then
            echo "  kernels: ${CI_KDEFERRED:-0} top-level builds deferred, ${CI_KFLUSHED:-0} of them built for a kept row"
        fi
        ci_slowest "$CI_ROWS_TSV" 20
    fi
}

ci_kcache_report() { # what the kernel cache saved (tools/gate/ci_cargo.py)
    local f="$CI_LOG_ABS/cargo-calls.tsv"
    [ -s "$f" ] || return 0
    awk -F'\t' '$3 == "hit" {h++; hs += $2} $3 == "miss" {m++; ms += $2} $3 == "run" {r++; rs += $2}
        $3 == "uhit" {uh++; uhs += $2} $3 == "umiss" {um++; ums += $2}
        END {printf "  cargo: %d kernel builds (%d s), %d reused from the cache (%d s), %d other calls (%d s)\n", m, ms + 0.5, h, hs + 0.5, r, rs + 0.5
             printf "  cargo: %d ring-3 image builds (%d s), %d from the image cache (%d s)\n", um, ums + 0.5, uh, uhs + 0.5}' "$f"
}
