# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

ci_console_drop() { [ -n "${CI_QTAP_REG:-}" ] && : >"$CI_QTAP_REG"; return 0; }

ci_console_note() { # ci_console_note <judged|clean-gone|dirty|none>
    [ -n "${CI_QTAP_DIR:-}" ] && builtin printf '%s\t%s\n' "$1" "$CI_ROW_LABEL" >>"$CI_QTAP_DIR/verdicts.tsv"; return 0
}

ci_console_judge() { # 0 clean or nothing to judge; 1 dirty (CI_CONSOLE_OUT says what)
    CI_CONSOLE_OUT=""
    local reg="${CI_QTAP_REG:-}" snap rc
    [ -n "$reg" ] && [ "${CI_CONSOLE_JUDGE:-1}" != 0 ] || return 0
    if [ ! -s "$reg" ]; then ci_console_note none; return 0; fi
    snap="$reg.judging"; mv "$reg" "$snap"; : >"$reg"
    if [ -n "${CI_CONSOLE_PLANT:-}" ] && [ "$CI_CONSOLE_PLANT" = "$CI_ROW_LABEL" ]; then
        builtin printf '[CANARY] WARNING: planted by CI_CONSOLE_PLANT\n' >>"$(sed -n 1p "$snap" | cut -f1)"
    fi
    CI_CONSOLE_OUT="$(python3 "$CI_CHECK_DIR/gate/console_judge.py" judge --row "$CI_ROW_LABEL" \
        --allow "$CI_CHECK_DIR/gate/console_allow.tsv" --reg "$snap" --keep "$CI_LOG_DIR" 2>&1)"; rc=$?
    rm -f "$snap"
    case "$rc" in
        0) ci_console_note judged ;;
        3) ci_console_note clean-gone ;;
        *) ci_console_note dirty; return 1 ;;
    esac
    return 0
}

ci_console_report() { # the totals of the rows' console verdicts and of the accelerators they ran under
    [ -s "${CI_QTAP_DIR:-/nonexistent}/accel.tsv" ] && awk -F'\t' '{k = split($1, t, ","); for (i = 1; i <= k; i++) n[t[i]]++} END {s = ""; for (a in n) s = s " " a " " n[a] ","; sub(/,$/, "", s); print "  accelerators (rows):" s}' \
        "$CI_QTAP_DIR/accel.tsv"
    [ -s "${CI_QTAP_DIR:-/nonexistent}/verdicts.tsv" ] || return 0
    awk -F'\t' '{n[$1]++} END {printf "  console judge: %d row(s) judged clean, %d dirty, %d with a console removed before the verdict (not judged), %d passed with no QEMU console\n", n["judged"], n["dirty"], n["clean-gone"], n["none"]}' \
        "$CI_QTAP_DIR/verdicts.tsv"
}
