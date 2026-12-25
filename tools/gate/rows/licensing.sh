# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: seccomp_tests_az_modules 30
gate_rows_c_runtime_notice_row() {
# The canary drops every $(volume_c_runtime) call and LIMINE.TXT from the netboot staging; both must turn the test red.
c_runtime_notice_row() { # <label> <canary: 0|1>
    local out rc
    printf "  %-26s" "${1}..."
    out="$(C_RUNTIME_NOTICE_CANARY="$2" python3 "${REPO_ROOT}/tools/lint/test_c_runtime_notice.py" 2>&1)"; rc=$?
    if [ "$rc" -eq 0 ] && [ "$2" = 0 ]; then ok
    elif [ "$rc" -ne 0 ] && [ "$2" = 1 ] && printf '%s\n' "$out" | grep -q "^FAIL a volume with" && printf '%s\n' "$out" | grep -q "^FAIL netboot: the TFTP root"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "licence: C runtime notice" c_runtime_notice_row "licence: C runtime notice" 0
ci_row "licence: C runtime notice canary" c_runtime_notice_row "licence: C runtime notice canary" 1
model_licenses_row() { # <label> <canary: 0|1>
    local out rc
    printf "  %-26s" "${1}..."
    out="$(python3 "${REPO_ROOT}/tools/lint/model_licenses.py" $([ "$2" = 1 ] && echo --self-test) 2>&1)"; rc=$?
    if [ "$rc" -eq 0 ]; then ok; else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "licence: model table" model_licenses_row "licence: model table" 0
ci_row "licence: model table canary" model_licenses_row "licence: model table canary" 1
third_party_lint_row() { # <label> <args>
    local label="$1" args="$2" out
    printf "  %-26s" "${label}..."
    if out="$(python3 "${REPO_ROOT}/tools/lint/third_party_lint.py" $args 2>&1)"; then ok
    else bad; printf '%s\n' "$out" | sed -n '1,6p' | sed 's/^/      /'; fi
}
ci_row "licence: third-party lint" third_party_lint_row "licence: third-party lint" ""
ci_row "licence: third-party lint canary" third_party_lint_row "licence: third-party lint canary" "--self-test"
ci_row "third_party: submodule == pin" third_party_lint_row "third_party: submodule == pin" "--pin"
} # gate rows

