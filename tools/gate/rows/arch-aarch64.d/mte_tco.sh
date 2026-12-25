# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# The kernel heap's tag checks (KHEAP_MTE_SYNC) are on in a trap handler, and off inside a user-copy window
# (ktest `a64_mte_checks_on_and_off_in_user_windows`, kernel/src/entry/aarch64/trap.rs). The ERE proves the tags were on,
# so the ktest did not pass by having nothing to check.

# gate-slot: ktest_cpu_row 14
gate_rows_a64_mte_tco() {
    ktest_mte_row() { # ktest_mte_row <ktest_row args...>
        local defc cfg
        defc="$(gate_defc a64 "$KTEST_FEATS")"
        mkdir -p "$CI_LOG_DIR"
        cfg="$(cd "$CI_LOG_DIR" && pwd)/ktest-mte-sync.config"
        { grep -v -E '^(# )?CONFIG_KHEAP_MTE_' "${REPO_ROOT}/config/defconfigs/${defc}.config"; echo "CONFIG_KHEAP_MTE_SYNC=y"; } >"$cfg" \
            && (cd "$REPO_ROOT" && KCONFIG_CONFIG="$cfg" python3 -m olddefconfig >/dev/null 2>&1) \
            && grep -q "^CONFIG_KHEAP_MTE_SYNC=y" "$cfg" \
            || { printf "  %-26s" "$1..."; bad; echo "      could not make a Kconfig with KHEAP_MTE_SYNC on ($cfg)"; return; }
        AARCH64_CONFIG="$cfg" KTEST_QEMU_EXTRA="-machine mte=on" ktest_row "$@"
    }
    par "ktest mte checks and user windows (arm)" ktest_mte_row "ktest mte checks and user windows (arm)" arm "" "" "" \
        '\[MM\] aarch64 heap tags=true \(synchronous checks\)'
    par "ktest mte entry tco canary (arm)" ktest_mte_row "ktest mte entry tco canary (arm)" arm "" \
        "a64_mte_checks_on_and_off_in_user_windows" "canary=mte-entry-tco-kept"
    par "ktest mte user window canary (arm)" ktest_mte_row "ktest mte user window canary (arm)" arm "" \
        "a64_mte_checks_on_and_off_in_user_windows" "canary=mte-user-window-checked"
} # gate rows
