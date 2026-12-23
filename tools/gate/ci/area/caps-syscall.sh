# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# The limit is the Kconfig int PID_MAX_DT_MS: the host suites run with its
# default, which is also the literal the file had, so these rows set 250.
pid_max_dt_cfg() { # pid_max_dt_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    echo 'CONFIG_PID_MAX_DT_MS=250' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) && grep -q '^CONFIG_PID_MAX_DT_MS=250$' "$1"
}

# Phase 4 Domain handles (Kconfig DOMAIN_CAP, DOMAIN_DEATH_NOTICE): each behaviour runs
# with its option on and off. The suites' own cell (SBC) has both on, so "off" is
# the cell with the symbol cleared; a symbol the first one switches off takes its
# dependants with it, and the row checks that the line it is about holds.
domain_host_cfg() { # domain_host_cfg <file> <on|cap-off|death-off>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    case "$2" in
        cap-off) echo '# CONFIG_DOMAIN_CAP is not set' >>"$1" ;;
        death-off) echo '# CONFIG_DOMAIN_DEATH_NOTICE is not set' >>"$1" ;;
    esac
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) || return 1
    case "$2" in
        on) grep -q '^CONFIG_DOMAIN_CAP=y$' "$1" && grep -q '^CONFIG_DOMAIN_DEATH_NOTICE=y$' "$1" ;;
        cap-off) grep -q '^# CONFIG_DOMAIN_CAP is not set$' "$1" && ! grep -q '^CONFIG_DOMAIN_DEATH_NOTICE=y$' "$1" ;;
        death-off) grep -q '^CONFIG_DOMAIN_CAP=y$' "$1" && grep -q '^# CONFIG_DOMAIN_DEATH_NOTICE is not set$' "$1" ;;
    esac
}

lent_revoke_verdict() { # lent_revoke_verdict <row> <log>: ipctest's phase L on a kernel that keeps the borrower's mapping
    captest_canary_verdict "$1" "$2" \
        "[IPCTEST]   ok   L/a load after the revoke ends the borrower" "the mapping outlived the revoke of the memory" \
        "[IPCTEST]  FAIL  L/a load after the revoke ends the borrower" "[IPCTEST]   ok   L/the lender's revoke is done" \
        "[IPCTEST]   ok   L/the borrower read the lent memory"
}
