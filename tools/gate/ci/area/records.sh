# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# ── VA: user-page permission canaries, host side ──────────────────
#
# A permission fix's host test is in its suite above; its canary is a gate
# feature that puts the hole back. host_canary_row builds the suite with the
# feature (a target dir of its own, so the suite's own build stays warm) and
# requires exactly the named test to fail: if it passes, the test above
# proves nothing. vdso-write-canary: mprotect(RW) makes the shared vDSO frame
# writable (syscall-tests mmap_guards).
# receipt_host_cfg <on|off> <out>: the host configuration with RECEIPT_PROVENANCE
# y or n, for the suites that read it through azos_limits.
receipt_host_cfg() {
    local want='^# CONFIG_RECEIPT_PROVENANCE is not set$'
    cp "${KCONFIG_CONFIG:-$REPO_ROOT/.config}" "$2" 2>/dev/null || return 1
    if [ "$1" = on ]; then
        printf 'CONFIG_RECEIPT_PROVENANCE=y\n' >>"$2"; want='^CONFIG_RECEIPT_PROVENANCE=y$'
    else
        printf '# CONFIG_RECEIPT_PROVENANCE is not set\n' >>"$2"
    fi
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$2" python3 -m olddefconfig >/dev/null 2>&1) || return 1
    grep -q "$want" "$2"
}
