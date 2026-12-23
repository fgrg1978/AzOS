# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# The strike, window and ban limits are Kconfig ints (USB_FAULT_STRIKES,
# USB_FAULT_WINDOW_S, USB_FAULT_BAN_S). The host suites run with their defaults,
# which the constants of the core also are, so these rows run the limit tests with
# values that are not: 2 strikes, 100 s, 5 s.
usb_limits_cfg() { # usb_limits_cfg <file>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    printf 'CONFIG_USB_FAULT_STRIKES=2\nCONFIG_USB_FAULT_WINDOW_S=100\nCONFIG_USB_FAULT_BAN_S=5\n' >>"$1"
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) \
        && grep -q '^CONFIG_USB_FAULT_BAN=y$' "$1" && grep -q '^CONFIG_USB_FAULT_STRIKES=2$' "$1" \
        && grep -q '^CONFIG_USB_FAULT_WINDOW_S=100$' "$1" && grep -q '^CONFIG_USB_FAULT_BAN_S=5$' "$1"
}
