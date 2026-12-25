// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Keys wired to GPIO lines (Linux `Documentation/devicetree/bindings/input/gpio-keys.yaml`).

use crate::fdt::{cell, Fdt, NodeId};

/// `KEY_POWER` (`include/dt-bindings/input/linux-event-codes.h`).
const KEY_POWER: u32 = 116;
/// `GPIO_ACTIVE_LOW` (`include/dt-bindings/gpio/gpio.h`).
const GPIO_ACTIVE_LOW: u32 = 1;

/// Each child of an enabled `gpio-keys` node whose first line is controller `ctrl`'s: the child, and its specifier in the
/// controller's `#gpio-cells`.
pub fn gpio_keys(fdt: &Fdt<'_>, ctrl: NodeId, f: &mut dyn FnMut(NodeId, &[u32])) {
    let mut cells = [0u32; 4];
    let Some(n) = fdt.u32_prop(ctrl, "#gpio-cells").map(|n| n as usize).filter(|n| (1..=cells.len()).contains(n)) else { return };
    fdt.walk(|keys| {
        if !fdt.is_compatible(keys, "gpio-keys") || !fdt.is_available(keys) {
            return;
        }
        for key in fdt.children(keys) {
            let Some(v) = fdt.prop(key, "gpios") else { continue };
            if cell(v, 0).and_then(|ph| fdt.by_phandle(ph)) != Some(ctrl) {
                continue;
            }
            if (0..n).all(|i| cell(v, 1 + i).map(|c| cells[i] = c).is_some()) {
                f(key, &cells[..n]);
            }
        }
    });
}

/// The machine's power key on controller `ctrl`, `(pin, active low)`, for a controller of two cells.
pub fn power_key(fdt: &Fdt<'_>, ctrl: NodeId) -> Option<(u32, bool)> {
    let mut found = None;
    gpio_keys(fdt, ctrl, &mut |key, cells| {
        if let (None, true, &[pin, flags]) = (found, fdt.is_available(key) && fdt.u32_prop(key, "linux,code") == Some(KEY_POWER), cells) {
            found = Some((pin, flags & GPIO_ACTIVE_LOW != 0));
        }
    });
    found
}
