// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a person may order from the console.

/// On a locked console the tool turns the machine off or restarts it. The clocks, the CPUs, the
/// policy and the devices are the resident service's.
pub fn taken(locked: bool, order: &[u8]) -> bool {
    !locked || matches!(order, b"shutdown" | b"reboot")
}
