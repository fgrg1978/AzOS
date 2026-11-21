// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's [`Bus`]: the static instance and the lookups the capability
//! layer needs ([`resolve`], [`line_of`], [`user_window`] and its claim).
//! Device logic is `azos_hwbus`. Enumerators live in `kernel/src/boot/hwbus.rs`.
//! Nothing here reaches hardware.

pub use azos_hwbus::*;

use azos_sync::SpinLock;

static BUS: SpinLock<Bus> = SpinLock::new(Bus::new());

/// Run `f` under the bus lock. Do not re-enter it, and keep `f` short: the
/// lock is a spinlock with a hold bound. Bind, unbind and reconcile go through
/// [`Locked`], which locks only one device's state change.
pub fn with<R>(f: impl FnOnce(&mut Bus) -> R) -> R {
    f(&mut BUS.lock())
}

/// [`Access`] for this bus: the lock covers the step and a probe; a removal
/// and a `[HWBUS]` line run with it released.
pub struct Locked;

impl Access for Locked {
    fn with<R>(&mut self, f: impl FnOnce(&mut Bus) -> R) -> R {
        with(f)
    }
}

/// Handle of the device `selector` names (`"pat"` is the first match,
/// `"pat#N"` the Nth in slot order). `None` if it does not parse, is absent,
/// or `N` is past the matches.
pub fn resolve(selector: &str) -> Option<u32> {
    let (text, nth) = match selector.rsplit_once('#') {
        Some((t, n)) => (t, n.parse::<usize>().ok()?),
        None => (selector, 0),
    };
    let pattern = Pattern::parse(text)?;
    with(|b| b.find(&pattern, nth)).map(|h| h.0)
}

/// Register window `(base, size)` ring 3 may map. `None` for a stale handle,
/// no window, or a device a kernel driver owns or may still take.
pub fn user_window(handle: u32) -> Option<(u64, u64)> {
    with(|b| b.user_window(Handle(handle)))
}

/// Interrupt line `handle` raises, or `None` for a stale handle or no line.
pub fn line_of(handle: u32) -> Option<u32> {
    with(|b| b.get(Handle(handle)).map(|s| s.dev.irq)).filter(|&l| l != 0)
}

/// Whether ring 3 may take `line`: no device that raises it is one a kernel
/// driver owns or may still take. A polled driver has not enabled its line.
pub fn line_free_for_user(line: u32) -> bool {
    with(|b| !b.iter().any(|(h, s)| s.dev.irq == line && b.user_window(h).is_none()))
}

/// Whether `handle` may master the bus. `None` for a stale handle.
pub fn may_master_bus(handle: u32) -> Option<bool> {
    with(|b| b.get(Handle(handle)).map(|s| s.dev.may_master_bus()))
}

/// The `n`th bus master (slot order) whose I/O BAR overlaps `first..=last`:
/// handle, and whether ring 3 may have it. `None` past the last.
pub fn io_bar_master(first: u16, last: u16, n: usize) -> Option<(u32, bool)> {
    with(|b| {
        b.iter()
            .filter(|(_, s)| s.dev.may_master_bus() && s.dev.io_bar_over(first, last))
            .nth(n)
            .map(|(h, s)| (h.0, s.user_settled()))
    })
}

/// Book ports `first..=last` about to be opened. Err is a handle ring 3 may not have.
pub fn claim_user_ports(first: u16, last: u16) -> Result<(), u32> {
    with(|b| b.claim_user_ports(first, last)).map_err(|h| h.0)
}

/// Drop a [`claim_user_ports`] booking whose ports were not opened.
pub fn unclaim_user_ports(first: u16, last: u16) {
    with(|b| b.unclaim_user_ports(first, last))
}

/// [`user_window`], and book the mapping about to be made.
pub fn claim_user_window(handle: u32) -> Option<(u64, u64)> {
    with(|b| b.claim_user_window(Handle(handle)))
}

/// Drop a booking whose mapping failed.
pub fn unclaim_user_window(handle: u32) {
    with(|b| b.unclaim_user_window(Handle(handle)))
}
