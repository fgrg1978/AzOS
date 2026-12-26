// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub use azos_hwbus::*;

use azos_sync::SpinLock;

static BUS: SpinLock<Bus> = SpinLock::new(Bus::new());

/// Keep this bounded bus spinlock section short and do not re-enter it.
/// Use [`Locked`] for bind, unbind, and reconcile so the lock covers only one device step.
pub fn with<R>(f: impl FnOnce(&mut Bus) -> R) -> R {
    f(&mut BUS.lock())
}

/// The bus lock covers the step and probe, but not removal or the `[HWBUS]` line.
pub struct Locked;

impl Access for Locked {
    fn with<R>(&mut self, f: impl FnOnce(&mut Bus) -> R) -> R {
        with(f)
    }
}

/// Resolve `pat` or `pat#N` in slot order; return `None` for invalid or absent matches.
pub fn resolve(selector: &str) -> Option<u32> {
    let (text, nth) = match selector.rsplit_once('#') {
        Some((t, n)) => (t, n.parse::<usize>().ok()?),
        None => (selector, 0),
    };
    let pattern = Pattern::parse(text)?;
    with(|b| b.find(&pattern, nth)).map(|h| h.0)
}

/// A well-formed selector that matches no device on this machine. A malformed one is not absent: it is refused.
pub fn absent(selector: &str) -> bool {
    let (text, nth) = match selector.rsplit_once('#') {
        Some((t, n)) => (t, n.parse::<usize>().ok()),
        None => (selector, Some(0)),
    };
    match (Pattern::parse(text), nth) {
        (Some(pattern), Some(nth)) => with(|b| b.find(&pattern, nth)).is_none(),
        _ => false,
    }
}

/// Only a live handle with a register window free of current or potential kernel driver ownership may map it into ring 3.
pub fn user_window(handle: u32) -> Option<(u64, u64)> {
    with(|b| b.user_window(Handle(handle)))
}

/// Why the window of a device is not ring 3's whoever asks, `None` when it may be.
pub fn window_refusal(handle: u32) -> Option<WindowRefusal> {
    with(|b| b.window_refusal(Handle(handle)))
}

/// Whether ring 3 may be granted the device at all: [`Bus::offered`].
pub fn offered(handle: u32) -> bool {
    with(|b| b.offered(Handle(handle)))
}

/// The ports of the ACPI firmware device `handle`, `(first, last)`: [`Bus::firmware_ports`].
pub fn firmware_ports(handle: u32) -> Option<(u16, u16)> {
    with(|b| b.firmware_ports(Handle(handle)))
}

/// The first port of `first..=last` the bus lists as the ACPI firmware's.
pub fn firmware_port_in(first: u16, last: u16) -> Option<u16> {
    with(|b| b.firmware_port_in(first, last))
}

/// Whether `line` is one the kernel raises for the ACPI firmware's events.
pub fn firmware_line(line: u32) -> bool {
    line != 0 && with(|b| b.iter().any(|(_, s)| s.dev.kind == BusKind::Acpi && s.dev.irq == line))
}

/// Hardware IRQ line, or `None` if the handle is stale or there is no line.
pub fn line_of(handle: u32) -> Option<u32> {
    with(|b| b.get(Handle(handle)).map(|s| s.dev.irq)).filter(|&l| l != 0)
}

/// The PCI function of a device that is one, as `bus << 8 | device << 3 | function` (its requester id).
pub fn pci_function_of(handle: u32) -> Option<u32> {
    with(|b| {
        b.get(Handle(handle)).filter(|s| s.dev.kind == BusKind::Pci).map(|s| {
            let p = s.dev.pci;
            u32::from(p.bus) << 8 | u32::from(p.device & 0x1f) << 3 | u32::from(p.function & 7)
        })
    })
}

/// Ring 3 may take the line only if no kernel-owned or claimable device raises it.
/// A polled driver has not enabled its line.
pub fn line_free_for_user(line: u32) -> bool {
    with(|b| !b.iter().any(|(h, s)| s.dev.irq == line && !b.offered(h)))
}

pub fn may_master_bus(handle: u32) -> Option<bool> {
    with(|b| b.get(Handle(handle)).map(|s| s.dev.may_master_bus()))
}

/// Return the nth bus master in slot order whose I/O BAR overlaps `first..=last`, and whether ring 3 may have it.
pub fn io_bar_master(first: u16, last: u16, n: usize) -> Option<(u32, bool)> {
    with(|b| {
        b.iter()
            .filter(|(_, s)| s.dev.may_master_bus() && s.dev.io_bar_over(first, last))
            .nth(n)
            .map(|(h, s)| (h.0, s.user_settled()))
    })
}

/// Book the inclusive range `first..=last` for task `tid` before opening it.
/// An error identifies a device handle ring 3 cannot have.
pub fn claim_user_ports(first: u16, last: u16, tid: u32) -> Result<(), u32> {
    with(|b| b.claim_user_ports(first, last, tid)).map_err(|h| h.0)
}

/// Release the I/O port booking if the ports could not be opened.
pub fn unclaim_user_ports(first: u16, last: u16, tid: u32) {
    with(|b| b.unclaim_user_ports(first, last, tid))
}

/// Release the window booking if the mapping failed.
pub fn unclaim_user_window(handle: u32, tid: u32) {
    with(|b| b.unclaim_user_window(Handle(handle), tid))
}

/// Book the register window for `tid`, refused while another task holds the device or its isolation group.
pub fn claim_user_window_by(handle: u32, tid: u32, part: Part) -> Result<(u64, u64), PartRefusal> {
    with(|b| b.claim_user_window_by(Handle(handle), tid, part))
}

/// The process `tid` ended: what it claimed of any device is given back.
pub fn release_task(tid: u32) {
    with(|b| b.release_task(tid))
}

/// Its windows are only ever read by ring 3. `true` for a stale handle.
pub fn read_only(handle: u32) -> bool {
    with(|b| b.get(Handle(handle)).is_none_or(|s| s.dev.read_only))
}

/// Is `handle` a PCI function?
pub fn is_pci(handle: u32) -> bool {
    with(|b| b.get(Handle(handle)).is_some_and(|s| s.dev.kind == BusKind::Pci))
}

/// The requester id of the PCI function `handle` that task `tid` drives.
pub fn message_source(handle: u32, tid: u32) -> Option<u16> {
    with(|b| b.message_source(Handle(handle), tid))
}

/// Book the page that shows the configuration space of the PCI function `handle` for `tid`.
pub fn claim_user_config(handle: u32, tid: u32) -> Option<u64> {
    with(|b| b.claim_user_config(Handle(handle), tid))
}

/// Book the window for a DMA binding of `tid`; `None` while another task holds the device's DMA.
pub fn claim_dma_window(handle: u32, tid: u32) -> Option<(u64, u64)> {
    with(|b| b.claim_dma_window(Handle(handle), tid))
}

/// Give back one [`claim_dma_window`] booking.
pub fn unclaim_dma_window(handle: u32) {
    with(|b| b.unclaim_dma_window(Handle(handle)))
}
