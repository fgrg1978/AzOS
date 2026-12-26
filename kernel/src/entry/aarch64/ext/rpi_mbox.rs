// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The buffer's bus address is `virt_to_phys` plus the VideoCore alias. Clean before the firmware reads, invalidate before the CPU reads the answer. Pi 5 is the identity map. Older Pis use the `0xC000_0000` alias. An unknown bus map never gets the firmware's DMA.
//! The mailbox is enabled and the clock probed before the energy model is resolved. The thermal runtime only reads what was probed.

use azos_firmware::{BusWindow, DmaHooks, Mailbox, MailboxError, MmioPort};
use azos_sync::SpinLock;
#[cfg(any(feature = "energy", feature = "thermal"))]
use azos_thermal::rpi::RpiFirmware;
use core::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct Hooks;

impl DmaHooks for Hooks {
    fn phys(&self, buf: *const u8) -> u64 {
        azos_mm::addr::virt_to_phys(buf as usize) as u64
    }
    fn clean(&mut self, buf: *mut u8, len: usize) {
        // SAFETY: `buf` is the mailbox's own buffer, `len` bytes of it.
        unsafe { azos_arch::cache::dcache_clean(buf as usize, len) };
    }
    fn invalidate(&mut self, buf: *mut u8, len: usize) {
        // SAFETY: as `clean`. Clean-and-invalidate cannot lose a write the CPU has not made.
        unsafe { azos_arch::cache::dcache_clean_and_invalidate(buf as usize, len) };
    }
}

type Port = MmioPort<azos_drvkit::Window, Hooks>;

/// One object, so power and thermal never share the channel from two buffers.
#[cfg(any(feature = "energy", feature = "thermal"))]
type Board = RpiFirmware<Port>;
#[cfg(not(any(feature = "energy", feature = "thermal")))]
type Board = Mailbox<Port>;

#[cfg(any(feature = "energy", feature = "thermal"))]
fn board(m: Mailbox<Port>) -> Board {
    RpiFirmware::new(m)
}
#[cfg(not(any(feature = "energy", feature = "thermal")))]
fn board(m: Mailbox<Port>) -> Board {
    m
}

#[cfg(any(feature = "energy", feature = "thermal"))]
fn mailbox(b: &mut Board) -> &mut Mailbox<Port> {
    &mut b.mbox
}
#[cfg(not(any(feature = "energy", feature = "thermal")))]
fn mailbox(b: &mut Board) -> &mut Mailbox<Port> {
    b
}

/// Must not move once a call has given the firmware the buffer inside.
static RPI: SpinLock<Option<Board>> = SpinLock::new(None);

/// 0 until the hwbus probe binds a window.
static BASE: AtomicUsize = AtomicUsize::new(0);

/// DMA stays off until [`enable`] knows the bus map. The node is the same on every Pi. A wrong bus address is the VideoCore writing someone else's memory.
pub(crate) fn attach(base: usize) {
    BASE.store(base, Ordering::Release);
}

#[cfg(all(any(feature = "energy", feature = "thermal"), not(feature = "thermal-watch-smoke")))]
pub(crate) fn attached() -> bool {
    BASE.load(Ordering::Acquire) != 0
}

/// `root` is the device tree's NUL-separated strings. `false` leaves the mailbox off: unknown bus map, or no window bound.
pub(crate) fn enable(root: &[u8]) -> bool {
    let base = BASE.load(Ordering::Acquire);
    let Some(window) = BusWindow::for_root_compatible(root) else { return false };
    if base == 0 {
        return false;
    }
    let mut rpi = RPI.lock();
    if rpi.is_some() {
        return true;
    }
    // SAFETY: `base` is the window `attach` was given, mapped as device memory. The port touches only the mailbox registers. The mailbox lives in `RPI`. `bus_addr` checks every message against `window`.
    let port = unsafe { MmioPort::new(azos_drvkit::Window::new(base), window, Hooks) };
    *rpi = Some(board(Mailbox::new(port)));
    true
}

/// `Err(None)`: no mailbox. `Err(Some(e))`: the firmware refused or has no such device.
pub(crate) fn power_on(root: &[u8], device: u32) -> Result<(), Option<MailboxError>> {
    if !enable(root) {
        return Err(None);
    }
    RPI.lock().as_mut().map_or(Err(None), |b| mailbox(b).power_on(device).map_err(Some))
}

/// `None` when the mailbox is not enabled.
#[cfg(any(feature = "energy", feature = "thermal"))]
pub(crate) fn with<R>(f: impl FnOnce(&mut RpiFirmware<Port>) -> R) -> Option<R> {
    RPI.lock().as_mut().map(f)
}

/// Enable the board mailbox from the validated firmware tree.
#[cfg(all(any(feature = "energy", feature = "thermal"), not(feature = "thermal-watch-smoke")))]
pub(crate) fn enable_from_tree(dtb_ptr: usize) -> Option<()> {
    if !attached() || dtb_ptr == 0 {
        return None;
    }
    // SAFETY: the firmware's blob, parsed before by `early_main`.
    let info = unsafe { azos_dtb::dtb_parse(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8) }?;
    if !enable(&info.compatible) {
        crate::kprintln!("[ENERGY] rpi: a mailbox on a SoC whose VideoCore bus map is unverified: the firmware stays off");
        return None;
    }
    Some(())
}

/// Resolve the clock range before installing the energy model. The mailbox is enabled before (`enable_from_tree`).
#[cfg(all(feature = "energy", not(feature = "thermal-watch-smoke")))]
pub(crate) fn energy_model(num_cpus: usize) -> Option<Result<azos_energy::EnergyModel, azos_energy::ModelFault>> {
    with(|fw| {
        match fw.probe_clock() {
            Ok(c) => crate::kprintln!("[ENERGY] rpi: ARM clock {}..{} kHz from the firmware", c.min_hz / 1000, c.max_hz / 1000),
            Err(e) => azos_records::kwarn!("[ENERGY] rpi: no ARM clock range the firmware lets us move ({:?}): no OPP table from it", e),
        }
        fw.energy_model(num_cpus)
    })
    .flatten()
}
