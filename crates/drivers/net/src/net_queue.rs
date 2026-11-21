// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NICs that came up, numbered by [`select`] (board Ethernet, PCI Intel,
//! virtio-net, USB last). The stack addresses a NIC by that number.
//!
//! Dispatch is an enum, not `&'static dyn NetQueue`: `lto = false`, so a
//! vtable call across `crates/net/stack` would never be devirtualised.
//! [`on_nic!`] is a compare-and-branch and the queue types are `#[inline]`.
//! One backend of each kind, so at most [`MAX_NICS`].
//!
//! A USB function is not probed. [`register_usb`] takes the first free number
//! (none move) and is reached through the trait object; it is polled, so
//! [`irq_driven`] is false while it is registered. [`NetQueue`] borrows,
//! returns a `Copy` error and never blocks.

use azos_drv_api::net::{NetError, NetQueue, TxDoorbell};
use azos_sync::SpinLock;

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const BACKEND_NONE: u8 = 0;
const BACKEND_VIRTIO: u8 = 2;
const BACKEND_DWMAC: u8 = 3;
const BACKEND_E1000E: u8 = 4;
const BACKEND_IGC: u8 = 5;
const BACKEND_USB: u8 = 6;

/// NICs the table holds: one per backend kind.
pub const MAX_NICS: usize = 5;

/// The backend of each NIC, in the order [`select`] numbered them.
static NIC_BACKEND: [AtomicU8; MAX_NICS] = [const { AtomicU8::new(BACKEND_NONE) }; MAX_NICS];

/// Ready backends, physical first (dwmac, e1000e, igc), then virtio-net, then USB. NIC 0 is primary.
const fn pick(
    dwmac_ready: bool,
    e1000e_ready: bool,
    igc_ready: bool,
    virtio_ready: bool,
    usb_ready: bool,
) -> [u8; MAX_NICS] {
    let mut out = [BACKEND_NONE; MAX_NICS];
    let mut n = 0;
    if dwmac_ready {
        out[n] = BACKEND_DWMAC;
        n += 1;
    }
    if e1000e_ready {
        out[n] = BACKEND_E1000E;
        n += 1;
    }
    if igc_ready {
        out[n] = BACKEND_IGC;
        n += 1;
    }
    if virtio_ready {
        out[n] = BACKEND_VIRTIO;
        n += 1;
    }
    if usb_ready {
        out[n] = BACKEND_USB;
    }
    out
}

static USB_NIC: SpinLock<Option<&'static dyn NetQueue>> = SpinLock::new(None);

/// Copy of the USB NIC so the call runs without the lock.
#[inline]
fn usb_nic() -> Option<&'static dyn NetQueue> {
    *USB_NIC.lock()
}

/// Register a ready USB NIC. Its number, or `None` if one is registered or the table is full.
pub fn register_usb(dev: &'static dyn NetQueue) -> Option<usize> {
    let mut slot = USB_NIC.lock();
    if slot.is_some() {
        return None;
    }
    let nic = NIC_BACKEND.iter().position(|b| b.load(Ordering::Acquire) == BACKEND_NONE)?;
    *slot = Some(dev);
    // A previous function's open batches are not this one's.
    if !cfg!(feature = "net-queue-no-slot-reset") {
        DOORBELL[nic].reset();
    }
    NIC_BACKEND[nic].store(BACKEND_USB, Ordering::Release);
    Some(nic)
}

/// Drop the USB NIC; its number stops naming anything.
pub fn unregister_usb() {
    let mut slot = USB_NIC.lock();
    for (b, db) in NIC_BACKEND.iter().zip(DOORBELL.iter()) {
        if b.compare_exchange(BACKEND_USB, BACKEND_NONE, Ordering::AcqRel, Ordering::Acquire).is_ok()
            && !cfg!(feature = "net-queue-no-slot-reset")
        {
            db.reset();
        }
    }
    *slot = None;
}

#[cfg(feature = "starfive")]
fn dwmac_ready() -> bool {
    crate::dwmac::board::DwmacNetQueue.is_ready()
}
#[cfg(not(feature = "starfive"))]
fn dwmac_ready() -> bool {
    false
}

#[inline]
fn e1000e_ready() -> bool {
    #[cfg(feature = "e1000e")]
    { crate::e1000e::E1000eNetQueue.is_ready() }
    #[cfg(not(feature = "e1000e"))]
    { false }
}

#[inline]
fn igc_ready() -> bool {
    #[cfg(feature = "igc")]
    { crate::igc::IgcNetQueue.is_ready() }
    #[cfg(not(feature = "igc"))]
    { false }
}

/// Number the ready NICs. Call once, from `net_init()`; later reads use the cache. Returns the count.
pub fn select() -> usize {
    let picked = pick(
        dwmac_ready(),
        e1000e_ready(),
        igc_ready(),
        azos_drv_virtio::virtio::net::VirtioNetQueue.is_ready(),
        usb_nic().is_some_and(|d| d.is_ready()),
    );
    for (slot, backend) in NIC_BACKEND.iter().zip(picked) {
        slot.store(backend, Ordering::Release);
    }
    count()
}

/// How many NICs [`select`] found.
#[inline]
pub fn count() -> usize {
    NIC_BACKEND.iter().filter(|b| b.load(Ordering::Relaxed) != BACKEND_NONE).count()
}

/// Whether [`select`] found at least one NIC.
#[inline]
pub fn is_ready() -> bool {
    count() != 0
}

#[inline]
fn backend(nic: usize) -> u8 {
    match NIC_BACKEND.get(nic) {
        Some(b) => b.load(Ordering::Relaxed),
        None => BACKEND_NONE,
    }
}

/// Run `$e` with `$d` bound to NIC `$nic`'s queue; `$none` when there is no such NIC.
macro_rules! on_nic {
    ($nic:expr, $d:ident => $e:expr, else $none:expr) => {
        match backend($nic) {
            #[cfg(feature = "starfive")]
            BACKEND_DWMAC => { let $d = &crate::dwmac::board::DwmacNetQueue; $e }
            #[cfg(feature = "e1000e")]
            BACKEND_E1000E => { let $d = &crate::e1000e::E1000eNetQueue; $e }
            #[cfg(feature = "igc")]
            BACKEND_IGC => { let $d = &crate::igc::IgcNetQueue; $e }
            BACKEND_VIRTIO => { let $d = &azos_drv_virtio::virtio::net::VirtioNetQueue; $e }
            BACKEND_USB => match usb_nic() { Some($d) => $e, None => $none },
            _ => $none,
        }
    };
}

/// Frames posted inside a batch before the doorbell rings anyway (Kconfig
/// `NET_TX_BATCH_MAX`).
const TX_BATCH_MAX: u16 = azos_limits::NET_TX_BATCH_MAX as u16;

static DOORBELL: [TxDoorbell; MAX_NICS] = [const { TxDoorbell::new() }; MAX_NICS];

/// Post `frame` on NIC `nic` and ring its doorbell if the rule says so.
#[inline]
pub fn submit(nic: usize, frame: &[u8]) -> Result<usize, NetError> {
    let r = on_nic!(nic, d => d.post(frame), else Err(NetError::NotReady));
    if let Some(db) = DOORBELL.get(nic) {
        match r {
            Ok(_) if db.posted(TX_BATCH_MAX) => ring(nic),
            Err(NetError::QueueFull) if !cfg!(feature = "net-queue-no-full-ring") => {
                db.rang();
                ring(nic);
            }
            _ => {}
        }
    }
    r
}

#[inline]
fn ring(nic: usize) {
    on_nic!(nic, d => d.ring(), else ())
}

/// Announce what NIC `nic` has posted: a frame that must not wait for its batch.
#[inline]
pub fn flush(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.rang();
    }
    ring(nic);
}

/// Open a batch on NIC `nic`. Frames share one doorbell, at most `NET_TX_BATCH_MAX` of them.
/// Nests; do not hold it across a block or a yield.
#[inline]
pub fn batch_begin(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.begin();
    }
}

/// Close a batch of NIC `nic` and announce what it posted.
#[inline]
pub fn batch_end(nic: usize) {
    if let Some(db) = DOORBELL.get(nic) {
        db.end();
        if !cfg!(feature = "net-queue-no-end-ring") && !END_SILENT.load(Ordering::Relaxed) {
            ring(nic);
        }
    }
}

/// NICs [`batch_begin_all`] opened. Drop closes them, so a `?` cannot leave a batch open.
#[must_use = "the batch stays open until batch_end_all closes it"]
pub struct TxBatch(u32);

impl Drop for TxBatch {
    #[inline]
    fn drop(&mut self) {
        close_batches(core::mem::take(&mut self.0));
    }
}

#[inline]
fn close_batches(mask: u32) {
    if mask == 0 {
        return;
    }
    for nic in 0..MAX_NICS {
        if mask & (1 << nic) != 0 && (!cfg!(feature = "net-queue-gated-end") || backend(nic) != BACKEND_NONE) {
            batch_end(nic);
        }
    }
}

/// [`batch_begin`] on every NIC that came up.
#[inline]
pub fn batch_begin_all() -> TxBatch {
    let mut opened = 0;
    for nic in 0..MAX_NICS {
        if backend(nic) != BACKEND_NONE {
            batch_begin(nic);
            opened |= 1 << nic;
        }
    }
    TxBatch(opened)
}

/// [`batch_end`] on the NICs `batch` opened, even if one was unplugged since.
#[inline]
pub fn batch_end_all(mut batch: TxBatch) {
    close_batches(core::mem::take(&mut batch.0));
}

#[cfg(test)]
pub(crate) fn batch_open(nic: usize) -> bool {
    DOORBELL.get(nic).is_some_and(|db| db.batching())
}

/// Up to `max` frames of NIC `nic`, lent where the driver can and copied otherwise.
/// 0 if there is no such NIC or the ring is empty. Outside a batch, re-posted buffers are announced before return.
#[inline]
pub fn reap_rx(nic: usize, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
    let n = on_nic!(nic, d => d.reap_rx(max, f), else 0);
    if DOORBELL.get(nic).is_some_and(|db| !db.batching()) {
        ring(nic);
    }
    n
}

/// MAC of NIC `nic`; all-zero if there is no such NIC.
#[inline]
pub fn mac(nic: usize) -> [u8; 6] {
    on_nic!(nic, d => d.mac(), else [0u8; 6])
}

/// Runtime canary `net-no-end-ring`: the end of a batch announces nothing, so
/// a lone frame waits for the bound or the next pass.
static END_SILENT: AtomicBool = AtomicBool::new(false);

/// Arm the `net-no-end-ring` canary. Inert unless `CANARY_RUNTIME`.
pub fn set_batch_end_silent(on: bool) {
    END_SILENT.store(on && azos_limits::CANARY_RUNTIME, Ordering::Relaxed);
}

/// canary `net-kick-per-frame`: every NIC rings per frame; batches and virtio-net `NO_NOTIFY` are ignored.
pub fn set_kick_every_frame(on: bool) {
    for db in DOORBELL.iter() {
        db.set_every_frame(on);
    }
    azos_drv_virtio::virtio::net::set_kick_every_frame(on);
}

/// Ticks between looks at a transmit ring that still holds frames (`recovery::TX_LOOK_US`).
pub fn tx_look_ticks() -> u64 {
    azos_drv_api::recovery::TX_LOOK_US * azos_time::TIMER_FREQ / 1_000_000
}

/// Reap every NIC's transmit completions. `Some` is the next tick a ring that still holds frames must be looked at.
pub fn reap_tx() -> Option<u64> {
    let mut due: Option<u64> = None;
    for nic in 0..MAX_NICS {
        let d = on_nic!(nic, d => d.reap_tx(), else None);
        due = match (due, d) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    due
}

/// Arm the board Ethernet interrupt on source `line` before it is unmasked. `false` if it has none.
#[cfg(feature = "starfive")]
pub fn enable_irq(line: u32) -> bool {
    crate::dwmac::board::enable_irq(line)
}

/// Interrupt hook. `true` when `line` is a NIC's: acknowledged, receive gate open. Lock-free.
#[inline]
pub fn irq(line: u32) -> bool {
    #[cfg(feature = "starfive")]
    if crate::dwmac::board::irq(line) {
        return true;
    }
    azos_drv_virtio::virtio::net::mmio_irq(line)
}

/// MSI hook for the PCI NICs. `true` when `token` is the e1000e or igc vector
/// (acknowledged, receive causes counted). Lock-free; `false` if neither driver is built in.
#[inline]
pub fn pci_msi_irq(token: u32) -> bool {
    #[cfg(feature = "e1000e")]
    if crate::e1000e::msi_irq(token) {
        return true;
    }
    #[cfg(feature = "igc")]
    if crate::igc::msi_irq(token) {
        return true;
    }
    let _ = token;
    false
}

/// Whether an e1000e or igc NIC came up. Read after PCI bring-up binds them.
#[inline]
pub fn pci_nic_ready() -> bool {
    e1000e_ready() || igc_ready()
}

/// `true` when every NIC raises an interrupt that wakes the poller.
/// One polled NIC (USB, or any without a route) makes this `false`, as does an empty table.
pub fn irq_driven() -> bool {
    let mut any = false;
    for nic in 0..MAX_NICS {
        let irq = match backend(nic) {
            BACKEND_NONE => continue,
            BACKEND_VIRTIO => azos_drv_virtio::virtio::net::irq_driven(),
            #[cfg(feature = "starfive")]
            BACKEND_DWMAC => crate::dwmac::board::irq_driven(),
            #[cfg(feature = "e1000e")]
            BACKEND_E1000E => crate::e1000e::irq_driven(),
            #[cfg(feature = "igc")]
            BACKEND_IGC => crate::igc::irq_driven(),
            _ => false,
        };
        if !irq {
            return false;
        }
        any = true;
    }
    any
}

/// Receive interrupts taken so far, whichever NIC took them.
pub fn rx_irq_count() -> u32 {
    #[cfg(feature = "e1000e")]
    let intel = crate::e1000e::rx_irq_count();
    #[cfg(not(feature = "e1000e"))]
    let intel = 0;
    #[cfg(feature = "igc")]
    let igc = crate::igc::rx_irq_count();
    #[cfg(not(feature = "igc"))]
    let igc = 0;
    azos_drv_virtio::virtio::net::rx_irq_count().wrapping_add(intel).wrapping_add(igc)
}

/// Whether a NIC's receive interrupt is an MSI (rather than a wired line).
pub fn msi_armed() -> bool {
    #[cfg(feature = "e1000e")]
    if crate::e1000e::irq_driven() {
        return true;
    }
    #[cfg(feature = "igc")]
    if crate::igc::irq_driven() {
        return true;
    }
    azos_drv_virtio::virtio::net::msi_armed()
}

/// The number of the virtio-net NIC, when it is one of the NICs.
pub fn virtio_nic() -> Option<usize> {
    (0..MAX_NICS).find(|&nic| backend(nic) == BACKEND_VIRTIO)
}

/// Virtio-net queue counters, when that NIC is in the table.
pub fn virtio_queue_stats() -> Option<azos_drv_virtio::virtio::net::NetQueueStats> {
    virtio_nic().map(|_| azos_drv_virtio::virtio::net::queue_stats())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nics(list: &[u8]) -> [u8; MAX_NICS] {
        let mut out = [BACKEND_NONE; MAX_NICS];
        out[..list.len()].copy_from_slice(list);
        out
    }

    #[test]
    fn virtio_alone_is_nic_zero() {
        assert_eq!(pick(false, false, false, true, false), nics(&[BACKEND_VIRTIO]));
    }

    #[test]
    fn dwmac_is_board_ethernet_and_virtio_follows() {
        assert_eq!(pick(true, false, false, true, false), nics(&[BACKEND_DWMAC, BACKEND_VIRTIO]));
        assert_eq!(pick(true, false, false, false, false), nics(&[BACKEND_DWMAC]));
    }

    #[test]
    fn neither_ready_selects_none() {
        assert_eq!(pick(false, false, false, false, false), [BACKEND_NONE; MAX_NICS]);
    }

    #[test]
    fn e1000e_is_a_physical_nic_ahead_of_virtio() {
        assert_eq!(pick(false, true, false, false, false), nics(&[BACKEND_E1000E]));
        assert_eq!(pick(false, true, false, true, false), nics(&[BACKEND_E1000E, BACKEND_VIRTIO]));
        assert_eq!(pick(false, true, false, true, false), nics(&[BACKEND_E1000E, BACKEND_VIRTIO]));
    }

    #[test]
    fn igc_is_a_physical_nic_after_e1000e_and_ahead_of_virtio() {
        assert_eq!(pick(false, false, true, false, false), nics(&[BACKEND_IGC]));
        assert_eq!(pick(false, false, true, true, false), nics(&[BACKEND_IGC, BACKEND_VIRTIO]));
        assert_eq!(pick(false, true, true, true, false), nics(&[BACKEND_E1000E, BACKEND_IGC, BACKEND_VIRTIO]));
        assert_eq!(pick(false, true, true, true, false), nics(&[BACKEND_E1000E, BACKEND_IGC, BACKEND_VIRTIO]));
    }

    #[test]
    fn an_unnumbered_nic_is_refused_not_a_panic() {
        assert_eq!(submit(MAX_NICS, &[0u8; 60]), Err(NetError::NotReady));
        assert_eq!(reap_rx(MAX_NICS + 7, 4, &mut |_| {}), 0);
        assert_eq!(mac(MAX_NICS), [0u8; 6]);
    }

    #[test]
    fn usb_follows_the_nics_probed_at_boot() {
        assert_eq!(pick(false, false, false, false, true), nics(&[BACKEND_USB]));
        assert_eq!(pick(false, false, false, true, true), nics(&[BACKEND_VIRTIO, BACKEND_USB]));
        assert_eq!(pick(false, true, false, true, true), nics(&[BACKEND_E1000E, BACKEND_VIRTIO, BACKEND_USB]));
        assert_eq!(pick(true, true, true, true, true).iter().filter(|b| **b != BACKEND_NONE).count(), 5, "the table holds every backend at once");
    }
}
