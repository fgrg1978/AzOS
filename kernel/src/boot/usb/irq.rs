// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interrupt of each xHCI on PCI (`azos_usb::xhci::vector`): MSI-X, or MSI. The handler takes no lock.
//! A controller of the device tree is polled: the hardware bus gives a line's number without the interrupt controller it belongs to.

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_drvkit::Mmio as _;
use azos_usb::usbcore::Usb;
use azos_usb::xhci::regs::IMAN_IP;
use azos_usb::xhci::vector::{Health, Message, Seen, Vector, Watch};
use azos_usb::HC_MAX;

use super::kregs;

static VECTORS: [Vector; HC_MAX] = [const { Vector::new() }; HC_MAX];
/// Addresses [`cut`] writes: the controller's IMAN, and its [`Message::mask_at`]. 0: none.
static IMAN: [AtomicUsize; HC_MAX] = [const { AtomicUsize::new(0) }; HC_MAX];
#[cfg(feature = "pci")]
static MASK: [AtomicUsize; HC_MAX] = [const { AtomicUsize::new(0) }; HC_MAX];
/// Lost interrupts of one controller the console tells one by one.
const LOST_LOGGED_MAX: u32 = 8;

/// Program one message of `f`, whose BARs are mapped at `bars`. `None`: the machine has no route for it, or its DMA domain refuses the doorbell.
#[cfg(feature = "pci")]
pub(super) fn message<C, R>(
    cfg: &mut C,
    f: &azos_pci::FunctionInfo,
    bars: &[usize],
    domain: &dyn azos_dma::DmaDomain,
    route: &mut R,
) -> Option<Message>
where
    C: azos_pci::ConfigSpace,
    R: azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute,
{
    let msix = f.msix.filter(|m| m.table_size >= 1).and_then(|m| Some((m, *bars.get(m.table_bar as usize).filter(|&&b| b != 0)?)));
    if (msix.is_none() && f.msi.is_none()) || !route.prepare(1) {
        return None;
    }
    let (addr, data) = match domain.message(route.target(0)) {
        Ok(message) => message,
        Err(e) => {
            azos_records::kwarn!("[USB] xHCI {}: polled, its DMA domain refused the interrupt doorbell: {:?}", f.bdf, e);
            return None;
        }
    };
    let token = route.isr_token(0);
    if let Some((m, bar)) = msix {
        let table = kregs(bar);
        let control = m.table_offset as usize + azos_pci::msix_table_entry_offset(0) as usize + 12;
        if !azos_pci::program_msix_entry(&table, &m, 0, addr, data, false) {
            return None;
        }
        // The entry is in the device before its message is enabled.
        let _ = table.read32(control);
        azos_pci::msix_set_enable(cfg, f.bdf, &m, true);
        return azos_pci::msix_is_enabled(cfg, f.bdf, &m).then_some(Message { token, mask_at: bar + control });
    }
    let m = f.msi?;
    (azos_pci::program_msi(cfg, f.bdf, &m, addr, data) && azos_pci::msi_is_enabled(cfg, f.bdf, &m))
        .then_some(Message { token, mask_at: 0 })
}

/// Before controller `k` starts.
pub(super) fn arm(k: usize, m: Message) {
    #[cfg(feature = "pci")]
    MASK[k].store(m.mask_at, Ordering::Release);
    VECTORS[k].arm(m.token);
}

/// Controller `k` did not start.
pub(super) fn disarm(k: usize) {
    VECTORS[k].disarm();
}

/// Controller `k` runs, and has its IMAN at `iman`.
pub(super) fn started(k: usize, iman: usize) {
    IMAN[k].store(iman, Ordering::Release);
}

/// Interrupt context. `token`: what the interrupt controller reports. `None`: not a USB controller's. Otherwise the `usb` task is woken, and `true` when there is one.
#[cfg(feature = "pci")]
pub(crate) fn msi(token: u32) -> Option<bool> {
    let (k, act) = VECTORS.iter().enumerate().find_map(|(k, v)| Some((k, v.fire(token)?)))?;
    if act == azos_usb::xhci::vector::Act::Cut {
        cut(k);
    }
    super::usb_kick();
    Some(super::usb_started())
}

/// Off at the device, by both of its switches.
fn cut(k: usize) {
    let iman = IMAN[k].load(Ordering::Acquire);
    if iman != 0 {
        kregs(iman).write32(0, IMAN_IP);
    }
    #[cfg(feature = "pci")]
    match MASK[k].load(Ordering::Acquire) {
        0 => {}
        mask => kregs(mask).write32(0, azos_pci::MSIX_VECTOR_CTRL_MASK),
    }
}

/// The turn of controller `k` starts.
pub(super) fn turn(k: usize) -> Seen {
    VECTORS[k].turn()
}

/// After the turn: a controller whose interrupts stopped, or never stop, is polled from now on.
pub(super) fn judge<R, M, C>(k: usize, watch: &mut Watch, usb: &mut Usb<'static, R, M, C>, seen: Seen, ran_out: bool)
where
    R: azos_usb::hw::Regs,
    M: azos_usb::hw::Memory,
    C: azos_usb::hw::Clock,
{
    let why = match watch.turn(seen, ran_out, usb.found_events()) {
        Health::Fine => return,
        Health::Lost => {
            if watch.lost <= LOST_LOGGED_MAX {
                azos_records::kwarn!("[USB] controller {}: an event waited and its interrupt did not come ({} so far)", k, watch.lost);
            }
            return;
        }
        Health::Dead => "its interrupts stopped",
        Health::Storm => "it interrupts without an event",
    };
    VECTORS[k].stop();
    cut(k);
    usb.irq_off();
    azos_records::kwarn!("[USB] controller {}: {}: polled every {} ms from now on", k, why, azos_limits::USB_POLL_MS);
}
