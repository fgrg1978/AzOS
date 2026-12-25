// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The MSI-X tables of the functions ring 3 may drive: the kernel writes them, where the boot found them. A function answers its
//! own configuration space, so nothing of a table is read from it again.

use azos_drv_bus::hwbus::{self, Handle};
use azos_drvkit::Window;
use azos_pci::{Bdf, MsixInfo};

use super::pci::RunningConfig;

#[derive(Clone, Copy)]
struct Table {
    bdf: Bdf,
    device: Handle,
    msix: MsixInfo,
    /// The BAR that holds the table, of which only the table's pages are mapped.
    bar: usize,
}

/// Held while an entry is written, and while the writer asks whether its binding still stands.
static TABLES: azos_sync::SpinLock<[Option<Table>; azos_limits::PCI_MAX_FUNCTIONS]> =
    azos_sync::SpinLock::new([None; azos_limits::PCI_MAX_FUNCTIONS]);

/// Record the table of the function `bdf`, the device `h` of the bus, when its BAR is nobody else's registers. After every
/// function's BARs are known, once.
pub(super) fn note(h: Handle, bdf: Bdf, msix: MsixInfo) {
    let Some((bar, _)) = hwbus::with(|b| b.sound_window(h, msix.table_bar as usize)) else { return };
    let page = azos_arch::PAGE_SIZE as u64;
    let first = bar + msix.table_offset as u64;
    let start = first - first % page;
    let end = first + msix.table_size as u64 * azos_pci::MSIX_TABLE_ENTRY_SIZE as u64;
    if !super::map_mmio_region(start as usize, (end - start).div_ceil(page) as usize * page as usize) {
        return;
    }
    if let Some(t) = TABLES.lock().iter_mut().find(|t| t.is_none()) {
        *t = Some(Table { bdf, device: h, msix, bar: bar as usize });
    }
}

/// What a ring-3 driver of a function needs of the kernel: its registers answer from the first map, and its messages are written.
pub(super) fn install() {
    azos_ipc::mmio_cap::set_device_opener(|dev| {
        let there = super::dma::with_function(dev, super::pci::decode_on).unwrap_or(true);
        if !there {
            super::hwbus::device_gone(Handle(dev));
        }
        there
    });
    azos_ipc::msi_bind::set_table_hooks(azos_ipc::msi_bind::Hooks { allowed: || super::dma::ring3_msi_allowed(true), vectors, program, mask });
}

fn with_table<R>(rid: u16, f: impl FnOnce(&Table) -> R) -> Option<R> {
    TABLES.lock().iter().flatten().find(|t| t.bdf.requester_id() == u32::from(rid)).map(f)
}

fn registers(t: &Table) -> Window {
    // SAFETY: `note` mapped the pages of the table for the kernel's life, and `azos_pci` writes only entries of it.
    unsafe { Window::new(t.bar) }
}

fn vectors(rid: u16) -> (u16, u16) {
    let Some((entries, h)) = with_table(rid, |t| (t.msix.table_size, t.device)) else { return (0, 0) };
    let Some(dev) = hwbus::with(|b| b.get(h).map(|s| s.dev)) else { return (0, 0) };
    let ceiling = azos_topology::peek().map_or(azos_topology::types::DEVICE_VECTORS_DEFAULT, |t| t.vector_ceiling(|p| dev.matches(p)));
    (entries, ceiling)
}

fn program(rid: u16, k: u16, (address, data): (u64, u32), live: &dyn Fn() -> bool) -> bool {
    with_table(rid, |t| {
        live() && azos_pci::arm_msix(&mut RunningConfig, &registers(t), t.bdf, &t.msix, k, address, data)
    }).unwrap_or(false)
}

fn mask(rid: u16, k: u16, gone: &dyn Fn() -> bool) {
    with_table(rid, |t| {
        if gone() {
            azos_pci::mask_msix_entry(&registers(t), &t.msix, k, true);
        }
    });
}
