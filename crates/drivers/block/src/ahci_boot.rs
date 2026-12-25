// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`attach_ahci`] runs from PCI bring-up before `blkdev::init`, so the disk is the block device the FAT32 mount reads.
//! No MSI, or no route, leaves the driver polled. [`wire_ahci_irq`] runs once the scheduler exists, so a waiter sleeps until the MSI.

use azos_records::kprintln;
use azos_drv_virtio::virtio::pci::msix_selftest::{map_bars, settle, Lease, MsiRoute};

/// The AHCI base address register (ABAR): BAR 5 of the function.
const ABAR: usize = 5;

/// Attach controller `f`. `route` delivers its MSI. `dma_mask` is how high its DMA reaches. A refusal leaves the block device unchanged. `true`: a disk is up.
pub fn attach_ahci<C, R>(
    cfg: &mut C,
    f: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut R,
    dma_mask: u64,
) -> bool
where
    C: azos_pci::ConfigSpace,
    R: MsiRoute,
{
    let bars = match map_bars(cfg, f, window) {
        Ok(b) => b,
        Err(e) => {
            kprintln!("[AHCI] controller {} not used: {:?}", f.bdf, e);
            return false;
        }
    };
    let abar = bars[ABAR];
    if abar == 0 {
        kprintln!("[AHCI] controller {} not used: BAR {} is not a memory BAR", f.bdf, ABAR);
        return false;
    }
    let mut route = Lease::new(route, R::release_quiesced).disarmed_by(&crate::ahci::disarm);
    // One MSI, programmed before the HBA's interrupts are enabled (the driver enables them last).
    let token = f.msi.and_then(|msi| {
        if !route.prepare(1) {
            return None;
        }
        let (addr, data) = match azos_dma::registry::domain_for(Some(f.bdf.requester_id())).message(route.target(0)) {
            Ok(message) => message,
            Err(e) => {
                kprintln!("[AHCI] controller {} polled: its DMA domain refused the MSI doorbell: {:?}", f.bdf, e);
                return None;
            }
        };
        (azos_pci::program_msi(cfg, f.bdf, &msi, addr, data) && azos_pci::msi_is_enabled(cfg, f.bdf, &msi))
            .then(|| route.isr_token(0))
    });
    if token.is_some() {
        route.running();
    }
    let abar_len = f.bar_len(ABAR as u8);
    // SAFETY: `abar` is BAR 5 of the function, mapped by `map_bars` above for the life of the kernel over at least `abar_len` bytes.
    let up = match unsafe { crate::ahci::attach(abar, abar_len, dma_mask, Some(f.bdf.requester_id()), token) } {
        Ok(()) => true,
        Err(e) => {
            kprintln!("[AHCI] controller {} not used: {:?}", f.bdf, e);
            false
        }
    };
    settle(&mut route, cfg, f, up);
    up
}

/// Let the AHCI driver's waiters sleep. A no-op without a controller.
pub fn wire_ahci_irq() {
    if !crate::ahci::active() {
        return;
    }
    crate::ahci::enable_irq_sleep();
    kprintln!("[AHCI] completions by {}",
        if crate::ahci::irq_mode() { "interrupt" } else { "polling (no MSI route)" });
}
