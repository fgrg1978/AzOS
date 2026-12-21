// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Attach before `blkdev::init`, so this controller is the boot block device. `wire_nvme_irq` runs once the scheduler exists; no MSI route stays polled.

use azos_records::kprintln;

/// Attach `f`. `route` delivers its MSI-X (admin queue and one per I/O queue: each hart's IMSIC file, each CPU's local APIC, the ITS's boot collection).
/// `dma_mask` is the hardware bus's record of how high DMA reaches; `cpus` bounds the I/O queue pairs. A refusal is a line, and the block device stays virtio-blk.
/// `true` only when this function is the controller now driven.
pub fn attach_nvme<C, R>(
    cfg: &mut C,
    f: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut R,
    dma_mask: u64,
    cpus: usize,
) -> bool
where
    C: azos_pci::ConfigSpace,
    R: crate::nvme::QueueRoute,
{
    match crate::nvme::attach(cfg, f, window, route, dma_mask, cpus) {
        Ok(()) => true,
        Err(e) => {
            kprintln!("[NVME] controller {} not used: {:?}", f.bdf, e);
            false
        }
    }
}

pub fn wire_nvme_irq() {
    if !crate::nvme::active() {
        return;
    }
    crate::nvme::enable_irq_sleep();
    kprintln!("[NVME] completions by {}",
        if crate::nvme::irq_mode() { "interrupt" } else { "polling (no MSI-X route)" });
}

/// 64 sectors (32 KiB, eight pages: PRP1 and a seven-entry list) from the FAT region, against single-sector reads (one page, no list). Alike pages prove nothing, so the line counts the ones that differ.
/// Read-only. With `nvme-prp-canary` the list pointer is wrong and this must say `FAIL`.
pub fn nvme_prp_selftest() {
    const FIRST: u64 = 32;
    const N: usize = 64;
    if crate::blkdev::capacity_sectors() < FIRST + N as u64 {
        return;
    }
    let mut big = alloc::vec![0u8; N * 512];
    if crate::blkdev::read_quiet(FIRST, N as u32, &mut big).is_err() {
        kprintln!("[NVME] prp selftest FAIL: the {}-sector read failed", N);
        return;
    }
    let mut one = [0u8; 512];
    for i in 0..N {
        if crate::blkdev::read_quiet(FIRST + i as u64, 1, &mut one).is_err() {
            kprintln!("[NVME] prp selftest FAIL: single read of sector {} failed", FIRST + i as u64);
            return;
        }
        if big[i * 512..(i + 1) * 512] != one {
            kprintln!("[NVME] prp selftest FAIL: sector {} differs between the list read and the single read",
                FIRST + i as u64);
            return;
        }
    }
    let distinct = (1..N * 512 / 4096).filter(|&p| big[p * 4096..(p + 1) * 4096] != big[(p - 1) * 4096..p * 4096]).count();
    kprintln!("[NVME] prp selftest PASS: {} sectors in {} pages over a PRP list match {} single reads, {} of {} pages differ from their predecessor",
        N, N * 512 / 4096, N, distinct, N * 512 / 4096 - 1);
}
