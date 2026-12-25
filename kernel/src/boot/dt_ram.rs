// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the boot does with the RAM map of a device tree. The page allocator and the direct map take one span:
//! the holes between its banks and the ranges the firmware keeps leave them here.

use azos_arch::PAGE_SIZE;
use azos_dtb::BootMemMap;
use azos_records::kprintln;

use super::early::halt;

type Span = (usize, usize);

/// The RAM map and the span the boot took from it, once the frame descriptors are placed. One bank where no tree gives a map.
pub(crate) static RAM_MAP: azos_sync::SpinLock<(BootMemMap, (u64, u64))> = azos_sync::SpinLock::new((BootMemMap::EMPTY, (0, 0)));

/// The span as one bank: this machine's RAM map is not a tree's.
pub(super) fn without_tree(start: usize, size: usize) {
    let mut g = RAM_MAP.lock();
    g.0.add_ram(PAGE_SIZE as u64, start as u64, size as u64);
    g.1 = wide((start, start.saturating_add(size)));
}

fn wide(s: Span) -> (u64, u64) {
    (s.0 as u64, s.1 as u64)
}

fn meets(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// Fill `map` from the tree, or halt: a tree that cannot say which RAM the firmware keeps cannot be booted on.
/// `fallback` is the RAM `(base, size)` assumed when the tree names none.
pub(super) fn read(fw_table: usize, map: &mut BootMemMap, fallback: Option<Span>) {
    // SAFETY: the tree `early_main` parsed, through the boot's own mapping; every read is bounded by its header.
    if let Err(why) = unsafe { azos_dtb::dtb_mem_map(fw_table as *const u8, PAGE_SIZE as u64, map) } {
        azos_records::kerr!("[MM] FAILED: refused the device tree's memory map: {:?}", why);
        halt();
    }
    if let Some((base, size)) = fallback {
        map.add_ram(PAGE_SIZE as u64, base as u64, size as u64);
    }
    if map.dropped_ram() != 0 {
        azos_records::kwarn!("[MM] {} MiB of RAM the device tree names not used", map.dropped_ram() >> 20);
    }
}

/// `start + size` from the image's bank up: the RAM below it is the allocator's reserved prefix in any case.
/// Halts when no bank holds the image.
pub(super) fn from_image_bank(map: &BootMemMap, start: usize, size: usize, image: Span) -> Span {
    let Some(bank) = map.bank_of(image.0 as u64, image.1 as u64) else {
        azos_records::kerr!("[MM] FAILED: no RAM bank of the device tree holds the kernel image {:#x}..{:#x}", image.0, image.1);
        halt();
    };
    let lo = start.max(bank.0 as usize);
    if map.ram().iter().any(|b| *b != bank && b.1 <= lo as u64 && b.1 > start as u64) {
        azos_records::kwarn!("[MM] RAM below {:#x}, the kernel image's bank, not used", lo);
    }
    (lo, start.saturating_add(size).saturating_sub(lo))
}

/// The size of the span from `start` the boot can describe, and where its boot tables and frame descriptors go.
pub(super) fn place_tables(map: &BootMemMap, start: usize, size: usize, image: Span, dtb: Option<Span>) -> Span {
    let page = |a: usize| a.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let dtb = dtb.map_or((0, 0), |(s, e)| (s & !(PAGE_SIZE - 1), page(e)));
    if map.no_map().iter().any(|&r| meets(r, wide(image)) || meets(r, wide(dtb))) {
        azos_records::kerr!("[MM] FAILED: a no-map range of the device tree covers the kernel image or the tree itself");
        halt();
    }
    let need = |span: u64| {
        // Two level-2 tables a gigabyte at most (aarch64's `pmm_floor`), and its partial ends.
        let boot_tables = 2 * ((span >> 30) as usize + 2) * PAGE_SIZE;
        (azos_mm::frame::table_bytes(span as usize / PAGE_SIZE) + boot_tables) as u64
    };
    let limit = start.saturating_add(size) as u64;
    let Some((end, at)) = map.fit(start as u64, limit, wide(image), wide(dtb), need) else {
        azos_records::kerr!("[MM] FAILED: no room for the frame descriptors after the kernel image {:#x}..{:#x}: \
                             its RAM bank ends or is reserved", image.0, image.1);
        halt();
    };
    let left_out = map.top_below(limit).map_or(0, |top| top - end);
    if left_out != 0 {
        azos_records::kwarn!("[MM] RAM above {:#x} not used: its frame descriptors do not fit in the kernel image's bank", end);
    }
    *RAM_MAP.lock() = (*map, (start as u64, end));
    (end as usize - start, at as usize)
}

/// Bytes of RAM in the span.
pub(super) fn ram_bytes(map: &BootMemMap, start: usize, size: usize) -> usize {
    let mut n = size;
    map.holes(start as u64, start.saturating_add(size) as u64, |s, e| n -= (e - s) as usize);
    n
}

/// The part of the span in the bank that holds `range`, `(0, 0)` when none does.
pub(super) fn bank_holding(map: &BootMemMap, start: usize, size: usize, range: Span) -> Span {
    map.bank_of(range.0 as u64, range.1 as u64)
        .map_or((0, 0), |b| (start.max(b.0 as usize), start.saturating_add(size).min(b.1 as usize)))
}

/// Right after `pmm::init`, before anything allocates.
pub(super) fn reserve(map: &BootMemMap, start: usize, size: usize) {
    let span = wide((start, start + size));
    if canary!("fdt-ram-map-skip") {
        return;
    }
    let mut holes = 0;
    map.holes(span.0, span.1, |s, e| {
        azos_mm::pmm::reserve_range(s as usize, (e - s) as usize);
        holes += e - s;
    });
    let mut kept = 0;
    for (s, e) in azos_dtb::ranges_in(map.reserved(), span) {
        azos_mm::pmm::reserve_range(s as usize, (e - s) as usize);
        kept += e - s;
    }
    kprintln!("[MM] Device tree RAM: {} bank(s), {} KiB of holes, {} KiB kept by the firmware",
        azos_dtb::ranges_in(map.ram(), span).count(), holes >> 10, kept >> 10);
}

/// Between `vmm::init` and the table going live. A `no-map` range left mapped lets the CPU read ahead into memory the
/// firmware protects, and a hole may be a device. Returns the first address still mapped.
pub(super) fn unmap(map: &BootMemMap, start: usize, size: usize) -> Option<usize> {
    if canary!("fdt-ram-map-skip") {
        return None;
    }
    let kpt = azos_mm::vmm::kernel_pagetable();
    let mut left = None;
    let mut cut = |s: u64, e: u64| {
        let (s, e) = (azos_mm::addr::phys_to_virt(s as usize), azos_mm::addr::phys_to_virt(e as usize));
        azos_mm::vmm::unmap_kernel_range(kpt, s, e);
        // A whole megapage goes at once; only the split at an edge can fail.
        left = left.or([s, e - PAGE_SIZE].into_iter().find(|&va| azos_mm::vmm::translate(kpt, va).is_some()));
    };
    let span = wide((start, start + size));
    map.holes(span.0, span.1, &mut cut);
    azos_dtb::ranges_in(map.no_map(), span).for_each(|(s, e)| cut(s, e));
    left
}

#[cfg(feature = "ktest")]
mod ktests {
    use super::*;
    use azos_mm::frame::F_RESERVED;

    // Read back from the allocator and the page table. Canary `fdt-ram-map-skip`: the boot applies nothing.
    // A tree with one bank and nothing reserved leaves nothing to check; riscv64's firmware reserves itself.
    azos_ktest::ktest! {
        fn mm_fdt_ram_map() {
            if !cfg!(feature = "fw-device-tree") {
                return Ok(());
            }
            let (map, span) = *RAM_MAP.lock();
            if span.1 == 0 {
                return Err("the boot recorded no RAM map");
            }
            let kpt = azos_mm::vmm::kernel_pagetable();
            let (mut usable, mut mapped) = (false, false);
            let mut check = |s: u64, e: u64, unmapped: bool| {
                for pa in (s as usize..e as usize).step_by(PAGE_SIZE) {
                    usable |= azos_mm::pmm::frame_state(pa).is_some_and(|f| f != F_RESERVED);
                    mapped |= unmapped && azos_mm::vmm::translate(kpt, azos_mm::addr::phys_to_virt(pa)).is_some();
                }
            };
            map.holes(span.0, span.1, |s, e| check(s, e, true));
            azos_dtb::ranges_in(map.reserved(), span).for_each(|(s, e)| check(s, e, false));
            azos_dtb::ranges_in(map.no_map(), span).for_each(|(s, e)| check(s, e, true));
            if usable {
                Err("a frame outside RAM, or one the firmware keeps, can be allocated")
            } else if mapped {
                Err("the direct map covers a hole or a no-map range")
            } else {
                Ok(())
            }
        }
    }
}
