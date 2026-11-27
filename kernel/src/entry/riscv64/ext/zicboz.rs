// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Zicboz zero-fill self-check on QEMU (`BOOT_SELFTESTS`).

#[cfg(all(feature = "qemu", feature = "boot-selftests"))]
use azos_records::kprintln;

/// Canary (QEMU, `BOOT_SELFTESTS`): a poisoned page must come back all zero after free and first-fit realloc.
/// After `kheap::init`, not `pmm::init`: an earlier alloc would change the frames `vmm::init` takes.
#[inline(always)]
pub(crate) fn selfcheck() {
    #[cfg(all(feature = "qemu", feature = "boot-selftests"))]
    {
        use azos_arch::mmu::PAGE_SIZE;
        let ok = (|| -> Option<bool> {
            let p = azos_mm::pmm::alloc_page().ok()?;
            let addr = p.as_usize();
            unsafe { core::ptr::write_bytes(addr as *mut u8, 0xAA, PAGE_SIZE) };
            azos_mm::pmm::free_page(p).ok()?;
            let again = azos_mm::pmm::alloc_page().ok()?;
            let same_page = again.as_usize() == addr;
            let bytes = unsafe {
                core::slice::from_raw_parts(again.as_usize() as *const u8, PAGE_SIZE)
            };
            let all_zero = bytes.iter().all(|&b| b == 0);
            let _ = azos_mm::pmm::free_page(again);
            Some(same_page && all_zero)
        })().unwrap_or(false);
        // `FAILED:` is what `QEMU_FAIL_RE` matches, so a broken zero-fill fails every QEMU scenario.
        if ok {
            kprintln!("[MM] Zicboz zero-fill self-check: PASS");
        } else {
            azos_records::kerr!("[MM] Zicboz zero-fill self-check FAILED: reallocated page \
                       was not all zero");
        }

        const BENCH_PAGES: usize = 32;
        let mut held: [Option<azos_mm::addr::PhysAddr>; BENCH_PAGES] = [None; BENCH_PAGES];
        let mut filled = 0usize;
        while filled < BENCH_PAGES {
            match azos_mm::pmm::alloc_page() {
                Ok(p) => { held[filled] = Some(p); filled += 1; }
                Err(_) => break,
            }
        }
        for slot in held.iter().take(filled) {
            if let Some(p) = slot { let _ = azos_mm::pmm::free_page(*p); }
        }
        let bench_start = azos_arch::fp::rdcycle();
        for slot in held.iter_mut().take(filled) {
            *slot = azos_mm::pmm::alloc_page().ok();
        }
        let bench_end = azos_arch::fp::rdcycle();
        for slot in held.iter().take(filled) {
            if let Some(p) = slot { let _ = azos_mm::pmm::free_page(*p); }
        }
        kprintln!("[MM] Zicboz zero-fill bench: {} pages, {} cycles ({} cycles/page)",
            filled, bench_end - bench_start,
            if filled > 0 { (bench_end - bench_start) / filled as u64 } else { 0 });
    }
}
