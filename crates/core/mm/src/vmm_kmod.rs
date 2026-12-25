// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Megapages over the pool are split at boot, before other CPUs run, so a load never replaces a live leaf and no ISA needs break-before-make.
//! Pages stay read-write and not executable until `kmod_set_exec`. The RAM map is the only mapping, so sealed text has no writable alias.

use super::vmm_boot::keep_global;
use super::*;

static POOL: AtomicUsize = AtomicUsize::new(0);
static POOL_LEN: AtomicUsize = AtomicUsize::new(0);

fn leaf0(kpt: usize, va: usize) -> Option<u64> {
    leaf(kpt, va).and_then(|(level, w)| (level == 0).then_some(w))
}

/// Boot, once, before the secondaries. `word` picks the frames. `None` if the pool exists or the RAM map is not 4 KiB RW leaves.
pub fn kmod_pool_init(bytes: usize, word: Option<u64>) -> Option<(usize, usize)> {
    let pages = bytes.div_ceil(PAGE_SIZE);
    if pages == 0 || POOL.load(Ordering::Acquire) != 0 {
        return None;
    }
    let pa = match word {
        Some(w) => pmm::alloc_contiguous_at(pages, w),
        None => pmm::alloc_contiguous(pages),
    }
    .ok()?;
    let va = crate::addr::phys_to_virt(pa.as_usize());
    let len = pages * PAGE_SIZE;
    let kpt = kernel_pagetable();
    let ok = split_mega_range(va, va + len) == 0
        && (0..pages).all(|i| {
            leaf0(kpt, va + i * PAGE_SIZE).is_some_and(|w| {
                let perms = ARCH.pte_perms(w);
                perms.write && !perms.exec && !perms.user
            })
        });
    if !ok {
        pmm::free_run(pa, pages);
        return None;
    }
    ARCH.flush_tlb_all();
    POOL_LEN.store(len, Ordering::Relaxed);
    POOL.store(va, Ordering::Release);
    Some((va, len))
}

pub fn kmod_pool() -> Option<(usize, usize)> {
    let va = POOL.load(Ordering::Acquire);
    (va != 0).then(|| (va, POOL_LEN.load(Ordering::Relaxed)))
}

/// `false` leaves the pool unchanged. Executable pages are cleaned and instruction-synced before return. Never writable and executable together.
pub fn kmod_set_exec(start: usize, end: usize, exec: bool) -> bool {
    let Some((pool, len)) = kmod_pool() else { return false };
    if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 || start >= end || start < pool || end > pool + len {
        return false;
    }
    let kpt = kernel_pagetable();
    let mut va = start;
    while va < end {
        let (Some(old), Ok(p)) = (leaf0(kpt, va), walk(kpt, va, false)) else { return false };
        let mut perms = ARCH.pte_perms(old);
        perms.write = !exec;
        perms.exec = exec;
        let Ok(new) = ARCH.pte_make_leaf(ARCH.pte_phys(old), perms, 0) else { return false };
        // The same frame and memory type: a change of permissions alone needs no break-before-make.
        pt_put(p, new | keep_global(old));
        let Some(back) = leaf0(kpt, va).map(|w| ARCH.pte_perms(w)) else { return false };
        if back.exec != exec || back.write == exec {
            return false;
        }
        crate::shoot::kernel_page(va);
        va += PAGE_SIZE;
    }
    if exec {
        // SAFETY: the range is mapped and readable; cleaning writes nothing.
        unsafe { ARCH.dcache_clean(start, end - start) };
        crate::shoot::code();
    }
    true
}

pub fn kmod_exec_pages() -> usize {
    let Some((pool, len)) = kmod_pool() else { return 0 };
    let kpt = kernel_pagetable();
    (0..len / PAGE_SIZE).filter(|i| leaf0(kpt, pool + i * PAGE_SIZE).is_some_and(|w| ARCH.pte_perms(w).exec)).count()
}
