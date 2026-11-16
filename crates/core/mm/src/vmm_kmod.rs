// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The module pool of a kernel that loads `.az` driver modules into ring 0
//! (Kconfig `AZ_MODULES_KERNEL`, Documentation/design/az-modules.md).
//!
//! Contiguous RAM taken at boot and reached only through the RAM map, whose
//! megapages over it are split then, before any other CPU runs: a leaf of a
//! live block is never replaced afterwards, so no ISA needs a
//! break-before-make sequence at load time. Its pages are read-write and not
//! executable; [`kmod_set_exec`] flips a module's text to read-execute once
//! it is written, and back at unload. The RAM map is the frames' only
//! mapping, so a sealed text has no writable alias.

use super::vmm_boot::keep_global;
use super::*;

static POOL: AtomicUsize = AtomicUsize::new(0);
static POOL_LEN: AtomicUsize = AtomicUsize::new(0);

fn leaf_ptr(kpt: usize, va: usize) -> Option<*mut u64> {
    if leaf_level(kpt, va) != Some(0) {
        return None;
    }
    walk(kpt, va, false).ok()
}

/// Reserve the pool: `bytes` of contiguous RAM, every page a 4 KiB leaf of
/// the RAM map, read-write, not executable and zeroed. Boot, once, before
/// the secondaries. Its address and length.
pub fn kmod_pool_init(bytes: usize) -> Option<(usize, usize)> {
    let pages = bytes.div_ceil(PAGE_SIZE);
    if pages == 0 || POOL.load(Ordering::Acquire) != 0 {
        return None;
    }
    let pa = pmm::alloc_contiguous(pages).ok()?;
    let va = crate::addr::phys_to_virt(pa.as_usize());
    let len = pages * PAGE_SIZE;
    let kpt = kernel_pagetable();
    let ok = split_mega_range(va, va + len) == 0
        && (0..pages).all(|i| {
            leaf_ptr(kpt, va + i * PAGE_SIZE).is_some_and(|p| {
                // SAFETY: a valid level-0 leaf of the kernel's own table.
                let perms = ARCH.pte_perms(unsafe { core::ptr::read_volatile(p) });
                perms.write && !perms.exec && !perms.user
            })
        });
    if !ok {
        let _ = pmm::free_run(pa, pages);
        return None;
    }
    // SAFETY: `len` bytes of RAM this call owns, mapped read-write above.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, len) };
    ARCH.flush_tlb_all();
    POOL_LEN.store(len, Ordering::Relaxed);
    POOL.store(va, Ordering::Release);
    Some((va, len))
}

/// The pool `(address, bytes)`, once reserved.
pub fn kmod_pool() -> Option<(usize, usize)> {
    let va = POOL.load(Ordering::Acquire);
    (va != 0).then(|| (va, POOL_LEN.load(Ordering::Relaxed)))
}

/// Pages `[start, end)` of the pool to read-execute (`exec`) or back to
/// read-write and not executable: each leaf rewritten and read back, every
/// CPU's TLB entry for it shot down. Made executable, the range's data cache
/// lines are cleaned and every CPU's instruction fetch synchronised before
/// this returns. Never writable and executable at once. `false`, with
/// nothing changed, for a range outside the pool or not page-aligned.
pub fn kmod_set_exec(start: usize, end: usize, exec: bool) -> bool {
    let Some((pool, len)) = kmod_pool() else { return false };
    if start % PAGE_SIZE != 0 || end % PAGE_SIZE != 0 || start >= end || start < pool || end > pool + len {
        return false;
    }
    let kpt = kernel_pagetable();
    let mut va = start;
    while va < end {
        let Some(p) = leaf_ptr(kpt, va) else { return false };
        // SAFETY: a valid level-0 leaf of the kernel's own table.
        let old = unsafe { core::ptr::read_volatile(p) };
        let mut perms = ARCH.pte_perms(old);
        perms.write = !exec;
        perms.exec = exec;
        let Ok(new) = ARCH.pte_make_leaf(ARCH.pte_phys(old), perms, 0) else { return false };
        // SAFETY: the same leaf, its frame and memory type kept; a change of
        // permissions alone needs no break-before-make.
        unsafe { crate::pt::pt_set(p, new | keep_global(old)) };
        // SAFETY: as above, read back.
        let back = ARCH.pte_perms(unsafe { core::ptr::read_volatile(p) });
        if back.exec != exec || back.write == exec {
            return false;
        }
        ARCH.flush_tlb_page_all(va);
        va += PAGE_SIZE;
    }
    if exec {
        // SAFETY: the range is mapped and readable; cleaning writes nothing.
        unsafe { ARCH.dcache_clean(start, end - start) };
        ARCH.icache_sync_all();
    }
    true
}
