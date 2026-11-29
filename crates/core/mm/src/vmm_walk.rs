// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

pub(crate) fn walk(pt_phys: usize, vaddr: usize, alloc: bool) -> KResult<*mut u64> {
    walk_charged(pt_phys, vaddr, alloc, false)
}

fn walk_charged(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<*mut u64> {
    walk_level(pt_phys, vaddr, alloc, promised).map(|(p, _)| p)
}

/// 0 for a 4 KiB leaf. Above that, a block leaf the walk does not descend.
/// `promised` with `alloc`: a table for a reserved page comes from the Domain whatever its limit says ([`TableCharge::Promised`]).
pub(crate) fn walk_level(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<(*mut u64, usize)> {
    let mut pt = pt_phys;
    // An allocating walk on a user root shadows the kernel root and refuses a shared table: a leaf under a pushed link would map in every address space.
    let mut kt = if alloc { writer_shadow_root(pt_phys) } else { 0 };

    for level in (1..=root_level()).rev() {
        let vpn = ARCH.vpn(vaddr, level);

        let pte_ptr = (crate::addr::phys_to_virt(pt + vpn * 8)) as *mut u64;
        // Atomic load: the acquire fence below pairs with the push's release CAS.
        let pte = if level == 1 { l1_load(pt_word(pt, vpn)) } else { pt_word(pt, vpn).load(Ordering::Relaxed) };

        if ARCH.pte_is_valid(pte) {
            // A leaf is the answer. Its physical address is not a table.
            if ARCH.pte_is_leaf(pte, level) {
                return Ok((pte_ptr, level));
            }
            let child = ARCH.pte_phys(pte);
            if kt != 0 {
                // Pairs with the push's release CAS: a link read here makes the kernel word it was copied from visible below.
                core::sync::atomic::fence(Ordering::Acquire);
                kt = kernel_shadow_step(kt, vpn, level, child)?;
            }
            pt = child;
        } else {
            if !alloc {
                return Err(KernelError::NotMapped);
            }
            // Charged to whoever owns `pt_phys`.
            let new_pt = alloc_table(pt_phys, promised, level - 1)?;
            let new_pte = ARCH.pte_make_table(new_pt.as_usize());
            // Two threads of one process may both find the slot empty. The loser frees its table and follows the winner's.
            // SAFETY: `pte_ptr` is an aligned entry of a live table page.
            let slot = unsafe { &*(pte_ptr as *const core::sync::atomic::AtomicU64) };
            let child = match crate::pt::pt_cas(slot, pte, new_pte) {
                Ok(_) => new_pt.as_usize(),
                Err(cur) => {
                    table_page_free(new_pt);
                    let _ = table_charge(pt_phys, TableCharge::Return);
                    if !ARCH.pte_is_valid(cur) {
                        return Err(KernelError::NotMapped);
                    }
                    if ARCH.pte_is_leaf(cur, level) {
                        return Ok((pte_ptr, level));
                    }
                    // The word that beat ours may be the push's link to the kernel's table: the step below refuses it.
                    ARCH.pte_phys(cur)
                }
            };
            // Our own new table is never the kernel's, but a level down the merge may link ours to the kernel's, so the shadow keeps going.
            if kt != 0 {
                kt = kernel_shadow_step(kt, vpn, level, child)?;
            }
            pt = child;
        }
    }

    let vpn0 = ARCH.vpn(vaddr, 0);
    Ok(((crate::addr::phys_to_virt(pt + vpn0 * 8)) as *mut u64, 0))
}

/// First valid index at or after `from`, below `n`; `n` if none. Validity is one bit, so an OR of entries is valid iff one of them is.
#[inline]
pub(crate) fn next_valid(table: usize, from: usize, n: usize) -> usize {
    next_entry::<false>(table, from, n)
}

/// First non-zero index at or after `from`. `n` means the table is blank from there, the whole-table test a fork's pruning needs.
#[inline]
pub(crate) fn next_present(table: usize, from: usize, n: usize) -> usize {
    next_entry::<true>(table, from, n)
}

/// `ANY`: stop at a non-zero word ([`next_present`]); else at a valid one.
#[inline(always)]
fn next_entry<const ANY: bool>(table: usize, from: usize, n: usize) -> usize {
    let hit = |w: u64| if ANY { w != 0 } else { ARCH.pte_is_valid(w) };
    let t = crate::addr::phys_to_virt(table) as *const u64;
    let mut i = from;
    // SAFETY: `table` is a page-table page of `n` entries.
    unsafe {
        // The next entry first: a dense run answers here, and an eight-wide look would load eight to find one.
        if i < n && hit(core::ptr::read_volatile(t.add(i))) {
            return i;
        }
        while i + 8 <= n {
            let any = core::ptr::read_volatile(t.add(i))
                | core::ptr::read_volatile(t.add(i + 1))
                | core::ptr::read_volatile(t.add(i + 2))
                | core::ptr::read_volatile(t.add(i + 3))
                | core::ptr::read_volatile(t.add(i + 4))
                | core::ptr::read_volatile(t.add(i + 5))
                | core::ptr::read_volatile(t.add(i + 6))
                | core::ptr::read_volatile(t.add(i + 7));
            if hit(any) {
                break;
            }
            i += 8;
        }
        while i + 4 <= n {
            let any = core::ptr::read_volatile(t.add(i))
                | core::ptr::read_volatile(t.add(i + 1))
                | core::ptr::read_volatile(t.add(i + 2))
                | core::ptr::read_volatile(t.add(i + 3));
            if hit(any) {
                break;
            }
            i += 4;
        }
        while i < n {
            if hit(core::ptr::read_volatile(t.add(i))) {
                return i;
            }
            i += 1;
        }
    }
    n
}

/// One walk per leaf table. A fork child's private file pages are exactly the leaves its copy-on-write walk gave it.
pub fn for_each_leaf_in(root: usize, s: usize, e: usize, mut f: impl FnMut(usize, usize)) {
    let span = PAGE_SIZE * entries_per_table();
    let mut va = s & !(PAGE_SIZE - 1);
    while va < e {
        let table_end = (va | (span - 1)).saturating_add(1).min(e);
        if let Ok(p) = walk(root, va, false) {
            for k in 0..(table_end - va).div_ceil(PAGE_SIZE) {
                // SAFETY: entries `vpn0(va) + k` of one leaf table, all below `table_end`, the table's own end.
                let w = unsafe { core::ptr::read_volatile(p.add(k)) };
                if ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) {
                    f(va + k * PAGE_SIZE, ARCH.pte_phys(w));
                }
            }
        }
        if table_end == va { break; }
        va = table_end;
    }
}

pub fn map(pt_phys: usize, vaddr: usize, paddr: usize, flags: PagePerms) -> KResult<()> {
    map_with(pt_phys, vaddr, paddr, || ARCH.pte_make_leaf(paddr, flags, 0))
}

/// A kernel guarded-control-stack page: EL1 reads it, a plain store faults, and only the GCS instructions may write it once GCS is enabled (it is not yet).
/// `InvalidArg` where the ISA or this boot has no such page (aarch64 without `A64_S1PIE`, FEAT_S1PIE or FEAT_GCS).
pub fn map_gcs(vaddr: usize, paddr: usize) -> KResult<()> {
    map_with(kernel_pagetable(), vaddr, paddr, || ARCH.pte_make_gcs_leaf(paddr))
}

#[inline(always)]
fn map_with(pt_phys: usize, vaddr: usize, paddr: usize, leaf: impl FnOnce() -> Result<u64, MmuError>) -> KResult<()> {
    // Here, not in each caller: a VA ceiling encodes one board's MMIO, and a borrowed kernel table is a fact about the page table.
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return Err(KernelError::AlreadyMapped);
    }
    if vaddr & (PAGE_SIZE - 1) != 0 || paddr & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::NotAligned);
    }

    let pte_ptr = walk(pt_phys, vaddr, true)?;
    let old = unsafe { core::ptr::read_volatile(pte_ptr) };
    if ARCH.pte_is_valid(old) {
        return Err(KernelError::AlreadyMapped);
    }

    let pte = leaf().map_err(mmu_error_to_kernel_error)? | kernel_global_bit(pt_phys, vaddr);
    // In a level-0 table the root shares with the kernel-half merge, the push or another thread may have installed a leaf since the read. A plain store would overwrite it.
    // SAFETY: `walk` returned an aligned entry of a live table page, and `AtomicU64` has the layout of the `u64` word.
    let slot = unsafe { &*(pte_ptr as *const core::sync::atomic::AtomicU64) };
    crate::pte_install::install(slot, old, pte).map_err(|_| KernelError::AlreadyMapped)
}

/// A level-1 leaf ("megapage"): 2 MiB at a 4 KiB base page, 32 MiB at an aarch64 16 KiB granule, 512 MiB at 64 KiB.
pub const MEGA_SIZE: usize = 1 << L1_SHIFT;
/// A level-2 leaf. `init` does not create these, but `for_each_leaf_outside_image` handles them so a later one cannot silently skip a gigabyte.
pub const GIGA_SIZE: usize = 1 << L2_SHIFT;
const _: () = assert!(PAGE_SHIFT != 12 || (MEGA_SIZE == 2 * 1024 * 1024 && GIGA_SIZE == 512 * MEGA_SIZE));

/// Map one level-1 leaf. Both addresses must be [`MEGA_SIZE`]-aligned.
pub fn map_mega(pt_phys: usize, vaddr: usize, paddr: usize, flags: PagePerms) -> KResult<()> {
    if vaddr & (MEGA_SIZE - 1) != 0 || paddr & (MEGA_SIZE - 1) != 0 {
        return Err(KernelError::NotAligned);
    }

    let (l2t, kt) = l2_table_alloc(pt_phys, vaddr)?;
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = pt_word(l2t, vpn2).load(Ordering::Acquire);

    let l1_pt = if ARCH.pte_is_valid(l2_pte) {
        if ARCH.pte_is_leaf(l2_pte, 2) {
            return Err(KernelError::AlreadyMapped);
        }
        ARCH.pte_phys(l2_pte)
    } else {
        let new_pt = alloc_table(pt_phys, false, 1)?;
        let new_pte = ARCH.pte_make_table(new_pt.as_usize());
        // The kernel-half merge or another thread may install this word meanwhile. The loser frees its table and follows the winner's.
        match crate::pte_install::install(pt_word(l2t, vpn2), l2_pte, new_pte) {
            Ok(()) => new_pt.as_usize(),
            Err(cur) => {
                table_page_free(new_pt);
                let _ = table_charge(pt_phys, TableCharge::Return);
                if !ARCH.pte_is_table(cur, 2) {
                    return Err(KernelError::AlreadyMapped);
                }
                ARCH.pte_phys(cur)
            }
        }
    };
    // The level-1 table must be the root's own. A USER leaf in a kernel table the push linked would map in every address space.
    if kt != 0 {
        kernel_shadow_step(kt, vpn2, 2, l1_pt)?;
    }

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = pt_word(l1_pt, vpn1);
    let old = l1_load(l1);
    if ARCH.pte_is_valid(old) {
        return Err(KernelError::AlreadyMapped);
    }

    let pte = ARCH.pte_make_leaf(paddr, flags, 1).map_err(mmu_error_to_kernel_error)?
        | kernel_global_bit(pt_phys, vaddr);
    // A kernel-half merge into this block may have installed its L0 table since the check above.
    crate::pte_install::install(l1, old, pte).map_err(|_| KernelError::AlreadyMapped)
}

/// Only WRITE and EXEC are added. `InvalidArg` for a superpage, a non-user leaf, or WRITE on a page that already has EXEC (W^X).
/// A superpage is a kernel merge or a locked row's region, so this is not `write_would_enter_kernel_table`.
pub fn add_user_leaf_perms(pt_phys: usize, vaddr: usize, add: PagePerms) -> KResult<()> {
    let mut pt = pt_phys;
    for level in (0..root_level() + 1).rev() {
        let vpn = ARCH.vpn(vaddr, level);
        let pte_ptr = (crate::addr::phys_to_virt(pt + vpn * 8)) as *mut u64;
        let pte: u64 = unsafe { core::ptr::read_volatile(pte_ptr) };
        if !ARCH.pte_is_valid(pte) { return Err(KernelError::InvalidArg); }
        if ARCH.pte_is_leaf(pte, level) {
            if level != 0 { return Err(KernelError::InvalidArg); }
            let f = ARCH.pte_perms(pte);
            if !f.user { return Err(KernelError::InvalidArg); }
            if add.write && f.exec {
                return Err(KernelError::InvalidArg);
            }
            let merged = PagePerms { write: f.write || add.write, exec: f.exec || add.exec, ..f };
            if merged == f { return Ok(()); } // already sufficient
            let new_word = match ARCH.pte_make_leaf(ARCH.pte_phys(pte), merged, level) {
                Ok(w) => w | keep_global(pte),
                Err(e) => return Err(mmu_error_to_kernel_error(e)),
            };
            unsafe {
                crate::pt::pt_set(pte_ptr, new_word);
            }
            ARCH.flush_tlb_page(vaddr);
            return Ok(());
        }
        pt = ARCH.pte_phys(pte);
    }
    Err(KernelError::InvalidArg)
}

/// A megapage that holds the page is split first. The frame may be freed once this returns.
pub fn unmap(pt_phys: usize, vaddr: usize) {
    unmap_inner(pt_phys, vaddr, PAGE_SIZE, Flush::Shoot);
}

/// [`unmap`] for the kernel table, local invalidation only: the shootdown's hart mask cannot name a kernel mapping every user table shares.
pub fn unmap_kernel(pt_phys: usize, vaddr: usize) {
    unmap_inner(pt_phys, vaddr, PAGE_SIZE, Flush::Page);
}

/// Unmaps the page-aligned `[start, end)` of a kernel table and flushes the local TLB once at the end:
/// run it before other CPUs use the table, or follow it with a shootdown.
pub fn unmap_kernel_range(pt_phys: usize, start: usize, end: usize) {
    let mut va = start;
    while va < end {
        va += unmap_inner(pt_phys, va, end - va, Flush::Deferred);
    }
    ARCH.flush_tlb_all();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flush { Shoot, Page, Deferred }

fn flush(pt_phys: usize, va: usize, len: usize, how: Flush) {
    match how {
        Flush::Shoot => { user_shootdown(pt_phys, va, len); }
        Flush::Page => ARCH.flush_tlb_page(va),
        Flush::Deferred => {}
    }
}

/// Then wait out kernel user-copies still walking the old leaf. Those copies use the kernel's map, which the shootdown does not reach.
pub(crate) fn user_shootdown(root: usize, va: usize, len: usize) -> usize {
    let r = ARCH.tlb_shootdown(root, va, len);
    crate::uaccess::wait_readers();
    r
}

/// Unmaps the page at `vaddr`, or its whole megapage when the `left` bytes from `vaddr` cover it; returns the bytes done.
fn unmap_inner(pt_phys: usize, vaddr: usize, left: usize, how: Flush) -> usize {
    // A no-op, not an error: clearing a slot in a kernel-owned table stores into the kernel's page.
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return PAGE_SIZE;
    }
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return PAGE_SIZE; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) || ARCH.pte_is_leaf(l2_pte, 2) {
        return PAGE_SIZE;
    }
    let l1_pt = ARCH.pte_phys(l2_pte);
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte_ptr = (crate::addr::phys_to_virt(l1_pt + vpn1 * 8)) as *mut u64;
    let l1_pte = l1_read(l1_pte_ptr);

    if !ARCH.pte_is_valid(l1_pte) {
        return PAGE_SIZE;
    }
    // On a user root, never a copy of the kernel's translation: the kernel resolves that device through this table while the task is current.
    let user_root = writer_shadow_root(pt_phys) != 0;
    if user_root && ARCH.pte_is_leaf(l1_pte, 1) && !user_may_modify(l1_pte, vaddr, 1) {
        return PAGE_SIZE;
    }

    if ARCH.pte_is_leaf(l1_pte, 1) && vaddr & (MEGA_SIZE - 1) == 0 && left >= MEGA_SIZE {
        unsafe { crate::pt::pt_set(l1_pte_ptr, ARCH.pte_empty()) };
        flush(pt_phys, vaddr, MEGA_SIZE, how);
        return MEGA_SIZE;
    }

    if ARCH.pte_is_leaf(l1_pte, 1) {
        // Split before unmapping one page of it.
        let mega_base = ARCH.pte_phys(l1_pte);
        let flags = ARCH.pte_perms(l1_pte);

        let l0_pt = match table_page(pt_phys, 0) {
            Ok(p) => p.as_usize(),
            // The caller frees the frame once this returns: a mapping that stays would outlive it.
            Err(_) if pt_phys == KERNEL_ROOT.load(Ordering::Relaxed) => {
                panic!("unmap of {:#x}: no table page to split the block it lies in", vaddr)
            }
            Err(_) => return PAGE_SIZE, // OOM — cannot split, bail out.
        };

        for i in 0..entries_per_table() {
            let paddr = mega_base + i * PAGE_SIZE;
            // A decoded leaf re-encodes: alignment and perms are unchanged.
            let pte = ARCH.pte_make_leaf(paddr, flags, 0).expect("re-encoding a decoded leaf")
                | keep_global(l1_pte);
            unsafe { crate::pt::pt_set((crate::addr::phys_to_virt(l0_pt + i * 8)) as *mut u64, pte) };
        }

        let new_l1_pte = ARCH.pte_make_table(l0_pt);
        unsafe { crate::pt::pt_set(l1_pte_ptr, new_l1_pte) };

        // The megapage's TLB entry covers the whole block.
        if how == Flush::Shoot {
            user_shootdown(pt_phys, 0, azos_arch_api::TLB_ALL);
        } else {
            ARCH.flush_tlb_all();
        }
    }

    if let Ok(pte_ptr) = walk(pt_phys, vaddr, false) {
        if how == Flush::Shoot {
            // One page of a contiguous run: the run goes back to plain leaves first.
            let _ = break_contig_run(pt_phys, vaddr, pte_ptr, false);
        }
        if user_root && !user_may_modify(unsafe { core::ptr::read_volatile(pte_ptr) }, vaddr, 0) {
            return PAGE_SIZE;
        }
        unsafe { crate::pt::pt_set(pte_ptr, ARCH.pte_empty()) };
        flush(pt_phys, vaddr, PAGE_SIZE, how);
    }
    PAGE_SIZE
}

/// 0 for a page, 1 for a 2 MiB leaf at 4 KiB, 2 for a 1 GiB one. `None` when nothing maps it.
pub fn leaf_level(pt_phys: usize, vaddr: usize) -> Option<usize> {
    leaf(pt_phys, vaddr).map(|(level, _)| level)
}

pub fn leaf(pt_phys: usize, vaddr: usize) -> Option<(usize, u64)> {
    let mut pt = pt_phys;
    for level in (0..root_level() + 1).rev() {
        let slot = crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, level) * 8) as *const u64;
        // SAFETY: an aligned entry of a live table page.
        let pte: u64 = if level == 1 { l1_read(slot) } else { unsafe { core::ptr::read_volatile(slot) } };
        if !ARCH.pte_is_valid(pte) { return None; }
        if ARCH.pte_is_leaf(pte, level) { return Some((level, pte)); }
        pt = ARCH.pte_phys(pte);
    }
    None
}

/// The only path that puts a level-1 leaf in a user table. Refuses, before any write, an unaligned range, a kernel-borrowed table, and any slot already mapped.
pub fn map_user_mega_range(pt_phys: usize, vaddr: usize, paddr: usize, len: usize, flags: PagePerms) -> KResult<()> {
    if len == 0 || len & (MEGA_SIZE - 1) != 0 || vaddr & (MEGA_SIZE - 1) != 0 || paddr & (MEGA_SIZE - 1) != 0 {
        return Err(KernelError::NotAligned);
    }
    if !flags.user || flags.exec {
        return Err(KernelError::InvalidArg);
    }
    // Every level-1 entry must be empty. A table with one page anywhere in its 2 MiB would make `map_mega` refuse halfway.
    let mut off = 0;
    while off < len {
        if write_would_enter_kernel_table(pt_phys, vaddr + off) || !l1_slot_is_empty(pt_phys, vaddr + off) {
            return Err(KernelError::AlreadyMapped);
        }
        off += MEGA_SIZE;
    }
    off = 0;
    while off < len {
        if let Err(e) = map_mega(pt_phys, vaddr + off, paddr + off, flags) {
            // An allocation failure, or a lost CAS: take back the leaves this call wrote.
            let mut undo = 0;
            while undo < off {
                if let Ok(p) = walk(pt_phys, vaddr + undo, false) {
                    unsafe { crate::pt::pt_set(p, ARCH.pte_empty()) };
                }
                undo += MEGA_SIZE;
            }
            return Err(e);
        }
        off += MEGA_SIZE;
    }
    Ok(())
}

/// `true` when the 2 MiB slot has no leaf and no table, including when the root has no table for it yet.
pub fn l1_slot_is_empty(pt_phys: usize, vaddr: usize) -> bool {
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return true; }
    let l2: u64 = unsafe {
        core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + ARCH.vpn(vaddr, 2) * 8)) as *const u64)
    };
    if !ARCH.pte_is_valid(l2) { return true; }
    if ARCH.pte_is_leaf(l2, 2) { return false; }
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + ARCH.vpn(vaddr, 1) * 8) as *const u64);
    !ARCH.pte_is_valid(l1)
}

// A contiguous run is `contig_run_pages()` level-0 leaves the hardware may cache as one TLB entry. Disagreeing members are CONSTRAINED UNPREDICTABLE on aarch64, and a cleared member stays reachable through the run's entry.
// Every per-page change calls [`break_contig_run`] first. x86_64 has no counterpart below 2 MiB (`contig_run_pages` is 0).

/// A contiguous run where the addresses and frames qualify, otherwise plain leaves. A failure leaves the pages done mapped.
/// A run is written whole or not at all: a slot taken meanwhile rolls back the ones this call wrote.
pub fn map_contig_range(pt_phys: usize, vaddr: usize, phys: &[usize], flags: PagePerms) -> KResult<()> {
    let run = ARCH.contig_run_pages();
    let mut i = 0;
    while i < phys.len() {
        let va = i
            .checked_mul(PAGE_SIZE)
            .and_then(|o| vaddr.checked_add(o))
            .ok_or(KernelError::InvalidArg)?;
        let step = azos_arch_api::contig::step_pages(PAGE_SIZE, run, va, &phys[i..]);
        if step > 1 {
            map_contig_run(pt_phys, va, phys[i], step, flags)?;
        } else {
            map(pt_phys, va, phys[i], flags)?;
        }
        i += step;
    }
    Ok(())
}

/// User, never executable, accessed and dirty preset (a range takes no fault), cached as `mem`.
/// Canary `phys-memtype-canary`: every range is mapped write-back, so device registers are cached and merged.
pub fn phys_leaf_perms(write: bool, mem: azos_arch_api::MemType) -> PagePerms {
    let mem = if cfg!(feature = "phys-memtype-canary") { azos_arch_api::MemType::WB } else { mem };
    PagePerms { read: true, write, exec: false, user: true, mem, accessed: true, dirty: true }
}

/// A failure leaves the pages done mapped: the range's record releases them.
pub fn map_phys(pt_phys: usize, vaddr: usize, pa: usize, pages: usize, write: bool, mem: azos_arch_api::MemType) -> KResult<()> {
    let flags = phys_leaf_perms(write, mem);
    for i in 0..pages {
        map(pt_phys, vaddr + i * PAGE_SIZE, pa + i * PAGE_SIZE, flags)?;
    }
    Ok(())
}

fn map_contig_run(pt_phys: usize, va: usize, run_pa: usize, pages: usize, flags: PagePerms) -> KResult<()> {
    if write_would_enter_kernel_table(pt_phys, va) {
        return Err(KernelError::AlreadyMapped);
    }
    // Representable (and aligned) before a table is allocated for it.
    ARCH.pte_make_contig_leaf(run_pa, 0, flags).map_err(mmu_error_to_kernel_error)?;
    let first = walk(pt_phys, va, true)?;
    debug_assert!(pages <= entries_per_table() && ARCH.vpn(va, 0) % pages == 0);
    let g = kernel_global_bit(pt_phys, va);
    // SAFETY: `first` is the aligned level-0 entry for `va`, and the run's `pages` entries follow it in the same table. `AtomicU64` has the layout of the word.
    let slot = |k: usize| unsafe { &*(first.add(k) as *const core::sync::atomic::AtomicU64) };
    // A leaf there (`walk` also answers a megapage's entry) or any valid slot refuses the run before the first store.
    for k in 0..pages {
        if ARCH.pte_is_valid(slot(k).load(Ordering::Acquire)) {
            return Err(KernelError::AlreadyMapped);
        }
    }
    for k in 0..pages {
        let old = slot(k).load(Ordering::Acquire);
        let word = ARCH.pte_make_contig_leaf(run_pa, k, flags).map_err(mmu_error_to_kernel_error)? | g;
        if crate::pte_install::install(slot(k), old, word).is_err() {
            for j in 0..k {
                crate::pt::pt_store(slot(j), ARCH.pte_empty(), Ordering::Release);
            }
            return Err(KernelError::AlreadyMapped);
        }
    }
    Ok(())
}

/// Without break-before-make each member is compare-and-swapped and the range shot down after. With it, members are parked, shot down with interrupts off, then stored plain. A walker waits in [`l0_read`].
/// `defer` (no BBM only) skips the shootdown and returns `(first va, pages)` to flush before reusing a frame.
/// Canary `contig-split-shoots-at-once-canary`: `defer` is not read.
pub(super) fn break_contig_run(pt_phys: usize, vaddr: usize, slot: *mut u64, defer: bool) -> Option<(usize, usize)> {
    // SAFETY: `slot` is an aligned level-0 entry of a live table page.
    let here = unsafe { core::ptr::read_volatile(slot) };
    if !ARCH.pte_is_contig(here) {
        return None;
    }
    let run = ARCH.contig_run_pages();
    if run == 0 {
        return None;
    }
    let idx = (vaddr >> PAGE_SHIFT) & (run - 1);
    let base_va = vaddr & !(run * PAGE_SIZE - 1);
    // SAFETY: the run's slots are consecutive in one table and `idx` is this slot's place in it.
    let first = unsafe { slot.sub(idx) };
    let member = |k: usize| unsafe { &*(first.add(k) as *const core::sync::atomic::AtomicU64) };
    if !ARCH.block_change_needs_bbm() {
        for k in 0..run {
            let w = member(k).load(Ordering::Acquire);
            if ARCH.pte_is_contig(w) {
                let _ = crate::pt::pt_cas(member(k), w, ARCH.pte_contig_member(w, k));
            }
        }
        if defer && !cfg!(feature = "contig-split-shoots-at-once-canary") {
            return Some((base_va, run));
        }
        user_shootdown(pt_phys, base_va, run * PAGE_SIZE);
        return None;
    }
    use azos_arch_api::Interrupts;
    let irq = ARCH.disable_all();
    let mut old = [0u64; azos_arch_api::contig::MAX_RUN_PAGES];
    let mut broke = false;
    for k in 0..run {
        let w = member(k).load(Ordering::Acquire);
        if ARCH.pte_is_contig(w)
            && crate::pt::pt_cas(member(k), w, azos_arch_api::PTE_BBM_PARK).is_ok()
        {
            old[k] = w;
            broke = true;
        }
    }
    if broke {
        user_shootdown(pt_phys, base_va, run * PAGE_SIZE);
        for k in 0..run {
            if old[k] != 0 {
                crate::pt::pt_store(member(k), ARCH.pte_contig_member(old[k], k), Ordering::Release);
            }
        }
        // The barrier every install ends with: the walker sees the words.
        ARCH.flush_tlb_page(base_va);
    }
    ARCH.restore(irq);
    None
}

/// While the word is [`azos_arch_api::PTE_BBM_PARK`] the page is about to be mapped again, not unmapped.
#[inline(always)]
fn l0_read(slot: *const u64) -> u64 {
    // SAFETY: `slot` is an aligned entry of a live table page.
    let mut w = unsafe { core::ptr::read_volatile(slot) };
    while w == azos_arch_api::PTE_BBM_PARK {
        core::hint::spin_loop();
        // SAFETY: as above.
        w = unsafe { core::ptr::read_volatile(slot) };
    }
    w
}

/// Another CPU has the run broken-before-made, so the page is about to return as a plain leaf. Wait and return `true` so the access retries. `false` where break-before-make is off.
pub(super) fn wait_out_parked_fault(pt: usize, fault_addr: usize) -> bool {
    if !ARCH.block_change_needs_bbm() {
        return false;
    }
    let Ok(slot) = walk(pt, fault_addr & !(PAGE_SIZE - 1), false) else {
        return false;
    };
    // SAFETY: `walk` answers an aligned entry of a live table page.
    if unsafe { core::ptr::read_volatile(slot) } != azos_arch_api::PTE_BBM_PARK {
        return false;
    }
    let _ = l0_read(slot);
    true
}

/// The root plus every table under it. Leaves are not counted. On riscv64 a user table's count includes the kernel tables its merged entries point at.
pub fn table_frames(root: usize) -> usize {
    if root == 0 { return 0; }
    table_frames_at(root, root_level())
}

/// A level-1 table's level-0 children are counted, not read.
fn table_frames_at(pt: usize, level: usize) -> usize {
    let mut n = 1usize;
    let slots = if level == root_level() { root_entries() } else { entries_per_table() };
    for i in 0..slots {
        let e: u64 = unsafe {
            core::ptr::read_volatile((crate::addr::phys_to_virt(pt + i * 8)) as *const u64)
        };
        if !ARCH.pte_is_table(e, level) { continue; }
        n += if level == 1 { 1 } else { table_frames_at(ARCH.pte_phys(e), level - 1) };
    }
    n
}

pub fn translate(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return None; }

    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) { return None; }
    if ARCH.pte_is_leaf(l2_pte, 2) {
        return Some(ARCH.pte_phys(l2_pte) + (vaddr & (GIGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l2_pte);

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte = l1_read(crate::addr::phys_to_virt(pt + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1_pte) { return None; }
    if ARCH.pte_is_leaf(l1_pte, 1) {
        return Some(ARCH.pte_phys(l1_pte) + (vaddr & (MEGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l1_pte);

    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_pte = l0_read(crate::addr::phys_to_virt(pt + vpn0 * 8) as *const u64);
    if !ARCH.pte_is_valid(l0_pte) { return None; }
    Some(ARCH.pte_phys(l0_pte) + (vaddr & (ARCH.pte_leaf0_span(l0_pte) - 1)))
}

/// Needs USER+READ, and WRITE when `write`. A merged kernel or MMIO leaf is valid but not USER. A COW leaf is broken and re-walked.
pub fn translate_user(pt_phys: usize, vaddr: usize, write: bool) -> Option<usize> {
    azos_sync::lockdep::might_sleep("user page fault-in");
    match user_leaf(pt_phys, vaddr) {
        Some((pte, mask)) => user_leaf_ok(pt_phys, vaddr, pte, mask, write),
        // Tail call: an inline miss saved three extra registers on every hit.
        None => translate_user_reserved(pt_phys, vaddr, write),
    }
}

/// Commit a reserved page the way a ring-3 fault would, then translate again. `AlreadyMapped` is retried.
/// Canary `uaccess-mapped-refused-canary`: that answer is a refusal.
#[cold]
#[inline(never)]
fn translate_user_reserved(pt_phys: usize, vaddr: usize, write: bool) -> Option<usize> {
    #[cfg(not(target_os = "none"))]
    {
        let h = MISS_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    match demand_fault(pt_phys, crate::aspace::current_with_root(pt_phys), vaddr) {
        Ok(()) => {}
        Err(KernelError::AlreadyMapped) if !cfg!(feature = "uaccess-mapped-refused-canary") => {}
        Err(_) => return None,
    }
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    user_leaf_ok(pt_phys, vaddr, pte, mask, write)
}

/// Host suites: run once between a kernel copy's miss and its fault.
#[cfg(not(target_os = "none"))]
static MISS_HOOK: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_miss_hook(hook: Option<fn()>) {
    *MISS_HOOK.lock() = hook;
}

/// Already writable. Never breaks COW, commits, allocates, or shoots a TLB down (a futex word under a spinlock).
/// `None`: drop the lock, [`translate_user`] with `write`, and retry.
pub fn translate_user_writable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    (f.user && f.read && f.write && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// Already readable. Never commits, breaks COW, allocates, or takes a lock (the sampler reads a user stack from the timer interrupt).
pub fn translate_user_readable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    (f.user && f.read && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// The linear map holds RAM. A copy through a device window would turn one `read` into a burst of register accesses. Both the memory type (riscv64 only with Svpbmt) and the PMM range (a device in the x86 32-bit hole can sit inside it).
/// Canary `uaccess-mmio-canary`: always `true`.
#[inline(always)]
fn kernel_reaches(mem: MemType, pa: usize) -> bool {
    if cfg!(feature = "uaccess-mmio-canary") {
        return true;
    }
    !matches!(mem, MemType::Device) && pmm::frame_index(pa & !(PAGE_SIZE - 1)).is_some()
}

/// Answers without breaking copy-on-write. A COW leaf reports writable. `false` for a non-user leaf and for read-only that is not COW.
pub fn user_write_would_be_permitted(pt_phys: usize, vaddr: usize) -> bool {
    match user_leaf(pt_phys, vaddr) {
        Some((pte, mask)) => {
            let f = ARCH.pte_perms(pte);
            // A device window answers as the copy will ([`kernel_reaches`]).
            f.user && f.read && (f.write || ARCH.pte_is_cow(pte))
                && kernel_reaches(f.mem, ARCH.pte_phys(pte) + (vaddr & mask))
        }
        // A reserved page is writable if its mapping says so. The copy that follows commits it.
        None => reserved_write_permitted(pt_phys, vaddr),
    }
}

/// `false` when the page is not mapped. [`freeze_user_range`]'s readback: nothing of a frozen range may execute.
pub fn user_exec_is_set(pt_phys: usize, vaddr: usize) -> bool {
    user_leaf(pt_phys, vaddr).is_some_and(|(pte, _)| ARCH.pte_perms(pte).exec)
}

#[cold]
#[inline(never)]
fn reserved_write_permitted(pt_phys: usize, vaddr: usize) -> bool {
    if in_null_guard(vaddr) || write_would_enter_kernel_table(pt_phys, vaddr) {
        return false;
    }
    crate::aspace::current_with_root(pt_phys).and_then(|r| crate::pager::reserved_writable(r, vaddr)) == Some(true)
}

/// The leaf and its in-page mask. One walk for [`translate_user`] and [`user_write_would_be_permitted`].
pub(super) fn user_leaf(pt_phys: usize, vaddr: usize) -> Option<(u64, usize)> {
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return None; }

    // Kernel gigapages are copied into user tables, so the USER check applies here too.
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 2) * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) { return None; }
    if ARCH.pte_is_leaf(l2_pte, 2) { return Some((l2_pte, GIGA_SIZE - 1)); }
    pt = ARCH.pte_phys(l2_pte);

    // Kernel megapages (MMIO, the image) reach this leaf.
    let l1_pte = l1_read(crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 1) * 8) as *const u64);
    if !ARCH.pte_is_valid(l1_pte) { return None; }
    if ARCH.pte_is_leaf(l1_pte, 1) { return Some((l1_pte, MEGA_SIZE - 1)); }
    pt = ARCH.pte_phys(l1_pte);

    let l0_pte = l0_read(crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 0) * 8) as *const u64);
    if !ARCH.pte_is_valid(l0_pte) { return None; }
    // A NAPOT word names its whole run (`pte_leaf0_span`).
    Some((l0_pte, ARCH.pte_leaf0_span(l0_pte) - 1))
}

/// `offset_mask` selects the in-page offset for the leaf's page size.
#[inline]
fn user_leaf_ok(
    pt_phys: usize,
    vaddr: usize,
    pte: u64,
    offset_mask: usize,
    write: bool,
) -> Option<usize> {
    let f = ARCH.pte_perms(pte);
    // No USER bit, unreadable, or a user device window.
    if !f.user || !f.read || !kernel_reaches(f.mem, ARCH.pte_phys(pte) + (vaddr & offset_mask)) {
        return None;
    }
    if write && !f.write {
        // Break a COW page and re-walk. Any other read-only page is rejected.
        if ARCH.pte_is_cow(pte) {
            crate::cow::handle_cow_fault(pt_phys, vaddr).ok()?;
            // The fresh leaf has WRITE. Read it; do not fault again.
            let mut pt = l2_table(pt_phys, vaddr);
            if no_l2(pt) { return None; }
            let l2 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 2) * 8)) as *const u64) };
            if !ARCH.pte_is_valid(l2) { return None; }
            if ARCH.pte_is_leaf(l2, 2) {
                return if ARCH.pte_perms(l2).write {
                    Some(ARCH.pte_phys(l2) + (vaddr & (GIGA_SIZE - 1)))
                } else { None };
            }
            pt = ARCH.pte_phys(l2);
            let l1 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 1) * 8)) as *const u64) };
            if !ARCH.pte_is_valid(l1) { return None; }
            if ARCH.pte_is_leaf(l1, 1) {
                return if ARCH.pte_perms(l1).write {
                    Some(ARCH.pte_phys(l1) + (vaddr & (MEGA_SIZE - 1)))
                } else { None };
            }
            pt = ARCH.pte_phys(l1);
            let l0 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 0) * 8)) as *const u64) };
            if !ARCH.pte_is_valid(l0) || !ARCH.pte_perms(l0).write { return None; }
            return Some(ARCH.pte_phys(l0) + (vaddr & (PAGE_SIZE - 1)));
        }
        return None;
    }
    Some(ARCH.pte_phys(pte) + (vaddr & offset_mask))
}
