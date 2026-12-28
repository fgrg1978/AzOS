// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;
use crate::uaccess::UserError;

pub(crate) fn walk(pt_phys: usize, vaddr: usize, alloc: bool) -> KResult<PtSlot> {
    walk_charged(pt_phys, vaddr, alloc, false)
}

fn walk_charged(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<PtSlot> {
    walk_level(pt_phys, vaddr, alloc, promised).map(|(p, _)| p)
}

/// 0 for a 4 KiB leaf. Above that, a block leaf the walk does not descend.
/// `promised` with `alloc`: a table for a reserved page comes from the Domain whatever its limit says ([`TableCharge::Promised`]).
pub(crate) fn walk_level(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<(PtSlot, usize)> {
    let mut pt = pt_phys;
    // An allocating walk on a user root shadows the kernel root and refuses a shared table: a leaf under a pushed link would map in every address space.
    let mut kt = if alloc { writer_shadow_root(pt_phys) } else { 0 };

    for level in (1..=root_level()).rev() {
        let vpn = ARCH.vpn(vaddr, level);

        let pte_ptr = word_at(pt, vpn);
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
            let slot = pt_slot(pte_ptr);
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
    Ok((word_at(pt, vpn0), 0))
}

/// The word `i` of the page-table page at physical `table`: the one place an index becomes an address. The page is live, as for every function here that takes a
/// table by its number. Concurrent installs go through [`crate::pte_install`].
#[inline(always)]
pub(crate) fn pt_word<'a>(table: usize, i: usize) -> &'a core::sync::atomic::AtomicU64 {
    pt_slot(word_at(table, i))
}

/// [`pt_word`] as it is now. The MMU and other CPUs may change it meanwhile.
#[inline(always)]
pub(crate) fn pt_read(table: usize, i: usize) -> u64 {
    pt_peek(word_at(table, i))
}

/// Entries of one table page. A [`PtSlot`] never leaves its page.
const PAGE_WORDS: usize = PAGE_SIZE / 8;

/// Entry `i` of the page-table page at physical `table`. Only [`word_at`] makes one, so `i` is inside a page-aligned table;
/// the page is live, as for every function here that takes a table by its number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PtSlot {
    table: usize,
    i: usize,
}

impl PtSlot {
    /// `k` entries on, in the same table. Past its end stops the kernel.
    #[inline(always)]
    pub(crate) fn add(self, k: usize) -> PtSlot {
        assert!(k < PAGE_WORDS - self.i, "vmm: entry {} + {k} leaves its table", self.i);
        PtSlot { i: self.i + k, ..self }
    }

    /// `k` entries back, in the same table. Before its start stops the kernel.
    #[inline(always)]
    pub(crate) fn sub(self, k: usize) -> PtSlot {
        assert!(k <= self.i, "vmm: entry {} - {k} leaves its table", self.i);
        PtSlot { i: self.i - k, ..self }
    }

    /// The physical address of the table page.
    #[cfg(feature = "pt-protection-soft")]
    #[inline(always)]
    pub(crate) fn table(self) -> usize {
        self.table
    }

    /// The word's kernel address, for the stores of [`crate::pt`] and for a caller that only compares it.
    #[inline(always)]
    pub(crate) fn as_ptr(self) -> *mut u64 {
        crate::addr::phys_to_virt(self.table + self.i * 8) as *mut u64
    }
}

#[inline(always)]
pub(crate) fn word_at(table: usize, i: usize) -> PtSlot {
    assert!(table % PAGE_SIZE == 0 && i < PAGE_WORDS, "vmm: word {i} of a table at {table:#x}");
    PtSlot { table, i }
}

/// An entry a walk answered ([`walk`]), as it is now.
#[inline(always)]
pub(crate) fn pt_peek(slot: PtSlot) -> u64 {
    // SAFETY: an aligned entry of a live table page ([`PtSlot`]).
    unsafe { core::ptr::read_volatile(slot.as_ptr()) }
}

/// [`pt_peek`]'s entry as an atomic word.
#[inline(always)]
pub(crate) fn pt_slot<'a>(slot: PtSlot) -> &'a core::sync::atomic::AtomicU64 {
    // SAFETY: an aligned entry of a live table page ([`PtSlot`]). `AtomicU64` has the layout of the `u64` word.
    unsafe { &*(slot.as_ptr() as *const core::sync::atomic::AtomicU64) }
}

/// Write an entry a walk answered, in a table nobody else writes meanwhile.
#[inline(always)]
pub(crate) fn pt_put(slot: PtSlot, word: u64) {
    // SAFETY: an aligned entry of a live table page ([`PtSlot`]).
    unsafe { crate::pt::pt_set(slot.as_ptr(), word) }
}

/// The whole page-table page at physical `table`, as atomic words.
pub(crate) fn table_words<'a>(table: usize) -> &'a [core::sync::atomic::AtomicU64] {
    run_slots(word_at(table, 0), entries_per_table())
}

/// The level-0 entry of `vaddr`, if it is still the one an earlier walk ended at (`slot`): a promotion may have freed that table since. The caller holds the space's lock, which every promotion takes, and uses the entry under it.
pub(crate) fn leaf0_again<'a>(pt_phys: usize, vaddr: usize, slot: PtSlot) -> Option<&'a core::sync::atomic::AtomicU64> {
    match walk_level(pt_phys, vaddr, false, false) {
        Ok((p, 0)) if p == slot => Some(pt_slot(p)),
        _ => None,
    }
}

/// First valid index at or after `from`, below `n`; `n` if none. Validity is one bit, so an OR of entries is valid iff one of them is.
#[inline]
pub(crate) fn next_valid(table: usize, from: usize, n: usize) -> usize {
    next_entry::<false>(table, from, n)
}

/// First non-zero index at or after `from`. `n` means the table is blank from there, the whole-table test a fork's pruning needs.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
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
                // Entries `vpn0(va) + k` of one leaf table, all below `table_end`, the table's own end.
                let w = pt_peek(p.add(k));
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
    let old = pt_peek(pte_ptr);
    if ARCH.pte_is_valid(old) {
        return Err(KernelError::AlreadyMapped);
    }

    let pte = leaf().map_err(mmu_error_to_kernel_error)? | kernel_global_bit(pt_phys, vaddr);
    // In a level-0 table the root shares with the kernel-half merge, the push or another thread may have installed a leaf since the read. A plain store would overwrite it.
    let slot = pt_slot(pte_ptr);
    crate::pte_install::install(slot, old, pte).map_err(|_| KernelError::AlreadyMapped)
}

/// A level-1 leaf ("megapage"): 2 MiB at a 4 KiB base page, 32 MiB at an aarch64 16 KiB granule, 512 MiB at 64 KiB.
pub const MEGA_SIZE: usize = 1 << L1_SHIFT;
/// Bytes mapped by one level-2 leaf.
pub const GIGA_SIZE: usize = 1 << L2_SHIFT;
const _: () = assert!(PAGE_SHIFT != 12 || (MEGA_SIZE == 2 * 1024 * 1024 && GIGA_SIZE == 512 * MEGA_SIZE));

/// Boot CPU, while building the direct map. Keep the parent accessible during a later split.
pub(super) fn map_direct_giga(root: usize, pa: usize) -> KResult<bool> {
    let va = crate::addr::phys_to_virt(pa);
    let (parent, _) = l2_table_alloc(root, va)?;
    if (pa..pa + GIGA_SIZE).contains(&parent) { return Ok(false); }
    let word = ARCH.pte_make_leaf(pa, PagePerms::KERNEL_RW, 2).map_err(mmu_error_to_kernel_error)?;
    crate::pte_install::install(pt_word(parent, ARCH.vpn(va, 2)), ARCH.pte_empty(), word | kernel_global_bit(root, va))
        .map_err(|_| KernelError::AlreadyMapped)?;
    Ok(true)
}

/// Boot CPU, before a user root borrows the kernel's entries. The image and the parent lie outside this block.
pub(super) fn split_direct_giga(root: usize, slot: PtSlot, leaf: u64) -> KResult<usize> {
    let table = table_page(root, 1)?.as_usize();
    let base = ARCH.pte_phys(leaf);
    let flags = ARCH.pte_perms(leaf);
    for i in 0..entries_per_table() {
        let word = ARCH.pte_make_leaf(base + i * MEGA_SIZE, flags, 1).expect("a direct-map block is representable");
        pt_put(word_at(table, i), word | keep_global(leaf));
    }
    use azos_arch_api::Interrupts;
    let irq = ARCH.disable_all();
    if ARCH.block_change_needs_bbm() {
        pt_put(slot, ARCH.pte_empty());
        ARCH.flush_tlb_all();
    }
    pt_put(slot, ARCH.pte_make_table(table));
    ARCH.flush_tlb_all();
    ARCH.restore(irq);
    Ok(table)
}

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
        let pte_ptr = word_at(pt, vpn);
        let pte: u64 = pt_peek(pte_ptr);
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
            pt_put(pte_ptr, new_word);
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
#[cfg_attr(feature = "lockdep", track_caller)]
pub(crate) fn user_shootdown(root: usize, va: usize, len: usize) -> usize {
    crate::shoot::user(root, va, len)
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
    let l2_pte = pt_read(l2t, vpn2);
    if !ARCH.pte_is_valid(l2_pte) { return PAGE_SIZE; }
    let l1_pt = if ARCH.pte_is_leaf(l2_pte, 2) {
        if pt_phys != KERNEL_ROOT.load(Ordering::Relaxed) { return PAGE_SIZE; }
        let slot = word_at(l2t, vpn2);
        if vaddr % GIGA_SIZE == 0 && left >= GIGA_SIZE {
            pt_put(slot, ARCH.pte_empty());
            return GIGA_SIZE;
        }
        split_direct_giga(pt_phys, slot, l2_pte).expect("unmapping part of a direct-map block needs a table")
    } else { ARCH.pte_phys(l2_pte) };
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte_ptr = word_at(l1_pt, vpn1);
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
        pt_put(l1_pte_ptr, ARCH.pte_empty());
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
            let pte = if user_root && ARCH.pte_is_cow(l1_pte) { ARCH.pte_share_cow(pte) } else { pte };
            pt_put(word_at(l0_pt, i), pte);
        }

        let new_l1_pte = ARCH.pte_make_table(l0_pt);
        pt_put(l1_pte_ptr, new_l1_pte);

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
            break_contig_run(pt_phys, vaddr, pte_ptr, false);
        }
        if user_root && !user_may_modify(pt_peek(pte_ptr), vaddr, 0) {
            return PAGE_SIZE;
        }
        pt_put(pte_ptr, ARCH.pte_empty());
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
        let slot = word_at(pt, ARCH.vpn(vaddr, level));
        let pte: u64 = if level == 1 { l1_read(slot) } else { pt_peek(slot) };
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
                    pt_put(p, ARCH.pte_empty());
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
    let l2: u64 = pt_read(l2t, ARCH.vpn(vaddr, 2));
    if !ARCH.pte_is_valid(l2) { return true; }
    if ARCH.pte_is_leaf(l2, 2) { return false; }
    let l1 = l1_read(word_at(ARCH.pte_phys(l2), ARCH.vpn(vaddr, 1)));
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
    PagePerms { read: true, write, exec: false, user: true, mem, accessed: true, dirty: true, guarded: false }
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
    let run = run_slots(first, pages);
    // A leaf there (`walk` also answers a megapage's entry) or any valid slot refuses the run before the first store.
    if run.iter().any(|s| ARCH.pte_is_valid(s.load(Ordering::Acquire))) {
        return Err(KernelError::AlreadyMapped);
    }
    store_contig_run(pt_phys, va, run, run_pa, flags)
}

/// The `n` entries from `first` on, an entry of a live table page as in [`pt_slot`]. A run that would leave its page stops the kernel.
#[inline(always)]
fn run_slots<'a>(first: PtSlot, n: usize) -> &'a [core::sync::atomic::AtomicU64] {
    assert!(n <= PAGE_WORDS - first.i, "vmm: {n} entries from {first:?} leave their table");
    // SAFETY: aligned entries of one table page (above, [`PtSlot`]), live for the caller's walk. `AtomicU64` has the layout of the word.
    unsafe { core::slice::from_raw_parts(first.as_ptr() as *const core::sync::atomic::AtomicU64, n) }
}

/// The run's words, each compare-and-swapped over the one read. A slot taken meanwhile rolls back the ones written.
fn store_contig_run(pt_phys: usize, va: usize, run: &[core::sync::atomic::AtomicU64], run_pa: usize, flags: PagePerms) -> KResult<()> {
    let g = kernel_global_bit(pt_phys, va);
    for (k, slot) in run.iter().enumerate() {
        let old = slot.load(Ordering::Acquire);
        let word = ARCH.pte_make_contig_leaf(run_pa, k, flags).map_err(mmu_error_to_kernel_error)? | g;
        if crate::pte_install::install(slot, old, word).is_err() {
            for done in &run[..k] {
                crate::pt::pt_store(done, ARCH.pte_empty(), Ordering::Release);
            }
            return Err(KernelError::AlreadyMapped);
        }
    }
    Ok(())
}

/// The fault of one page of a region maps its whole aligned run. Nothing is allocated, so the caller may hold the space's lock; the leaf table is made before (`walk_level` with `alloc`). `Ok(false)`, nothing written: no table, a block leaf, or a leaf of the run that is not empty.
pub(crate) fn map_empty_run(pt_phys: usize, va: usize, run_pa: usize, flags: PagePerms) -> KResult<bool> {
    let pages = ARCH.contig_run_pages();
    if pages < 2 || va & (pages * PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArg);
    }
    ARCH.pte_make_contig_leaf(run_pa, 0, flags).map_err(mmu_error_to_kernel_error)?;
    let Ok((first, 0)) = walk_level(pt_phys, va, false, false) else { return Ok(false) };
    debug_assert!(pages <= entries_per_table() && ARCH.vpn(va, 0) % pages == 0);
    let run = run_slots(first, pages);
    if run.iter().any(|s| s.load(Ordering::Acquire) != ARCH.pte_empty()) {
        return Ok(false);
    }
    match store_contig_run(pt_phys, va, run, run_pa, flags) {
        Ok(()) => Ok(true),
        Err(KernelError::AlreadyMapped) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The page at `va` is about to leave the table alone, and the caller holds its space's lock: the run it belongs to goes back to plain leaves first. Nothing is allocated; a page of no run is left as it is.
/// `Some((first va, pages))`: the range the caller shoots down once the lock is dropped. A CPU that needs break-before-make shoots down inside and answers `None`.
pub(crate) fn split_contig_deferred(pt_phys: usize, va: usize) -> Option<(usize, usize)> {
    if ARCH.contig_run_pages() == 0 {
        return None;
    }
    let Ok((slot, 0)) = walk_level(pt_phys, va, false, false) else { return None };
    break_contig_run(pt_phys, va, slot, true)
}

/// A leaf of `va`'s run: the hardware may cache the run as one entry, so the run is made 4 KiB leaves first. A word not in a run is left.
pub(crate) fn split_contig_leaf(pt_phys: usize, va: usize, slot: PtSlot) {
    break_contig_run(pt_phys, va, slot, false);
}

/// Without break-before-make each member is compare-and-swapped (again on the word found when the MMU changed it first) and the range shot down after. With it, members are parked, shot down with interrupts off, then stored plain. A walker waits in [`l0_read`].
/// `defer` (no BBM only) skips the shootdown and returns `(first va, pages)` to flush before reusing a frame.
/// Canary `contig-split-shoots-at-once-canary`: `defer` is not read.
pub(super) fn break_contig_run(pt_phys: usize, vaddr: usize, slot: PtSlot, defer: bool) -> Option<(usize, usize)> {
    // A word another CPU has parked is about to be a leaf again: waited out, or the page would read as absent and the change be lost.
    let here = if cfg!(feature = "contig-run-raw-read-canary") { pt_peek(slot) } else { l0_read(slot) };
    if !ARCH.pte_is_contig(here) {
        return None;
    }
    let run = ARCH.contig_run_pages();
    if run == 0 {
        return None;
    }
    split_hook();
    let idx = (vaddr >> PAGE_SHIFT) & (run - 1);
    let base_va = vaddr & !(run * PAGE_SIZE - 1);
    // The run's slots are consecutive in one table and `idx` is this slot's place in it.
    let first = slot.sub(idx);
    let member = |k: usize| pt_slot(first.add(k));
    if !ARCH.block_change_needs_bbm() {
        for k in 0..run {
            crate::pt::pt_update(member(k), |w| ARCH.pte_is_contig(w), |w| ARCH.pte_contig_member(w, k));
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
        if let Some(w) = crate::pt::pt_update(member(k), |w| ARCH.pte_is_contig(w), |_| azos_arch_api::PTE_BBM_PARK) {
            old[k] = w;
            broke = true;
        }
    }
    if broke {
        PARK.hold();
        user_shootdown(pt_phys, base_va, run * PAGE_SIZE);
        for k in 0..run {
            if old[k] != 0 {
                crate::pt::pt_store(member(k), ARCH.pte_contig_member(old[k], k), Ordering::Release);
            }
        }
        PARK.leave();
        // The barrier every install ends with: the walker sees the words.
        ARCH.flush_tlb_page(base_va);
    }
    ARCH.restore(irq);
    // Another CPU may have parked the run between the first read and the loop: this word is not a leaf again until it lifts it.
    if !cfg!(feature = "contig-run-parked-return-canary") {
        let _ = l0_read(slot);
    }
    None
}

/// Host suites only: run between a split's first read and its parking loop.
#[cfg(not(target_os = "none"))]
static SPLIT_HOOK: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_split_hook(hook: Option<fn()>) {
    *SPLIT_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn split_hook() {
    let h = *SPLIT_HOOK.lock();
    if let Some(h) = h {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn split_hook() {}

/// While the word is [`azos_arch_api::PTE_BBM_PARK`] the page is about to be mapped again, not unmapped.
#[inline(always)]
fn l0_read(slot: PtSlot) -> u64 {
    let mut w = pt_peek(slot);
    if w == azos_arch_api::PTE_BBM_PARK {
        PARK.wait();
    }
    while w == azos_arch_api::PTE_BBM_PARK {
        core::hint::spin_loop();
        w = pt_peek(slot);
    }
    w
}

/// [`l0_read`] that never waits: a parked word is returned as it is, and is not valid.
#[inline(always)]
fn l0_peek(slot: PtSlot) -> u64 {
    pt_peek(slot)
}

/// Another CPU has the run broken-before-made, so the page is about to return as a plain leaf. Wait and return `true` so the access retries. `false` where break-before-make is off.
pub(super) fn wait_out_parked_fault(pt: usize, fault_addr: usize) -> bool {
    if !ARCH.block_change_needs_bbm() {
        return false;
    }
    let parked = || crate::uaccess::walking(|| look(pt, fault_addr)).err() == Some(azos_arch_api::PTE_BBM_PARK);
    if !parked() {
        return false;
    }
    PARK.wait();
    while parked() {
        core::hint::spin_loop();
    }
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
        let e: u64 = pt_read(pt, i);
        if !ARCH.pte_is_table(e, level) { continue; }
        n += if level == 1 { 1 } else { table_frames_at(ARCH.pte_phys(e), level - 1) };
    }
    n
}

/// For the kernel's own table and a root no CPU runs on. A running space is asked through [`user_frame`] or [`translate_user`]: its leaf tables may be freed under this walk.
pub fn translate(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return None; }

    let l2_pte = pt_read(pt, ARCH.vpn(vaddr, 2));
    if !ARCH.pte_is_valid(l2_pte) { return None; }
    if ARCH.pte_is_leaf(l2_pte, 2) {
        return Some(ARCH.pte_phys(l2_pte) + (vaddr & (GIGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l2_pte);

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte = l1_read(word_at(pt, vpn1));
    if !ARCH.pte_is_valid(l1_pte) { return None; }
    if ARCH.pte_is_leaf(l1_pte, 1) {
        return Some(ARCH.pte_phys(l1_pte) + (vaddr & (MEGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l1_pte);

    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_pte = l0_read(word_at(pt, vpn0));
    if !ARCH.pte_is_valid(l0_pte) { return None; }
    Some(ARCH.pte_phys(l0_pte) + (vaddr & (ARCH.pte_leaf0_span(l0_pte) - 1)))
}

/// [`fault_in_user`] for a caller that only asks which frame.
pub fn translate_user(pt_phys: usize, vaddr: usize, write: bool) -> Option<usize> {
    fault_in_user(pt_phys, vaddr, write).ok()
}

/// The frame byte behind `vaddr`, brought in or made writable as a ring-3 access would. Needs USER+READ, and WRITE when `write`. A merged kernel or MMIO leaf is valid but not USER.
pub fn fault_in_user(pt_phys: usize, vaddr: usize, write: bool) -> Result<usize, UserError> {
    azos_sync::lockdep::might_sleep("user page fault-in");
    if let Some((pte, mask)) = user_leaf(pt_phys, vaddr) {
        if let Some(pa) = leaf_allows(vaddr, pte, mask, write)? {
            return Ok(pa);
        }
    }
    // Tail call: an inline miss saved three extra registers on every hit.
    fault_in_user_slow(pt_phys, vaddr, write)
}

/// The page may be taken back as soon as it is in, and a break may find the leaf changed: the access starts again, as ring 3's does.
/// Mutant `copy-lost-page-faults`: a page taken back is a fault.
#[cold]
#[inline(never)]
fn fault_in_user_slow(pt_phys: usize, vaddr: usize, write: bool) -> Result<usize, UserError> {
    let mut lost = false;
    loop {
        let Some((pte, mask)) = user_leaf(pt_phys, vaddr) else {
            if lost {
                crate::uaccess::may_retry()?;
            }
            commit_reserved(pt_phys, vaddr)?;
            lost = true;
            continue;
        };
        if let Some(pa) = leaf_allows(vaddr, pte, mask, write)? {
            return Ok(pa);
        }
        match crate::cow::handle_cow_fault(pt_phys, vaddr) {
            Ok(()) => {}
            Err(KernelError::NotMapped) if user_leaf(pt_phys, vaddr).map(|(now, _)| now) != Some(pte) => crate::uaccess::may_retry()?,
            Err(e) => return Err(e.into()),
        }
        lost = true;
    }
}

/// `None`: a copy-on-write page, to be broken first. No USER bit, unreadable, or a user device window is a fault.
#[inline(always)]
fn leaf_allows(vaddr: usize, pte: u64, mask: usize, write: bool) -> Result<Option<usize>, UserError> {
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    if !f.user || !f.read || !kernel_reaches(f.mem, pa) {
        return Err(UserError::Fault);
    }
    if !write || f.write {
        return Ok(Some(pa));
    }
    if ARCH.pte_is_cow(pte) { Ok(None) } else { Err(UserError::Fault) }
}

/// Commit a reserved page the way a ring-3 fault would. `AlreadyMapped`: another CPU did.
/// Canary `uaccess-mapped-refused-canary`: that answer is a refusal.
fn commit_reserved(pt_phys: usize, vaddr: usize) -> Result<(), UserError> {
    #[cfg(not(target_os = "none"))]
    {
        let h = MISS_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    match demand_fault(pt_phys, crate::aspace::current_with_root(pt_phys), vaddr) {
        Err(KernelError::AlreadyMapped) if !cfg!(feature = "uaccess-mapped-refused-canary") => Ok(()),
        r => r.map_err(UserError::from),
    }
}

/// Host suites: run once between a kernel copy's miss and its fault.
#[cfg(not(target_os = "none"))]
static MISS_HOOK: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_miss_hook(hook: Option<fn()>) {
    *MISS_HOOK.lock() = hook;
}

/// Already writable. Never breaks COW, commits, allocates, waits for another CPU, or shoots a TLB down (a futex word under a spinlock).
/// `None`, a word another CPU has parked included: leave the section or drop the lock, [`fault_in_user`] with `write`, and retry.
///
/// The answer is for a store through the kernel's map of RAM, which no walker sees: the leaf's dirty state is set here, before the caller stores
/// (see [`mark_written`]). Every kernel write into user memory resolves its frame through this function (`uaccess`), so none can forget it.
/// A caller that only asks (the fork's probe) uses [`user_page_writable`].
pub fn translate_user_writable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let leaf = user_leaf_nowait(pt_phys, vaddr)?;
    let pa = writable_pa(leaf.pte, leaf.mask, vaddr)?;
    mark_written(&leaf);
    Some(pa)
}

/// [`translate_user_writable_nofault`] that changes nothing: the page is writable now.
pub fn user_page_writable(pt_phys: usize, vaddr: usize) -> bool {
    user_leaf(pt_phys, vaddr).is_some_and(|(pte, mask)| writable_pa(pte, mask, vaddr).is_some())
}

#[inline(always)]
fn writable_pa(pte: u64, mask: usize, vaddr: usize) -> Option<usize> {
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    (f.user && f.read && f.write && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// Set the leaf's dirty state when it keeps one and reads clean: the store that follows is the kernel's, so the CPU will not record it.
/// The write-back clears the state, shoots the range down, waits for every kernel store in flight (`uaccess::wait_readers`) and only then copies,
/// so a store whose mark was cleared is finished before the copy and one that starts later marks again.
///
/// Canary `kernel-store-unmarked-canary`: the state is never set.
#[inline(always)]
fn mark_written(leaf: &UserLeaf) {
    if cfg!(feature = "kernel-store-unmarked-canary") || ARCH.pte_hw_dirty(leaf.pte) != Some(false) {
        return;
    }
    ARCH.mark_user_written(pt_slot(leaf.slot), leaf.level);
}

/// Already readable. Never commits, breaks COW, allocates, takes a lock or waits for another CPU (the sampler reads a user stack from the timer interrupt). A parked word is `None`.
pub fn translate_user_readable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let leaf = user_leaf_nowait(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(leaf.pte);
    let pa = ARCH.pte_phys(leaf.pte) + (vaddr & leaf.mask);
    (f.user && f.read && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// Already executable by ring 3, readable or not: the kernel reads the text of an execute-only page through the linear map, which no `R` bit gates.
/// Canary `insn-fetch-read-canary`: `R` is required as for a data read.
pub fn translate_user_exec_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let UserLeaf { pte, mask, .. } = user_leaf_nowait(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    let readable = f.read || !cfg!(feature = "insn-fetch-read-canary");
    (f.user && f.exec && readable && kernel_reaches(f.mem, pa)).then_some(pa)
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

/// [`look`] on a running space, once no CPU has the word parked. Each look is one read section; the park is waited for between two of them (that CPU's shootdown waits for the section), so never call this inside one. The slot it answers may be freed by then.
#[inline(always)]
pub(super) fn settled(pt_phys: usize, vaddr: usize) -> Result<UserLeaf, u64> {
    // Told to lockdep on every walk that may wait, not only on the one that does.
    PARK.wait();
    loop {
        match crate::uaccess::walking(|| look(pt_phys, vaddr)) {
            Err(azos_arch_api::PTE_BBM_PARK) => core::hint::spin_loop(),
            seen => return seen,
        }
    }
}

/// The leaf and its in-page mask. One walk for [`fault_in_user`] and [`user_write_would_be_permitted`]. It waits as [`settled`] does.
#[inline(always)]
pub(super) fn user_leaf(pt_phys: usize, vaddr: usize) -> Option<(u64, usize)> {
    settled(pt_phys, vaddr).ok().map(|l| (l.pte, l.mask))
}

/// The frame byte a user leaf of a running space maps `vaddr` to. It says nothing of who may read it: compare it, never dereference it.
pub fn user_frame(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    ARCH.pte_perms(pte).user.then(|| ARCH.pte_phys(pte) + (vaddr & mask))
}

/// [`user_leaf`] for the `*_nofault` translations, which run inside user-copy sections and under spinlocks: a parked word is absent, the caller leaves the section and waits in [`fault_in_user`].
/// Canary `parked-walk-waits-canary`: it waits as [`user_leaf`] does.
fn user_leaf_nowait(pt_phys: usize, vaddr: usize) -> Option<UserLeaf> {
    if cfg!(feature = "parked-walk-waits-canary") {
        PARK.wait();
    }
    loop {
        match look(pt_phys, vaddr) {
            Err(azos_arch_api::PTE_BBM_PARK) if cfg!(feature = "parked-walk-waits-canary") => core::hint::spin_loop(),
            seen => return seen.ok(),
        }
    }
}

/// A leaf found by [`look`]: its word, the slot it was read from and the level of that slot.
pub(crate) struct UserLeaf {
    pub pte: u64,
    pub mask: usize,
    pub slot: PtSlot,
    pub level: usize,
}

/// The word of the leaf that maps `vaddr` in a space that may be running on another CPU. `None` when nothing maps it. It waits as [`settled`] does.
pub fn running_leaf(pt_phys: usize, vaddr: usize) -> Option<u64> {
    user_leaf(pt_phys, vaddr).map(|(pte, _)| pte)
}

/// One walk to the valid leaf that maps `vaddr`; `Err`: the word where it ended, not valid (`PTE_BBM_PARK`: another CPU is about to put a leaf there). It never waits.
/// On a space that runs, inside a read section, and the slot is good until that ends.
#[inline(always)]
pub(crate) fn look(pt_phys: usize, vaddr: usize) -> Result<UserLeaf, u64> {
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return Err(ARCH.pte_empty()); }

    // Kernel gigapages are copied into user tables, so the USER check applies here too.
    let slot2 = word_at(pt, ARCH.vpn(vaddr, 2));
    let l2_pte = pt_peek(slot2);
    if !ARCH.pte_is_valid(l2_pte) { return Err(l2_pte); }
    if ARCH.pte_is_leaf(l2_pte, 2) { return Ok(UserLeaf { pte: l2_pte, mask: GIGA_SIZE - 1, slot: slot2, level: 2 }); }
    pt = ARCH.pte_phys(l2_pte);

    // Kernel megapages (MMIO, the image) reach this leaf.
    let slot1 = word_at(pt, ARCH.vpn(vaddr, 1));
    let l1_pte = l1_peek(pt_slot(slot1));
    if !ARCH.pte_is_valid(l1_pte) { return Err(l1_pte); }
    if ARCH.pte_is_leaf(l1_pte, 1) { return Ok(UserLeaf { pte: l1_pte, mask: MEGA_SIZE - 1, slot: slot1, level: 1 }); }
    pt = ARCH.pte_phys(l1_pte);

    let slot0 = word_at(pt, ARCH.vpn(vaddr, 0));
    let l0_pte = l0_peek(slot0);
    if !ARCH.pte_is_valid(l0_pte) { return Err(l0_pte); }
    // A NAPOT word names its whole run (`pte_leaf0_span`).
    Ok(UserLeaf { pte: l0_pte, mask: ARCH.pte_leaf0_span(l0_pte) - 1, slot: slot0, level: 0 })
}

/// Host only: the table and index of entry `i` of `table` moved `add` on, then `sub` back. Stops the caller as a kernel walk would.
#[cfg(not(target_os = "none"))]
pub fn host_slot_moved(table: usize, i: usize, add: usize, sub: usize) -> (usize, usize) {
    let s = word_at(table, i).add(add).sub(sub);
    (s.table, s.i)
}
