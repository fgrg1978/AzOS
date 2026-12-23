// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copy-on-write for pages no anonymous mapping holds. Anonymous mappings are shared through their objects (`pager::fork_clone`).
//! Parent and child map those pages read-only with the COW bit (PTE RSW bit 8). The share count is one `AtomicU32` per managed frame. 0 means untracked. `page_addref` refuses a frame that is not managed, page-aligned RAM.

use azos_arch::ARCH;
use azos_arch_api::{Mmu, PAGE_SIZE};
use azos_common::error::{KResult, KernelError};
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
use crate::aspace::SpaceRef;
use crate::pmm::{self, NewFrames};
use crate::vmm;

pub use crate::held_frame::HeldFrame;
pub use crate::cow_table::{page_addref, page_addref_shared, page_decref, page_forget_if_sole, page_getref, page_is_sole};
pub use crate::cow_table::{cow_break_frames, note_cow_break};
#[cfg(not(target_os = "none"))]
pub use crate::cow_table::shim_set_cow_breaks;

/// Copy-on-write the user leaves [`pager::fork_clone`] does not own.
/// Shared, file and physical frames stay writable in the parent: making them
/// COW would free an owner's frame on the second decref. On error the partial
/// child root is torn down here, because `fork` can leak it from ring 3.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub fn fork_cow(parent_pt: usize) -> KResult<usize> {
    let parent = crate::aspace::current_with_root(parent_pt);
    fork_cow_walk_held(parent, parent_pt, false).map(|(pt, _)| pt)
}

/// Copy `[va, va + pages * PAGE_SIZE)` into the child shared, not
/// copy-on-write: each leaf is the parent's, so a store lands in the region
/// both see. No frame is counted (the region owns them); the child's record
/// clears the leaves before teardown. `sparse`: a missing parent leaf is
/// skipped. On error every page tried is unmapped.
pub fn fork_share_range(parent_pt: usize, child_pt: usize, va: usize, pages: usize, sparse: bool) -> KResult<()> {
    let mut reached = 0usize;
    let r = (|| {
        for i in 0..pages {
            let v = va.checked_add(i * PAGE_SIZE).ok_or(KernelError::InvalidArg)?;
            reached = i + 1;
            let src = match vmm::walk(parent_pt, v, false) {
                Ok(src) => src,
                Err(_) if sparse => continue,
                Err(e) => return Err(e),
            };
            let pte = vmm::pt_peek(src);
            if !ARCH.pte_is_valid(pte) || !ARCH.pte_is_leaf(pte, 0) || !ARCH.pte_perms(pte).user {
                if sparse && pte == ARCH.pte_empty() {
                    continue;
                }
                return Err(KernelError::NotMapped);
            }
            let dst = vmm::walk(child_pt, v, true)?;
            vmm::pt_put(dst, pte);
        }
        Ok(())
    })();
    if r.is_err() {
        for i in 0..reached {
            vmm::unmap(child_pt, va + i * PAGE_SIZE);
        }
    }
    r
}

/// A fork child's leaves for one inherited shm mapping.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub struct ForkLeaves {
    pub parent_pt: usize,
    pub child_pt: usize,
    pub va: usize,
    pub pages: usize,
    /// The parent may lack a leaf for a page of the mapping
    /// ([`fork_share_range`]).
    pub sparse: bool,
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
impl crate::memobj::ChildLeaves for ForkLeaves {
    fn copy(&mut self) -> bool {
        fork_share_range(self.parent_pt, self.child_pt, self.va, self.pages, self.sparse).is_ok()
    }
    fn leaf(&self, va: usize) -> Option<(usize, bool)> {
        let phys = vmm::translate_user_readable_nofault(self.child_pt, va)?;
        Some((phys, vmm::user_page_writable(self.child_pt, va)))
    }
    fn set_write(&mut self, write: bool) {
        let _ = vmm::set_user_range_write(self.child_pt, self.va, self.va + self.pages * PAGE_SIZE, write);
    }
    fn remove(&mut self) {
        for i in 0..self.pages {
            vmm::unmap(self.child_pt, self.va + i * PAGE_SIZE);
        }
    }
}

/// [`fork_cow`] while other threads may rewrite parent entries (`concurrent`):
/// each is compare-and-swapped and retaken if it changed. Returns the child's
/// root and a [`crate::pager::ForkHold`] to drop after `pager::fork_clone`,
/// so the parent's pages stay as the walk saw them.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub fn fork_cow_shared_held(parent: SpaceRef, concurrent: bool) -> KResult<(usize, crate::pager::ForkHold)> {
    fork_cow_walk_held(Some(parent), parent.root(), concurrent)
}

/// Walk `parent_pt` with the pager held off (`parent`: none when the root has no records).
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn fork_cow_walk_held(
    parent: Option<SpaceRef>,
    parent_pt: usize,
    concurrent: bool,
) -> KResult<(usize, crate::pager::ForkHold)> {
    // The walk skips level-1 leaves: a promoted block lies in an anonymous mapping, which the clone passes on, and none may be promoted while it runs.
    if let Some(p) = parent {
        if !crate::pager::fork_begin(p) {
            crate::pager::fork_end(p);
            return Err(KernelError::OutOfMemory);
        }
    }
    let hold = crate::pager::ForkHold::new(parent);
    // Anonymous pages are the clone's, and a shared mapping's frames are not the child's.
    let anon = match parent {
        Some(p) => crate::pager::passed_ranges(p).map_err(|_| KernelError::OutOfMemory)?,
        None => alloc::vec::Vec::new(),
    };
    let pt = fork_cow_walk(parent_pt, &anon, concurrent)?;
    Ok((pt, hold))
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn fork_cow_walk(parent_pt: usize, anon: &[PassedRange], concurrent: bool) -> KResult<usize> {
    let child_pt = vmm::create_pagetable()?;
    vmm::inherit_stack(parent_pt, child_pt);

    let mut pruned = Pruned { tables: [0; PRUNE_MAX], n: 0 };
    let skip = Skip { anon };
    let r = if concurrent {
        fork_cow_inner::<true>(parent_pt, child_pt, &skip, &mut pruned)
    } else {
        fork_cow_inner::<false>(parent_pt, child_pt, &skip, &mut pruned)
    };
    match r {
        Ok(()) => {
            // Downgrade: a stale writable entry would let the parent write the frame the child now shares.
            crate::vmm::user_shootdown(parent_pt, 0, azos_arch_api::TLB_ALL);
            // Unhooked blank tables go after every hart has dropped translations through them.
            vmm::release_pruned_tables(parent_pt, &pruned.tables[..pruned.n]);
            Ok(child_pt)
        }
        Err(e) => {
            // Parent COW stays: a store copies, and addref-before-install means teardown's decref cannot free a live page.
            vmm::destroy_user_pagetable(child_pt);
            crate::vmm::user_shootdown(parent_pt, 0, azos_arch_api::TLB_ALL);
            vmm::release_pruned_tables(parent_pt, &pruned.tables[..pruned.n]);
            Err(e)
        }
    }
}

/// Leaf tables a fork unhooks from its parent per call, at most.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
const PRUNE_MAX: usize = 16;

/// Blank leaf tables the walk unhooked. `munmap` frees pages, not tables, so
/// the first fork that finds an empty one unhooks it; the caller frees it
/// after the shootdown.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
struct Pruned {
    tables: [usize; PRUNE_MAX],
    n: usize,
}

/// A range the walk passes: start, end, whether the clone fills the child's
/// pages, and whether another owner's frames are mapped (those walkers reach
/// the table without the space's lock).
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) type PassedRange = (usize, usize, bool, bool);

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
struct Skip<'a> {
    anon: &'a [PassedRange],
}

/// How much of a leaf table's span the anonymous mappings hold.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
enum Held {
    None,
    Part,
    All,
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
impl Skip<'_> {
    /// The anonymous mappings' hold on `[lo, hi)`.
    #[inline]
    fn held(&self, lo: usize, hi: usize) -> Held {
        let i = self.anon.partition_point(|&(_, e, _, _)| e <= lo);
        match self.anon.get(i) {
            Some(&(s, e, _, _)) if s <= lo && e >= hi => Held::All,
            Some(&(s, _, _, _)) if s < hi => Held::Part,
            _ => Held::None,
        }
    }

    /// Does a mapping the clone fills hold a page of `[lo, hi)`?
    #[inline]
    fn anon_holds(&self, lo: usize, hi: usize) -> bool {
        let i = self.anon.partition_point(|&(_, e, _, _)| e <= lo);
        self.anon[i..].iter().take_while(|&&(s, _, _, _)| s < hi).any(|&(_, _, a, _)| a)
    }

    /// Does a shared mapping hold a page of `[lo, hi)`? Its reclaim reaches the
    /// table with no space lock, so a blank table stays hooked.
    /// Canary `fork-prunes-shared-canary`: no table is kept for them.
    #[inline]
    fn shared_holds(&self, lo: usize, hi: usize) -> bool {
        let i = self.anon.partition_point(|&(_, e, _, _)| e <= lo);
        !cfg!(feature = "fork-prunes-shared-canary") && self.anon[i..].iter().take_while(|&&(s, _, _, _)| s < hi).any(|&(_, _, _, sh)| sh)
    }

    /// Does a mapping the walk passes hold the page at `va`?
    #[inline]
    fn anon_at(&self, va: usize) -> bool {
        let i = self.anon.partition_point(|&(_, e, _, _)| e <= va);
        self.anon.get(i).is_some_and(|&(s, _, _, _)| s <= va)
    }
}

#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn fork_cow_inner<const CONCURRENT: bool>(
    parent_pt: usize,
    child_pt: usize,
    skip: &Skip,
    pruned: &mut Pruned,
) -> KResult<()> {
    let entries = ARCH.entries_per_table();
    // The trampoline's frame, read once (0 on aarch64).
    let tramp = crate::vdso::code_page_phys();
    let kpt = vmm::kernel_pagetable();
    // One level-2 table on riscv64 and aarch64; each PDPT on x86_64.
    if vmm::root_level() <= 2 {
        return fork_cow_l2::<CONCURRENT>(parent_pt, kpt, 0, child_pt, skip, pruned, entries, tramp);
    }
    vmm::for_each_user_l2(parent_pt, kpt, |parent_l2, k_l2, base| {
        fork_cow_l2::<CONCURRENT>(parent_l2, k_l2, base, child_pt, skip, pruned, entries, tramp)
    })
}

/// One level-2 table of the parent (`k_l2` is the kernel table beside it, `base` the VA of index 0).
#[inline(always)]
#[allow(clippy::too_many_arguments, reason = "one parameter per input of a level-2 table copy")]
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn fork_cow_l2<const CONCURRENT: bool>(
    parent_l2: usize,
    k_l2: usize,
    base: usize,
    child_pt: usize,
    skip: &Skip,
    pruned: &mut Pruned,
    entries: usize,
    tramp: usize,
) -> KResult<()> {
    // Every root slot, including an aarch64 granule whose root indexes only part of the zeroed page.
    let mut vpn2_next = 0usize;
    loop {
        let vpn2 = crate::vmm::next_valid(parent_l2, vpn2_next, entries);
        if vpn2 >= entries { break; }
        vpn2_next = vpn2 + 1;
        let l2_pte = vmm::pt_read(parent_l2, vpn2);
        if !ARCH.pte_is_valid(l2_pte) || ARCH.pte_is_leaf(l2_pte, 2) {
            continue;
        }
        let l1_pt = ARCH.pte_phys(l2_pte);

        // A slot still pointing at the kernel's L1 must not be descended: rewriting
        // it would clear WRITE and set COW on the kernel's mappings in every address space.
        let kernel_l1 = vmm::kernel_l1_in(k_l2, vpn2);
        if kernel_l1 == Some(l1_pt) || vmm::kernel_only_slot(vpn2) {
            continue;
        }

        let mut vpn1_next = 0usize;
        loop {
            let vpn1 = crate::vmm::next_valid(l1_pt, vpn1_next, entries);
            if vpn1 >= entries { break; }
            vpn1_next = vpn1 + 1;
            let l1_pte = vmm::pt_read(l1_pt, vpn1);
            if !ARCH.pte_is_valid(l1_pte) || ARCH.pte_is_leaf(l1_pte, 1) {
                continue;
            }
            let l0_pt = ARCH.pte_phys(l1_pte);

            // Same guard one level down: user L1 slots can point at the kernel's L0 (CLINT, PLIC, UART).
            if let Some(k_l1) = kernel_l1 {
                let kl1_pte = vmm::pt_read(k_l1, vpn1);
                if ARCH.pte_is_valid(kl1_pte) && !ARCH.pte_is_leaf(kl1_pte, 1)
                    && ARCH.pte_phys(kl1_pte) == l0_pt
                {
                    continue;
                }
            }

            // The child's leaf table is made at the first page and then written by index.
            let mut child_l0: *mut u64 = core::ptr::null_mut();
            let mut vpn0_next = 0usize;
            // A leaf table one anonymous or shared mapping holds whole is the
            // clone's or nobody's: not walked at all.
            const L0_SPAN_SHIFT: usize = azos_arch_api::PAGE_SHIFT + (azos_arch_api::PAGE_SHIFT - 3);
            const L1_SPAN_SHIFT: usize = L0_SPAN_SHIFT + (azos_arch_api::PAGE_SHIFT - 3);
            let lo = base | (vpn2 << L1_SPAN_SHIFT) | (vpn1 << L0_SPAN_SHIFT);
            let hi = lo + (1usize << L0_SPAN_SHIFT);
            let part = {
                let held = skip.held(lo, hi);
                // Make the child's leaf table before kernel entries merge into the root, so the collision check sees the slot as the user's.
                if skip.anon_holds(lo, hi) && crate::vmm::next_valid(l0_pt, 0, entries) < entries {
                    vmm::walk(child_pt, lo, true)?;
                }
                match held {
                    Held::All => continue,
                    Held::Part => true,
                    Held::None => false,
                }
            };
            // A wholly blank table is unhooked, but not while other threads may walk it.
            if !CONCURRENT
                && pruned.n < PRUNE_MAX
                && !skip.shared_holds(lo, hi)
                && vmm::unhook_blank_table(l1_pt, vpn1, l1_pte)
            {
                pruned.tables[pruned.n] = l0_pt;
                pruned.n += 1;
                continue;
            }
            loop {
                let vpn0 = crate::vmm::next_valid(l0_pt, vpn0_next, entries);
                if vpn0 >= entries { break; }
                vpn0_next = vpn0 + 1;
                let l0_pte_ptr = (crate::addr::phys_to_virt(l0_pt + vpn0 * 8)) as *mut u64;
                let l0_pte = vmm::pt_peek(l0_pte_ptr);
                if !ARCH.pte_is_valid(l0_pte) {
                    continue;
                }
                if !ARCH.pte_is_leaf(l0_pte, 0) {
                    continue;
                }

                let mut perms = ARCH.pte_perms(l0_pte);
                if !perms.user {
                    continue;
                }

                let vaddr = base | leaf_vaddr(vpn2, vpn1, vpn0);

                // Passed before addref, or a skipped page would still take a refcount entry.
                if part && skip.anon_at(vaddr) {
                    continue;
                }

                // The child's leaf table, before any reference: a failure here leaves nothing to give back.
                if child_l0.is_null() {
                    let p = vmm::walk(child_pt, vaddr, true)?;
                    child_l0 = p.wrapping_sub(vpn0);
                }

                let mut l0_pte = l0_pte;
                let cow_pte = loop {
                let phys = ARCH.pte_phys(l0_pte);

                // The sigreturn trampoline is the kernel's RX page. Never COW, or a store fault would make a private writable copy of an executable page.
                if tramp != 0 && phys == tramp {
                    vmm::pt_put(child_l0.wrapping_add(vpn0), l0_pte);
                    break None;
                }

                // Addref before either PTE: a child mapping of an untracked page would be decref'd as sole owner and free a frame the parent still runs from.
                page_addref(phys)?;

                // Only a writable page becomes COW. Text and rodata stay as they are: a COW break would hand back a private writable copy that kept execute. Canary `cow-ro-canary` brings that back.
                let writable = perms.write;
                if !writable && !cfg!(feature = "cow-ro-canary") {
                    vmm::pt_put(child_l0.wrapping_add(vpn0), l0_pte);
                    break None;
                }
                // Clear WRITE, set COW. Another thread may break or unmap meanwhile (the fork holds the layout lock, not faults); then the reference goes back and the entry is retaken.
                let cow_pte = ARCH.pte_share_cow(l0_pte);
                if !CONCURRENT {
                    vmm::pt_put(l0_pte_ptr, cow_pte);
                    break Some(cow_pte);
                }
                let slot = vmm::pt_slot(l0_pte_ptr);
                match crate::pt::pt_cas(slot, l0_pte, cow_pte) {
                    Ok(_) => break Some(cow_pte),
                    Err(cur) => {
                        let _ = page_decref(phys);
                        perms = ARCH.pte_perms(cur);
                        if !ARCH.pte_is_valid(cur) || !ARCH.pte_is_leaf(cur, 0) || !perms.user {
                            break None;
                        }
                        l0_pte = cur;
                    }
                }
                };
                let Some(cow_pte) = cow_pte else { continue };

                vmm::pt_put(child_l0.wrapping_add(vpn0), cow_pte);
            }
        }
    }
    Ok(())
}

/// Virtual address of leaf `vpn0` under `vpn2`/`vpn1` (shifts of a page of 8-byte entries).
#[inline(always)]
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
fn leaf_vaddr(vpn2: usize, vpn1: usize, vpn0: usize) -> usize {
    const VPN0_SHIFT: usize = azos_arch_api::PAGE_SHIFT;
    const VPN1_SHIFT: usize = VPN0_SHIFT + (VPN0_SHIFT - 3);
    const VPN2_SHIFT: usize = VPN1_SHIFT + (VPN0_SHIFT - 3);
    (vpn2 << VPN2_SHIFT) | (vpn1 << VPN1_SHIFT) | (vpn0 << VPN0_SHIFT)
}

/// Break the COW page at `fault_addr`. `NotMapped` if the leaf is not COW.
/// A copy that finds the space held by a fork waits and tries again.
pub fn handle_cow_fault(pt: usize, fault_addr: usize) -> KResult<()> {
    // A break that meets a parked word waits for the CPU that parked it.
    azos_sync::lockdep::PARK.wait();
    while !cow_break_once(pt, fault_addr)? {
        core::hint::spin_loop();
    }
    Ok(())
}

enum InPlace {
    Answer(KResult<bool>),
    /// The entry changed: the caller shoots the page down.
    Swapped,
    /// Another space maps the frame. `slot` may be freed once the read section ends: [`crate::pager::cow_swap`] checks it.
    Copy { slot: *const u64, pte: u64, held: HeldFrame },
}

/// The part of a break that needs no new frame, in one read section (`uaccess::walking`): a sibling's fault or the gathering pass may promote the block and free the table this walks.
fn break_in_place(pt: usize, va: usize) -> InPlace {
    use InPlace::Answer;
    let leaf = match vmm::look(pt, va) {
        Ok(l) => l,
        Err(azos_arch_api::PTE_BBM_PARK) => return Answer(Ok(false)),
        Err(_) => return Answer(Err(KernelError::NotMapped)),
    };
    let pte = leaf.pte;
    // The block became one leaf since `break_shared_block` looked.
    if crate::resv::ENABLED && leaf.level != 0 && ARCH.pte_is_cow(pte) {
        return Answer(Ok(false));
    }
    if !ARCH.pte_is_cow(pte) || !ARCH.pte_is_leaf(pte, 0) {
        // Already broken by the other thread, faulted through a stale read-only translation. Retry only an entry a store cannot fault on (writable, accessed, dirty). Canary `cow-spurious-canary`: the old `NotMapped`.
        let p = ARCH.pte_perms(pte);
        if ARCH.pte_is_leaf(pte, 0) && p.user && p.write && p.dirty && p.accessed && !cfg!(feature = "cow-spurious-canary") {
            ARCH.flush_tlb_page(va);
            return Answer(Ok(true));
        }
        return Answer(Err(KernelError::NotMapped));
    }
    // A writable page is never executable, so an executable COW entry is not one this kernel made.
    if ARCH.pte_perms(pte).exec && !cfg!(feature = "cow-ro-canary") {
        return Answer(Err(KernelError::NotMapped));
    }
    let phys = ARCH.pte_phys(pte);
    // The frame cannot be freed in this section: whoever takes it out of this space waits for it first.
    let held = if cfg!(feature = "cow-reuse-canary") { HeldFrame::any(phys) } else { HeldFrame::shared(phys) };
    if let Some(held) = held {
        return InPlace::Copy { slot: leaf.slot, pte, held };
    }
    // No count to trust: never written in place.
    if pmm::desc_of(phys).is_none() {
        return Answer(Err(KernelError::NotMapped));
    }
    // The last holder keeps the frame. The count, the entry and the clear are three steps: a fork that addrefs between the read and the clear loses `page_forget_if_sole` and the entry goes back to COW, so nobody writes a frame the child maps. No wait for a fork hold: the frame stays the parent's.
    let Ok(new_pte) = ARCH.pte_make_leaf(phys, ARCH.pte_perms(ARCH.pte_break_cow(pte)), 0) else {
        return Answer(Err(KernelError::EncodeFailed));
    };
    if crate::pt::pt_cas(leaf.entry(), pte, new_pte).is_err() {
        // The access retries on whatever the entry says.
        return Answer(Ok(true));
    }
    if !crate::cow_table::page_forget_if_sole(phys) {
        // A fork counted the frame since the read: undo the write bit. A lost swap means that fork already rewrote the entry.
        let _ = crate::pt::pt_cas(leaf.entry(), new_pte, pte);
    }
    InPlace::Swapped
}

/// One try of [`handle_cow_fault`]: `false` when a fork held the space, or a shared block went back to pages, and the break should be tried again.
fn cow_break_once(pt: usize, fault_addr: usize) -> KResult<bool> {
    // The loader rejects `p_vaddr` only from above, so an image can map VA 0 and children inherit it COW. A store through null must kill the task, and `translate_user` must fail here instead of breaking COW first.
    if crate::vmm::in_null_guard(fault_addr) {
        return Err(KernelError::InvalidArg);
    }

    let aligned_addr = fault_addr & !(PAGE_SIZE - 1);
    if let Some(done) = vmm::break_shared_block(pt, aligned_addr) {
        return done;
    }
    let (slot, pte, held) = match crate::uaccess::walking(|| break_in_place(pt, aligned_addr)) {
        InPlace::Answer(r) => return r,
        InPlace::Swapped => {
            // Drop the stale read-only translation, or the next store faults again.
            crate::vmm::user_shootdown(pt, aligned_addr, PAGE_SIZE);
            return Ok(true);
        }
        InPlace::Copy { slot, pte, held } => (slot, pte, held),
    };
    let old_phys = ARCH.pte_phys(pte);

    // `held` keeps the frame while it is read.
    let copy = NewFrames::copy_of(old_phys)?;
    let new_phys = copy.phys();
    // Counted, not charged: refusing a break the reservation already promised is the wrong shape. Past the only failure left (`OutOfMemory` returned above).
    note_cow_break();

    let broken = ARCH.pte_break_cow(pte);
    let new_pte = match ARCH.pte_make_leaf(new_phys, ARCH.pte_perms(broken), 0) {
        Ok(w) => w,
        Err(_) => {
            // `EncodeFailed`, not the null-guard `InvalidArg`: the inputs were built here, so the task did nothing wrong.
            return Err(KernelError::EncodeFailed);
        }
    };
    // Another thread may have broken or unmapped the page. The loser frees its copy and leaves the old frame's count alone.
    match crate::pager::cow_swap(pt, aligned_addr, slot, pte, new_pte) {
        crate::pager::Swap::Swapped => {
            let _ = copy.hand_over();
        }
        crate::pager::Swap::Lost => return Ok(true),
        // A fork holds the space: drop the copy, wait, and fault again.
        crate::pager::Swap::Held(seq) => {
            drop(copy);
            drop(held);
            crate::pager::wait_fork_end(seq);
            return Ok(false);
        }
    }

    // Shoot the old translation down before the old frame can be freed: a stale entry would read a frame this space no longer owns.
    crate::vmm::user_shootdown(pt, aligned_addr, PAGE_SIZE);

    // This space's reference first; the break's own is the last to go, and frees the frame if every other holder left meanwhile.
    let _ = page_decref(old_phys);
    drop(held);
    Ok(true)
}
