// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

pub(crate) fn walk(pt_phys: usize, vaddr: usize, alloc: bool) -> KResult<*mut u64> {
    walk_charged(pt_phys, vaddr, alloc, false)
}

fn walk_charged(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<*mut u64> {
    walk_level(pt_phys, vaddr, alloc, promised).map(|(p, _)| p)
}

/// [`walk`] that also says the level of the entry it answers: 0 for a 4 KiB
/// leaf's slot, above for a block leaf (a promoted block, a locked row), which
/// the walk does not descend. `promised` (with `alloc`): the first touch of a
/// page a reservation promised, so a table it must build is taken from the
/// Domain whatever its limit says ([`TableCharge::Promised`]).
pub(crate) fn walk_level(pt_phys: usize, vaddr: usize, alloc: bool, promised: bool) -> KResult<(*mut u64, usize)> {
    let mut pt = pt_phys;
    // N12i: an allocating walk is a writer. On a user root it walks the
    // kernel root in step and refuses to descend into a table the kernel
    // shares, at every level and on the word it actually follows: a push
    // (`propagate_kernel_entries`) may link the kernel's table into a word
    // the caller's `write_would_enter_kernel_table` saw empty, and a leaf
    // written below it would be mapped in every address space. The callers'
    // pre-checks stay as the early answer; this is the one that holds.
    let mut kt = if alloc { writer_shadow_root(pt_phys) } else { 0 };

    for level in (1..=root_level()).rev() {
        let vpn = ARCH.vpn(vaddr, level);

        let pte_ptr = (crate::addr::phys_to_virt(pt + vpn * 8)) as *mut u64;
        // An atomic load, so the acquire fence below pairs with the push's
        // release CAS of this word (same code as the volatile read).
        let pte = if level == 1 { l1_load(pt_word(pt, vpn)) } else { pt_word(pt, vpn).load(Ordering::Relaxed) };

        if ARCH.pte_is_valid(pte) {
            // If this is a leaf PTE (megapage at L1 or gigapage at L2),
            // return it directly — do NOT follow phys_addr as a PT pointer.
            if ARCH.pte_is_leaf(pte, level) {
                return Ok((pte_ptr, level));
            }
            let child = ARCH.pte_phys(pte);
            if kt != 0 {
                // Pairs with the push's release CAS: a link read here makes
                // the kernel word it was copied from visible below.
                core::sync::atomic::fence(Ordering::Acquire);
                kt = kernel_shadow_step(kt, vpn, level, child)?;
            }
            pt = child;
        } else {
            if !alloc {
                return Err(KernelError::NotMapped);
            }
            // Allocate intermediate page table, charged to whoever owns
            // `pt_phys`.
            let new_pt = alloc_table(pt_phys, promised, level - 1)?;
            let new_pte = ARCH.pte_make_table(new_pt.as_usize());
            // Installed by compare-and-swap: the threads of one
            // process walk one table, and two of them may both find this slot
            // empty. The loser frees its table and follows the winner's.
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
                    // The word that beat ours may be the push's link to the
                    // kernel's table: the step below refuses it.
                    ARCH.pte_phys(cur)
                }
            };
            // Our own new table is never the kernel's, but the kernel may
            // still have one a level down: the merge fills OUR table's words
            // with links to it, so the shadow keeps going.
            if kt != 0 {
                kt = kernel_shadow_step(kt, vpn, level, child)?;
            }
            pt = child;
        }
    }

    // Return pointer to level-0 PTE
    let vpn0 = ARCH.vpn(vaddr, 0);
    Ok(((crate::addr::phys_to_virt(pt + vpn0 * 8)) as *mut u64, 0))
}

/// The first index at or after `from`, below `n`, whose entry in the table at
/// physical `table` is valid; `n` if none. Reads four entries per step and
/// tests their OR (validity is one bit on both ISAs, so the OR is valid iff
/// one of them is): a fork and a teardown walk whole leaf tables, mostly
/// empty, and this is where they spent most of their time (~8
/// instructions per empty entry, ~6,000 entries per fork of vsbench).
#[inline]
pub(crate) fn next_valid(table: usize, from: usize, n: usize) -> usize {
    next_entry::<false>(table, from, n)
}

/// [`next_valid`] for any entry that is not zero. An index with nothing at or
/// after it means the table is blank from there, which is the whole-table test
/// a fork's pruning needs.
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
        // The next entry first: in a dense run (a heap, an image) it is the
        // answer, and an eight-wide look past it would load eight to find one.
        if i < n && hit(core::ptr::read_volatile(t.add(i))) {
            return i;
        }
        // Eight at a time (~2.4 instructions per empty entry, from
        // ~3.7 four at a time), then four, then one.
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

/// Call `f(va, frame)` for each valid 4 KiB leaf in `[s, e)` of the table at
/// `root`: one walk per leaf table, then its entries read in place. For a
/// fork's child, whose private file pages are exactly the leaves its
/// copy-on-write walk gave it (`pager::fork_clone`).
pub fn for_each_leaf_in(root: usize, s: usize, e: usize, mut f: impl FnMut(usize, usize)) {
    let span = PAGE_SIZE * entries_per_table();
    let mut va = s & !(PAGE_SIZE - 1);
    while va < e {
        let table_end = (va | (span - 1)).saturating_add(1).min(e);
        if let Ok(p) = walk(root, va, false) {
            for k in 0..(table_end - va).div_ceil(PAGE_SIZE) {
                // SAFETY: entries `vpn0(va) + k` of one leaf table, all below
                // `table_end`, the table's own end.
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

/// Map a virtual address to a physical address with the given permissions.
pub fn map(pt_phys: usize, vaddr: usize, paddr: usize, flags: PagePerms) -> KResult<()> {
    map_with(pt_phys, vaddr, paddr, || ARCH.pte_make_leaf(paddr, flags, 0))
}

/// Map `vaddr` in the kernel's table to the frame `paddr` as a kernel
/// guarded-control-stack page (`Mmu::pte_make_gcs_leaf`: EL1 reads it, a plain
/// store faults, and only the GCS instructions may write it once GCS is
/// enabled, which it is not yet). `InvalidArg` where the
/// ISA or this boot has no such page (aarch64 without `A64_S1PIE`, FEAT_S1PIE
/// or FEAT_GCS).
pub fn map_gcs(vaddr: usize, paddr: usize) -> KResult<()> {
    map_with(kernel_pagetable(), vaddr, paddr, || ARCH.pte_make_gcs_leaf(paddr))
}

#[inline(always)]
fn map_with(pt_phys: usize, vaddr: usize, paddr: usize, leaf: impl FnOnce() -> Result<u64, MmuError>) -> KResult<()> {
    // Placed here, at the mapper, and not in each syscall that calls it. Seven
    // paths reach a user page table this way -- `sys_mmap`, `sys_brk` (both
    // when committed at once), the shm and mmio window mappers, the ELF loader
    // and the COW fork -- and only some of them carry a VA ceiling. A ceiling is the wrong
    // instrument anyway: it encodes where one board's MMIO happens to start,
    // and the tables a user page table borrows are a fact about the page
    // table, not about the address.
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
    // By CAS from the word read above (N12i), as `map_mega` and the merge do:
    // in a level-0 table the root shares with the kernel-half merge, the
    // push (`fill_empty`) or another thread may have installed a leaf here
    // since that read; a plain store would overwrite it.
    // SAFETY: `walk` returned an aligned entry of a live table page, and
    // `AtomicU64` has the layout of the `u64` word.
    let slot = unsafe { &*(pte_ptr as *const core::sync::atomic::AtomicU64) };
    crate::pte_install::install(slot, old, pte).map_err(|_| KernelError::AlreadyMapped)
}

/// A level-1 leaf ("megapage"): 2 MiB at a 4 KiB base page, 32 MiB at an
/// aarch64 16 KiB granule, 512 MiB at 64 KiB.
pub const MEGA_SIZE: usize = 1 << L1_SHIFT;
/// A level-2 leaf. `init` does not create these, but `for_each_leaf_outside_image`
/// handles them so a future change that does cannot silently skip a gigabyte.
pub const GIGA_SIZE: usize = 1 << L2_SHIFT;
const _: () = assert!(PAGE_SHIFT != 12 || (MEGA_SIZE == 2 * 1024 * 1024 && GIGA_SIZE == 512 * MEGA_SIZE));

/// Map a 2 MiB megapage (leaf PTE at L1 level).
///
/// Both `vaddr` and `paddr` must be 2 MiB aligned.
pub fn map_mega(pt_phys: usize, vaddr: usize, paddr: usize, flags: PagePerms) -> KResult<()> {
    if vaddr & (MEGA_SIZE - 1) != 0 || paddr & (MEGA_SIZE - 1) != 0 {
        return Err(KernelError::NotAligned);
    }

    // Walk L2 to find/create the L1 table
    let (l2t, kt) = l2_table_alloc(pt_phys, vaddr)?;
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = pt_word(l2t, vpn2).load(Ordering::Acquire);

    let l1_pt = if ARCH.pte_is_valid(l2_pte) {
        if ARCH.pte_is_leaf(l2_pte, 2) {
            return Err(KernelError::AlreadyMapped); // gigapage here
        }
        ARCH.pte_phys(l2_pte)
    } else {
        let new_pt = alloc_table(pt_phys, false, 1)?;
        let new_pte = ARCH.pte_make_table(new_pt.as_usize());
        // By CAS (N12h), as in `walk`: the kernel-half merge or another
        // thread of this process may install this word meanwhile; the loser
        // frees its table and follows the winner's.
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
    // N12i: the level-1 table this leaf goes into must be the root's own, not
    // the kernel's (a kernel-only slot the push linked after the caller's
    // check): a USER leaf there would map in every address space.
    if kt != 0 {
        kernel_shadow_step(kt, vpn2, 2, l1_pt)?;
    }

    // Write leaf PTE at L1 (megapage)
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = pt_word(l1_pt, vpn1);
    let old = l1_load(l1);
    if ARCH.pte_is_valid(old) {
        return Err(KernelError::AlreadyMapped);
    }

    let pte = ARCH.pte_make_leaf(paddr, flags, 1).map_err(mmu_error_to_kernel_error)?
        | kernel_global_bit(pt_phys, vaddr);
    // By CAS (N12h): a kernel-half merge into this block may have installed
    // its L0 table since the check above; never overwrite it.
    crate::pte_install::install(l1, old, pte).map_err(|_| KernelError::AlreadyMapped)
}

/// Unmap a single 4 KiB virtual page.
///
/// If `vaddr` falls inside a 2 MiB megapage, the megapage is split into
/// 512 individual 4 KiB pages first, then the target page is unmapped.
/// This avoids accidentally invalidating the entire 2 MiB region.
/// Add permission bits to an existing **user** leaf mapping, refusing any
/// combination that would produce a writable-executable page.
///
/// Exists because a single 4 KiB page can be shared by two ELF `PT_LOAD`
/// segments: the loader maps the page when the first segment touches it and,
/// until this function existed, never revisited the flags. An ELF laid out as
///
/// ```text
///     LOAD 0x10b48  R    (ends 0x11391 — page 0x11)
///     LOAD 0x11394  RW   (starts    — page 0x11)
/// ```
///
/// therefore ran with page 0x11 read-only, and the first store to a `static
/// mut` living there took a Store/AMO page fault. That is not hypothetical:
/// `userspace/tests/abitest` hit it the first time it ran, and `userspace/tests/captest`
/// has the same layout and survives only because it never writes its failure
/// counter — the bug was latent behind a passing test.
///
/// **W^X is preserved deliberately.** Granting WRITE on a page that already
/// carries EXEC is refused, so an `.rodata`/`.data` overlap can be repaired
/// while a `.text`/`.data` overlap still cannot — the second is a genuinely
/// unsafe layout and should fail loudly rather than silently produce a W+X
/// page. Returns `Err(KernelError::InvalidArg)` in that case.
///
/// The loader now refuses, before it gets here, an image in which
/// two segments mapped differently share a page
/// (`elf_bounds::check_page_sharing`), so the widening finds the bits already
/// there; this stays the backstop for W^X on a shared page.
///
/// Only ever widens: bits already present are kept, and the USER bit is
/// required up front so this cannot be aimed at a kernel mapping.
///
/// **Verified true, not just asserted.** Two refusals
/// below make it hold: `if level != 0` at the leaf check rejects any
/// superpage — where the kernel's merged, non-`USER` entries appear in a user
/// page table, and where a locked row's `USER` region is (Kconfig
/// `LOCKED_HUGE_LEAVES`, fixed read-write for life; see the walk comment
/// right below) — and
/// `if !f.user` rejects any L0 leaf that is not already
/// user-owned. Between the two, the only PTE this function can ever write
/// through is one the user-image mapper produced. `vmm.rs`'s teardown audit
/// (`destroy_user_pagetable`'s per-arm enumeration, "not that guard" —
/// search for this function's name there) independently re-derives the same
/// two lines as the reason this one is not `write_would_enter_kernel_table`
/// and does not need to be; the two comments are meant to be read together.
pub fn add_user_leaf_perms(pt_phys: usize, vaddr: usize, add: PagePerms) -> KResult<()> {
    let mut pt = pt_phys;
    // Walk to the leaf. Only L0 leaves are produced by the user-image mapper,
    // so a superpage here is the kernel's merged entries or a locked row's
    // region (`map_user_mega_range`, read-write for the task's life): not
    // ours to widen either way.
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
            // Only WRITE/EXEC ever widen; every other field is carried over
            // from the existing leaf unchanged — the shape `f | add` had when
            // `add` was a `PteFlags` bitmask (VALID/READ/USER in `add` were
            // always already set in `f`, so OR-ing them was a no-op; A/D are
            // not part of the caller's `add` at all).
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

/// Remove the 4 KiB translation for `vaddr` from the table rooted at
/// `pt_phys` — a USER address space — and shoot it down on every hart that may
/// hold it (`Mmu::tlb_shootdown`). The single-page user removals go through
/// here — shm unshare, the io_ring page, `mmap`'s unwind, the MMIO-map
/// rollback; `munmap` uses [`unmap_user_range_and_free`], which batches the
/// same shootdown. A caller may free the frame the PTE named once this returns.
pub fn unmap(pt_phys: usize, vaddr: usize) {
    unmap_inner(pt_phys, vaddr, true);
}

/// [`unmap`] for the KERNEL's own table (the task-stack guard pages), with the
/// old local-only invalidation. The satp-root hart mask the shootdown uses
/// cannot describe a kernel mapping — every user table shares the kernel's
/// upper levels, so every hart may hold it — and the only caller runs once at
/// boot. Not a user-mapping path; kept separate so `unmap` can be exact.
pub fn unmap_kernel(pt_phys: usize, vaddr: usize) {
    unmap_inner(pt_phys, vaddr, false);
}

/// The TLB shootdown of a change that takes a user leaf away (clears it,
/// write-protects it, moves its page to another frame), complete for the
/// kernel's own copies too: after the shootdown it waits until no CPU is in a
/// user-memory access section that may have walked the old leaf
/// ([`crate::uaccess::wait_readers`]). Those copies go through the kernel's
/// map of the frame, which the shootdown does not reach; without the wait a
/// `munmap` by another thread freed a frame a copy was still writing (host
/// test `uaccess_race.rs`). Every user-leaf shootdown in this crate goes
/// through here, so the frame is free to be freed, reused or read once it
/// returns. A kernel-half shootdown (`propagate_kernel_entries`) does not.
pub(crate) fn user_shootdown(root: usize, va: usize, len: usize) -> usize {
    let r = ARCH.tlb_shootdown(root, va, len);
    crate::uaccess::wait_readers();
    r
}

fn unmap_inner(pt_phys: usize, vaddr: usize, shoot: bool) {
    // Silent no-op rather than an error because `unmap` already returns
    // nothing and every caller treats "not mapped" as success. What must not
    // happen is the WRITE: clearing a PTE in a table the kernel owns is the
    // same store whether the slot was full or empty, and an empty slot in a
    // kernel-owned L0 is still the kernel's.
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return;
    }
    // Walk L2 → L1 to detect megapage before reaching walk().
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) || ARCH.pte_is_leaf(l2_pte, 2) {
        // Not mapped, or gigapage (1 GiB) — cannot split, just return.
        return;
    }
    let l1_pt = ARCH.pte_phys(l2_pte);
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte_ptr = (crate::addr::phys_to_virt(l1_pt + vpn1 * 8)) as *mut u64;
    let l1_pte = l1_read(l1_pte_ptr);

    if !ARCH.pte_is_valid(l1_pte) {
        return; // Not mapped.
    }
    // N12i: on a user root, never a copy of the kernel's own translation: a
    // device window the kernel-half merge put in the task's own table (an L1
    // fill here, `fill_empty` below). The kernel resolves that device through
    // this table while the task is current, so the task must not split it or
    // clear it.
    let user_root = writer_shadow_root(pt_phys) != 0;
    if user_root && ARCH.pte_is_leaf(l1_pte, 1) && !user_may_modify(l1_pte, vaddr, 1) {
        return;
    }

    if ARCH.pte_is_leaf(l1_pte, 1) {
        // Megapage at L1 — must split into 512 × 4 KiB pages before unmapping.
        let mega_base = ARCH.pte_phys(l1_pte);
        let flags = ARCH.pte_perms(l1_pte);

        let l0_pt = match table_page(pt_phys, 0) {
            Ok(p) => p.as_usize(),
            // The caller frees the frame once this returns: a mapping that stays would outlive it.
            Err(_) if pt_phys == KERNEL_ROOT.load(Ordering::Relaxed) => {
                panic!("unmap of {:#x}: no table page to split the block it lies in", vaddr)
            }
            Err(_) => return, // OOM — cannot split, bail out.
        };

        // Populate L0 table: 512 PTEs mapping each 4 KiB page of the megapage.
        for i in 0..entries_per_table() {
            let paddr = mega_base + i * PAGE_SIZE;
            // `flags` decoded from a valid leaf is always representable
            // again — `pte_make_leaf` only rejects unaligned `paddr` or
            // perms an ISA cannot express, neither of which changed here.
            let pte = ARCH.pte_make_leaf(paddr, flags, 0).expect("re-encoding a decoded leaf")
                | keep_global(l1_pte);
            unsafe { crate::pt::pt_set((crate::addr::phys_to_virt(l0_pt + i * 8)) as *mut u64, pte) };
        }

        // Replace the L1 leaf PTE with a pointer to the new L0 table.
        let new_l1_pte = ARCH.pte_make_table(l0_pt);
        unsafe { crate::pt::pt_set(l1_pte_ptr, new_l1_pte) };

        // Full TLB flush — the megapage TLB entry must be invalidated.
        if shoot {
            user_shootdown(pt_phys, 0, azos_arch_api::TLB_ALL);
        } else {
            ARCH.flush_tlb_all();
        }
    }

    // Now walk normally to the L0 PTE and unmap the single 4 KiB page.
    if let Ok(pte_ptr) = walk(pt_phys, vaddr, false) {
        if shoot {
            // One page of a contiguous run: the run goes back to plain leaves first.
            let _ = break_contig_run(pt_phys, vaddr, pte_ptr, false);
        }
        if user_root && !user_may_modify(unsafe { core::ptr::read_volatile(pte_ptr) }, vaddr, 0) {
            return;
        }
        unsafe { crate::pt::pt_set(pte_ptr, ARCH.pte_empty()) };
        if shoot {
            user_shootdown(pt_phys, vaddr, PAGE_SIZE);
        } else {
            ARCH.flush_tlb_page(vaddr);
        }
    }
}

/// The trait level of the leaf that maps `vaddr` under `pt_phys` (0 for a
/// page, 1 for a 2 MiB leaf at 4 KiB, 2 for a 1 GiB one), or `None` when
/// nothing maps it. A plain walk, for the exec-time evidence that a locked
/// region really is mapped with level-1 leaves (Kconfig `LOCKED_HUGE_LEAVES`).
pub fn leaf_level(pt_phys: usize, vaddr: usize) -> Option<usize> {
    leaf(pt_phys, vaddr).map(|(level, _)| level)
}

/// The leaf that maps `vaddr` under `pt_phys`: its trait level and its word.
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

/// Map `[vaddr, vaddr + len)` of a USER table to `[paddr, ..)` with level-1
/// (2 MiB at 4 KiB) leaves: a locked row's boot-reserved region (Kconfig
/// `LOCKED_HUGE_LEAVES`). The only path that puts a level-1 leaf in a user
/// table. Refuses — before writing anything — unaligned or empty ranges, a
/// slot whose table is borrowed from the kernel (a write there would land in
/// the kernel's own table), and any slot already mapped.
pub fn map_user_mega_range(pt_phys: usize, vaddr: usize, paddr: usize, len: usize, flags: PagePerms) -> KResult<()> {
    if len == 0 || len & (MEGA_SIZE - 1) != 0 || vaddr & (MEGA_SIZE - 1) != 0 || paddr & (MEGA_SIZE - 1) != 0 {
        return Err(KernelError::NotAligned);
    }
    if !flags.user || flags.exec {
        return Err(KernelError::InvalidArg);
    }
    // Every slot's level-1 entry must be EMPTY — not merely "nothing at the
    // slot's first byte": a table there with one page anywhere in its 2 MiB
    // would make `map_mega` refuse halfway, after earlier slots were written.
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
            // An allocation failure, or a slot another writer filled since
            // the check (a lost CAS, N12h): take back the leaves this call
            // wrote.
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

/// Is the level-1 entry that would map `vaddr`'s 2 MiB slot empty (no leaf,
/// no table)? `true` also when the root has no table for it yet. `pub` for
/// the ktest `user_mega_refused_in_a_shared_kernel_table` (N12i).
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

// ── Contiguous runs (aarch64 contiguous hint, riscv64 Svnapot) ──────────────
//
// A run is `Mmu::contig_run_pages()` level-0 leaves the hardware may cache as
// ONE TLB entry (`azos_arch_api::contig` says which pages qualify). That makes
// the run a unit: change one member and the TLB can keep translating through
// the others (aarch64: members that disagree are CONSTRAINED UNPREDICTABLE;
// either ISA: a cleared member stays reachable through the run's entry). So a
// run exists only where every per-page change breaks it first
// ([`break_contig_run`]); the mutators that can reach one call it:
// [`unmap_inner`], [`take_user_leaf`] (so `unmap_user_range_and_free`, the
// MemObj unmap and revoke path), [`user_l0_leaf`] (`set_user_range_write`,
// `set_user_range_exec`) and [`protect_user_range`]. A fork copies the shm
// window entry for entry (`cow::fork_share_range`), so the child's words are
// the run too. The readers that turn a leaf into a physical address
// ([`translate`], [`user_leaf`]) ask `Mmu::pte_leaf0_span`, for a NAPOT word
// names the whole run.
//
// x86_64 has no counterpart below a 2 MiB leaf: `contig_run_pages` is 0 there
// and every function here folds to the page-by-page path.

/// Map `phys.len()` consecutive pages of a USER table, page `i` at
/// `vaddr + i * PAGE_SIZE` onto frame `phys[i]`, as [`map`] does for each, but
/// writing a contiguous run (`Mmu::pte_make_contig_leaf`) wherever one fits:
/// `contig::is_run`, `vaddr` and the frame both aligned to the run's size and
/// the frames consecutive. Everything else is a plain 4 KiB leaf, as is
/// everything on an ISA, build or CPU without runs (x86_64: no equivalent
/// below 2 MiB; riscv64 without Svnapot; aarch64 with `A64_CONTIG_HINT` n).
///
/// The user is the MemObj mapper (`SYS_MO_MAP`): its region's frames come
/// from the page allocator, in whatever order the buddy lists gave them, and
/// a run is the stretch that happens to be consecutive and aligned. A
/// failure leaves the pages done mapped, as the mapper's loop always did
/// (the caller's reservation keeps the addresses). A run is written whole or
/// not at all: every slot is checked empty first, and a slot another writer
/// took meanwhile takes back the ones this call wrote.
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

/// The permissions the leaves of a physical range get (`pager::reserve_phys`):
/// user, never executable, accessed and dirty preset (a range takes no fault),
/// cached as `mem`.
///
/// Canary `phys-memtype-canary`: every range is mapped write-back, so device
/// registers are cached and merged.
pub fn phys_leaf_perms(write: bool, mem: azos_arch_api::MemType) -> PagePerms {
    let mem = if cfg!(feature = "phys-memtype-canary") { azos_arch_api::MemType::WB } else { mem };
    PagePerms { read: true, write, exec: false, user: true, mem, accessed: true, dirty: true }
}

/// Map `pages` consecutive pages of a USER table from `vaddr` onto the physical
/// range at `pa`, with [`phys_leaf_perms`]. A failure leaves the pages done
/// mapped: the range's record releases them (`pager::release_range`).
pub fn map_phys(pt_phys: usize, vaddr: usize, pa: usize, pages: usize, write: bool, mem: azos_arch_api::MemType) -> KResult<()> {
    let flags = phys_leaf_perms(write, mem);
    for i in 0..pages {
        map(pt_phys, vaddr + i * PAGE_SIZE, pa + i * PAGE_SIZE, flags)?;
    }
    Ok(())
}

/// One run: `pages` slots from `va` (aligned to the run) onto `run_pa`.
fn map_contig_run(pt_phys: usize, va: usize, run_pa: usize, pages: usize, flags: PagePerms) -> KResult<()> {
    if write_would_enter_kernel_table(pt_phys, va) {
        return Err(KernelError::AlreadyMapped);
    }
    // Representable (and aligned) before a table is allocated for it.
    ARCH.pte_make_contig_leaf(run_pa, 0, flags).map_err(mmu_error_to_kernel_error)?;
    let first = walk(pt_phys, va, true)?;
    debug_assert!(pages <= entries_per_table() && ARCH.vpn(va, 0) % pages == 0);
    let g = kernel_global_bit(pt_phys, va);
    // SAFETY: `first` is the aligned level-0 entry for `va`, and the run's
    // `pages` entries follow it in the same table (`va` is aligned to the
    // run, which divides a table); `AtomicU64` has the layout of the word.
    let slot = |k: usize| unsafe { &*(first.add(k) as *const core::sync::atomic::AtomicU64) };
    // A leaf there (`walk` also answers a megapage's entry) or any valid slot
    // refuses the run before the first store; an invalid one is replaced, as
    // `map` replaces it.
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

/// Break the contiguous run that level-0 slot `slot` (the entry for `vaddr`)
/// belongs to into plain 4 KiB leaves, if it is one: the same frames and
/// attributes, the hint gone (`Mmu::pte_contig_member`). Called before any
/// change to a single member; a no-op for a slot that is no member, so every
/// mutator can call it unconditionally (it folds away on x86_64).
///
/// The rule is the superpage promotion's (`l1_replace`): without
/// `Mmu::block_change_needs_bbm` each member is replaced in place (a compare
/// and swap, so a racing writer of the slot wins cleanly) and the run's range
/// shot down after. With it, break-before-make: every member becomes
/// [`azos_arch_api::PTE_BBM_PARK`], the range is shot down (a hardware
/// broadcast on aarch64: no IPI to wait for with interrupts off), and the
/// plain words are stored, all with interrupts off on this CPU so the window
/// is the shootdown's length. A software walk of the space that meets the
/// window waits in [`l0_read`]; a hardware fault on a parked word (a thread
/// that touches the run while another changes it, only where
/// `block_change_needs_bbm` is true) waits in [`wait_out_parked_fault`] and
/// the access is retried. Slots that are not run members (a partly built
/// run: a refused fork's rollback) are left alone.
///
/// `defer`: where no break-before-make is needed, the members are replaced and
/// nothing is shot down; the run's `(first va, pages)` is answered, for the
/// caller to shoot down before a frame of it is read, reused or freed (every
/// stale entry still translates the same frames as the plain words). With
/// break-before-make the shootdown cannot wait (the words are parked until it
/// is done) and `None` is answered as without `defer`.
///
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
    // SAFETY: the run's slots are consecutive in one table and `idx` is this
    // slot's place in it.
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

/// Load a level-0 slot, waiting out a [`break_contig_run`] window as
/// [`l1_load`] does for a block change: while the word is
/// [`azos_arch_api::PTE_BBM_PARK`] the page is about to be mapped again, not
/// unmapped. Costs one compare on the translate path.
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

/// A user page fault whose level-0 word is [`azos_arch_api::PTE_BBM_PARK`]:
/// the thread touched a page of a run while [`break_contig_run`] (on another
/// CPU) had it broken-before-made. The page is not unmapped, it is about to
/// be mapped again as a plain leaf, so the fault is no kill and no pager's:
/// wait out the window ([`l0_read`]) and say `true`, the access
/// retries. `false` for any other fault. Never true where
/// `Mmu::block_change_needs_bbm` is false (nothing is ever parked), and costs
/// nothing there but that test.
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

/// Page-table frames under `root`: the root plus every table reachable
/// from it (leaves are not counted, whatever their level). For the boot-time
/// granule report; on riscv64 a user table's count includes the kernel
/// tables its merged entries point at.
pub fn table_frames(root: usize) -> usize {
    if root == 0 { return 0; }
    table_frames_at(root, root_level())
}

/// `pt` (a table at `level`) plus every table below it; a level-1 table's
/// level-0 children are counted, not read.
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

/// Translate a virtual address to a physical address.
/// Returns `None` if not mapped.
/// Handles pages and level-1/level-2 leaves (2 MiB / 1 GiB at 4 KiB) correctly.
pub fn translate(pt_phys: usize, vaddr: usize) -> Option<usize> {
    // Walk inline to detect megapages at each level.
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return None; }

    // L2
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) { return None; }
    if ARCH.pte_is_leaf(l2_pte, 2) {
        // 1 GiB gigapage
        return Some(ARCH.pte_phys(l2_pte) + (vaddr & (GIGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l2_pte);

    // L1
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1_pte = l1_read(crate::addr::phys_to_virt(pt + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1_pte) { return None; }
    if ARCH.pte_is_leaf(l1_pte, 1) {
        // 2 MiB megapage
        return Some(ARCH.pte_phys(l1_pte) + (vaddr & (MEGA_SIZE - 1)));
    }
    pt = ARCH.pte_phys(l1_pte);

    // L0
    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_pte = l0_read(crate::addr::phys_to_virt(pt + vpn0 * 8) as *const u64);
    if !ARCH.pte_is_valid(l0_pte) { return None; }
    Some(ARCH.pte_phys(l0_pte) + (vaddr & (ARCH.pte_leaf0_span(l0_pte) - 1)))
}

/// Translate a **user** virtual address for a `copy_from_user` /
/// `copy_to_user` access, enforcing the permission bits that separate user
/// memory from kernel/MMIO memory.
///
/// Unlike [`translate`] (which checks only `VALID`), this rejects any address
/// whose leaf PTE lacks the `USER` bit. That distinction is load-bearing:
/// [`copy_kernel_entries_to_user`] merges every kernel L2/L1 entry — kernel
/// text/data **and all MMIO** (UART, CLINT, PLIC, …) — into every user page
/// table. Those pages are `VALID` but not `USER`, so a plain `translate` of a
/// kernel VA (e.g. `0x1000_0000` UART, `0x8020_xxxx` kernel text) succeeds and
/// hands the syscall path a pointer it will read or write on the caller's
/// behalf — a sandbox escape / arbitrary-write primitive. Requiring `USER`
/// closes both directions.
///
/// The `USER` bit is the authoritative user/kernel boundary here; a numeric
/// `vaddr < USER_STACK_TOP` split would be both redundant (the bit already
/// separates them) and insufficient (MMIO at `0x0200_0000` / `0x1000_0000`
/// lives *below* any such split).
///
/// Permission checked on the leaf PTE:
///   - always: `VALID` + `USER` + `READ`
///   - when `write`: also `WRITE`. A user page whose `WRITE` bit is clear but
///     which carries the OS-defined `COW` marker (a shared page from a
///     copy-on-write `fork`) is broken via [`crate::cow::handle_cow_fault`]
///     and re-translated, so a legitimate post-fork write copies into a
///     private page instead of spuriously failing (or corrupting the shared
///     page, which is what the old unchecked `translate` path did). A
///     genuinely read-only user page (e.g. the vDSO, `.text`) is rejected.
///
/// Returns the physical address on success, `None` on any permission failure
/// or unmapped page. Never panics.
pub fn translate_user(pt_phys: usize, vaddr: usize, write: bool) -> Option<usize> {
    azos_sync::lockdep::might_sleep("user page fault-in");
    match user_leaf(pt_phys, vaddr) {
        Some((pte, mask)) => user_leaf_ok(pt_phys, vaddr, pte, mask, write),
        // A tail call with the caller's own arguments: nothing stays live
        // across it, so the hit path above keeps the prologue it had before
        // (a miss handled inline cost every hit three extra saved registers,
        // measured on riscv64).
        None => translate_user_reserved(pt_phys, vaddr, write),
    }
}

/// [`translate_user`]'s miss. A reserved page (a page
/// of a mapping: `mmap`, `brk`) not touched yet is committed here, as
/// the fault the copy would have taken from ring 3 would commit it — a
/// `read()` into fresh `mmap` memory must not answer Fault — and the
/// translation is then done afresh. A page a leaf maps by the time the pager
/// looks (`AlreadyMapped`: a sibling thread installed it after the miss) is
/// looked at again too; the leaf decides.
///
/// Canary `uaccess-mapped-refused-canary`: `AlreadyMapped` is a refusal, so
/// the copy fails (Fault) on a page a sibling just installed.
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

/// Host suites: run once between a kernel copy's miss and its fault (a
/// sibling's install in that window).
#[cfg(not(target_os = "none"))]
static MISS_HOOK: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);

/// Host suites: arm [`MISS_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_miss_hook(hook: Option<fn()>) {
    *MISS_HOOK.lock() = hook;
}

/// The physical address of `vaddr` when its user page is ALREADY writable:
/// never breaks copy-on-write, never commits a reserved page, never
/// allocates nor shoots TLBs down (for a futex word under a
/// spinlock; Linux `futex_atomic_cmpxchg_inatomic`). `None` otherwise: the
/// caller drops its lock, faults the page in with [`translate_user`]
/// (`write = true`) and retries.
pub fn translate_user_writable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    (f.user && f.read && f.write && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// The physical address of `vaddr` when its user page is mapped and
/// readable by user code: never commits a reserved page, never breaks
/// copy-on-write, never allocates or takes a lock (the sampling profiler reads
/// a user stack from the timer interrupt). `None` for anything else, a
/// reserved page not touched yet included.
pub fn translate_user_readable_nofault(pt_phys: usize, vaddr: usize) -> Option<usize> {
    let (pte, mask) = user_leaf(pt_phys, vaddr)?;
    let f = ARCH.pte_perms(pte);
    let pa = ARCH.pte_phys(pte) + (vaddr & mask);
    (f.user && f.read && kernel_reaches(f.mem, pa)).then_some(pa)
}

/// Can the kernel reach the frame of a user leaf through its own map of RAM
/// (`addr::phys_to_virt`), which is how every kernel access to user memory is
/// made? Not for a user device window (`DOMAIN_MMIO_MAP`,
/// `phys_map::map_user` with `MemType::Device`). Its frame is device
/// space, outside the RAM the PMM manages. aarch64's linear map and x86_64's
/// direct map hold RAM only (x86_64 also takes the E820 holes out), so the
/// kernel access was a fatal kernel page fault that ring 3 could trigger with
/// a `read` into its own register window. On riscv64 the map is the identity
/// in the task's own table, so the access reached whatever VA == PA maps
/// there. Refused instead, as Linux's `get_user_pages` refuses `VM_IO`/
/// `VM_PFNMAP`. The driver that mapped the window does its own register
/// accesses, with the widths and order the device needs. A kernel copy loop
/// gives neither, and it would turn one `read` into a burst of side-effecting
/// register reads.
///
/// Two tests, because neither one covers every ISA: the memory type (aarch64
/// and x86_64 always encode it, riscv64 only with Svpbmt) and the PMM range
/// (it catches riscv64 without Svpbmt; on x86_64 a device in the 32-bit hole
/// can sit inside the PMM's span, and the type catches it).
///
/// Host canary `uaccess-mmio-canary`: always `true`, the code before this
/// check (`syscall-tests`' `uaccess_mmio` must fail).
#[inline(always)]
fn kernel_reaches(mem: MemType, pa: usize) -> bool {
    if cfg!(feature = "uaccess-mmio-canary") {
        return true;
    }
    !matches!(mem, MemType::Device) && pmm::frame_index(pa & !(PAGE_SIZE - 1)).is_some()
}

/// Would a write to `vaddr` be permitted — **without breaking copy-on-write?**
///
/// [`translate_user`] with `write = true` is not a question, it is an action:
/// on a COW leaf it calls `crate::cow::handle_cow_fault`, which ALLOCATES a
/// private copy. That is right for a caller about to write, and wrong for one
/// that is only checking, which then pays for a page it may never use — and
/// leaves a function named like a query having mutated the address space.
///
/// This answers the same question and changes nothing: a COW leaf reports
/// writable, because a write to it WILL succeed (the fault handler runs then).
/// The caller that actually writes still goes through `copy_to_user`, which
/// breaks the COW at the moment it is needed.
///
/// Returns `false` for a leaf that is not USER-readable, and for a read-only
/// page that is not COW — the genuinely-not-writable case.
pub fn user_write_would_be_permitted(pt_phys: usize, vaddr: usize) -> bool {
    match user_leaf(pt_phys, vaddr) {
        Some((pte, mask)) => {
            let f = ARCH.pte_perms(pte);
            // A device window answers as the copy will ([`kernel_reaches`]).
            f.user && f.read && (f.write || ARCH.pte_is_cow(pte))
                && kernel_reaches(f.mem, ARCH.pte_phys(pte) + (vaddr & mask))
        }
        // A reserved page is writable if its mapping says so; the
        // copy that follows commits it.
        None => reserved_write_permitted(pt_phys, vaddr),
    }
}

/// Does a valid user leaf at `vaddr` carry execute? A page not mapped answers
/// `false`. [`freeze_user_range`]'s readback: nothing of a frozen range may.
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

/// The leaf PTE `vaddr` resolves to in `pt_phys`, and its in-page offset mask.
///
/// Extracted so [`translate_user`] and [`user_write_would_be_permitted`] share
/// ONE walk: two copies of a three-level page-table descent is two places for a
/// level to be read at the wrong shift, and only one of them would have a test
/// pointing at it.
pub(super) fn user_leaf(pt_phys: usize, vaddr: usize) -> Option<(u64, usize)> {
    let mut pt = l2_table(pt_phys, vaddr);
    if no_l2(pt) { return None; }

    // L2 — kernel gigapages reach this leaf (copied wholesale into user PTs),
    // so the USER check must be applied here too.
    let l2_pte = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 2) * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2_pte) { return None; }
    if ARCH.pte_is_leaf(l2_pte, 2) { return Some((l2_pte, GIGA_SIZE - 1)); }
    pt = ARCH.pte_phys(l2_pte);

    // L1 — kernel megapages (MMIO, kernel image) reach this leaf.
    let l1_pte = l1_read(crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 1) * 8) as *const u64);
    if !ARCH.pte_is_valid(l1_pte) { return None; }
    if ARCH.pte_is_leaf(l1_pte, 1) { return Some((l1_pte, MEGA_SIZE - 1)); }
    pt = ARCH.pte_phys(l1_pte);

    // L0 — ordinary 4 KiB user pages (and any 4 KiB kernel leaves).
    let l0_pte = l0_read(crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, 0) * 8) as *const u64);
    if !ARCH.pte_is_valid(l0_pte) { return None; }
    // A NAPOT word names its whole run (`pte_leaf0_span`).
    Some((l0_pte, ARCH.pte_leaf0_span(l0_pte) - 1))
}

/// Permission gate for one leaf PTE reached by [`translate_user`].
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
    // Reject kernel/MMIO (no USER bit) and unreadable pages outright, and a
    // user device window ([`kernel_reaches`]).
    if !f.user || !f.read || !kernel_reaches(f.mem, ARCH.pte_phys(pte) + (vaddr & offset_mask)) {
        return None;
    }
    if write && !f.write {
        // A copy-on-write page: break it (allocate a private copy) and re-walk.
        // Any other read-only user page is genuinely not writable → reject.
        if ARCH.pte_is_cow(pte) {
            crate::cow::handle_cow_fault(pt_phys, vaddr).ok()?;
            // Re-translate: the fresh leaf now has WRITE set. Guard against a
            // pathological re-fault by using the plain permission read.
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
