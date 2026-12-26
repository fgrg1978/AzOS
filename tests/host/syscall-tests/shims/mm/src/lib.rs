// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `addr`, `pmm`, `vmm` and `cow` are the kernel files. A model page table cannot share L1/L0 tables, which is what the munmap guard exists for: zeroing a user PTE zeroes a kernel PTE.
//! Physical addresses are raw pointers, so [`shim_reset`] hands `pmm::init` a leaked page-aligned host arena. `sfence.vma` and `satp` are faked. Walks read the PTE array, so a missing TLB shootdown cannot hide a wrong answer.

extern crate alloc;

#[path = "../../../../../../crates/core/mm/src/addr.rs"]
pub mod addr;

// The per-Domain page and kernel-memory ledgers: `crates/core/sched/src/domain.rs`
// (pulled by the sched shim, for the subtree policy) holds one of each.
#[path = "../../../../../../crates/core/mm/src/budget.rs"]
pub mod budget;
#[path = "../../../../../../crates/core/mm/src/stall.rs"]
pub mod stall;
#[path = "../../../../../../crates/core/mm/src/last_resort.rs"]
pub mod last_resort;

// The per-Domain reserve a path name too long for the stack is copied into (`name_lease.rs`).
#[path = "../../../../../../crates/core/mm/src/slab.rs"]
pub mod slab;
#[path = "../../../../../../crates/core/mm/src/path_reserve.rs"]
pub mod path_reserve;
// The fault path waits for reclaim before it fails (`pager_fault.rs`).
#[path = "../../../../../../crates/core/mm/src/assist.rs"]
pub mod assist;
// Frame moves for compaction and the gathering of a block (`pager_compact.rs`).
#[path = "../../../../../../crates/core/mm/src/compact.rs"]
pub mod compact;

// The frame descriptors and buddy lists `pmm.rs` is built on.
#[path = "../../../../../../crates/core/mm/src/frame.rs"]
pub mod frame;
#[path = "../../../../../../crates/core/mm/src/numa.rs"]
pub mod numa;
#[path = "../../../../../../crates/core/mm/src/buddy.rs"]
pub mod buddy;
// The type zones of physical frames (`vmm.rs` and `pmm.rs` use them).
#[path = "../../../../../../crates/core/mm/src/zone.rs"]
pub mod zone;

#[path = "../../../../../../crates/core/mm/src/page_owner.rs"]
pub mod page_owner;
#[path = "../../../../../../crates/core/mm/src/pmm.rs"]
pub mod pmm;

// Pulled in because `vmm.rs` uses it: the W^X boundary rule was carved out of
// `enforce_wx` so the enforcer and the verifier could not drift apart, and it
// is pure arithmetic over `PteFlags` with no page table behind it.
#[path = "../../../../../../crates/core/mm/src/wx.rs"]
pub mod wx;

// N12g/N12h/N12i: vmm.rs installs page-table words through pte_install.
#[path = "../../../../../../crates/core/mm/src/pt.rs"]
pub mod pt;
#[path = "../../../../../../crates/core/mm/src/pte_install.rs"]
pub mod pte_install;
// FX8: vmm.rs walks the merged-root roster through roster.rs.
#[path = "../../../../../../crates/core/mm/src/roster.rs"]
mod roster;
#[path = "../../../../../../crates/core/mm/src/access.rs"]
pub mod access;
#[path = "../../../../../../crates/core/mm/src/vmm.rs"]
pub mod vmm;

// `cow.rs` re-exports the refcount table from here; the real crate declares it
// in `lib.rs`, so a shim that pulls `cow.rs` in by path has to as well.
#[expect(dead_code, reason = "The COW shim shares the kernel's reference table without all of its callers")]
#[path = "../../../../../../crates/core/mm/src/cow_table.rs"]
mod cow_table;
#[path = "../../../../../../crates/core/mm/src/held_frame.rs"]
mod held_frame;

#[path = "../../../../../../crates/core/mm/src/cow.rs"]
pub mod cow;

// `vmm.rs` sends unowned faults to the pagers, and the
// mapping records are the pure seam they keep; an anonymous mapping's object
// keeps its pages' slot words.
#[path = "../../../../../../crates/core/mm/src/mapping.rs"]
pub mod mapping;
#[path = "../../../../../../crates/core/mm/src/slot.rs"]
pub mod slot;
#[path = "../../../../../../crates/core/mm/src/anon_obj.rs"]
pub mod anon_obj;

// Kconfig `MM_THP_RESV`: `pager.rs` keeps the superpage reservations in this
// pure table, and `vmm.rs` tells a promoted block from a locked row's region
// by the frames being pinned.
#[path = "../../../../../../crates/core/mm/src/resv.rs"]
pub mod resv;

// Kconfig `MM_RECLAIM_COMPRESS`: the compressed-page pool `pager.rs` stores to
// and restores from (the host rows are in tests/host/mm-tests).
#[path = "../../../../../../crates/core/mm/src/zpool.rs"]
pub mod zpool;

// Kconfig `MM_RECLAIM_COMPRESS`: page generations `pager.rs` ages pages in.
#[path = "../../../../../../crates/core/mm/src/aging.rs"]
pub mod aging;

// Kconfig `MM_SWAP_BACKEND`: `pager.rs` faults swapped segments back in through it.
#[path = "../../../../../../crates/core/mm/src/swap.rs"]
pub mod swap;
#[path = "../../../../../../crates/core/mm/src/swap_extents.rs"]
pub mod swap_extents;

#[path = "../../../../../../crates/core/mm/src/pager.rs"]
pub mod pager;

// The address space object the pager's records live in, over the cache
// stand-in below.
#[path = "../../../../../../crates/core/mm/src/aspace.rs"]
pub mod aspace;
#[path = "../../../../../../crates/core/mm/src/va_reuse.rs"]
pub mod va_reuse;
#[path = "../../../../../../crates/core/mm/src/space_bill.rs"]
pub mod space_bill;

// The object table: the pager reaches it, and the ipc shim's capability face sits over it.
#[path = "../../../../../../crates/core/mm/src/memobj.rs"]
pub mod memobj;

// The worker's edge counter and turn, over the object table's containment pass.
#[path = "../../../../../../crates/core/mm/src/contain.rs"]
pub mod contain;

// Front uaccess-pin: the user-memory access sections the copy loops run in
// and every user shootdown waits for (`uaccess_race.rs`).
#[path = "../../../../../../crates/core/mm/src/uaccess.rs"]
pub mod uaccess;
#[path = "../../../../../../crates/core/mm/src/shoot.rs"]
pub mod shoot;

// A verified image's kept frames, the real file
// (`image_cache.rs`, pulled into this suite, keeps and maps them).
#[path = "../../../../../../crates/core/mm/src/image_frames.rs"]
pub mod image_frames;
// The kept frames are watched by the scrub, which retires one that changed.
#[path = "../../../../../../crates/core/mm/src/retire.rs"]
pub mod retire;
#[path = "../../../../../../crates/core/mm/src/scrub.rs"]
pub mod scrub;

// The sealed runs the kept frames and `vmm::kernel_shared_user_frame` ask
// about (the system image's window is never kept, never made writable).
#[path = "../../../../../../crates/core/mm/src/sealed.rs"]
pub mod sealed;

// Pulled only because `vmm::kernel_shared_user_frame` asks it which
// page backs the vDSO, so that no mapping of it is made writable. Nothing under test calls into it; it is here to keep the
// real `vmm.rs` compiling unmodified, which is the whole point.
#[path = "../../../../../../crates/core/mm/src/vdso.rs"]
pub mod vdso;

// ── Test-only control surface (not part of the real `azos_mm`) ─────────

/// Pages in the fake "RAM" arena. 64 MiB of usable pages plus slack for the
/// page tables that map them.
///
/// **The 64 MiB is not arbitrary.** It is
/// [`pager::MAX_MAP_BYTES`], the ceiling `sys_mmap` enforces. A `len > MAX` guard's mutant (`>` -> `>=`)
/// differs from the original at exactly one input — `len == MAX` — and the
/// only way to tell them apart is for `len == MAX` to *succeed*. That needs
/// an arena that can actually back 16,384 pages.
const ARENA_PAGES: usize = 16 * 1024 + 512;

/// Base of the leaked host arena the PMM manages. Page-aligned.
///
/// Leaked on purpose: the allocator stores the base in a `static`, and every
/// PTE in every page table points into it, so it must outlive every test.
pub fn shim_arena_base() -> usize {
    use azos_arch::mmu::PAGE_SIZE;
    use std::sync::OnceLock;
    static BASE: OnceLock<usize> = OnceLock::new();
    *BASE.get_or_init(|| {
        // One page of slack so the base can be rounded up to alignment.
        let raw = vec![0u8; ARENA_PAGES * PAGE_SIZE + PAGE_SIZE].leak();
        let addr = raw.as_ptr() as usize;
        (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
    })
}

/// Give every page back. Call at the start of every test that allocates.
///
/// This is the real `pmm::init`, not a bespoke reset path: the frame
/// descriptors (state, share counts), the free lists and the managed range
/// all go back to the state the kernel starts in. Tests therefore cannot
/// inherit each other's leaks — which is the point, because "how many pages
/// are still in use" is the assertion that catches a missing unwind. The
/// first pages of the arena hold the descriptor array.
pub fn shim_reset() {
    use azos_arch::mmu::PAGE_SIZE;
    let base = shim_arena_base();
    // `kernel_end == mem_start` reserves nothing but the descriptor array.
    pmm::init(base, ARENA_PAGES * PAGE_SIZE, base);
}

/// Pages currently handed out and not yet returned.
///
/// The real allocator's own counter (the descriptor array counts as in use,
/// so tests compare two readings), not a parallel tally — a shim that counted
/// separately could report "0 in use" while the allocator said otherwise,
/// which is precisely the leak these tests look for.
pub fn shim_pages_in_use() -> usize {
    pmm::used_pages()
}

/// The typed object cache, as the boot volume's sector cache and the address
/// spaces use it: objects from the host heap, zeroed when new and never given
/// back to it, so freed memory stays a `T`. A freed object is the next one
/// `alloc` hands out, bytes as they were, as the kernel's cache does.
pub mod cache {
    use core::marker::PhantomData;
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    pub struct Cache<T>(AtomicBool, Mutex<Vec<usize>>, PhantomData<fn() -> T>);

    impl<T> Cache<T> {
        pub const fn new() -> Self { Self(AtomicBool::new(false), Mutex::new(Vec::new()), PhantomData) }
        pub const fn retained() -> Self { Self::new() }
        pub fn alloc(&self) -> *mut T {
            match self.1.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                Some(p) => p as *mut T,
                // SAFETY: a non-zero-sized layout; the object is leaked on purpose.
                None => unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<T>()).cast() },
            }
        }
        pub fn alloc_zeroed(&self) -> *mut T {
            let p = self.alloc();
            // SAFETY: `p` is a whole object of this cache.
            unsafe { core::ptr::write_bytes(p, 0, 1) };
            p
        }
        /// # Safety
        /// `p` came from this cache's `alloc` and nothing uses it any more.
        pub unsafe fn free(&self, p: *mut T) {
            self.1.lock().unwrap_or_else(|e| e.into_inner()).push(p as usize);
        }
        pub fn preload(&self, _n: usize) -> bool { self.0.store(true, Ordering::Relaxed); true }
        pub fn is_sealed(&self) -> bool { self.0.load(Ordering::Relaxed) }
    }

    /// # Safety
    /// As the real one.
    pub unsafe trait Keeps<T> {}

    #[must_use = "an object dropped here is never freed"]
    pub struct Boxed<T: 'static> {
        p: core::ptr::NonNull<T>,
        from: &'static Cache<T>,
    }

    impl<T: 'static> Cache<T> {
        pub fn boxed_zeroed(&'static self) -> Option<Boxed<T>> {
            core::ptr::NonNull::new(self.alloc_zeroed()).map(|p| Boxed { p, from: self })
        }
        /// # Safety
        /// `h` is the name in a record that `held` keeps.
        pub unsafe fn named<'a>(&self, _held: &'a impl Keeps<T>, h: usize) -> &'a T {
            // SAFETY: per the contract a live object of this cache, kept while `held` is borrowed.
            unsafe { &*(h as *const T) }
        }
        /// # Safety
        /// A name of this cache that no record holds, asked once.
        pub unsafe fn adopt(&'static self, h: usize) -> Option<Boxed<T>> {
            core::ptr::NonNull::new(h as *mut T).map(|p| Boxed { p, from: self })
        }
    }

    impl<T: 'static> Boxed<T> {
        pub fn id(&self) -> usize { self.p.as_ptr() as usize }
        pub fn hand_over(self) -> usize { self.id() }
        pub fn free(self) {
            // SAFETY: an object of `from` nobody else has.
            unsafe { self.from.free(self.p.as_ptr()) }
        }
    }

    impl<T: 'static> core::ops::Deref for Boxed<T> {
        type Target = T;
        fn deref(&self) -> &T {
            // SAFETY: live until `free`.
            unsafe { self.p.as_ref() }
        }
    }

    impl<T: 'static> core::ops::DerefMut for Boxed<T> {
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: live until `free`, the holder's alone.
            unsafe { self.p.as_mut() }
        }
    }
}
