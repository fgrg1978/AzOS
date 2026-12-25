// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_mm`: real pages, leaked because callers keep raw pointers.

/// Host `azos_mm::addr`. Identity, because the only non-zero offset is an aarch64 KERNEL build.
pub mod addr {
    pub struct PhysAddr(pub usize);

    /// Identity, except a `use_low_phys` page: a made-up address below 4 GiB, mapped back to its memory.
    #[inline]
    pub fn phys_to_virt(pa: usize) -> usize { crate::pmm::low_phys_to_virt(pa).unwrap_or(pa) }
    #[inline]
    pub fn virt_to_phys(va: usize) -> usize { va }
}

/// The real `azos_mm::dma_pages`, over this stand-in's `pmm`.
#[path = "../../../../../../crates/core/mm/src/dma_pages.rs"]
pub mod dma_pages;

pub mod pmm {
    pub use crate::addr::PhysAddr;
    use std::cell::{Cell, RefCell};
    use std::sync::Mutex;

    thread_local! {
        static LOW: Cell<bool> = const { Cell::new(false) };
    }

    const PAGE: usize = 4096;
    const LOW_BASE: usize = 0x4000_0000;
    static LOW_PAGES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    /// On this thread, the allocator returns addresses a 32-bit device can hold.
    /// The host heap sits above 4 GiB, so the address is made up and `phys_to_virt` translates it.
    pub fn use_low_phys(on: bool) {
        LOW.with(|l| l.set(on));
    }

    /// Memory behind a made-up low address, if `pa` is one.
    pub fn low_phys_to_virt(pa: usize) -> Option<usize> {
        if pa < LOW_BASE {
            return None;
        }
        let pages = LOW_PAGES.lock().unwrap();
        let i = (pa - LOW_BASE) / PAGE;
        pages.get(i).map(|v| v + (pa - LOW_BASE) % PAGE)
    }

    thread_local! {
        static FREED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static RUNS: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
        static ASKED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    /// Records the page and leaks it. The host has no real free.
    pub fn free_page(pa: PhysAddr) {
        FREED.with(|f| f.borrow_mut().push(pa.0));
    }

    /// Records the run, and each of its 4 KiB pages in `freed_pages`.
    pub fn try_free_run(pa: PhysAddr, n: usize) -> Result<(), ()> {
        TRIES.with(|t| t.set(t.get() + 1));
        if n == 0 {
            return Err(());
        }
        RUNS.with(|r| r.borrow_mut().push((pa.0, n)));
        FREED.with(|f| f.borrow_mut().extend((0..n).map(|i| pa.0 + i * PAGE)));
        Ok(())
    }

    thread_local! {
        static BAD: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
        static TRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub fn free_run(pa: PhysAddr, n: usize) {
        if try_free_run(PhysAddr(pa.0), n).is_err() {
            BAD.with(|b| b.borrow_mut().push((pa.0, n)));
        }
    }

    /// Times a run was offered back, refused ones included.
    pub fn free_tries() -> usize {
        TRIES.with(|t| t.get())
    }

    pub fn reported_bad_frees() -> Vec<(usize, usize)> {
        BAD.with(|b| b.borrow().clone())
    }

    pub fn freed_pages() -> Vec<usize> {
        FREED.with(|f| f.borrow().clone())
    }

    pub fn freed_runs() -> Vec<(usize, usize)> {
        RUNS.with(|r| r.borrow().clone())
    }

    /// The frame count of each allocation asked on this thread, refused ones included.
    pub fn asked_frames() -> Vec<usize> {
        ASKED.with(|a| a.borrow().clone())
    }

    /// The memory of one frame: a driver built with the 16 KiB granule writes that much.
    const FRAME: usize = 16 * 1024;

    /// `n` consecutive frames from one leaked slab, under one lock. The slab is never reused.
    fn carve(n: usize) -> Result<PhysAddr, ()> {
        const SLAB_PAGES: usize = 64;
        static SLAB: Mutex<(usize, usize)> = Mutex::new((0, 0));
        if n == 0 || n > SLAB_PAGES {
            return Err(());
        }
        let mut g = SLAB.lock().unwrap();
        if g.0 == 0 || g.1 + n > SLAB_PAGES {
            let raw = vec![0u8; FRAME * (SLAB_PAGES + 1)].leak();
            let base = (raw.as_ptr() as usize + FRAME - 1) & !(FRAME - 1);
            *g = (base, 0);
        }
        let addr = g.0 + g.1 * FRAME;
        g.1 += n;
        Ok(PhysAddr(addr))
    }

    pub fn alloc_page() -> Result<PhysAddr, ()> {
        alloc_contiguous(1)
    }

    /// `n` pages ending at or below `top`: one ask, refused when the run lands above it.
    pub fn alloc_contiguous_below(n: usize, top: u64) -> Result<PhysAddr, ()> {
        let run = alloc_contiguous(n)?;
        if (run.0 as u64).saturating_add((n * PAGE) as u64 - 1) > top {
            return Err(());
        }
        Ok(run)
    }

    /// `n` physically contiguous pages. Consecutive `alloc_page` calls are not contiguous.
    /// A low run is `n` consecutive made-up pages over one real run.
    pub fn alloc_contiguous(n: usize) -> Result<PhysAddr, ()> {
        ASKED.with(|a| a.borrow_mut().push(n));
        let real = carve(n)?;
        if !LOW.with(|l| l.get()) {
            return Ok(real);
        }
        let mut pages = LOW_PAGES.lock().unwrap();
        let first = pages.len();
        pages.extend((0..n).map(|i| real.0 + i * PAGE));
        Ok(PhysAddr(LOW_BASE + first * PAGE))
    }
}
