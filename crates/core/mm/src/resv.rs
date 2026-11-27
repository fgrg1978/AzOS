// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! First fault in a block-aligned anonymous region takes a contiguous run and hands frames out one page at a time. When every frame is installed the level-0 table becomes one level-1 leaf. A block is that leaf: 2 MiB at a 4 KiB page.
//! A frame is the reservation (bit clear), a faulting thread (handed out, not installed), or the page table. [`Resv::unused`] names only the first. A thread whose install fails frees a removed entry's frame itself. An installed frame is freed with `free_page`, never as part of a run.

use azos_arch_api::PAGE_SIZE;

/// One level-0 table, and one level-1 leaf.
pub const BLOCK_PAGES: usize = PAGE_SIZE / 8;
pub const BLOCK_SIZE: usize = BLOCK_PAGES * PAGE_SIZE;
/// A 16 KiB or 64 KiB granule is 32 MiB or 512 MiB, too coarse to reserve.
pub const MAX_BLOCK_PAGES: usize = 512;
const WORDS: usize = MAX_BLOCK_PAGES / 64;

pub const ENABLED: bool = azos_limits::MM_THP_RESV && BLOCK_PAGES <= MAX_BLOCK_PAGES;

#[inline]
pub const fn block_of(va: usize) -> usize {
    va & !(BLOCK_SIZE - 1)
}

#[inline]
pub const fn index_of(va: usize) -> usize {
    (va & (BLOCK_SIZE - 1)) / PAGE_SIZE
}

/// One region record must cover the block: one permission set, and a level-1 leaf with no hole.
#[inline]
pub const fn covers(start: usize, end: usize, block_va: usize) -> bool {
    start <= block_va && block_va + BLOCK_SIZE <= end
}

/// `root == 0` is a free slot.
#[derive(Clone, Copy)]
pub struct Resv {
    pub root: usize,
    pub va: usize,
    pub pa: usize,
    /// Claimed or installed, by index.
    handed: [u64; WORDS],
    /// Installed. A subset of `handed`.
    done: [u64; WORDS],
    installed: u16,
}

impl Resv {
    const EMPTY: Resv = Resv { root: 0, va: 0, pa: 0, handed: [0; WORDS], done: [0; WORDS], installed: 0 };

    #[inline]
    fn is_handed(&self, idx: usize) -> bool {
        self.handed[idx / 64] >> (idx % 64) & 1 != 0
    }

    #[inline]
    fn is_done(&self, idx: usize) -> bool {
        self.done[idx / 64] >> (idx % 64) & 1 != 0
    }

    #[inline]
    fn set(&mut self, idx: usize, on: bool) {
        let m = 1u64 << (idx % 64);
        if on { self.handed[idx / 64] |= m } else { self.handed[idx / 64] &= !m }
    }

    pub fn handed(&self) -> usize {
        self.handed.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// What breaking the reservation gives back.
    pub fn unused(&self) -> impl Iterator<Item = usize> + '_ {
        (0..BLOCK_PAGES).filter(move |&i| !self.is_handed(i)).map(move |i| self.pa + i * PAGE_SIZE)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Claim {
    /// Zero it, install it, then [`ResvTable::installed`] or [`ResvTable::unclaim`].
    Frame { run: usize, pa: usize },
    /// Do not wait. Take a plain page. The install race has one winner.
    Busy,
    /// Already installed, and the page is unmapped again. Take a plain page.
    Installed,
    None,
}

pub enum Filled {
    /// Broken meanwhile. The page is an ordinary one.
    Gone,
    Partial,
    /// Entry removed. Promotion is the page table's.
    Complete(Resv),
}

pub struct ResvTable<const N: usize> {
    slots: [Resv; N],
}

impl<const N: usize> ResvTable<N> {
    pub const fn new() -> Self {
        ResvTable { slots: [Resv::EMPTY; N] }
    }

    fn position(&self, root: usize, block_va: usize) -> Option<usize> {
        self.slots.iter().position(|s| s.root == root && s.va == block_va)
    }

    pub fn find(&self, root: usize, block_va: usize) -> Option<&Resv> {
        self.position(root, block_va).map(|i| &self.slots[i])
    }

    /// `Err`: the caller frees the run. Pool full, or the block already has one.
    pub fn insert(&mut self, root: usize, block_va: usize, pa: usize) -> Result<(), ()> {
        if root == 0 || block_va != block_of(block_va) || pa & (BLOCK_SIZE - 1) != 0 {
            return Err(());
        }
        if self.position(root, block_va).is_some() {
            return Err(());
        }
        let slot = self.slots.iter_mut().find(|s| s.root == 0).ok_or(())?;
        *slot = Resv { root, va: block_va, pa, ..Resv::EMPTY };
        Ok(())
    }

    pub fn claim(&mut self, root: usize, block_va: usize, idx: usize) -> Claim {
        let Some(i) = self.position(root, block_va) else { return Claim::None };
        let s = &mut self.slots[i];
        if idx >= BLOCK_PAGES {
            return Claim::None;
        }
        if s.is_done(idx) {
            return Claim::Installed;
        }
        if s.is_handed(idx) {
            return Claim::Busy;
        }
        s.set(idx, true);
        Claim::Frame { run: s.pa, pa: s.pa + idx * PAGE_SIZE }
    }

    /// `false`: the entry is gone or is another run, so the caller frees the frame.
    pub fn unclaim(&mut self, root: usize, block_va: usize, run: usize, idx: usize) -> bool {
        match self.position(root, block_va) {
            Some(i) if self.slots[i].pa == run && idx < BLOCK_PAGES => {
                self.slots[i].set(idx, false);
                true
            }
            _ => false,
        }
    }

    pub fn installed(&mut self, root: usize, block_va: usize, run: usize, idx: usize) -> Filled {
        let Some(i) = self.position(root, block_va) else { return Filled::Gone };
        if self.slots[i].pa != run || idx >= BLOCK_PAGES || !self.slots[i].is_handed(idx) {
            return Filled::Gone;
        }
        let s = &mut self.slots[i];
        if s.is_done(idx) {
            return Filled::Partial;
        }
        s.done[idx / 64] |= 1u64 << (idx % 64);
        s.installed += 1;
        if s.installed as usize == BLOCK_PAGES {
            let done = *s;
            *s = Resv::EMPTY;
            Filled::Complete(done)
        } else {
            Filled::Partial
        }
    }

    fn take_at(&mut self, i: usize) -> Resv {
        let r = self.slots[i];
        self.slots[i] = Resv::EMPTY;
        r
    }

    /// Call until `None`. A cut (`munmap`, a partial `mprotect`) breaks every block it touches.
    pub fn take_overlapping(&mut self, root: usize, s: usize, e: usize) -> Option<Resv> {
        let i = self.slots.iter().position(|r| r.root == root && r.va < e && s < r.va + BLOCK_SIZE)?;
        Some(self.take_at(i))
    }

    /// A fork or an exit breaks every block of `root`.
    pub fn take_root(&mut self, root: usize) -> Option<Resv> {
        if root == 0 {
            return None;
        }
        let i = self.slots.iter().position(|r| r.root == root)?;
        Some(self.take_at(i))
    }

    /// Most unused frames, any address space. What a dry allocator reclaims first.
    pub fn take_richest(&mut self) -> Option<Resv> {
        let mut best: Option<(usize, usize)> = None;
        for (i, s) in self.slots.iter().enumerate().filter(|(_, s)| s.root != 0) {
            let unused = BLOCK_PAGES - s.handed();
            if best.map_or(true, |(_, u)| unused > u) {
                best = Some((i, unused));
            }
        }
        let (i, _) = best?;
        Some(self.take_at(i))
    }
}
