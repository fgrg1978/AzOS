// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only user leaves are aged. The kernel half a user root shares is left alone.
//! Hardware can set D in the same word, so A is cleared with a compare-and-swap. A store would drop a dirty page as clean.
//! A contiguous run reports the OR of its members' A bits, and every member is updated to the same A value.
//! A block has one A bit, reported for every page it covers.

use crate::Mmu;
use core::sync::atomic::{AtomicU64, Ordering};

/// One bit per page in the `u64` [`harvest`] returns.
pub const HARVEST_MAX_PAGES: usize = 64;

enum Slot {
    Leaf { word: *const AtomicU64, level: usize, span: usize },
    Hole { span: usize },
}

#[inline]
fn level_span<M: Mmu + ?Sized>(m: &M, level: usize) -> usize {
    M::PAGE_SIZE << (level * m.entries_per_table().trailing_zeros() as usize)
}

fn find<M: Mmu + ?Sized>(m: &M, root_phys: usize, va: usize) -> Slot {
    let mut table = root_phys;
    let mut level = m.levels() - 1;
    loop {
        let word = m.table_word(table + m.vpn(va, level) * 8);
        // SAFETY: `table` is a live page-table frame (the caller holds the
        // address space), so the word is an aligned entry of it.
        let w = unsafe { (*word).load(Ordering::Acquire) };
        let span = level_span(m, level);
        if m.pte_is_valid(w) && m.pte_is_leaf(w, level) {
            return Slot::Leaf { word, level, span };
        }
        if level == 0 || !m.pte_is_table(w, level) {
            return Slot::Hole { span };
        }
        table = m.pte_phys(w);
        level -= 1;
    }
}

fn rmw_leaf<M: Mmu + ?Sized>(m: &M, level: usize, word: &AtomicU64, f: &impl Fn(u64) -> Option<u64>) -> (bool, bool) {
    let bit = m.pte_accessed_bit();
    let mut cur = word.load(Ordering::Acquire);
    loop {
        if !(m.pte_is_valid(cur) && m.pte_is_leaf(cur, level) && m.pte_perms(cur).user) {
            return (false, false);
        }
        let had = cur & bit != 0;
        let Some(new) = f(cur) else { return (had, false) };
        match word.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return (had, true),
            Err(now) => cur = now,
        }
    }
}

fn rmw_unit<M: Mmu + ?Sized>(
    m: &M, word: *const AtomicU64, level: usize, va: usize, span: usize, f: impl Fn(u64) -> Option<u64>,
) -> (bool, bool, usize) {
    // SAFETY: `word` was returned by `find` for a live table.
    let w = unsafe { &*word };
    let run = m.contig_run_pages();
    if level != 0 || run == 0 || !m.pte_is_contig(w.load(Ordering::Acquire)) {
        let (had, changed) = rmw_leaf(m, level, w, &f);
        return (had, changed, span);
    }
    let idx = m.vpn(va, 0);
    let first = idx & !(run - 1);
    // SAFETY: the run is `run` aligned slots of the one level-0 table `word` is in.
    let head = unsafe { word.sub(idx - first) };
    let (mut had, mut changed) = (false, false);
    for k in 0..run {
        // SAFETY: as above.
        let member = unsafe { &*head.add(k) };
        let (h, c) = rmw_leaf(m, 0, member, &f);
        had |= h;
        changed |= c;
    }
    (had, changed, run * M::PAGE_SIZE)
}

pub(crate) fn harvest<M: Mmu + ?Sized>(m: &M, root_phys: usize, va: usize, pages: usize) -> u64 {
    let bit = m.pte_accessed_bit();
    if bit == 0 {
        return 0;
    }
    let start = va & !(M::PAGE_SIZE - 1);
    let end = start + pages.min(HARVEST_MAX_PAGES) * M::PAGE_SIZE;
    let mut bitmap = 0u64;
    let mut cur = start;
    while cur < end {
        let (accessed, span) = match find(m, root_phys, cur) {
            Slot::Hole { span } => (false, span),
            Slot::Leaf { word, level, span } => {
                let (had, _, span) = rmw_unit(m, word, level, cur, span, |c| (c & bit != 0).then_some(c & !bit));
                (had, span)
            }
        };
        let next = (cur & !(span - 1)) + span;
        if accessed {
            // Every page of [cur, next) inside the range: one A covers them all.
            let n = (next.min(end) - cur) / M::PAGE_SIZE;
            let ones = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
            bitmap |= ones << ((cur - start) / M::PAGE_SIZE);
        }
        cur = next;
    }
    bitmap
}

pub(crate) fn resolve<M: Mmu + ?Sized>(m: &M, root_phys: usize, va: usize) -> bool {
    let bit = m.pte_accessed_bit();
    if bit == 0 {
        return false;
    }
    let Slot::Leaf { word, level, span } = find(m, root_phys, va) else { return false };
    let (_, changed, _) = rmw_unit(m, word, level, va, span, |c| (c & bit == 0).then_some(c | bit));
    if changed {
        m.flush_tlb_page(va);
    }
    changed
}
