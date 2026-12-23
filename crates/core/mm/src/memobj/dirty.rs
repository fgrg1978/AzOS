// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which pages of a Paged object a store has reached, read from the dirty state of its writable mappings.
//! Order, for each ISA the same: clear the state with an atomic read-modify-write that retries when the PE sets it meanwhile,
//! shoot the range down, and only then copy the page. A store before the shootdown is in the copy, or through a leaf that
//! still carries the state and so is marked now. A store after it walks again and sets the state for the next scan.
//! Without a state to read, every page under a writable mapping is dirty, as it always was.
//!
//! Two kinds of store reach a mapped page. One through the user's address sets the state in the leaf (the CPU does). One by the kernel through its
//! own map of RAM (`uaccess`, every `read` into a mapping) is marked by `vmm::translate_user_writable_nofault` before it stores, and the shootdown
//! below waits for the kernel stores in flight (`vmm::shootdown_user_range`), so a store whose mark was cleared is in the copy.
//!
//! Between the clear in a leaf and the mark in the object's `dirty` a page is in neither: a second write-back that scans then finds it clean and answers
//! before the first has written it. [`begin`] marks the scanned pages [`Mark::Scanning`], which `memobj_paged_in_flight_ref` counts, so a caller that
//! waits for the pages in flight waits for them.
//!
//! A scan covers one run of the object: a mapping of a large file is read, shot down and written a run at a time.

use super::*;

/// The dirty state of `pages` from `va` in the table at `root`, one bit each: set when written or when the leaf keeps no state
/// (it is then left as it is). `None`: this CPU keeps none. Under the table lock, under [`UnmapHook`]'s rules.
pub type DirtyHook = fn(root: usize, va: usize, pages: usize) -> Option<u64>;

azos_common::ro_hook! {
    static DIRTY_HOOK: DirtyHook;
}

/// Register the read. Without it every writable mapping's pages are dirty.
pub fn set_dirty_hook(f: DirtyHook) {
    DIRTY_HOOK.set(f);
}

#[cfg(not(target_os = "none"))]
pub(super) fn clear_hook_for_tests() {
    DIRTY_HOOK.clear_for_tests();
}

pub(super) struct Scan {
    /// The run of pages scanned.
    run: usize,
    /// Its pages to treat as written.
    dirty: u64,
    /// The mappings whose leaves changed: shoot them down before any page is copied.
    shots: [Shot; MAX_MEMOBJ_HOLDERS],
}

/// The kernel is about to store into `page` of `o` through its own map of RAM (a futex word): no leaf or walker records it, so a file object does.
///
/// Canary `kernel-word-unmarked-canary`: the page is not marked.
///
/// The backing to tell when the page was clean: it counts it as a write's would (`PageBacking::note_dirty`), after the caller has let go of the table.
///
/// Canary `kernel-word-uncharged-canary`: the backing is never told.
// `inline`: a kernel where nothing calls it carries no copy of it.
#[inline]
pub(super) fn kernel_store(o: &mut MemObj, page: usize) -> Option<(&'static dyn PageBacking, PageKey)> {
    if cfg!(feature = "kernel-word-unmarked-canary") {
        return None;
    }
    let st = o.paged.as_ref()?;
    let was_clean = !o.pages.has(Mark::Dirty, page);
    o.pages.put(Mark::Dirty, page, true);
    (was_clean && !cfg!(feature = "kernel-word-uncharged-canary")).then_some((st.backing, st.key))
}

/// The first hold: what [`scan_locked`] cleared is in flight from here to [`end`]. Table lock held.
///
/// Canary `scan-unmarked-canary`: nothing is put in flight, so a second write-back sees the page as written.
pub(super) fn begin(o: &mut MemObj, scan: &Scan) {
    let marked = if cfg!(feature = "scan-unmarked-canary") { 0 } else { scan.dirty & o.pages.bits(Mark::Resident, scan.run) };
    if let Some(st) = o.paged.as_mut() {
        st.scans += 1;
        o.pages.add(Mark::Scanning, scan.run, marked);
    }
}

/// The second hold: the scanned pages are dirty in the object, and stop being [`Mark::Scanning`] when the last write-back between its scan and its mark ends.
/// Table lock held.
///
/// Canary `scan-early-clear-canary`: the mark is cleared by any write-back that ends, so one that overlaps another lets go of its pages.
pub(super) fn end(o: &mut MemObj, scan: &Scan) {
    let written = scan.dirty & o.pages.bits(Mark::Resident, scan.run);
    if let Some(st) = o.paged.as_mut() {
        o.pages.add(Mark::Dirty, scan.run, written);
        st.scans -= 1;
        if st.scans == 0 || cfg!(feature = "scan-early-clear-canary") {
            o.pages.clear_all(Mark::Scanning);
        }
    }
}

/// Read and clear the state of run `k` in every writable mapping of `region`. Table lock held.
///
/// Canary `hw-dirty-ignored-canary`: every leaf reads as unwritten.
pub(super) fn scan_locked(region: &MemObj, k: usize) -> Scan {
    let mut scan = Scan { run: k, dirty: 0, shots: [None; MAX_MEMOBJ_HOLDERS] };
    let of = |h: &MemHolder| h.in_run(region.page_count, k).filter(|_| h.map_write);
    let bits = |(lo, n): (usize, usize)| all_pages(n) << (lo - k * RUN);
    let Some(read) = DIRTY_HOOK.get() else {
        scan.dirty = region.holders.iter().filter_map(of).fold(0, |m, w| m | bits(w));
        return scan;
    };
    // A pinned map or a mapping being built reaches frames through leaves no record names, and a device
    // writes without touching a leaf: nothing here can say those pages are clean.
    if any_pinned(region) {
        scan.dirty = all_pages(region.page_count.saturating_sub(k * RUN).min(RUN));
        return scan;
    }
    for (h, shot) in region.holders.iter().zip(scan.shots.iter_mut()) {
        let Some((lo, n)) = of(h) else { continue };
        let va = h.va_of(lo);
        let seen = if cfg!(feature = "hw-dirty-ignored-canary") { Some(0) } else { read(h.root(), va, n) };
        match seen {
            None => scan.dirty |= bits((lo, n)),
            Some(written) => {
                let written = (written << (lo - k * RUN)) & bits((lo, n));
                scan.dirty |= written;
                if written != 0 {
                    *shot = h.map_space.map(|s| (s, va, n));
                }
            }
        }
    }
    scan
}

/// The shootdown of what [`scan_locked`] cleared, table unlocked. The pages are not copied before it returns.
///
/// Canary `clean-no-shootdown-canary`: none, so a CPU that still holds a leaf with the state set stores into a page already copied.
pub(super) fn settle(scan: &Scan) {
    if !cfg!(feature = "clean-no-shootdown-canary") {
        shoot_down(&scan.shots);
    }
}
