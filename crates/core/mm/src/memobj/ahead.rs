// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Readahead of the file cache. A miss just after cached pages is a reader in order: the read takes more pages, twice those
//! it finds behind it. The pages behind are the reader's own state, so readers of one file at different places do not
//! disturb each other, and a miss with nothing behind it reads one page.
//! The first use of the page that carries [`Mark::Trigger`] asks a worker for the next window, so a steady reader does not wait.
//! Pages read ahead and evicted before anybody used them, a window of them more than were used, halve the windows of their
//! file; pages that are used give them back.

use super::*;

/// Pages of the largest window, 0 until [`set_readahead`].
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// The first window of a file read from its start.
const FIRST: usize = 4;
const SMALLEST: usize = 2;

/// The next window of one reader.
#[derive(Clone, Copy)]
struct Next {
    r: u32,
    /// The page whose use asked for it.
    from: usize,
    /// The reader goes no further than this page.
    end: usize,
    payer: u32,
}

/// Requests the worker has not taken. A full queue drops one: its reader reads the window itself.
struct Queue {
    at: [Next; Self::ROOM],
    first: usize,
    n: usize,
}

impl Queue {
    const ROOM: usize = 16;
}

static QUEUE: SpinLock<Queue> = SpinLock::new(Queue { at: [Next { r: 0, from: 0, end: 0, payer: 0 }; Queue::ROOM], first: 0, n: 0 });

azos_common::ro_hook! {
    static AHEAD_HOOK: fn();
}

/// Windows of up to `pages` pages (a run at most; 0 or 1: none), and `wake` for the worker that calls [`memobj_paged_ahead_run`].
pub fn set_readahead(pages: usize, wake: fn()) {
    AHEAD_HOOK.set(wake);
    LARGEST.store(pages.min(RUN), Ordering::Release);
}

/// Pages a file's windows may have.
fn largest(st: &PagedState) -> usize {
    let all = LARGEST.load(Ordering::Acquire);
    if all < SMALLEST { 1 } else { (all >> st.wasted.min(RUN.ilog2())).max(SMALLEST) }
}

/// How many pages to read at `idx`, which is not cached, for a reader that goes no further than `end`: all in one run, none of
/// them cached, none past the file. Table lock held.
///
/// Canary `readahead-off-canary`: always one.
pub(super) fn window(o: &MemObj, st: &PagedState, idx: usize, end: usize) -> usize {
    let largest = largest(st);
    if largest == 1 || cfg!(feature = "readahead-off-canary") {
        return 1;
    }
    let behind = (idx.saturating_sub(largest)..idx).rev().take_while(|&i| o.frame(i).is_some()).count();
    let want = match (idx, behind) {
        (0, _) => FIRST,
        (_, 0) => 1,
        _ => (2 * behind).max(FIRST),
    };
    let file = st.size.div_ceil(PAGE_BYTES as u64).saturating_sub(st.first).min(end as u64) as usize;
    let (k, bit) = (idx / RUN, idx % RUN);
    let free = (o.pages.bits(Mark::Resident, k) >> bit).trailing_zeros() as usize;
    want.min(largest).min(RUN - bit).min(free).min(file.saturating_sub(idx)).max(1)
}

/// Page `idx` is used. `true`: its reader is due the next window ([`ask`], with the table unlocked). Table lock held.
pub(super) fn used(o: &mut MemObj, idx: usize) -> bool {
    if !o.pages.has(Mark::Ahead, idx) {
        return false;
    }
    o.pages.put(Mark::Ahead, idx, false);
    if let Some(st) = o.paged.as_mut().filter(|st| st.wasted != 0 || st.balance < 0) {
        st.balance += 1;
        if st.balance >= largest(st) as i32 {
            (st.balance, st.wasted) = (0, st.wasted - 1);
        }
    }
    let due = o.pages.has(Mark::Trigger, idx);
    o.pages.put(Mark::Trigger, idx, false);
    due
}

/// Page `idx` is being evicted. Table lock held.
///
/// Canary `readahead-waste-ignored-canary`: the windows stay as they are.
pub(super) fn evicted(o: &mut MemObj, idx: usize) {
    if o.pages.has(Mark::Ahead, idx) && !cfg!(feature = "readahead-waste-ignored-canary") {
        if let Some(st) = o.paged.as_mut() {
            st.balance -= 1;
            if -st.balance >= largest(st) as i32 {
                (st.balance, st.wasted) = (0, (st.wasted + 1).min(RUN.ilog2()));
            }
        }
    }
}

/// Ask the worker for the window after page `from`. No lock of the table held.
pub(super) fn ask(r: u32, from: usize, end: usize, payer: u32) {
    {
        let mut q = QUEUE.lock();
        if q.n == Queue::ROOM {
            return;
        }
        let at = (q.first + q.n) % Queue::ROOM;
        q.at[at] = Next { r, from, end, payer };
        q.n += 1;
    }
    if let Some(wake) = AHEAD_HOOK.get() {
        wake();
    }
}

/// Read one window somebody asked for. `false`: none is waiting. The worker's, with no lock held: it waits for the file.
pub fn memobj_paged_ahead_run() -> bool {
    let next = {
        let mut q = QUEUE.lock();
        if q.n == 0 {
            return false;
        }
        let next = q.at[q.first];
        q.first = (q.first + 1) % Queue::ROOM;
        q.n -= 1;
        next
    };
    let start = {
        let regions = MEMOBJS.lock();
        let Ok(i) = paged_slot(&regions, next.r) else { return true };
        let (o, end) = (&regions[i], next.end.min(regions[i].page_count));
        (next.from + 1..end).take(2 * RUN).find(|&i| o.frame(i).is_none())
    };
    if let Some(idx) = start {
        // A failure is the reader's to meet, at the page itself.
        let _ = paged::fill(next.r, idx, next.end, Some(next.payer));
    }
    true
}

#[cfg(test)]
pub(super) fn reset_for_tests() {
    LARGEST.store(0, Ordering::SeqCst);
    QUEUE.lock().n = 0;
}
