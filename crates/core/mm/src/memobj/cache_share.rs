// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who brought each page of the file cache in, and how much of the cache one Domain may hold.
//! A page counts in the share of the Domain whose access read it, whoever uses it later. A Domain at its share gives
//! back pages of its own before it brings another, so a reader of a large file never pushes out what others brought.

use super::*;

/// Who a frame counts for: [`NONE`] for one that is no cache page, [`KERNEL`] for a page the kernel brought or one that found no
/// row, else a row of [`SHARES`] plus [`FIRST`].
pub(super) type Row = u16;
pub(super) const NONE: Row = 0;
const KERNEL: Row = 1;
const FIRST: usize = 2;

/// One for every Domain there can be, so a live one finds a row once those of the ended are free ([`sweeper`]).
pub(super) const ROWS: usize = azos_limits::MAX_TASKS as usize;
const _: () = assert!(ROWS + FIRST <= Row::MAX as usize);

/// Pages of the cache one Domain brought in. A row with no pages is free. The key and an increment are written under the table lock.
struct Share {
    key: AtomicU32,
    pages: AtomicU32,
}

static SHARES: [Share; ROWS] = [const { Share { key: AtomicU32::new(0), pages: AtomicU32::new(0) } }; ROWS];
static CACHED: AtomicU32 = AtomicU32::new(0);
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
static DOMAIN_LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Pages the whole file cache may hold, and one Domain's part of it. Boot, once the size of RAM is known.
pub fn set_cache_limits(all: usize, domain: usize) {
    LIMIT.store(all.max(1), Ordering::Relaxed);
    DOMAIN_LIMIT.store(domain.max(1), Ordering::Relaxed);
}

/// Pages the file cache may hold.
pub fn cache_limit() -> usize {
    LIMIT.load(Ordering::Relaxed)
}

/// Pages Domain `key` brought in that are still cached.
pub fn cache_pages_of(key: u32) -> usize {
    find(key).map_or(0, |i| SHARES[i].pages.load(Ordering::Relaxed) as usize)
}

fn find(key: u32) -> Option<usize> {
    SHARES.iter().position(|s| s.pages.load(Ordering::Relaxed) != 0 && s.key.load(Ordering::Relaxed) == key)
}

/// The page just cached counts in the share of `key`. Table lock held.
pub(super) fn add(key: u32) -> Row {
    CACHED.fetch_add(1, Ordering::Relaxed);
    if key == 0 {
        return KERNEL;
    }
    let Some(i) = find(key).or_else(|| SHARES.iter().position(|s| s.pages.load(Ordering::Relaxed) == 0)) else { return KERNEL };
    SHARES[i].key.store(key, Ordering::Relaxed);
    SHARES[i].pages.fetch_add(1, Ordering::Relaxed);
    (i + FIRST) as Row
}

/// A frame of `row` went.
pub(super) fn sub(row: Row) {
    if row == NONE {
        return;
    }
    CACHED.fetch_sub(1, Ordering::Relaxed);
    if let Some(i) = usize::from(row).checked_sub(FIRST) {
        SHARES[i].pages.fetch_sub(1, Ordering::Relaxed);
    }
}

/// No row is free for Domain `key`, which has none.
pub(super) fn no_row(key: u32) -> bool {
    key != 0 && find(key).is_none() && SHARES.iter().all(|s| s.pages.load(Ordering::Relaxed) != 0)
}

/// Who each page of an object counts for from now on: the kernel, in the whole cache's limit alone, when its Domain ended. For
/// one hold of the table lock: a row this frees may be another Domain's in the next.
pub(super) fn sweeper() -> impl FnMut(Row) -> Row {
    let mut seen = (NONE, false);
    move |row| {
        if row != seen.0 {
            let ended = |i: usize| !host().domain_live(SHARES[i].key.load(Ordering::Relaxed));
            seen = (row, usize::from(row).checked_sub(FIRST).is_some_and(ended));
        }
        if !seen.1 {
            return row;
        }
        SHARES[usize::from(row) - FIRST].pages.fetch_sub(1, Ordering::Relaxed);
        KERNEL
    }
}

/// Whose pages have to go before Domain `key` brings `n` more: its own ([`Some`] of its row), or anybody's ([`NONE`]) when the cache is
/// full. `None`: there is room.
///
/// Canary `cache-share-ignored-canary`: a Domain has the whole cache.
pub(super) fn over(key: u32, n: usize) -> Option<Row> {
    let own = find(key).filter(|&i| key != 0 && SHARES[i].pages.load(Ordering::Relaxed) as usize + n > DOMAIN_LIMIT.load(Ordering::Relaxed));
    match own {
        Some(i) if !cfg!(feature = "cache-share-ignored-canary") => Some((i + FIRST) as Row),
        _ => (CACHED.load(Ordering::Relaxed) as usize + n > cache_limit()).then_some(NONE),
    }
}

#[cfg(test)]
pub(super) fn reset_for_tests() {
    SHARES.iter().for_each(|s| s.pages.store(0, Ordering::Relaxed));
    CACHED.store(0, Ordering::Relaxed);
    set_cache_limits(usize::MAX, usize::MAX);
}
