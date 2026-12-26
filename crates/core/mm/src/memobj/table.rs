// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The object headers, in segments made when every made slot is taken, up to [`MAX_MEMOBJS`] slots.
//! A segment is never returned: an index keeps its place and its generation, so an old reference never names a later object.

extern crate alloc;

use super::*;
use alloc::vec::Vec;
use core::ops::{Index, IndexMut};

const SEGMENT: usize = if MAX_MEMOBJS < 64 { MAX_MEMOBJS } else { 64 };
const SEGMENTS: usize = MAX_MEMOBJS.div_ceil(SEGMENT);

/// Segments made. Written under the table lock.
static MADE: AtomicUsize = AtomicUsize::new(0);
/// One caller makes a segment at a time.
static GROWING: AtomicBool = AtomicBool::new(false);

/// The Domain that owns each slot's object, 0 for a free slot: what a search for a free slot and a Domain's count read, one
/// word a slot. Written with `owner_key`, under the table lock ([`set_owner`], [`disown`]).
static OWNERS: [AtomicU32; MAX_MEMOBJS] = [const { AtomicU32::new(0) }; MAX_MEMOBJS];

/// The share each slot's object counts in, 0 for a free slot. Written with [`OWNERS`].
static SHARES: [AtomicU64; MAX_MEMOBJS] = [const { AtomicU64::new(0) }; MAX_MEMOBJS];

pub(super) struct Objects {
    segments: [Option<&'static mut [MemObj]>; SEGMENTS],
    made: usize,
}

impl Objects {
    pub(super) const fn new() -> Objects {
        Objects { segments: [const { None }; SEGMENTS], made: 0 }
    }

    /// Slots there are headers for.
    #[inline]
    pub(super) fn len(&self) -> usize {
        (self.made * SEGMENT).min(MAX_MEMOBJS)
    }

    #[inline]
    pub(super) fn get(&self, i: usize) -> Option<&MemObj> {
        self.segments.get(i / SEGMENT)?.as_ref()?.get(i % SEGMENT).filter(|_| i < MAX_MEMOBJS)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &MemObj> {
        self.segments.iter().flatten().flat_map(|s| s.iter()).take(self.len())
    }

    #[cfg(any(test, feature = "driver-swap"))]
    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut MemObj> {
        let n = self.len();
        self.segments.iter_mut().flatten().flat_map(|s| s.iter_mut()).take(n)
    }
}

impl Index<usize> for Objects {
    type Output = MemObj;
    #[inline]
    fn index(&self, i: usize) -> &MemObj {
        self.get(i).expect("memobj: a slot past the table")
    }
}

impl IndexMut<usize> for Objects {
    #[inline]
    fn index_mut(&mut self, i: usize) -> &mut MemObj {
        match self.segments.get_mut(i / SEGMENT) {
            Some(Some(s)) => &mut s[i % SEGMENT],
            _ => panic!("memobj: a slot past the table"),
        }
    }
}

/// Make one more segment, with no lock held. `false`: the table is at its ceiling, or there is no memory.
/// A caller that finds another at it waits for that one's.
///
/// Canary `memobj-table-fixed-canary`: the first segment is the table.
pub(super) fn grow() -> bool {
    if GROWING.swap(true, Ordering::Acquire) {
        while GROWING.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        return true;
    }
    let done = add_segment();
    GROWING.store(false, Ordering::Release);
    done
}

fn add_segment() -> bool {
    let made = MADE.load(Ordering::Acquire);
    if made == SEGMENTS || (made != 0 && cfg!(feature = "memobj-table-fixed-canary")) {
        return false;
    }
    let mut headers = Vec::new();
    if headers.try_reserve_exact(SEGMENT).is_err() {
        return false;
    }
    headers.extend((0..SEGMENT).map(|_| MemObj::empty()));
    let segment = headers.leak();
    let mut regions = MEMOBJS.0.lock();
    regions.regions.segments[made] = Some(segment);
    regions.regions.made = made + 1;
    MADE.store(made + 1, Ordering::Release);
    true
}

/// The first segment is there. Its memory is asked for again until it is found.
#[inline]
pub(super) fn ready() -> bool {
    MADE.load(Ordering::Acquire) != 0 || (grow() && MADE.load(Ordering::Acquire) != 0)
}

/// Every segment there can be is made.
pub(super) fn complete() -> bool {
    MADE.load(Ordering::Acquire) == SEGMENTS
}

pub(super) fn set_owner(o: &mut MemObj, key: u32) {
    o.owner_key = key;
    OWNERS[LAYOUT.idx(o.ident) as usize].store(key, Ordering::Relaxed);
    tag(o.ident, share_of(key));
}

/// The slot of `ident` is free. Table lock held.
pub(super) fn disown(ident: u32) {
    OWNERS[LAYOUT.idx(ident) as usize].store(0, Ordering::Relaxed);
    tag(ident, 0);
}

/// Is an object in slot `i`? Without the table lock the answer may be old.
#[inline]
pub(super) fn taken(i: usize) -> bool {
    OWNERS[i].load(Ordering::Relaxed) != 0
}

/// Can more than `n` slots be taken, headers made or not? `next_gen` says which are mid-sweep. Table lock held.
pub(super) fn more_free_than(next_gen: &[u32; MAX_MEMOBJS], n: usize) -> bool {
    (0..MAX_MEMOBJS).filter(|&i| !taken(i) && next_gen[i] != 0).nth(n).is_some()
}

/// Does Domain `key` own an object, whatever share it counts in? Table lock held.
pub(super) fn owns_any(key: u32) -> bool {
    OWNERS.iter().any(|o| o.load(Ordering::Relaxed) == key)
}

/// Objects that count in `share`. Table lock held.
pub(super) fn owned_in(share: u64) -> usize {
    SHARES.iter().filter(|s| s.load(Ordering::Relaxed) == share).count()
}

/// The share the object `ident` counts in. Table lock held.
pub(super) fn share_tag(ident: u32) -> u64 {
    SHARES[LAYOUT.idx(ident) as usize].load(Ordering::Relaxed)
}

/// The object `ident` counts in `share` from now on. Table lock held.
pub(super) fn tag(ident: u32, share: u64) {
    SHARES[LAYOUT.idx(ident) as usize].store(share, Ordering::Relaxed);
}

#[cfg(test)]
pub(super) fn disown_all_for_tests() {
    OWNERS.iter().for_each(|o| o.store(0, Ordering::Relaxed));
    SHARES.iter().for_each(|s| s.store(0, Ordering::Relaxed));
}
