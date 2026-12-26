// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A same-filled word is one index entry. Over `max_pct` is `Packed::Skip` and stays resident until touched. The AES-128-CTR nonce is drawn once per blob and never reused. CTR is not authenticated. Swap authenticates the segment.
//! The lock covers the index and the copies. Compression runs outside it. `fetch` leaves the entry, so two faults may restore, and the first install calls `remove`. No I/O under the pool lock. A segment holding a pinned Domain's page is never picked.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::slot::{PageMarker, PageWords};

use azos_crypto::aes::Aes128;
use azos_crypto::wkdm;

use crate::budget::{NoStorm, PageBudget, StormRecord};

/// Kconfig `MM_RECLAIM_COMPRESS`.
pub const ENABLED: bool = azos_limits::MM_RECLAIM_COMPRESS;

// The only coder there is. LZ4 joins the Kconfig choice with its coder.
const _: () = assert!(azos_limits::MM_COMPRESS_ALGO_WKDM);

const fn sized(n: usize) -> usize {
    if ENABLED { n } else { 0 }
}

/// Pages the pool holds at once (Kconfig `MM_ZPOOL_ENTRIES`; 0 when off).
pub const ENTRIES: usize = sized(azos_limits::MM_ZPOOL_ENTRIES);
/// Index slots: twice the entries, a power of two, so a lookup that misses
/// ends at the first empty slot (0 when off).
pub const SLOTS: usize = if ENABLED { (2 * ENTRIES).next_power_of_two() } else { 0 };
/// Segments the pool may hold (Kconfig `MM_ZPOOL_SEGMENTS`; 0 when off).
pub const SEGMENTS: usize = sized(azos_limits::MM_ZPOOL_SEGMENTS);
/// Bytes of one segment (Kconfig `MM_ZPOOL_SEGMENT_PAGES` frames).
pub const SEGMENT_BYTES: usize = azos_limits::MM_ZPOOL_SEGMENT_PAGES * azos_arch_api::PAGE_SIZE;
/// Domain slots the quota ledger covers (0 when off).
pub const OWNERS: usize = sized(azos_limits::MAX_TASKS);
/// Largest stored size, in percent of a page (Kconfig `MM_ZPOOL_MAX_RATIO_PCT`).
pub const MAX_RATIO_PCT: usize = azos_limits::MM_ZPOOL_MAX_RATIO_PCT;
/// The quota a Domain starts with, in bytes; 0 for none (Kconfig
/// `MM_ZPOOL_DOMAIN_KIB`).
pub const DEFAULT_QUOTA: u32 = (azos_limits::MM_ZPOOL_DOMAIN_KIB * 1024) as u32;

/// Kconfig `MM_SWAP_BACKEND`.
pub const SWAP: bool = ENABLED && azos_limits::MM_SWAP_BACKEND;
/// Segments that can be swapped out at once (Kconfig `MM_SWAP_SEGMENTS`; 0 when off).
pub const SWAP_SEGMENTS: usize = if SWAP { azos_limits::MM_SWAP_SEGMENTS } else { 0 };
/// Domain slots the swap ledger covers (0 when off).
pub const SWAP_OWNERS: usize = if SWAP { azos_limits::MAX_TASKS } else { 0 };
/// The swap quota a Domain starts with, in bytes; 0 for none (Kconfig `MM_SWAP_DOMAIN_KIB`).
pub const SWAP_DEFAULT_QUOTA: u32 = (azos_limits::MM_SWAP_DOMAIN_KIB * 1024) as u32;
/// A segment is written out once this share of it is live (Kconfig `MM_SWAP_FULL_PCT`).
pub const SWAP_FULL_PCT: usize = azos_limits::MM_SWAP_FULL_PCT;

// A Domain's watermarks are declared with its frame limit, from the topology
// row (`PageBudget::set_limit_marked`, called by `domain::set_limit` with
// `MM_RECLAIM_HIGH_PCT` / `MM_RECLAIM_LOW_PCT`); this is the one place the build
// refuses a gap that is not one.
const _: () = assert!(
    azos_limits::MM_RECLAIM_LOW_PCT < azos_limits::MM_RECLAIM_HIGH_PCT,
    "MM_RECLAIM_LOW_PCT must be below MM_RECLAIM_HIGH_PCT"
);

/// The header in front of every blob in a segment.
const HDR: usize = 8;

/// Why the pool or the codec said no. Every one leaves the page resident and
/// the pool as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `MM_RECLAIM_OFF`.
    Disabled,
    /// The page does not compress below the threshold: keep it resident.
    Incompressible,
    /// The owner's quota would be exceeded.
    Quota,
    /// No index entry or no room in the segments, also after compacting.
    Full,
    /// No key yet: the entropy pool is not seeded.
    NoKey,
    /// The owner is not a Domain slot.
    BadOwner,
    /// Not a 4 KiB, 16 KiB or 64 KiB page.
    BadPageSize,
    /// The stored stream does not decode (a corrupted pool).
    Corrupt,
    /// No swap area: `MM_SWAP_BACKEND` is off, or none was attached.
    NoSwap,
    /// No segment is full enough to be worth writing out.
    NoSegment,
    /// Every full segment holds a page of a pinned Domain.
    Pinned,
    /// The segment or slot is no longer what the caller saw (the pages left
    /// while it was out of the lock).
    Gone,
    /// Another swap step of the same kind is in flight: nothing was touched.
    /// Distinct from `Full` (make room) and `NoSegment` (nothing to do).
    Busy,
}

/// Where segments come from: contiguous memory the pool owns until it gives
/// it back. The kernel's is page-allocator frames; the host tests' is the
/// heap.
pub trait Backing {
    /// `bytes` (a multiple of the page size) of memory, the caller's alone
    /// until [`free`](Backing::free).
    fn alloc(&self, bytes: usize) -> Option<&'static mut [u8]>;
    /// Give back what [`alloc`](Backing::alloc) returned.
    fn free(&self, seg: &'static mut [u8]);
}

/// Nonces: one per blob, from one counter for the whole system, so no two
/// blobs of any key share one (CTR forbids it).
static NONCE: AtomicU64 = AtomicU64::new(1);

/// What [`Codec::pack`] made of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packed {
    /// One word repeated through the page; nothing else to keep.
    Fill(u64),
    /// `scratch[..len]` holds the encrypted stream; keep it with `nonce`.
    Blob { len: usize, nonce: u64 },
    /// Above the threshold: not worth storing.
    Skip,
}

/// The boot key (as its expanded AES schedule) and the threshold: everything
/// that compresses and encrypts. Neither `Copy` nor `Clone`: the key has one
/// home, and callers borrow it where it lives.
pub struct Codec {
    aes: Aes128,
    max_pct: usize,
}

impl Codec {
    pub fn new(key: &[u8; 16], max_pct: usize) -> Self {
        Self { aes: Aes128::new(key), max_pct }
    }

    /// Compress `page`, and encrypt the stream into `scratch` (at least as
    /// long as `page`; its contents on entry do not matter).
    pub fn pack(&self, page: &[u8], scratch: &mut [u8]) -> Result<Packed, Error> {
        if !wkdm::is_page_size(page.len()) || scratch.len() < page.len() {
            return Err(Error::BadPageSize);
        }
        if let Some(w) = same_filled(page) {
            return Ok(Packed::Fill(w));
        }
        let limit = page.len() * self.max_pct / 100;
        match wkdm::compress(page, &mut scratch[..limit]) {
            // `Ok(0)` is the all-zero page, which `same_filled` took already.
            Ok(0) => Ok(Packed::Fill(0)),
            Ok(len) => {
                let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
                // A page-sized stream is far below the keystream's length.
                self.aes.ctr_encrypt(&nonce12(nonce), &mut scratch[..len]).map_err(|_| Error::BadPageSize)?;
                Ok(Packed::Blob { len, nonce })
            }
            Err(wkdm::Error::Incompressible) => Ok(Packed::Skip),
            Err(wkdm::Error::BadPageSize) => Err(Error::BadPageSize),
            Err(wkdm::Error::Malformed) => Err(Error::Corrupt),
        }
    }

    /// Decrypt `scratch[..len]` (a blob [`Pool::fetch`] copied out) in place
    /// and decompress it into `page`.
    pub fn unpack(&self, nonce: u64, len: usize, scratch: &mut [u8], page: &mut [u8]) -> Result<(), Error> {
        if len > scratch.len() {
            return Err(Error::Corrupt);
        }
        self.aes.ctr_decrypt(&nonce12(nonce), &mut scratch[..len]).map_err(|_| Error::Corrupt)?;
        wkdm::decompress(&scratch[..len], page).map_err(|e| match e {
            wkdm::Error::BadPageSize => Error::BadPageSize,
            _ => Error::Corrupt,
        })
    }
}

/// Write the page a same-filled entry stands for.
pub fn fill_page(word: u64, page: &mut [u8]) {
    let b = word.to_le_bytes();
    for c in page.chunks_exact_mut(8) {
        c.copy_from_slice(&b);
    }
}

/// The word `page` is made of, if it is one word repeated.
pub fn same_filled(page: &[u8]) -> Option<u64> {
    let mut it = page.chunks_exact(8);
    let first = it.next()?;
    let w = u64::from_le_bytes([first[0], first[1], first[2], first[3], first[4], first[5], first[6], first[7]]);
    for c in it {
        if u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) != w {
            return None;
        }
    }
    Some(w)
}

fn nonce12(n: u64) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[..8].copy_from_slice(&n.to_le_bytes());
    r
}

const EMPTY: u16 = 0;
const FILL: u16 = 1;
const BLOB: u16 = 2;
/// The owner of a page no Domain pays for: no ledger counts it. No Domain's slot has the number.
const NOBODY: u16 = u16::MAX;

/// One page of the index. `data` is the fill word, or the blob record.
#[derive(Clone, Copy)]
struct Entry {
    obj: u64,
    page: u64,
    data: u64,
    owner: u16,
    state: u16,
    /// The pool's insert counter when the entry was made: a holder of an
    /// older value (a fault that restored a previous incarnation) does not
    /// name this entry (see [`Pool::remove_if`]).
    gen: u32,
}

impl Entry {
    const EMPTY: Entry = Entry { obj: 0, page: 0, data: 0, owner: 0, state: EMPTY, gen: 0 };
}

/// A stored stream. `refs == 0` is a free record, and then `off` links the
/// free list (a record number plus one; 0 ends it).
#[derive(Clone, Copy)]
struct Blob {
    /// Offset of its header in the segment.
    off: u32,
    /// Length of the encrypted stream (without the header).
    len: u32,
    nonce: u64,
    refs: u32,
    /// The segment it lies in; `SEGS + slot` for a swapped one.
    seg: u16,
    /// The Domain its bytes are charged to, for every entry that shares it. The entries have the same, but on the way of a
    /// [`Pool::take_over`].
    owner: u16,
}

impl Blob {
    const fn foot(&self) -> usize {
        self.len as usize + HDR
    }
}

struct Segment {
    /// `None`: the slot is free.
    mem: Option<&'static mut [u8]>,
    /// Bytes used from the front: live blobs and holes.
    fill: u32,
    /// Bytes of live blobs (with headers).
    live: u32,
}

impl Segment {
    const FREE: Segment = Segment { mem: None, fill: 0, live: 0 };

    fn is_free(&self) -> bool {
        self.mem.is_none()
    }

    /// Empty for a free slot.
    fn bytes(&self) -> &[u8] {
        self.mem.as_deref().unwrap_or(&[])
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        self.mem.as_deref_mut().unwrap_or(&mut [])
    }
}

#[derive(Clone, Copy)]
struct Acct {
    used: u32,
    /// 0: the pool's default.
    limit: u32,
    /// Entries of the Domain, on swap or not. Kept in the pool's ledger only.
    pages: u32,
}

/// A swapped-out segment: `live == 0` is a free slot.
#[derive(Clone, Copy)]
struct Parked {
    /// Bytes written (the segment's `fill` when it left).
    fill: u32,
    /// Bytes of live blobs (with headers).
    live: u32,
    /// Names this incarnation: a holder of an older value does not name it.
    gen: u32,
}

/// The swap area's slots now ([`Pool::swap_slots`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapSlots {
    /// Slots the area has.
    pub cap: usize,
    /// Of them, the ones no segment is parked in.
    pub free: usize,
    /// The highest parked slot plus one (0: none), the least a shrink keeps.
    pub top: usize,
}

/// What [`Pool::swap_pick`] chose: a segment to write out, and the slot of the
/// swap area it goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapPick {
    pub seg: usize,
    pub slot: usize,
    /// Bytes of the segment written to (the rest of the staged image is zero).
    pub fill: usize,
    /// Bytes of live blobs in it (with headers).
    pub live: usize,
}

/// The page-in side of a swapped segment, as [`Pool::swapped`] finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Swapped {
    pub slot: usize,
    /// Names this incarnation of the slot (for [`Pool::swap_in_commit`]).
    pub gen: u32,
    /// Bytes the segment was written with.
    pub fill: usize,
}

/// What [`Pool::fetch`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetched {
    Fill(u64),
    /// The ciphertext is in the caller's buffer, `len` bytes.
    Blob { len: usize, nonce: u64 },
}

/// What [`Pool::fetch_named`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The page's entry is the marker's, and it is in memory: what it holds,
    /// its generation, and the Domain slot it is charged to (the one the
    /// storm that stored it gave the frame's charge back to).
    Page(Fetched, u32, u16),
    /// Nothing is stored under the key (the thread that restored it first
    /// removed it, or the range went).
    Gone,
    /// Its segment is on the swap area: bring it back first.
    Parked,
    /// Something is stored under the key but it is not the marker's page.
    Wrong,
}

/// One stored page, as [`Pool::parked_from`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub obj: u64,
    pub page: u64,
    /// The entry's generation: the payload of its page marker.
    pub gen: u32,
}

/// Counters, for reports and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Pages held (same-filled and compressed).
    pub entries: usize,
    /// Distinct blobs (shared ones once).
    pub blobs: usize,
    /// Segments in memory.
    pub segments: usize,
    /// Segments written out to swap.
    pub swapped: usize,
    /// Bytes of live blobs with their headers.
    pub live_bytes: usize,
    /// Bytes the segments occupy in memory.
    pub resident_bytes: usize,
}

/// The pool. Counts are const; an empty pool is all zeroes, so a `static` one
/// lives in `.bss`. `QUOTA` 0 is no bound. Swap defaults to none (`SW`, `SWOWNERS`,
/// `SWQ`); without them the swap arrays are zero-sized.
pub struct Pool<
    B: Backing,
    const E: usize,
    const SLOTS: usize,
    const SEGS: usize,
    const OWNERS: usize,
    const SEG: usize,
    const QUOTA: u32,
    const SW: usize = 0,
    const SWOWNERS: usize = 0,
    const SWQ: u32 = 0,
> {
    backing: B,
    entries: [Entry; SLOTS],
    n_entries: usize,
    blobs: [Blob; E],
    /// The free records: a record number plus one, 0 for none.
    blob_free: u32,
    /// Records handed out so far; the ones below it are in use or on the free list.
    blob_hwm: u32,
    n_blobs: usize,
    segs: [Segment; SEGS],
    n_segs: usize,
    /// The segment the next blob is tried in first.
    open: usize,
    acct: [Acct; OWNERS],
    /// Inserts so far (wrapping); each entry carries the value it was made at.
    gen: u32,
    /// The swapped-out segments, by swap slot.
    parked: [Parked; SW],
    /// Slots of the swap area that are usable (at most `SW`): what the
    /// attached area holds. 0: no swap.
    swap_cap: usize,
    /// A restore holds the next free resident slot ([`Pool::swap_hold_room`]).
    room_held: bool,
    n_parked: usize,
    /// Parkings so far (wrapping, never 0 in a record): names an incarnation.
    pgen: u32,
    /// The segment being staged out, plus one; 0 for none. Appends,
    /// compaction and release leave it alone.
    leaving: usize,
    /// A resident slot is held for a segment being brought back.
    inbound: bool,
    /// Where the next [`swap_pick`](Self::swap_pick) starts looking: the
    /// segment after the last one written out, so the choice goes round.
    hand: usize,
    /// The swap ledger, by Domain slot.
    swacct: [Acct; SWOWNERS],
    /// `(from, to)`: the second pays for what the first had, whose entries are being gone through ([`Pool::payer_leaves`]).
    leaver: Option<(u16, u16)>,
}

impl<
        B: Backing,
        const E: usize,
        const SLOTS: usize,
        const SEGS: usize,
        const OWNERS: usize,
        const SEG: usize,
        const QUOTA: u32,
        const SW: usize,
        const SWOWNERS: usize,
        const SWQ: u32,
    > Pool<B, E, SLOTS, SEGS, OWNERS, SEG, QUOTA, SW, SWOWNERS, SWQ>
{
    const GEOMETRY: () = assert!(
        ((SLOTS == 0 && E == 0) || (SLOTS.is_power_of_two() && SLOTS >= 2 * E && E < u32::MAX as usize))
            && SEG < u32::MAX as usize
            && OWNERS <= u16::MAX as usize + 1
            && SWOWNERS <= u16::MAX as usize + 1
            && SEGS + SW < u16::MAX as usize,
        "zpool: SLOTS must be a power of two of at least twice E, a segment below 4 GiB, and the segments and swap slots in a u16"
    );

    /// An empty pool.
    pub const fn new(backing: B) -> Self {
        let () = Self::GEOMETRY;
        Self {
            backing,
            entries: [Entry::EMPTY; SLOTS],
            n_entries: 0,
            blobs: [Blob { off: 0, len: 0, nonce: 0, refs: 0, seg: 0, owner: 0 }; E],
            blob_free: 0,
            blob_hwm: 0,
            n_blobs: 0,
            segs: [const { Segment::FREE }; SEGS],
            n_segs: 0,
            open: 0,
            acct: [Acct { used: 0, limit: 0, pages: 0 }; OWNERS],
            gen: 0,
            parked: [Parked { fill: 0, live: 0, gen: 0 }; SW],
            swap_cap: 0,
            room_held: false,
            n_parked: 0,
            pgen: 0,
            leaving: 0,
            inbound: false,
            hand: 0,
            swacct: [Acct { used: 0, limit: 0, pages: 0 }; SWOWNERS],
            leaver: None,
        }
    }

    #[inline]
    fn home(obj: u64, page: u64) -> usize {
        let mut h = obj.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ page.wrapping_add(obj.rotate_left(32)).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
        h ^= h >> 29;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((h ^ (h >> 32)) as usize) & SLOTS.wrapping_sub(1)
    }

    fn find(&self, obj: u64, page: u64) -> Option<usize> {
        if SLOTS == 0 {
            return None;
        }
        let mut i = Self::home(obj, page);
        loop {
            let e = &self.entries[i];
            if e.state == EMPTY {
                return None;
            }
            if e.obj == obj && e.page == page {
                return Some(i);
            }
            i = (i + 1) & (SLOTS - 1);
        }
    }

    /// The first empty slot on the probe path of a key that is not present.
    fn vacant(&self, obj: u64, page: u64) -> usize {
        let mut i = Self::home(obj, page);
        while self.entries[i].state != EMPTY {
            i = (i + 1) & (SLOTS - 1);
        }
        i
    }

    /// Empty slot `i`, closing the gap by moving back the entries of its
    /// cluster that may sit earlier (linear probing without tombstones).
    fn erase(&mut self, i: usize) {
        let mask = SLOTS - 1;
        let mut hole = i;
        let mut j = i;
        loop {
            j = (j + 1) & mask;
            let e = self.entries[j];
            if e.state == EMPTY {
                break;
            }
            let home = Self::home(e.obj, e.page);
            // `e` may move into the hole unless its home lies cyclically in
            // (hole, j]: then the hole is before the start of its probe path.
            if (j.wrapping_sub(home) & mask) >= (j.wrapping_sub(hole) & mask) {
                self.entries[hole] = e;
                hole = j;
            }
        }
        self.entries[hole] = Entry::EMPTY;
    }

    /// Remove the entry in slot `i`: give back its charge and its hold on the
    /// blob.
    fn remove_slot(&mut self, i: usize) {
        let e = self.entries[i];
        if e.state == BLOB {
            let idx = e.data as usize;
            self.discharge_blob(idx, self.blobs[idx].owner as usize);
            self.release_blob(idx);
        } else if e.state == FILL && !cfg!(feature = "zpool-fill-free-canary") {
            self.discharge(e.owner as usize, HDR as u32);
        }
        self.erase(i);
        self.n_entries -= 1;
        self.count_page(e.owner as usize, false);
    }

    fn count_page(&mut self, owner: usize, stored: bool) {
        if let Some(a) = self.acct.get_mut(owner) {
            a.pages = if stored { a.pages.saturating_add(1) } else { a.pages.saturating_sub(1) };
        }
    }

    fn charge(&mut self, owner: usize, bytes: u32) -> Result<(), Error> {
        let a = self.acct.get_mut(owner).ok_or(Error::BadOwner)?;
        let limit = if a.limit == 0 { QUOTA } else { a.limit };
        let next = a.used.saturating_add(bytes);
        if limit != 0 && next > limit {
            return Err(Error::Quota);
        }
        a.used = next;
        Ok(())
    }

    fn discharge(&mut self, owner: usize, bytes: u32) {
        if let Some(a) = self.acct.get_mut(owner) {
            a.used = a.used.saturating_sub(bytes);
        }
    }

    /// Charge one entry's footprint of blob `idx` to `owner`: to the swap
    /// ledger when the blob's segment is out, else the pool's.
    fn charge_blob(&mut self, idx: usize, owner: usize) -> Result<(), Error> {
        let foot = self.blobs[idx].foot() as u32;
        if self.is_parked(self.blobs[idx].seg) { self.sw_charge(owner, foot) } else { self.charge(owner, foot) }
    }

    fn discharge_blob(&mut self, idx: usize, owner: usize) {
        let foot = self.blobs[idx].foot() as u32;
        if self.is_parked(self.blobs[idx].seg) { self.sw_discharge(owner, foot) } else { self.discharge(owner, foot) }
    }

    #[inline]
    fn is_parked(&self, seg: u16) -> bool {
        seg as usize >= SEGS
    }

    fn sw_charge(&mut self, owner: usize, bytes: u32) -> Result<(), Error> {
        let a = self.swacct.get_mut(owner).ok_or(Error::BadOwner)?;
        let limit = if a.limit == 0 { SWQ } else { a.limit };
        let next = a.used.saturating_add(bytes);
        if limit != 0 && next > limit {
            return Err(Error::Quota);
        }
        a.used = next;
        Ok(())
    }

    fn sw_discharge(&mut self, owner: usize, bytes: u32) {
        if let Some(a) = self.swacct.get_mut(owner) {
            a.used = a.used.saturating_sub(bytes);
        }
    }

    /// Set the Domain's swap quota in bytes; 0 puts it back to the default.
    pub fn set_swap_quota(&mut self, owner: usize, bytes: u32) {
        if let Some(a) = self.swacct.get_mut(owner) {
            a.limit = bytes;
        }
    }

    /// Bytes of the Domain's pages that sit in swapped segments.
    pub fn swap_charged(&self, owner: usize) -> u32 {
        self.swacct.get(owner).map_or(0, |a| a.used)
    }

    /// Set the Domain's quota in bytes; 0 puts it back to the pool's default.
    /// A quota below what the Domain already holds refuses further stores; it
    /// does not evict.
    pub fn set_quota(&mut self, owner: usize, bytes: u32) {
        if let Some(a) = self.acct.get_mut(owner) {
            a.limit = bytes;
        }
    }

    /// Bytes charged to the Domain.
    pub fn charged(&self, owner: usize) -> u32 {
        self.acct.get(owner).map_or(0, |a| a.used)
    }

    /// Pages of the Domain the pool holds, in RAM or on swap: each may come back as a frame.
    pub fn pages_of(&self, owner: usize) -> u32 {
        self.acct.get(owner).map_or(0, |a| a.pages)
    }

    /// A copy of the 8 bytes at `off` in segment `s`.
    fn header(&self, s: usize, off: usize) -> (u32, u32) {
        let mut h = [0u8; HDR];
        h.copy_from_slice(&self.segs[s].bytes()[off..off + HDR]);
        (u32::from_le_bytes([h[0], h[1], h[2], h[3]]), u32::from_le_bytes([h[4], h[5], h[6], h[7]]))
    }

    fn put_header(&mut self, s: usize, off: usize, idx: u32, len: u32) {
        let mut h = [0u8; HDR];
        h[..4].copy_from_slice(&idx.to_le_bytes());
        h[4..].copy_from_slice(&len.to_le_bytes());
        self.segs[s].bytes_mut()[off..off + HDR].copy_from_slice(&h);
    }

    /// Is the blob record `idx` the live blob stored at `off` of segment `s`
    /// with `len` bytes (a walk meets dead blobs' headers too)?
    fn is_live_at(&self, idx: u32, s: usize, off: usize, len: u32) -> bool {
        (idx as usize) < E && {
            let b = &self.blobs[idx as usize];
            b.refs > 0 && b.seg as usize == s && b.off as usize == off && b.len == len
        }
    }

    /// Room for `foot` bytes in an allocated segment: where to append.
    fn fit(&mut self, foot: usize) -> Option<(usize, usize)> {
        for k in 0..SEGS {
            let s = (self.open + k) % SEGS;
            let g = &self.segs[s];
            if !g.is_free() && s + 1 != self.leaving && SEG - g.fill as usize >= foot {
                self.open = s;
                return Some((s, g.fill as usize));
            }
        }
        None
    }

    /// Take a segment from the backing. `false`: the ceiling (a slot a restore
    /// holds counts, [`swap_hold_room`](Self::swap_hold_room)), or no memory.
    fn grow(&mut self) -> bool {
        let held = self.room_held && !cfg!(feature = "swap-no-restore-slot-canary");
        if self.n_segs + self.inbound as usize + held as usize >= SEGS {
            return false;
        }
        let Some(s) = (0..SEGS).find(|&s| self.segs[s].is_free()) else { return false };
        let Some(mem) = self.backing.alloc(SEG) else { return false };
        self.segs[s] = Segment { mem: Some(mem), fill: 0, live: 0 };
        self.n_segs += 1;
        true
    }

    fn release_segment(&mut self, s: usize) {
        if let Some(mem) = core::mem::replace(&mut self.segs[s], Segment::FREE).mem {
            self.backing.free(mem);
        }
        self.n_segs -= 1;
    }

    /// Where `foot` bytes go: an existing segment, a new one, a compacted one.
    fn reserve(&mut self, foot: usize) -> Option<(usize, usize)> {
        if let Some(r) = self.fit(foot) {
            return Some(r);
        }
        if self.grow() {
            return self.fit(foot);
        }
        self.compact();
        if let Some(r) = self.fit(foot) {
            return Some(r);
        }
        if self.grow() { self.fit(foot) } else { None }
    }

    /// Drop one hold on blob `idx`; the last one frees its bytes.
    fn release_blob(&mut self, idx: usize) {
        let b = &mut self.blobs[idx];
        b.refs -= 1;
        if b.refs > 0 {
            return;
        }
        let (s, foot) = (b.seg as usize, b.foot());
        b.off = self.blob_free;
        self.blob_free = idx as u32 + 1;
        self.n_blobs -= 1;
        if s >= SEGS {
            // In a swapped segment: its last blob frees the slot (nothing to
            // write; the medium's copy is just never read).
            let pk = &mut self.parked[s - SEGS];
            pk.live -= foot as u32;
            if pk.live == 0 {
                pk.fill = 0;
                self.n_parked -= 1;
            }
            return;
        }
        let g = &mut self.segs[s];
        g.live -= foot as u32;
        // A segment being staged out is settled by its commit or abort.
        if g.live == 0 && s + 1 != self.leaving {
            self.empty_segment(s);
        }
    }

    /// Segment `s` holds no live blob: give it back, or keep the last one.
    fn empty_segment(&mut self, s: usize) {
        if self.n_segs > 1 {
            self.release_segment(s);
        } else {
            self.segs[s].fill = 0;
        }
    }

    /// Slide the live blobs of segment `s` down over its holes.
    fn slide(&mut self, s: usize) {
        let (mut rd, mut wr) = (0usize, 0usize);
        let end = self.segs[s].fill as usize;
        while rd + HDR <= end {
            let (idx, len) = self.header(s, rd);
            let foot = len as usize + HDR;
            if rd + foot > end {
                break; // not a header of ours: stop rather than trust it
            }
            if self.is_live_at(idx, s, rd, len) {
                if wr != rd {
                    self.segs[s].bytes_mut().copy_within(rd..rd + foot, wr);
                    self.blobs[idx as usize].off = wr as u32;
                }
                wr += foot;
            }
            rd += foot;
        }
        self.segs[s].fill = wr as u32;
    }

    /// Move the live blobs of segment `v` into the tails of the others, and
    /// release it. `false`: they did not all fit; those that did have moved.
    fn evacuate(&mut self, v: usize) -> bool {
        let mut rd = 0usize;
        let end = self.segs[v].fill as usize;
        while rd + HDR <= end {
            let (idx, len) = self.header(v, rd);
            let foot = len as usize + HDR;
            if rd + foot > end {
                break;
            }
            if self.is_live_at(idx, v, rd, len) {
                let Some(w) = (0..SEGS).find(|&w| {
                    w != v && !self.segs[w].is_free() && w + 1 != self.leaving
                        && SEG - self.segs[w].fill as usize >= foot
                }) else {
                    return false;
                };
                let at = self.segs[w].fill as usize;
                let Ok([from, to]) = self.segs.get_disjoint_mut([v, w]) else { return false };
                to.bytes_mut()[at..at + foot].copy_from_slice(&from.bytes()[rd..rd + foot]);
                self.segs[w].fill += foot as u32;
                self.segs[w].live += foot as u32;
                self.segs[v].live -= foot as u32;
                let b = &mut self.blobs[idx as usize];
                b.seg = w as u16;
                b.off = at as u32;
            }
            rd += foot;
        }
        if self.segs[v].live == 0 {
            self.release_segment(v);
            true
        } else {
            false
        }
    }

    /// Defragment: close the holes of every segment, then empty the sparsest
    /// segment into the others for as long as they have room for it. Frees
    /// segments (to the backing) and tail space; moves ciphertext only.
    pub fn compact(&mut self) {
        for s in 0..SEGS {
            if !self.segs[s].is_free() && s + 1 != self.leaving {
                self.slide(s);
            }
        }
        while self.n_segs > 1 {
            let Some(v) = (0..SEGS)
                .filter(|&s| !self.segs[s].is_free() && s + 1 != self.leaving)
                .min_by_key(|&s| self.segs[s].live)
            else {
                return;
            };
            let room: usize = (0..SEGS)
                .filter(|&w| w != v && !self.segs[w].is_free() && w + 1 != self.leaving)
                .map(|w| SEG - self.segs[w].fill as usize)
                .sum();
            if room < self.segs[v].live as usize || !self.evacuate(v) {
                return;
            }
        }
    }

    /// Free slot for a new page, after dropping what was stored under the key.
    fn prepare(&mut self, owner: usize, obj: u64, page: u64) -> Result<(), Error> {
        if owner >= OWNERS {
            return Err(Error::BadOwner);
        }
        if let Some(i) = self.find(obj, page) {
            self.remove_slot(i);
        }
        if self.n_entries == E {
            return Err(Error::Full);
        }
        Ok(())
    }

    fn put(&mut self, owner: usize, obj: u64, page: u64, state: u16, data: u64) {
        let i = self.vacant(obj, page);
        self.gen = self.gen.wrapping_add(1);
        self.entries[i] = Entry { obj, page, data, owner: owner as u16, state, gen: self.gen };
        self.n_entries += 1;
        self.count_page(owner, true);
    }

    /// Store a same-filled page. Replaces what was stored under the key.
    pub fn insert_fill(&mut self, owner: usize, obj: u64, page: u64, word: u64) -> Result<(), Error> {
        self.prepare(owner, obj, page)?;
        // A same-filled page costs the entry's header against the owner's quota,
        // like a blob's: without it one Domain fills every entry for nothing and
        // its restores overshoot its limit by the pool, not by its quota. Canary
        // `zpool-fill-free-canary`: it is free again.
        if !cfg!(feature = "zpool-fill-free-canary") {
            self.charge(owner, HDR as u32)?;
        }
        self.put(owner, obj, page, FILL, word);
        Ok(())
    }

    /// Store an encrypted stream (`Codec::pack`'s `Blob`). Replaces what was
    /// stored under the key. Charged `ct.len() + 8` bytes to `owner`.
    pub fn insert_blob(&mut self, owner: usize, obj: u64, page: u64, nonce: u64, ct: &[u8]) -> Result<(), Error> {
        self.prepare(owner, obj, page)?;
        let foot = ct.len() + HDR;
        if foot > SEG {
            return Err(Error::Full);
        }
        self.charge(owner, foot as u32)?;
        let Some((s, off)) = self.reserve(foot) else {
            self.discharge(owner, foot as u32);
            return Err(Error::Full);
        };
        // A record is free: those in use never exceed the entries, and
        // `prepare` found one entry free.
        let idx = match self.blob_free {
            0 => {
                self.blob_hwm += 1;
                self.blob_hwm - 1
            }
            f => {
                self.blob_free = self.blobs[f as usize - 1].off;
                f - 1
            }
        };
        self.n_blobs += 1;
        self.put_header(s, off, idx, ct.len() as u32);
        self.segs[s].bytes_mut()[off + HDR..off + foot].copy_from_slice(ct);
        let g = &mut self.segs[s];
        g.fill = (off + foot) as u32;
        g.live += foot as u32;
        self.blobs[idx as usize] =
            Blob { off: off as u32, len: ct.len() as u32, nonce, refs: 1, seg: s as u16, owner: owner as u16 };
        self.put(owner, obj, page, BLOB, idx as u64);
        Ok(())
    }

    /// Read the page's entry without removing it, with the generation that names
    /// it ([`remove_if`](Self::remove_if)). Ciphertext is copied into `out[..len]`.
    /// `None`: nothing stored, `out` too small, or the segment is swapped out
    /// (ask [`swapped`](Self::swapped); `gen_of` still answers).
    pub fn fetch(&self, obj: u64, page: u64, out: &mut [u8]) -> Option<(Fetched, u32)> {
        let e = self.entries[self.find(obj, page)?];
        let what = match e.state {
            FILL => Fetched::Fill(e.data),
            _ => {
                let b = &self.blobs[e.data as usize];
                let len = b.len as usize;
                // A page in a swapped segment is not here: see `swapped`.
                if out.len() < len || self.is_parked(b.seg) {
                    return None;
                }
                let at = b.off as usize + HDR;
                out[..len].copy_from_slice(&self.segs[b.seg as usize].bytes()[at..at + len]);
                Fetched::Blob { len, nonce: b.nonce }
            }
        };
        Some((what, e.gen))
    }

    /// Remove the page's entry. `false`: there was none.
    pub fn remove(&mut self, obj: u64, page: u64) -> bool {
        match self.find(obj, page) {
            Some(i) => {
                self.remove_slot(i);
                true
            }
            None => false,
        }
    }

    /// Remove the entry if it is still the one `fetch` returned `gen` for.
    /// `false`: gone, or replaced by a later store, which stays. A fault drops
    /// its copy with this: the reclaimer may have stored the new frame again.
    pub fn remove_if(&mut self, obj: u64, page: u64, gen: u32) -> bool {
        match self.find(obj, page) {
            Some(i) if self.entries[i].gen == gen => {
                self.remove_slot(i);
                true
            }
            _ => false,
        }
    }

    /// The page of the entry `gen` names is in a frame again: the entry goes ([`remove_if`](Self::remove_if)). The Domain slot
    /// that pays for the page now, `None` with no entry.
    pub fn take_back(&mut self, obj: u64, page: u64, gen: u32) -> Option<usize> {
        let e = self.entries[self.find(obj, page)?];
        self.remove_if(obj, page, gen);
        Some(self.payer_now(e.owner as usize))
    }

    /// Who pays now for what was stored for `owner`.
    pub fn payer_now(&self, owner: usize) -> usize {
        self.leaver.filter(|&(from, _)| usize::from(from) == owner).map_or(owner, |(_, to)| usize::from(to))
    }

    /// The Domain in slot `from` ends, and the one in slot `to` pays for its pages from this moment. The ledgers follow in
    /// [`take_over`](Self::take_over), before `from` is given out again and before another Domain leaves. `from` stores nothing more.
    pub fn payer_leaves(&mut self, from: usize, to: usize) {
        self.leaver = Some((from as u16, to as u16));
    }

    /// Up to `look` index slots from `at` on: what the Domain that left ([`payer_leaves`](Self::payer_leaves)) had there is the
    /// other's. Where to go on, `None` once nothing is left. A removal between two calls may move an entry back behind `at`, so it
    /// ends by the count of pages, not at the end of the index. Never refused: a Domain past its quota stores no more.
    pub fn take_over(&mut self, at: usize, look: usize) -> Option<usize> {
        let (from, to) = self.leaver?;
        for i in at..at + look {
            if self.pages_of(from.into()) == 0 {
                self.leaver = None;
                return None;
            }
            self.hand_over(i & (SLOTS - 1), from, to);
        }
        Some((at + look) & (SLOTS - 1))
    }

    fn hand_over(&mut self, i: usize, from: u16, to: u16) {
        let e = self.entries[i];
        if e.state == EMPTY || e.owner != from {
            return;
        }
        if e.state == BLOB {
            let b = &mut self.blobs[e.data as usize];
            // The first entry that shares it takes the whole of it.
            if b.owner == from {
                b.owner = to;
                let (bytes, out) = ((b.foot() as u32).saturating_mul(b.refs), b.seg as usize >= SEGS);
                let ledger: &mut [Acct] = if out { &mut self.swacct } else { &mut self.acct };
                Self::carry(ledger, from, to, bytes);
            }
        } else if !cfg!(feature = "zpool-fill-free-canary") {
            Self::carry(&mut self.acct, from, to, HDR as u32);
        }
        self.entries[i].owner = to;
        self.count_page(from.into(), false);
        self.count_page(to.into(), true);
    }

    fn carry(ledger: &mut [Acct], from: u16, to: u16, bytes: u32) {
        if let Some(a) = ledger.get_mut(usize::from(from)) {
            a.used = a.used.saturating_sub(bytes);
        }
        if let Some(a) = ledger.get_mut(usize::from(to)) {
            a.used = a.used.saturating_add(bytes);
        }
    }

    /// Remove the entries of `obj` whose page is in `[lo, hi)`; how many.
    pub fn remove_range(&mut self, obj: u64, lo: u64, hi: u64) -> usize {
        let mut n = 0;
        let mut i = 0;
        // After a removal the slot is looked at again: the entry that closed
        // the gap came from further on in the table.
        while i < SLOTS {
            let e = &self.entries[i];
            if e.state != EMPTY && e.obj == obj && e.page >= lo && e.page < hi {
                self.remove_slot(i);
                n += 1;
            } else {
                i += 1;
            }
        }
        n
    }

    /// Remove every page of `obj`; how many.
    pub fn remove_obj(&mut self, obj: u64) -> usize {
        self.remove_range(obj, 0, u64::MAX)
    }

    /// The pages of `obj`, which shares none with another object, are [`NOBODY`]'s from now on: their bytes go back to the
    /// Domain that had them, whose slot the next one is given.
    pub fn disown_obj(&mut self, obj: u64) {
        for e in self.entries.iter_mut().filter(|e| e.state != EMPTY && e.obj == obj) {
            let from = core::mem::replace(&mut e.owner, NOBODY) as usize;
            let (paid, bytes, out) = if e.state == BLOB {
                let b = &mut self.blobs[e.data as usize];
                let paid = core::mem::replace(&mut b.owner, NOBODY) as usize;
                (paid, b.foot() as u32, b.seg as usize >= SEGS)
            } else {
                (from, HDR as u32, false)
            };
            let ledger: &mut [Acct] = if out { &mut self.swacct } else { &mut self.acct };
            if let Some(a) = ledger.get_mut(paid) {
                a.used = a.used.saturating_sub(bytes);
            }
            if let Some(a) = self.acct.get_mut(from) {
                a.pages = a.pages.saturating_sub(1);
            }
        }
    }

    /// Give `to` the pages of `from` (a fork's child gets the parent's), each
    /// charged to the source's Domain. Blobs are shared; each new entry keeps
    /// its source's generation. `Busy` when `to` already has pages. Nothing changes on `Err`.
    pub fn dup_obj(&mut self, from: u64, to: u64) -> Result<usize, Error> {
        if from == to {
            return Ok(0);
        }
        if self.entries.iter().any(|e| e.state != EMPTY && e.obj == to) {
            return Err(Error::Busy);
        }
        let mut n = 0;
        for i in 0..SLOTS {
            let e = self.entries[i];
            if e.state == EMPTY || e.obj != from {
                continue;
            }
            let r = if e.state == FILL {
                self.insert_fill(e.owner as usize, to, e.page, e.data)
            } else {
                self.share(e, to)
            };
            if let Err(err) = r {
                self.remove_obj(to);
                return Err(err);
            }
            // The child's entry has the generation of the parent's, so the
            // page marker in the parent's slot names the child's copy too: a
            // fork copies markers word for word.
            if let Some(j) = self.find(to, e.page) {
                self.entries[j].gen = e.gen;
            }
            n += 1;
        }
        Ok(n)
    }

    /// A second entry, `to`, for the blob that `e` points at.
    fn share(&mut self, e: Entry, to: u64) -> Result<(), Error> {
        let idx = e.data as usize;
        let owner = self.blobs[idx].owner as usize;
        self.prepare(owner, to, e.page)?;
        self.charge_blob(idx, owner)?;
        self.blobs[idx].refs += 1;
        self.put(owner, to, e.page, BLOB, e.data);
        Ok(())
    }

    // Books only. The caller holds the pool lock per call, never across the device.
    // Two steps of a kind do not overlap (`leaving`, `inbound`): the second is `Busy`.

    /// Declare the swap area: it holds `slots` segments (clamped to `SW`).
    /// Call before the first pick. `false`: no slot, or a segment is out.
    pub fn swap_attach(&mut self, slots: usize) -> bool {
        if self.n_parked != 0 || self.leaving != 0 {
            return false;
        }
        self.swap_cap = slots.min(SW);
        self.swap_cap != 0
    }

    /// Take the swap area away. Refused (`false`, unchanged) while a segment is parked in it or one is leaving: its bytes would be lost.
    pub fn swap_detach(&mut self) -> bool {
        if self.n_parked != 0 || self.leaving != 0 {
            return false;
        }
        self.swap_cap = 0;
        true
    }

    /// How the area's slots stand: the count, the free ones, and the
    /// distance to the highest parked one (see [`SwapSlots`]).
    pub fn swap_slots(&self) -> SwapSlots {
        let cap = self.swap_cap.min(SW);
        let used = self.parked[..cap].iter().filter(|p| p.live != 0).count();
        let top = self.parked[..cap].iter().rposition(|p| p.live != 0).map_or(0, |i| i + 1);
        SwapSlots { cap, free: cap - used, top }
    }

    /// Change the area to `cap` slots (clamped to `SW`; never to none). A grow
    /// always happens. A shrink only when nothing is leaving and the dropped
    /// tail holds no parked segment (`false`, unchanged, otherwise). The caller
    /// has the medium follow the new size.
    pub fn swap_set_cap(&mut self, cap: usize) -> bool {
        let cap = cap.min(SW);
        if cap == 0 || self.swap_cap == 0 {
            return false;
        }
        if cap < self.swap_cap && (self.leaving != 0 || self.parked[cap..self.swap_cap].iter().any(|p| p.live != 0)) {
            return false;
        }
        self.swap_cap = cap;
        true
    }

    /// The first free slot of the area.
    fn swap_free_slot(&self) -> Option<usize> {
        (0..self.swap_cap.min(SW)).find(|&p| self.parked[p].live == 0)
    }

    /// Charge every live blob of segment `s` to its owner's swap ledger,
    /// undoing all of it on the first refusal. `Ok` leaves it charged.
    fn sw_charge_segment(&mut self, s: usize) -> Result<(), Error> {
        for i in 0..self.blob_hwm as usize {
            let b = self.blobs[i];
            if b.refs == 0 || b.seg as usize != s {
                continue;
            }
            let bytes = (b.foot() as u32).saturating_mul(b.refs);
            if b.owner == NOBODY {
                continue;
            }
            if let Err(e) = self.sw_charge(b.owner as usize, bytes) {
                for j in 0..i {
                    let c = self.blobs[j];
                    if c.refs != 0 && c.seg as usize == s {
                        self.sw_discharge(c.owner as usize, (c.foot() as u32).saturating_mul(c.refs));
                    }
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Undo a [`sw_charge_segment`](Self::sw_charge_segment) that succeeded.
    fn sw_discharge_segment(&mut self, s: usize) {
        for i in 0..self.blob_hwm as usize {
            let b = self.blobs[i];
            if b.refs != 0 && b.seg as usize == s {
                self.sw_discharge(b.owner as usize, (b.foot() as u32).saturating_mul(b.refs));
            }
        }
    }

    /// Choose a full segment (live blobs ≥ `MM_SWAP_FULL_PCT`), slide its holes
    /// and mark it leaving. The first after the last pick, going round, wins.
    /// Never one holding a page of a Domain `pinned` calls pinned, nor one whose
    /// Domains would pass their swap quota. `pinned` runs under this lock.
    ///
    /// `Err`: `NoSwap`, `Busy` (another is leaving), `Full` (no slot),
    /// `NoSegment`, `Pinned` or `Quota`.
    pub fn swap_pick(&mut self, pinned: &dyn Fn(usize) -> bool) -> Result<SwapPick, Error> {
        if self.swap_cap == 0 || SEGS == 0 {
            return Err(Error::NoSwap);
        }
        if self.leaving != 0 {
            return Err(Error::Busy);
        }
        let Some(slot) = self.swap_free_slot() else { return Err(Error::Full) };
        // One pass over the blobs: which segments hold a pinned Domain's page.
        let mut held = [false; SEGS];
        for i in 0..self.blob_hwm as usize {
            let b = &self.blobs[i];
            if b.refs != 0 && b.owner != NOBODY && !self.is_parked(b.seg) && pinned(b.owner as usize) {
                held[b.seg as usize] = true;
            }
        }
        let (mut saw_pinned, mut saw_quota) = (false, false);
        for k in 1..=SEGS {
            let s = (self.hand + k) % SEGS;
            let g = &self.segs[s];
            if g.is_free() || g.live == 0 || (g.live as usize) * 100 < SEG * SWAP_FULL_PCT {
                continue;
            }
            if held[s] {
                saw_pinned = true;
                continue;
            }
            if self.sw_charge_segment(s).is_err() {
                saw_quota = true;
                continue;
            }
            self.sw_discharge_segment(s);
            self.slide(s);
            self.leaving = s + 1;
            self.hand = s;
            return Ok(SwapPick { seg: s, slot, fill: self.segs[s].fill as usize, live: self.segs[s].live as usize });
        }
        Err(if saw_pinned {
            Error::Pinned
        } else if saw_quota {
            Error::Quota
        } else {
            Error::NoSegment
        })
    }

    /// Copy the picked segment's bytes into `dst` (`SEG` bytes; the tail past
    /// the written length is zeroed). The staged image is what goes to the
    /// medium, after the caller encrypts it.
    pub fn swap_stage(&self, pick: &SwapPick, dst: &mut [u8]) -> Result<(), Error> {
        let g = &self.segs[pick.seg];
        if self.leaving != pick.seg + 1 || g.is_free() || dst.len() != SEG {
            return Err(Error::Gone);
        }
        let n = g.fill as usize;
        dst[..n].copy_from_slice(&g.bytes()[..n]);
        dst[n..].fill(0);
        Ok(())
    }

    /// The staged image is on the medium: free the frames, move the bytes to the
    /// swap ledger and park the slot. `Err(Gone)`: every page left (nothing is
    /// parked). `Err(Quota)`: a Domain passed its swap quota. Either way it is
    /// no longer leaving.
    pub fn swap_commit(&mut self, pick: &SwapPick) -> Result<(), Error> {
        let s = pick.seg;
        if self.leaving != s + 1 {
            return Err(Error::Gone);
        }
        self.leaving = 0;
        if self.segs[s].live == 0 {
            self.empty_segment(s);
            return Err(Error::Gone);
        }
        if self.parked[pick.slot].live != 0 {
            return Err(Error::Gone);
        }
        self.sw_charge_segment(s)?;
        // The blobs move out; the pool's own charges go back.
        for i in 0..self.blob_hwm as usize {
            let b = self.blobs[i];
            if b.refs != 0 && b.seg as usize == s {
                self.discharge(b.owner as usize, (b.foot() as u32).saturating_mul(b.refs));
                self.blobs[i].seg = (SEGS + pick.slot) as u16;
            }
        }
        self.pgen = self.pgen.wrapping_add(1).max(1);
        self.parked[pick.slot] = Parked { fill: self.segs[s].fill, live: self.segs[s].live, gen: self.pgen };
        self.n_parked += 1;
        self.release_segment(s);
        Ok(())
    }

    /// The write failed (or the pick is given up): the segment stays.
    pub fn swap_abort(&mut self, pick: &SwapPick) {
        if self.leaving == pick.seg + 1 {
            self.leaving = 0;
            if self.segs[pick.seg].live == 0 {
                self.empty_segment(pick.seg);
            }
        }
    }

    /// Is the page's blob in a swapped segment? The slot, its incarnation and
    /// the length written.
    pub fn swapped(&self, obj: u64, page: u64) -> Option<Swapped> {
        let e = self.entries[self.find(obj, page)?];
        if e.state != BLOB {
            return None;
        }
        let b = &self.blobs[e.data as usize];
        if !self.is_parked(b.seg) {
            return None;
        }
        let slot = b.seg as usize - SEGS;
        let p = &self.parked[slot];
        Some(Swapped { slot, gen: p.gen, fill: p.fill as usize })
    }

    /// The generation of the page's entry (see [`remove_if`](Self::remove_if)):
    /// what a page marker carries, and what a restore checks the entry against.
    pub fn gen_of(&self, obj: u64, page: u64) -> Option<u32> {
        Some(self.entries[self.find(obj, page)?].gen)
    }

    /// [`fetch`](Self::fetch) of the page a marker names. Another generation is
    /// a different store ([`Lookup::Wrong`], never restored): the task fails
    /// rather than reading the wrong bytes.
    pub fn fetch_named(&self, obj: u64, page: u64, gen: u32, out: &mut [u8]) -> Lookup {
        self.fetch_checked(obj, page, Some(gen), out)
    }

    /// [`fetch_named`](Self::fetch_named) when the mover is alone (one fault
    /// restores a shared page, and no store runs meanwhile): the entry's
    /// generation is the page's.
    pub fn fetch_current(&self, obj: u64, page: u64, out: &mut [u8]) -> Lookup {
        self.fetch_checked(obj, page, None, out)
    }

    fn fetch_checked(&self, obj: u64, page: u64, gen: Option<u32>, out: &mut [u8]) -> Lookup {
        let Some(i) = self.find(obj, page) else { return Lookup::Gone };
        let e = &self.entries[i];
        if gen.is_some_and(|g| e.gen != g) {
            return Lookup::Wrong;
        }
        if e.state == BLOB && self.is_parked(self.blobs[e.data as usize].seg) {
            return Lookup::Parked;
        }
        let owner = e.owner;
        match self.fetch(obj, page, out) {
            Some((what, g)) => Lookup::Page(what, g, owner),
            None => Lookup::Wrong,
        }
    }

    /// [`fetch_named`](Self::fetch_named), or [`fetch_current`](Self::fetch_current) with no `gen`, for a page whose segment stays on
    /// swap: `img` is the segment `sw`, read back and verified. `Parked`: the page is not in it, look for it again.
    pub fn fetch_parked(&self, sw: &Swapped, img: &[u8], obj: u64, page: u64, gen: Option<u32>, out: &mut [u8]) -> Lookup {
        let Some(i) = self.find(obj, page) else { return Lookup::Gone };
        let e = &self.entries[i];
        if gen.is_some_and(|g| e.gen != g) {
            return Lookup::Wrong;
        }
        if self.swapped(obj, page).as_ref() != Some(sw) {
            return Lookup::Parked;
        }
        let b = &self.blobs[e.data as usize];
        let (at, len) = (b.off as usize + HDR, b.len as usize);
        let (Some(from), Some(to)) = (img.get(at..at + len), out.get_mut(..len)) else { return Lookup::Wrong };
        to.copy_from_slice(from);
        Lookup::Page(Fetched::Blob { len, nonce: b.nonce }, e.gen, e.owner)
    }

    /// Stored pages whose segment is on swap, from index entry `from`, into `out`:
    /// how many, and where to go on (`None`: done). So markers can become
    /// [`Swapped`](PageMarker::Swapped) a few at a time, lock not held across a write.
    pub fn parked_from(&self, from: usize, out: &mut [Stored]) -> (usize, Option<usize>) {
        let mut n = 0;
        let mut i = from;
        while i < SLOTS {
            if n == out.len() {
                return (n, Some(i));
            }
            let e = &self.entries[i];
            if e.state == BLOB && self.is_parked(self.blobs[e.data as usize].seg) {
                out[n] = Stored { obj: e.obj, page: e.page, gen: e.gen };
                n += 1;
            }
            i += 1;
        }
        (n, None)
    }

    /// A restore at the ceiling is about to write a segment out to free its slot.
    /// Until it begins or gives up, that slot is not for stores: a storm that
    /// took it would fail the faulting task, and the storm can always swap.
    pub fn swap_hold_room(&mut self, held: bool) {
        self.room_held = held;
    }

    /// Does a segment have somewhere to come back to (a free resident slot,
    /// below the ceiling)?
    pub fn swap_has_room(&self) -> bool {
        self.n_segs + (self.inbound as usize) < SEGS
    }

    /// Start bringing slot `sw.slot` back: hold a resident slot and take `SEG`
    /// bytes. The caller fills them outside the lock and hands them to
    /// [`swap_in_commit`](Self::swap_in_commit) or [`swap_in_abort`](Self::swap_in_abort).
    /// `Err(Gone)`: no longer `sw`. `Err(Busy)`: another is coming back.
    /// `Err(Full)`: no resident slot or no memory.
    pub fn swap_in_begin(&mut self, sw: &Swapped) -> Result<&'static mut [u8], Error> {
        match self.parked.get(sw.slot) {
            Some(p) if p.live != 0 && p.gen == sw.gen => {}
            _ => return Err(Error::Gone),
        }
        if self.inbound {
            return Err(Error::Busy);
        }
        if !self.swap_has_room() {
            return Err(Error::Full);
        }
        let buf = self.backing.alloc(SEG).ok_or(Error::Full)?;
        self.inbound = true;
        Ok(buf)
    }

    /// Is slot `sw.slot` still the incarnation `sw` named? A failed tag asks this
    /// to tell a changed medium (yes: still `sw`) from a slot freed and sealed
    /// again while it read (no: the segment it wanted is gone).
    #[must_use]
    pub fn swap_in_current(&self, sw: &Swapped) -> bool {
        self.parked.get(sw.slot).is_some_and(|p| p.live != 0 && p.gen == sw.gen)
    }

    /// `buf` holds `sw`'s segment (verified and decrypted): make it resident and
    /// give the slot back. Bytes return to the pool ledger unconditionally: a
    /// fault is never refused for quota. `Err(Gone)`: its pages left; `buf` is freed.
    pub fn swap_in_commit(&mut self, sw: &Swapped, buf: &'static mut [u8]) -> Result<(), Error> {
        self.inbound = false;
        let p = self.parked.get(sw.slot).copied();
        let Some(p) = p.filter(|p| p.live != 0 && p.gen == sw.gen) else {
            self.backing.free(buf);
            return Err(Error::Gone);
        };
        let Some(s) = (0..SEGS).find(|&s| self.segs[s].is_free()) else {
            self.backing.free(buf);
            return Err(Error::Full);
        };
        self.segs[s] = Segment { mem: Some(buf), fill: p.fill, live: p.live };
        self.n_segs += 1;
        let here = (SEGS + sw.slot) as u16;
        for i in 0..self.blob_hwm as usize {
            let b = self.blobs[i];
            if b.refs != 0 && b.seg == here {
                let bytes = (b.foot() as u32).saturating_mul(b.refs);
                self.sw_discharge(b.owner as usize, bytes);
                if let Some(a) = self.acct.get_mut(b.owner as usize) {
                    a.used = a.used.saturating_add(bytes);
                }
                self.blobs[i].seg = s as u16;
            }
        }
        self.parked[sw.slot] = Parked { fill: 0, live: 0, gen: p.gen };
        self.n_parked -= 1;
        Ok(())
    }

    /// The read or the verification failed: free the buffer and the held slot.
    pub fn swap_in_abort(&mut self, buf: &'static mut [u8]) {
        self.inbound = false;
        self.backing.free(buf);
    }

    /// Pages held.
    pub fn len(&self) -> usize {
        self.n_entries
    }

    pub fn is_empty(&self) -> bool {
        self.n_entries == 0
    }

    pub fn stats(&self) -> Stats {
        Stats {
            entries: self.n_entries,
            blobs: self.n_blobs,
            segments: self.n_segs,
            swapped: self.n_parked,
            live_bytes: self.segs.iter().map(|g| g.live as usize).sum(),
            resident_bytes: self.n_segs * SEG,
        }
    }
}

/// Where a storm's victims come from and what is done to each. One victim is
/// `next`, then `unmap`, then `store` and either `free` or `keep`.
pub trait Reclaimee {
    type Victim: Copy;

    /// The next candidate: a resident swappable anonymous page, not shared
    /// copy-on-write and not locked. Oldest first, never one already known not
    /// to compress. `None` when this storm has no more.
    fn next(&mut self) -> Option<Self::Victim>;

    /// Remove the page from every mapping, shot down on every hart, so nothing
    /// can write it. `false`: it is busy (a pinned or sealed mapping); the
    /// storm moves on and the page stays as it was.
    fn unmap(&mut self, v: Self::Victim) -> bool;

    /// Compress the unmapped page into the pool. `Ok(n)`: the pool holds it
    /// now, `n` bytes (0 for a same-filled page). `Err`: it stays resident.
    fn store(&mut self, v: Self::Victim) -> Result<u32, Error>;

    /// The stored page's frame goes back to the allocator, and the page is
    /// marked out for the fault that will restore it.
    fn free(&mut self, v: Self::Victim);

    /// The page was unmapped and not stored: it stays resident, and a fault
    /// maps it again.
    fn keep(&mut self, v: Self::Victim);

    /// Did the charge of the page just stored go before the store ended? The storm then gives nothing back for it.
    fn settled(&self) -> bool {
        false
    }
}

/// Open a storm for system-wide pressure, whatever the Domain's own charge. [`drive`] must follow; the caller looks for its source in
/// between, so no page is listed before the storm is known.
pub fn begin_global_storm(b: &PageBudget, locked: bool, rt_hart: bool, page_bytes: u32) -> Result<(), NoStorm> {
    b.storm_begin_global(locked, rt_hart)?;
    if cfg!(feature = "storm-own-limit-only-canary") && !b.over_high() {
        let _ = b.storm_end(page_bytes);
        return Err(NoStorm::BelowHigh);
    }
    Ok(())
}

/// Run the open storm of `b` and close it: until `quota` pages, the Domain's `low` (a Domain with no limit has none), `max_steps`, the
/// source ran out, or the pool was full.
pub fn drive<R: Reclaimee>(b: &PageBudget, r: &mut R, max_steps: u32, quota: u32, page_bytes: u32) -> Result<StormRecord, NoStorm> {
    let mut steps = 0;
    let mut full = false;
    let mut refused = false;
    while steps < max_steps && b.reclaim_target() != 0 && b.storm_stored() < quota {
        steps += 1;
        let Some(v) = r.next() else { break };
        if !r.unmap(v) {
            continue;
        }
        match r.store(v) {
            Ok(out) => {
                r.free(v);
                if r.settled() {
                    b.storm_count_stored(out);
                } else {
                    b.storm_note_stored(out);
                }
            }
            Err(e) => {
                r.keep(v);
                refused = true;
                if e != Error::Incompressible {
                    full = e == Error::Full;
                    break;
                }
            }
        }
    }
    let mut rec = b.storm_end(page_bytes).ok_or(NoStorm::Busy)?;
    b.storm_cut_short(full && rec.pages != 0);
    rec.full = full;
    rec.refused = refused;
    Ok(rec)
}

// A reclaimed page leaves a [`PageMarker`] in its slot. The fault reads that
// word, not the pool: empty is a zero page, [`InTransit`](PageMarker::InTransit)
// is waited on (a zero-fill would orphan the reclaimer's copy), and
// [`Compressed`](PageMarker::Compressed) / [`Swapped`](PageMarker::Swapped)
// restore. The marker is CAS'd over the word just read, so the first writer wins.

/// Why [`take_out`] left the slot as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not a leaf the reclaimer takes: empty, a marker, shared, a block.
    NotVictim,
    /// The word changed between the read and the swap (a fork, a COW break,
    /// an `mprotect`, another fault): not this pass's page.
    Changed,
}

/// Swap the leaf at `slot` for an [`InTransit`](PageMarker::InTransit) marker
/// carrying `ticket`, and return the leaf. Shoot down before reading the frame,
/// then end with exactly one of [`publish`] and [`put_back`].
pub fn take_out<W: PageWords>(w: &W, slot: &AtomicU64, ticket: u32) -> Result<u64, Refusal> {
    let cur = slot.load(Ordering::Acquire);
    if !w.is_victim_leaf(cur) {
        return Err(Refusal::NotVictim);
    }
    slot.compare_exchange(cur, w.make_marker(PageMarker::InTransit, ticket), Ordering::AcqRel, Ordering::Acquire)
        .map(|_| cur)
        .map_err(|_| Refusal::Changed)
}

/// The store ended well: the pool holds the page, `kind`/`payload` say where.
/// `false`: the slot is not the store's marker any more (the range was
/// unmapped meanwhile); the caller drops what it stored.
pub fn publish<W: PageWords>(w: &W, slot: &AtomicU64, ticket: u32, kind: PageMarker, payload: u32) -> bool {
    let from = w.make_marker(PageMarker::InTransit, ticket);
    slot.compare_exchange(from, w.make_marker(kind, payload), Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// The store did not happen: the page stays where it was, `original` is the
/// leaf [`take_out`] returned. `false`: the slot is not the store's marker any
/// more (unmapped meanwhile): the frame is the caller's to free.
pub fn put_back<W: PageWords>(w: &W, slot: &AtomicU64, ticket: u32, original: u64) -> bool {
    let from = w.make_marker(PageMarker::InTransit, ticket);
    slot.compare_exchange(from, original, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// Empty the slot if it holds a marker (`munmap`, a range that stops
/// existing): its kind and payload; `None` when it holds anything else.
pub fn clear<W: PageWords>(w: &W, slot: &AtomicU64) -> Option<(PageMarker, u32)> {
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        let m = w.marker(cur)?;
        match slot.compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(m),
            Err(now) => cur = now,
        }
    }
}

/// What one round of the compression stage did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Round {
    /// Pages the round stored.
    pub stored: u32,
    /// A storm ended for want of room in the pool.
    pub full: bool,
}

/// The stages of a reclaim pass, cheapest frames first.
pub trait Stages {
    /// Stage 0: volatile memory objects give their frames up. Nothing is read,
    /// written or compressed: the owner rebuilds what it dropped, so this is
    /// the cheapest frame there is and goes before every other stage.
    fn purge(&mut self);
    /// Stage 1: the page cache gives back its clean frames and writes its
    /// dirty ones.
    fn page_cache(&mut self);
    /// Stage 2: every Domain over its high watermark has one storm into the
    /// pool.
    fn compress(&mut self) -> Round;
    /// Stage 3: write one full pool segment to swap. `false`: none went (no
    /// swap, nothing full enough, a pinned Domain's pages in each).
    fn swap(&mut self) -> bool;
    /// Is memory still below the stop mark?
    fn still_low(&mut self) -> bool;
}

/// Volatile objects, then the page cache, then compression. Swap only when the
/// pool is full, and compress again after each segment that went out. At most
/// `max_rounds` of stage 2. The rounds it ran.
pub fn reclaim_pass<S: Stages>(s: &mut S, max_rounds: u32) -> u32 {
    s.purge();
    s.page_cache();
    let mut rounds = 0;
    while rounds < max_rounds {
        rounds += 1;
        let r = s.compress();
        if r.full {
            if !s.swap() {
                break;
            }
            continue;
        }
        if r.stored == 0 || !s.still_low() {
            break;
        }
    }
    rounds
}
