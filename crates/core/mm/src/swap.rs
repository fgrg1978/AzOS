// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Swap after compression: a full pool segment is written whole and its frames freed. Never a single page. The books are the pool's.
//!
//! A staged segment is AES-128-CTR under a per-boot key kept in RAM only, then tagged `HMAC-SHA256(mac_key, slot || nonce || ciphertext)` cut to 16 bytes. A fresh nonce per write. Tag and nonce stay in the slot record, not on the medium: a changed, moved or replayed block is [`SwapError::Tamper`] and nothing is decrypted. The tag is checked before decryption, in constant time.
//!
//! No lock is held across a device wait. Two steps of a kind do not overlap ([`PoolError::Busy`], retry on [`Locked::step_end`]). A bad tag is tamper only while [`Pool::swap_in_current`] still holds that segment. The pool lock is never held across the device. The swap lock is not re-entrant.
//!
//! A storm is refused on a real-time hart: the block layer's check would stop the machine. A segment holding a pinned Domain's page is never written.
//!
//! An elastic area grows by [`GROW_SLOTS`], device first with no lock held, then the pool's slot count. [`swap_in`] never grows (it may hold the filesystem's locks). [`swap_trim`] returns the free tail after [`SHRINK_POLLS`] idle passes, slots first. One `Rule::SwapOut` record per storm; a storm that wrote nothing is a `Refuse`.

use core::ptr::NonNull;

use azos_crypto::aes::Aes128;
use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::hkdf::hmac_sha256;

use crate::zpool::{self, Backing, Error as PoolError, Pool, SwapPick, SwapSlots, Swapped};

/// Kconfig `MM_SWAP_BACKEND`.
pub const ENABLED: bool = zpool::SWAP;
/// On whenever swap is. Encryption is unconditional; the assert fails a build that turns it off.
pub const ENCRYPT: bool = azos_limits::MM_SWAP_ENCRYPT;
const _: () = assert!(ENCRYPT || !ENABLED, "swap is always encrypted");

/// Bytes per sector of the swap area.
pub const SECTOR: usize = 512;
/// Bytes of a tag.
pub const TAG: usize = 16;

/// The swap area: whole sectors from its first. The kernel's is the block queue; a host row's is a sector map.
pub trait SwapDev {
    /// Write `buf` (a multiple of [`SECTOR`]) from sector `sector` of the area.
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()>;
    /// Read `buf.len()` bytes (a multiple of [`SECTOR`]) from sector `sector`.
    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()>;
    /// Hint that `sectors` from `sector` hold nothing worth keeping. Default: nothing to do.
    fn discard(&self, _sector: u64, _sectors: u32) -> Result<(), ()> {
        Ok(())
    }
    /// Does the area change size (a swap file)? A partition does not.
    fn resizable(&self) -> bool {
        false
    }
    /// Make the area `sectors` long. `Err` leaves it as it was or longer, never
    /// shorter than asked. No lock held, one at a time.
    fn resize(&self, _sectors: u64) -> Result<(), ()> {
        Err(())
    }
}

/// A run of consecutive sectors of the medium, absolute addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Run {
    pub lba: u64,
    pub sectors: u32,
}

/// Where a swap file's sectors lie: `N` runs in file order. A request is cut
/// along them, so a segment may cross a fragment.
#[derive(Clone, Copy)]
pub struct RunMap<const N: usize> {
    runs: [Run; N],
    n: usize,
    total: u64,
}

impl<const N: usize> RunMap<N> {
    pub const fn new() -> Self {
        RunMap { runs: [Run { lba: 0, sectors: 0 }; N], n: 0, total: 0 }
    }

    /// Replace the map with `runs` (an iterator that can be walked twice: the
    /// first walk checks them, the second copies). `false`, and the map is as
    /// it was, when they are more than `N` or one is empty.
    pub fn set_iter<I: Iterator<Item = Run> + Clone>(&mut self, runs: I) -> bool {
        if runs.clone().count() > N || runs.clone().any(|r| r.sectors == 0) {
            return false;
        }
        self.n = 0;
        self.total = 0;
        for (slot, r) in self.runs.iter_mut().zip(runs) {
            *slot = r;
            self.n += 1;
            self.total += r.sectors as u64;
        }
        true
    }

    /// Sectors the map covers.
    pub fn sectors(&self) -> u64 {
        self.total
    }

    /// The piece of the area that starts at area sector `sector` and lies in
    /// one run: its medium address and its length, at most `want` sectors.
    /// `None`: `sector` is past the map.
    pub fn piece(&self, sector: u64, want: u32) -> Option<Run> {
        let mut at = 0u64;
        for r in &self.runs[..self.n] {
            if sector < at + r.sectors as u64 {
                let off = sector - at;
                return Some(Run { lba: r.lba + off, sectors: want.min((r.sectors as u64 - off) as u32) });
            }
            at += r.sectors as u64;
        }
        None
    }
}

/// Kconfig `BLK_DISCARD` is not off: a segment brought back has its slot
/// discarded.
const DISCARD: bool = !azos_limits::BLK_DISCARD_OFF;

/// Slots an elastic area (a swap file) grows by, and the least it keeps
/// (Kconfig `MM_SWAP_FILE_GROW_SEGMENTS`).
pub const GROW_SLOTS: usize = azos_limits::MM_SWAP_FILE_GROW_SEGMENTS;
/// Reclaim passes with the area untouched before its free tail is given back
/// (Kconfig `MM_SWAP_FILE_SHRINK_POLLS`).
pub const SHRINK_POLLS: u32 = azos_limits::MM_SWAP_FILE_SHRINK_POLLS as u32;

/// Why a swap step did not happen. Every one leaves the pool consistent: a
/// segment that was being written stays resident, one being read stays out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapError {
    /// The pool said no (see its error).
    Pool(PoolError),
    /// The device failed.
    Io,
    /// The block read back is not what was written (the tag does not match).
    Tamper,
    /// No memory for the staging segment.
    NoMemory,
    /// A real-time hart: swap never runs there.
    RtHart,
    /// Another step of this kind is in flight. Nothing was touched; retry when [`Locked::step_end`] rings.
    Busy,
    /// Longer than one AES-CTR keystream (`azos_crypto::aes::CTR_MAX_LEN`); nothing was encrypted.
    TooLong,
}

impl From<PoolError> for SwapError {
    fn from(e: PoolError) -> Self {
        SwapError::Pool(e)
    }
}

/// How a storm ended. The record carries it for the reader of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// `done` said the pool has room again.
    Done,
    /// `max_segments` were written.
    Max,
    /// No segment is full enough.
    NoSegment,
    /// Every full segment holds a pinned Domain's page.
    Pinned,
    /// Every full segment would take a Domain past its swap quota.
    Quota,
    /// The swap area has no free slot.
    AreaFull,
    /// No swap area.
    NoSwap,
    /// The device failed.
    Io,
    /// No memory for the staging segment.
    NoMemory,
    /// Another step has a segment out. Segments this storm wrote stand.
    Busy,
}

/// What one eviction storm did: the fields of its single `Rule::SwapOut`
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapRecord {
    /// Segments written out.
    pub segments: u32,
    /// Bytes of live compressed pages in them.
    pub live_bytes: u64,
    /// Bytes written, including the zero tail of each segment (one request each).
    pub written_bytes: u64,
    pub stop: Stop,
}

impl SwapRecord {
    /// A storm that wrote a segment was swap that paid (`Admit`).
    #[must_use]
    pub const fn paid(&self) -> bool {
        self.segments != 0
    }

    /// Not a refusal: nothing was full enough, or `done` said there was room
    /// before the first (`Refuse` is a segment that could not go).
    #[must_use]
    pub const fn refused(&self) -> bool {
        !self.paid() && !matches!(self.stop, Stop::NoSegment | Stop::Done | Stop::Max)
    }

    /// The record's three numbers, in the rule's field order.
    #[must_use]
    pub const fn fields(&self) -> [u64; 3] {
        [self.segments as u64, self.live_bytes, self.written_bytes]
    }
}

/// What the kernel decides about swap, once, at attach.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Is the Domain in this slot pinned (`mem = "locked"`, real-time)? Its
    /// pages are never swapped. Runs under the pool's lock: it takes none.
    pub pinned: fn(owner: usize) -> bool,
    /// Called once at the end of each storm, with the storm's record.
    pub record: fn(&SwapRecord),
    /// Called when a block read back fails its tag: the swap slot. The kernel
    /// logs it; the faulting task fails.
    pub tamper: fn(slot: usize),
}

/// A value (the pool, or the swap state) behind a lock the caller owns.
pub trait Locked<T> {
    /// Run `f` on the value with its lock held. `f` takes no lock and does
    /// no I/O.
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;

    /// A swap step has ended (its segment is parked or back, or it was given
    /// up): whoever was answered [`SwapError::Busy`] may ask again. Called on
    /// the swap state's `Locked`, with no lock held; the pool's has nothing to
    /// ring.
    fn step_end(&self) {}
}

/// The pool operations a swap loop needs: [`Pool`]'s, by name.
pub trait Parkable {
    fn pick(&mut self, pinned: &dyn Fn(usize) -> bool) -> Result<SwapPick, PoolError>;
    fn stage(&self, pick: &SwapPick, dst: &mut [u8]) -> Result<(), PoolError>;
    fn commit(&mut self, pick: &SwapPick) -> Result<(), PoolError>;
    fn abort(&mut self, pick: &SwapPick);
    fn in_begin(&mut self, sw: &Swapped) -> Result<NonNull<u8>, PoolError>;
    fn in_commit(&mut self, sw: &Swapped, buf: NonNull<u8>) -> Result<(), PoolError>;
    fn in_current(&self, sw: &Swapped) -> bool;
    fn in_abort(&mut self, buf: NonNull<u8>);
    fn slots(&self) -> SwapSlots;
    fn set_cap(&mut self, cap: usize) -> bool;
    fn hold_room(&mut self, held: bool);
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
    > Parkable for Pool<B, E, SLOTS, SEGS, OWNERS, SEG, QUOTA, SW, SWOWNERS, SWQ>
{
    fn pick(&mut self, pinned: &dyn Fn(usize) -> bool) -> Result<SwapPick, PoolError> {
        self.swap_pick(pinned)
    }
    fn stage(&self, pick: &SwapPick, dst: &mut [u8]) -> Result<(), PoolError> {
        self.swap_stage(pick, dst)
    }
    fn commit(&mut self, pick: &SwapPick) -> Result<(), PoolError> {
        self.swap_commit(pick)
    }
    fn abort(&mut self, pick: &SwapPick) {
        self.swap_abort(pick)
    }
    fn in_begin(&mut self, sw: &Swapped) -> Result<NonNull<u8>, PoolError> {
        self.swap_in_begin(sw)
    }
    fn in_commit(&mut self, sw: &Swapped, buf: NonNull<u8>) -> Result<(), PoolError> {
        self.swap_in_commit(sw, buf)
    }
    fn in_current(&self, sw: &Swapped) -> bool {
        self.swap_in_current(sw)
    }
    fn in_abort(&mut self, buf: NonNull<u8>) {
        self.swap_in_abort(buf)
    }
    fn slots(&self) -> SwapSlots {
        self.swap_slots()
    }
    fn set_cap(&mut self, cap: usize) -> bool {
        self.swap_set_cap(cap)
    }
    fn hold_room(&mut self, held: bool) {
        self.swap_hold_room(held)
    }
}

/// A slot's record: the nonce and the tag of the last write of it. `nonce == 0`
/// is a slot never written.
#[derive(Clone, Copy)]
struct Rec {
    nonce: u64,
    tag: [u8; TAG],
}

/// Counters, for reports and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub written: u64,
    pub read: u64,
    pub tampered: u64,
    pub io_errors: u64,
    /// Times an elastic area grew, and shrank.
    pub grown: u64,
    pub shrunk: u64,
}

/// The swap area's keys and slot records. `SW` slots of `SEG` bytes.
///
/// Neither `Copy` nor `Clone`: the keys have one home.
pub struct Swap<'d, const SW: usize, const SEG: usize> {
    dev: &'d dyn SwapDev,
    policy: Policy,
    enc: Aes128,
    mac: [u8; 32],
    nonce: u64,
    recs: [Rec; SW],
    stats: Stats,
    /// The slot a segment just left that is being discarded, or about to be
    /// (see [`swap_in_step`]): a storm that picks it asks again later.
    trimming: Option<usize>,
    /// An elastic area is being resized ([`swap_grow`], [`swap_trim`]): one
    /// at a time, the medium's size is not a thing two steps may change.
    resizing: bool,
    /// Reclaim passes since a segment last moved ([`swap_trim`]).
    idle: u32,
}

impl<const SW: usize, const SEG: usize> Drop for Swap<'_, SW, SEG> {
    fn drop(&mut self) {
        secure_zero(&mut self.mac);
    }
}

/// The sector of the area where slot `slot` of `SEG`-byte segments starts.
const fn sector_of<const SEG: usize>(slot: usize) -> u64 {
    (slot * (SEG / SECTOR)) as u64
}

/// `SW` slots of `SEG` bytes in a partition of `area_sectors` sectors: how
/// many it holds.
pub const fn slots_for(area_sectors: u64, seg: usize, max: usize) -> usize {
    let n = area_sectors / (seg / SECTOR) as u64;
    if n < max as u64 { n as usize } else { max }
}

impl<'d, const SW: usize, const SEG: usize> Swap<'d, SW, SEG> {
    const GEOMETRY: () = assert!(SEG % SECTOR == 0 && SEG != 0, "swap: a segment is whole sectors");

    /// Keys from the boot secret `key` (the caller wipes its copy).
    pub fn new(dev: &'d dyn SwapDev, policy: Policy, key: &[u8; 32]) -> Self {
        let () = Self::GEOMETRY;
        let mut e = hmac_sha256(key, &[b"azos swap enc"]);
        let mac = hmac_sha256(key, &[b"azos swap mac"]);
        let mut k16 = [0u8; 16];
        k16.copy_from_slice(&e[..16]);
        let enc = Aes128::new(&k16);
        secure_zero(&mut k16);
        secure_zero(&mut e);
        Swap {
            dev,
            policy,
            enc,
            mac,
            nonce: 0,
            recs: [Rec { nonce: 0, tag: [0; TAG] }; SW],
            stats: Stats::default(),
            trimming: None,
            resizing: false,
            idle: 0,
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    fn tag_of(&self, slot: usize, nonce: u64, ct: &[u8]) -> [u8; TAG] {
        let d = hmac_sha256(&self.mac, &[&(slot as u32).to_le_bytes(), &nonce.to_le_bytes(), ct]);
        let mut t = [0u8; TAG];
        t.copy_from_slice(&d[..TAG]);
        t
    }

    /// Encrypt the staged image `img` for `slot`, tag it and remember the
    /// nonce and tag (the record is the slot's).
    fn seal(&mut self, slot: usize, img: &mut [u8]) -> Result<(), SwapError> {
        self.idle = 0;
        self.nonce += 1;
        let nonce = self.nonce;
        if !cfg!(feature = "swap-plain-canary") {
            self.enc.ctr_encrypt(&nonce12(nonce), img).map_err(|_| SwapError::TooLong)?;
        }
        self.recs[slot] = Rec { nonce, tag: self.tag_of(slot, nonce, img) };
        Ok(())
    }

    /// Verify then decrypt `img` of `slot` against `rec` as of the start of the
    /// read. A mismatch is [`SwapError::Tamper`] here; a slot sealed again during
    /// the read is the caller's to tell apart, and to count.
    fn open(&self, rec: Rec, slot: usize, img: &mut [u8]) -> Result<(), SwapError> {
        let ok = rec.nonce != 0 && ct_eq(&self.tag_of(slot, rec.nonce, img), &rec.tag);
        if !ok && !cfg!(feature = "swap-verify-canary") {
            return Err(SwapError::Tamper);
        }
        if !cfg!(feature = "swap-plain-canary") {
            self.enc.ctr_decrypt(&nonce12(rec.nonce), img).map_err(|_| SwapError::TooLong)?;
        }
        Ok(())
    }

    /// The slot's record now: what a reader that is about to read the slot
    /// verifies against.
    fn rec_of(&mut self, slot: usize) -> Rec {
        self.idle = 0;
        self.recs[slot]
    }
}

fn nonce12(n: u64) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[..8].copy_from_slice(&n.to_le_bytes());
    r
}

/// The bytes of a staging segment.
///
/// # Safety
/// `p` is `SEG` bytes of `Backing` memory nobody else touches until freed.
unsafe fn bytes<'a>(p: NonNull<u8>, n: usize) -> &'a mut [u8] {
    // SAFETY: the caller's contract.
    unsafe { core::slice::from_raw_parts_mut(p.as_ptr(), n) }
}

/// Write one full pool segment out. `Ok(None)`: its pages left, nothing parked.
/// `Err(Busy)`: another segment is leaving. No lock across the device write.
/// `grow`: an elastic area with no free slot grows and the pick is asked again;
/// a restore making room does not (it may hold the filesystem's locks).
fn swap_out_one<'d, P, L, SL, B, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    bounce: &B,
    grow: bool,
) -> Result<Option<(u64, u64)>, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
    B: Backing,
{
    let r = swap_out_step::<P, L, SL, B, SW, SEG>(pool, swap, bounce, grow);
    ring_unless_busy(swap, &r);
    r
}

fn swap_out_step<'d, P, L, SL, B, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    bounce: &B,
    grow: bool,
) -> Result<Option<(u64, u64)>, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
    B: Backing,
{
    let (pinned, dev) = swap.with(|s| (s.policy.pinned, s.dev));
    // Canary `swap-pinned-canary`: nothing is pinned, whatever the policy says.
    let pick = loop {
        match pool.with(|p| p.pick(&|o| pinned(o) && !cfg!(feature = "swap-pinned-canary"))) {
            Ok(pick) => break pick,
            Err(PoolError::Busy) => return Err(SwapError::Busy),
            // No free slot: an elastic area adds some (every pass raises the
            // slot count, which `SW` bounds, so the loop ends) and the pick
            // is asked again.
            Err(PoolError::Full) if grow && swap_grow::<P, L, SL, SW, SEG>(pool, swap).is_ok() => {}
            Err(e) => return Err(e.into()),
        }
    };
    // A slot being discarded is not written until the discard is over: the
    // medium does not order a discard against a write that follows it. The
    // storm gives the pick up and asks again when the step that holds the slot
    // ends (`step_end`).
    if swap.with(|s| s.trimming == Some(pick.slot)) {
        pool.with(|p| p.abort(&pick));
        // Its own pick made others wait for a moment: they ask again.
        swap.step_end();
        return Err(SwapError::Busy);
    }
    let Some(buf) = bounce.alloc(SEG) else {
        pool.with(|p| p.abort(&pick));
        return Err(SwapError::NoMemory);
    };
    // SAFETY: the staging segment is ours until freed below.
    let img = unsafe { bytes(buf, SEG) };
    let r = (|| {
        match pool.with(|p| p.stage(&pick, img)) {
            Ok(()) => {}
            // Every page left between the pick and the copy: nothing to park,
            // like a commit that finds it gone. The pick is given up here (the
            // segment must not stay `leaving`) and the caller tries the next.
            Err(PoolError::Gone) => {
                pool.with(|p| p.abort(&pick));
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
        swap.with(|s| s.seal(pick.slot, img))?;
        // The device wait: neither the swap lock nor the pool's is held.
        if dev.write(sector_of::<SEG>(pick.slot), img).is_err() {
            swap.with(|s| s.stats.io_errors += 1);
            return Err(SwapError::Io);
        }
        swap.with(|s| s.stats.written += 1);
        // The copy is on the medium: the segment's frames can go.
        match pool.with(|p| p.commit(&pick)) {
            Ok(()) => Ok(Some((pick.live as u64, pick.fill as u64))),
            Err(PoolError::Gone) => Ok(None),
            Err(e) => Err(e.into()),
        }
    })();
    if r.is_err() {
        pool.with(|p| p.abort(&pick));
    }
    // The staged image held the segment: it does not outlive the call.
    secure_zero(img);
    bounce.free(buf, SEG);
    r
}

/// Write full segments out until `done`, `max_segments`, or a stop. Nothing is
/// touched on a real-time hart. Returns the one `Rule::SwapOut` record (also
/// passed to `record`). `Err(Busy)`: nothing written, another segment was
/// already leaving.
pub fn swap_out_storm<'d, P, L, SL, B, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    bounce: &B,
    rt_hart: bool,
    max_segments: u32,
    done: &dyn Fn() -> bool,
) -> Result<SwapRecord, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
    B: Backing,
{
    if rt_hart {
        return Err(SwapError::RtHart);
    }
    let mut rec = SwapRecord { segments: 0, live_bytes: 0, written_bytes: 0, stop: Stop::Max };
    while rec.segments < max_segments {
        if done() {
            rec.stop = Stop::Done;
            break;
        }
        match swap_out_one::<P, L, SL, B, SW, SEG>(pool, swap, bounce, true) {
            Ok(Some((live, written))) => {
                rec.segments += 1;
                rec.live_bytes += live;
                rec.written_bytes += written;
            }
            // The pages left while the segment was out of the lock: try the next.
            Ok(None) => {}
            Err(SwapError::Busy) if rec.segments == 0 => return Err(SwapError::Busy),
            Err(e) => {
                rec.stop = match e {
                    SwapError::Busy => Stop::Busy,
                    SwapError::Pool(PoolError::NoSegment) => Stop::NoSegment,
                    SwapError::Pool(PoolError::Pinned) => Stop::Pinned,
                    SwapError::Pool(PoolError::Quota) => Stop::Quota,
                    SwapError::Pool(PoolError::Full) => Stop::AreaFull,
                    SwapError::Pool(PoolError::NoSwap) => Stop::NoSwap,
                    SwapError::NoMemory => Stop::NoMemory,
                    _ => Stop::Io,
                };
                break;
            }
        }
    }
    // A restore that meets the ceiling writes a segment out to make room and
    // does not grow the area (see `swap_out_one`): leave it a free slot.
    if rec.segments != 0 && pool.with(|p| p.slots().free) == 0 {
        let _ = swap_grow::<P, L, SL, SW, SEG>(pool, swap);
    }
    let policy = swap.with(|s| s.policy);
    (policy.record)(&rec);
    Ok(rec)
}

/// Add up to [`GROW_SLOTS`] slots (fewer if the medium is short, never past `SW`).
/// The device grows first, no lock held, then the pool's slot count, so no pick
/// names a missing slot. `Err(AreaFull)`: not elastic, at `SW`, or no room for
/// one more; `Err(Busy)`: another resize is under way.
pub fn swap_grow<'d, P, L, SL, const SW: usize, const SEG: usize>(pool: &L, swap: &SL) -> Result<usize, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    let dev = swap.with(|s| {
        if !s.dev.resizable() {
            Err(SwapError::Pool(PoolError::Full))
        } else if s.resizing {
            Err(SwapError::Busy)
        } else {
            s.resizing = true;
            Ok(s.dev)
        }
    })?;
    let cap = pool.with(|p| p.slots().cap);
    let mut r = Err(SwapError::Pool(PoolError::Full));
    let mut add = GROW_SLOTS.min(SW.saturating_sub(cap));
    while add != 0 {
        if dev.resize(sector_of::<SEG>(cap + add)).is_ok() && pool.with(|p| p.set_cap(cap + add)) {
            r = Ok(cap + add);
            break;
        }
        add /= 2;
    }
    swap.with(|s| {
        s.resizing = false;
        if r.is_ok() {
            s.stats.grown += 1;
        }
    });
    r
}

/// After [`SHRINK_POLLS`] idle passes, give the free tail back, rounded up to
/// [`GROW_SLOTS`] so a shorter tail stays. `Some(slots)`: the new length.
/// `None`: nothing free, recently used, a leave or resize in flight, or a
/// discard still on a tail slot. No lock held.
pub fn swap_trim<'d, P, L, SL, const SW: usize, const SEG: usize>(pool: &L, swap: &SL) -> Option<usize>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    let dev = swap.with(|s| {
        if !s.dev.resizable() || s.resizing {
            return None;
        }
        s.idle = s.idle.saturating_add(1);
        if s.idle < SHRINK_POLLS {
            return None;
        }
        s.resizing = true;
        Some(s.dev)
    })?;
    let r = (|| {
        let books = pool.with(|p| p.slots());
        let keep = books.top.max(1).next_multiple_of(GROW_SLOTS).min(books.cap);
        if books.cap - keep < GROW_SLOTS.min(books.cap) || swap.with(|s| s.trimming.is_some_and(|t| t >= keep)) {
            return None;
        }
        // Slots first: no pick names the tail from here on. A discard that
        // started on a tail slot before the cut is looked for again after it
        // (a parked slot is live until its restore commits, so one that is on
        // a tail slot started before this and shows now).
        if !pool.with(|p| p.set_cap(keep)) {
            return None;
        }
        if swap.with(|s| s.trimming.is_some_and(|t| t >= keep)) {
            pool.with(|p| p.set_cap(books.cap));
            return None;
        }
        // The medium follows. A refusal leaves it longer than the slots, which
        // costs space and nothing else: the next grow sets its length again.
        let _ = dev.resize(sector_of::<SEG>(keep));
        Some(keep)
    })();
    swap.with(|s| {
        s.resizing = false;
        if r.is_some() {
            s.stats.shrunk += 1;
        }
    });
    r
}

/// Ring the waiters of a step that ended. A step that was itself `Busy` started
/// nothing; ringing it spins the waiting fault on the CPU of the task that must finish.
fn ring_unless_busy<'d, SL, T, const SW: usize, const SEG: usize>(swap: &SL, r: &Result<T, SwapError>)
where
    SL: Locked<Swap<'d, SW, SEG>>,
{
    if !matches!(r, Err(SwapError::Busy)) || cfg!(feature = "swap-busy-rings-canary") {
        swap.step_end();
    }
}

/// Read, verify and decrypt segment `sw` back into the pool. `Ok` also when
/// its pages left during the read: the caller asks again. At the segment
/// ceiling one other segment is written out first. `Err(Busy)` touches nothing.
/// `Err(Tamper)` and `Err(Io)` leave the segment out: the page is never replaced by zeros.
pub fn swap_in<'d, P, L, SL, B, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    bounce: &B,
    sw: &Swapped,
) -> Result<(), SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
    B: Backing,
{
    let r = swap_in_step::<P, L, SL, B, SW, SEG>(pool, swap, bounce, sw);
    ring_unless_busy(swap, &r);
    r
}

fn swap_in_step<'d, P, L, SL, B, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    bounce: &B,
    sw: &Swapped,
) -> Result<(), SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
    B: Backing,
{
    let dev = swap.with(|s| s.dev);
    let mut made_room = false;
    let buf = loop {
        match pool.with(|p| p.in_begin(sw)) {
            Ok(b) => break b,
            Err(PoolError::Gone) => {
                pool.with(|p| p.hold_room(false));
                return Ok(());
            }
            Err(PoolError::Busy) => {
                pool.with(|p| p.hold_room(false));
                return Err(SwapError::Busy);
            }
            Err(PoolError::Full) if !made_room => {
                made_room = true;
                // Under pressure by definition: the segment written out is
                // what frees a frame run for this one.
                pool.with(|p| p.hold_room(true));
                if let Err(e) = swap_out_one::<P, L, SL, B, SW, SEG>(pool, swap, bounce, false) {
                    pool.with(|p| p.hold_room(false));
                    return Err(e);
                }
            }
            Err(e) => {
                pool.with(|p| p.hold_room(false));
                return Err(e.into());
            }
        }
    };
    pool.with(|p| p.hold_room(false));
    // SAFETY: the pool handed the buffer over until commit or abort.
    let img = unsafe { bytes(buf, SEG) };
    // The record the read verifies against, taken while the pool still holds
    // `sw` (a slot it freed and sealed again later is the Gone case below).
    let rec = swap.with(|s| s.rec_of(sw.slot));
    // The device wait: neither the swap lock nor the pool's is held.
    if dev.read(sector_of::<SEG>(sw.slot), img).is_err() {
        swap.with(|s| s.stats.io_errors += 1);
        secure_zero(img);
        pool.with(|p| p.in_abort(buf));
        return Err(SwapError::Io);
    }
    if let Err(e) = swap.with(|s| s.open(rec, sw.slot, img)) {
        secure_zero(img);
        // A block that fails its tag is tamper only if the segment it was read
        // for is still the pool's. If not, its pages left and the slot was
        // written again during the read: there is nothing to attach.
        let still_ours = pool.with(|p| p.in_current(sw));
        pool.with(|p| p.in_abort(buf));
        if !still_ours {
            return Ok(());
        }
        if e == SwapError::Tamper {
            let policy = swap.with(|s| {
                s.stats.tampered += 1;
                s.policy
            });
            (policy.tamper)(sw.slot);
        }
        return Err(e);
    }
    swap.with(|s| s.stats.read += 1);
    // Discard after the slot is reserved and before it is released: the medium
    // does not order a discard against a later write, and a `Gone` slot may
    // already be someone else's. A failed discard is a hint lost.
    if DISCARD {
        swap.with(|s| s.trimming = Some(sw.slot));
    }
    let committed = pool.with(|p| p.in_commit(sw, buf));
    if DISCARD {
        if committed.is_ok() {
            let _ = dev.discard(sector_of::<SEG>(sw.slot), (SEG / SECTOR) as u32);
        }
        swap.with(|s| s.trimming = None);
    }
    match committed {
        Ok(()) | Err(PoolError::Gone) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
