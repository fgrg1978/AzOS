// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Swap after compression: a full pool segment is written whole and its frames freed. Never a single page. The books are the pool's.
//! A staged segment is AES-128-CTR under a per-boot key kept in RAM only, then tagged `HMAC-SHA256(mac_key, slot || nonce || ciphertext)` cut to 16 bytes. A fresh nonce per write. Tag and nonce stay in the slot record, not on the medium: a changed, moved or replayed block is `SwapError::Tamper` and nothing is decrypted. The tag is checked before decryption, in constant time.
//! No lock is held across a device wait. Two steps of a kind do not overlap (`PoolError::Busy`, retry on `Locked::step_end`). A bad tag is tamper only while `Pool::swap_in_current` still holds that segment. The pool lock is never held across the device. The swap lock is not re-entrant. A storm is refused on a real-time hart: the block layer's check would stop the machine. A segment holding a pinned Domain's page is never written.
//! An elastic area grows by `GROW_SLOTS`, device first with no lock held, then the pool's slot count. `swap_in` never grows (it may hold the filesystem's locks). `swap_trim` returns the free tail after `SHRINK_POLLS` idle passes, slots first. One `Rule::SwapOut` record per storm. A storm that wrote nothing is a `Refuse`.

use core::ptr::NonNull;

use azos_crypto::aes::Aes128;
use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::hkdf::hmac_sha256;

use crate::zpool::{self, Backing, Error as PoolError, Pool, SwapPick, SwapSlots, Swapped};

pub const ENABLED: bool = zpool::SWAP;
/// On whenever swap is. Encryption is unconditional; the assert fails a build that turns it off.
pub const ENCRYPT: bool = azos_limits::MM_SWAP_ENCRYPT;
const _: () = assert!(ENCRYPT || !ENABLED, "swap is always encrypted");

pub const SECTOR: usize = 512;
pub const TAG: usize = 16;

/// The swap area: whole sectors from its first. The kernel's is the block queue; a host row's is a sector map.
pub trait SwapDev {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()>;
    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()>;
    fn discard(&self, _sector: u64, _sectors: u32) -> Result<(), ()> {
        Ok(())
    }
    /// Does the area change size (a swap file)? A partition does not.
    fn resizable(&self) -> bool {
        false
    }
    /// `Err` leaves it as it was or longer, never shorter than asked. No lock held, one at a time.
    fn resize(&self, _sectors: u64) -> Result<(), ()> {
        Err(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Run {
    pub lba: u64,
    pub sectors: u32,
}

/// `N` runs in file order. A request is cut along them, so a segment may cross a fragment.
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

    /// Walked twice: once to check, once to copy. `false` leaves the map as it was.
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

    pub fn sectors(&self) -> u64 {
        self.total
    }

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

/// A segment brought back has its slot discarded, unless Kconfig `BLK_DISCARD` is off.
const DISCARD: bool = !azos_limits::BLK_DISCARD_OFF;

/// Slots an elastic area grows by, and the least it keeps.
pub const GROW_SLOTS: usize = azos_limits::MM_SWAP_FILE_GROW_SEGMENTS;
/// Idle reclaim passes before the free tail is given back.
pub const SHRINK_POLLS: u32 = azos_limits::MM_SWAP_FILE_SHRINK_POLLS as u32;

/// Every one leaves the pool consistent: a segment being written stays resident, one being read stays out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapError {
    Pool(PoolError),
    Io,
    /// The tag does not match.
    Tamper,
    NoMemory,
    RtHart,
    /// Nothing was touched. Retry when `Locked::step_end` rings.
    Busy,
    /// Longer than one AES-CTR keystream (`azos_crypto::aes::CTR_MAX_LEN`). Nothing was encrypted.
    TooLong,
}

impl From<PoolError> for SwapError {
    fn from(e: PoolError) -> Self {
        SwapError::Pool(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Done,
    Max,
    NoSegment,
    Pinned,
    Quota,
    AreaFull,
    NoSwap,
    Io,
    NoMemory,
    /// Segments this storm wrote stand.
    Busy,
}

/// The one `Rule::SwapOut` record for a storm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapRecord {
    pub segments: u32,
    pub live_bytes: u64,
    /// Includes the zero tail of each segment, one request each.
    pub written_bytes: u64,
    pub stop: Stop,
}

impl SwapRecord {
    /// A storm that wrote a segment was swap that paid (`Admit`).
    #[must_use]
    pub const fn paid(&self) -> bool {
        self.segments != 0
    }

    /// `NoSegment`, `Done` and `Max` are not a `Refuse`. A `Refuse` is a segment that could not go.
    #[must_use]
    pub const fn refused(&self) -> bool {
        !self.paid() && !matches!(self.stop, Stop::NoSegment | Stop::Done | Stop::Max)
    }

    /// The three numbers, in the rule's field order.
    #[must_use]
    pub const fn fields(&self) -> [u64; 3] {
        [self.segments as u64, self.live_bytes, self.written_bytes]
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// `mem = "locked"`, real-time. Runs under the pool's lock and takes none.
    pub pinned: fn(owner: usize) -> bool,
    pub record: fn(&SwapRecord),
    /// The faulting task fails.
    pub tamper: fn(slot: usize),
}

pub trait Locked<T> {
    /// `f` takes no lock and does no I/O.
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;

    /// Whoever got `SwapError::Busy` may ask again. The pool's lock has nothing to ring.
    fn step_end(&self) {}
}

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

/// `nonce == 0` is a slot never written.
#[derive(Clone, Copy)]
struct Rec {
    nonce: u64,
    tag: [u8; TAG],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub written: u64,
    pub read: u64,
    pub tampered: u64,
    pub io_errors: u64,
    pub grown: u64,
    pub shrunk: u64,
}

/// Neither `Copy` nor `Clone`: the keys have one home.
pub struct Swap<'d, const SW: usize, const SEG: usize> {
    dev: &'d dyn SwapDev,
    policy: Policy,
    enc: Aes128,
    mac: [u8; 32],
    nonce: u64,
    recs: [Rec; SW],
    stats: Stats,
    /// Discards in flight per slot, which a swap-in does not wait for. A storm that picks such a slot asks again later.
    trimming: [u8; SW],
    /// One resize at a time. The medium's size is not a thing two steps may change.
    resizing: bool,
    /// Reclaim passes since a segment last moved.
    idle: u32,
}

impl<const SW: usize, const SEG: usize> Drop for Swap<'_, SW, SEG> {
    fn drop(&mut self) {
        secure_zero(&mut self.mac);
    }
}

const fn sector_of<const SEG: usize>(slot: usize) -> u64 {
    (slot * (SEG / SECTOR)) as u64
}

pub const fn slots_for(area_sectors: u64, seg: usize, max: usize) -> usize {
    let n = area_sectors / (seg / SECTOR) as u64;
    if n < max as u64 { n as usize } else { max }
}

impl<'d, const SW: usize, const SEG: usize> Swap<'d, SW, SEG> {
    const GEOMETRY: () = assert!(SEG % SECTOR == 0 && SEG != 0, "swap: a segment is whole sectors");

    /// The caller wipes its copy of `key`.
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
            trimming: [0; SW],
            resizing: false,
            idle: 0,
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    fn trims_from(&self, first: usize) -> bool {
        self.trimming.get(first..).is_some_and(|t| t.iter().any(|&n| n != 0))
    }

    fn trim_count(&mut self, slot: usize, up: bool) {
        if let Some(n) = self.trimming.get_mut(slot) {
            *n = if up { n.saturating_add(1) } else { n.saturating_sub(1) };
        }
    }

    fn tag_of(&self, slot: usize, nonce: u64, ct: &[u8]) -> [u8; TAG] {
        let d = hmac_sha256(&self.mac, &[&(slot as u32).to_le_bytes(), &nonce.to_le_bytes(), ct]);
        let mut t = [0u8; TAG];
        t.copy_from_slice(&d[..TAG]);
        t
    }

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

    /// A mismatch is `SwapError::Tamper` here. A slot sealed again during the read is the caller's to tell apart.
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

    /// What a reader about to read the slot verifies against.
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

/// `Ok(None)`: its pages left, nothing parked. `Err(Busy)`: another segment is leaving.
/// `grow`: an elastic area with no free slot grows and the pick is asked again. A restore making room does not. It may hold the filesystem's locks.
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
            // No free slot: an elastic area adds some (`SW` bounds the loop) and the pick is asked again.
            Err(PoolError::Full) if grow && swap_grow::<P, L, SL, SW, SEG>(pool, swap).is_ok() => {}
            Err(e) => return Err(e.into()),
        }
    };
    // A slot being discarded is not written until the discard is over: the medium does not order a discard against a write that follows it.
    if swap.with(|s| s.trimming.get(pick.slot).is_some_and(|&n| n != 0)) {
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
            // Every page left between the pick and the copy. The segment must not stay `leaving`.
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

/// Nothing is touched on a real-time hart. `Err(Busy)`: nothing written, another segment was already leaving.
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
    // A restore that meets the ceiling writes a segment out and does not grow the area. Leave it a free slot.
    if rec.segments != 0 && pool.with(|p| p.slots().free) == 0 {
        let _ = swap_grow::<P, L, SL, SW, SEG>(pool, swap);
    }
    let policy = swap.with(|s| s.policy);
    (policy.record)(&rec);
    Ok(rec)
}

/// The device grows first, no lock held, then the pool's slot count, so no pick names a missing slot.
/// `Err(AreaFull)`: not elastic, at `SW`, or no room for one more. `Err(Busy)`: another resize is under way.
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

/// The free tail, rounded up to `GROW_SLOTS`, so a shorter tail stays. No lock held.
/// `None`: nothing free, recently used, a leave or resize in flight, or a discard still on a tail slot.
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
        if books.cap - keep < GROW_SLOTS.min(books.cap) || swap.with(|s| s.trims_from(keep)) {
            return None;
        }
        // Slots first: no pick names the tail from here on. A discard that started on a tail slot is looked for again after the cut.
        if !pool.with(|p| p.set_cap(keep)) {
            return None;
        }
        if swap.with(|s| s.trims_from(keep)) {
            pool.with(|p| p.set_cap(books.cap));
            return None;
        }
        // A refusal leaves the medium longer than the slots. The next grow sets its length again.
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

/// A step that was itself `Busy` started nothing. Ringing it spins the waiting fault on the CPU of the task that must finish.
fn ring_unless_busy<'d, SL, T, const SW: usize, const SEG: usize>(swap: &SL, r: &Result<T, SwapError>)
where
    SL: Locked<Swap<'d, SW, SEG>>,
{
    if !matches!(r, Err(SwapError::Busy)) || cfg!(feature = "swap-busy-rings-canary") {
        swap.step_end();
    }
}

/// `Ok` also when its pages left during the read: the caller asks again. At the ceiling one other segment is written out first.
/// `Err(Busy)` touches nothing. `Err(Tamper)` and `Err(Io)` leave the segment out: the page is never replaced by zeros.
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
                // The segment written out is what frees a frame run for this one.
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
    // Taken while the pool still holds `sw`. A slot freed and sealed again is the Gone case below.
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
        // Tamper only if the segment is still the pool's. If its pages left and the slot was written again, there is nothing to attach.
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
    // After the slot is reserved and before it is released: the medium does not order a discard against a later write. A `Gone` slot may already be someone else's.
    if DISCARD {
        swap.with(|s| s.trim_count(sw.slot, true));
    }
    let committed = pool.with(|p| p.in_commit(sw, buf));
    if DISCARD {
        if committed.is_ok() {
            let _ = dev.discard(sector_of::<SEG>(sw.slot), (SEG / SECTOR) as u32);
        }
        swap.with(|s| s.trim_count(sw.slot, false));
    }
    match committed {
        Ok(()) | Err(PoolError::Gone) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
