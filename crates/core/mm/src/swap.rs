// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Swap after compression: a full pool segment is written whole and its frames freed. Never a single page. The books are the pool's.
//! A staged segment is AES-128-CTR under a per-boot key kept in RAM only, then tagged `HMAC-SHA256(mac_key, slot || nonce || ciphertext)` cut to 16 bytes. A fresh nonce per write. Tag and nonce stay in the slot record, not on the medium: a changed, moved or replayed block is `SwapError::Tamper` and nothing is decrypted. The tag is checked before decryption, in constant time.
//! No lock is held across a device wait. Two steps of a kind do not overlap (`PoolError::Busy`, retry on `Locked::step_end`). A bad tag is tamper only while `Pool::swap_in_current` still holds that segment. The pool lock is never held across the device. The swap lock is not re-entrant. A storm is refused on a real-time hart: the block layer's check would stop the machine. A segment holding a pinned Domain's page is never written.
//! An elastic area grows by `GROW_SLOTS`, device first with no lock held, then the pool's slot count. `swap_in` never grows (it may hold the filesystem's locks). `swap_trim` returns the free tail after `SHRINK_POLLS` idle passes, slots first. One `Rule::SwapOut` record per storm. A storm that wrote nothing is a `Refuse`.

use alloc::boxed::Box;
use alloc::vec::Vec;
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
/// `Sync`: the area is shared by every hart that swaps, behind the swap state's mutex.
pub trait SwapDev: Sync {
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

impl SwapError {
    /// A restore refused for this: may the page still be read by itself ([`swap_read`])? Not when its bytes are not the kernel's
    /// any more. `Busy` is asked again first.
    #[must_use]
    pub const fn page_is_there(self) -> bool {
        !matches!(self, SwapError::Tamper | SwapError::Busy)
    }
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
    fn in_begin(&mut self, sw: &Swapped) -> Result<&'static mut [u8], PoolError>;
    fn in_commit(&mut self, sw: &Swapped, buf: &'static mut [u8]) -> Result<(), PoolError>;
    fn in_current(&self, sw: &Swapped) -> bool;
    fn in_abort(&mut self, buf: &'static mut [u8]);
    fn slots(&self) -> SwapSlots;
    fn set_cap(&mut self, cap: usize) -> bool;
    fn hold_room(&mut self, held: bool);
    fn detach(&mut self) -> bool;
    fn attach(&mut self, slots: usize) -> bool;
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
    fn in_begin(&mut self, sw: &Swapped) -> Result<&'static mut [u8], PoolError> {
        self.swap_in_begin(sw)
    }
    fn in_commit(&mut self, sw: &Swapped, buf: &'static mut [u8]) -> Result<(), PoolError> {
        self.swap_in_commit(sw, buf)
    }
    fn in_current(&self, sw: &Swapped) -> bool {
        self.swap_in_current(sw)
    }
    fn in_abort(&mut self, buf: &'static mut [u8]) {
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
    fn detach(&mut self) -> bool {
        self.swap_detach()
    }
    fn attach(&mut self, slots: usize) -> bool {
        self.swap_attach(slots)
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
    /// `SW` of them, and of `trimming`, on the heap: the boot attaches on its own stack, which `SW` records would overflow.
    recs: Box<[Rec]>,
    stats: Stats,
    /// Discards in flight per slot, which a swap-in does not wait for. A storm that picks such a slot asks again later.
    trimming: Box<[u8]>,
    /// One resize at a time. The medium's size is not a thing two steps may change.
    resizing: bool,
    /// Steps that may still touch the medium: begun with `enter`, ended with `leave`.
    inflight: u32,
    /// A detach is draining: no step that writes begins.
    closing: bool,
    /// Detached: no step begins until an attach brings a new key.
    closed: bool,
    /// Held for a suspend: no step touches the medium, a page-in waits (`Busy`).
    held: bool,
    /// Reclaim passes since a segment last moved.
    idle: u32,
    /// Room for one segment, held while the area is attached: the only memory [`swap_read`] needs. `None` while a read has it.
    reader: Option<&'static mut [u8]>,
    /// A read has [`Self::reader`].
    reading: bool,
}

impl<const SW: usize, const SEG: usize> Drop for Swap<'_, SW, SEG> {
    fn drop(&mut self) {
        secure_zero(&mut self.mac);
    }
}

fn filled<T: Clone>(n: usize, with: T) -> Option<Box<[T]>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, with);
    Some(v.into_boxed_slice())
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

    /// The caller wipes its copy of `key`. `None`: no memory for the records.
    pub fn new(dev: &'d dyn SwapDev, policy: Policy, key: &[u8; 32]) -> Option<Self> {
        let () = Self::GEOMETRY;
        let recs = filled(SW, Rec { nonce: 0, tag: [0; TAG] })?;
        let trimming = filled(SW, 0)?;
        let mut e = hmac_sha256(key, &[b"azos swap enc"]);
        let mac = hmac_sha256(key, &[b"azos swap mac"]);
        let mut k16 = [0u8; 16];
        k16.copy_from_slice(&e[..16]);
        let enc = Aes128::new(&k16);
        secure_zero(&mut k16);
        secure_zero(&mut e);
        Some(Swap {
            dev,
            policy,
            enc,
            mac,
            nonce: 0,
            recs,
            stats: Stats::default(),
            trimming,
            resizing: false,
            inflight: 0,
            closing: false,
            closed: false,
            held: false,
            idle: 0,
            reader: None,
            reading: false,
        })
    }

    /// The buffer [`swap_read`] reads into, of `SEG` bytes, for as long as the area is attached; `None` takes it back.
    pub fn set_reader(&mut self, buf: Option<&'static mut [u8]>) -> Option<&'static mut [u8]> {
        core::mem::replace(&mut self.reader, buf)
    }

    /// Start a [`swap_read`]: a step, and the only one with the buffer.
    fn enter_read(&mut self) -> Result<&'static mut [u8], SwapError> {
        self.enter(false)?;
        let Some(buf) = self.reader.take() else {
            self.leave();
            return Err(if self.reading { SwapError::Busy } else { SwapError::NoMemory });
        };
        self.reading = true;
        Ok(buf)
    }

    fn leave_read(&mut self, buf: &'static mut [u8]) {
        self.reader = Some(buf);
        self.reading = false;
        self.leave();
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// One block under the cipher: a key that is gone changes it.
    #[doc(hidden)]
    pub fn __cipher_probe_for_tests(&self) -> [u8; 16] {
        let mut block = [0u8; 16];
        self.enc.encrypt_block(&mut block);
        block
    }

    /// Start a step. A writing step is refused while a detach drains, any step once detached, and every step while the area is held (`Busy`: it asks again at the release).
    fn enter(&mut self, writes: bool) -> Result<(), SwapError> {
        if self.held && !cfg!(feature = "swap-hold-lets-steps-in-canary") {
            return Err(SwapError::Busy);
        }
        if self.closed || (writes && self.closing) {
            return Err(PoolError::NoSwap.into());
        }
        self.inflight += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.inflight -= 1;
    }

    /// New keys, a nonce that starts again, no record of the old area: the next attach.
    /// The nonce restarts, so the old key must not survive it: the same key would repeat every counter block.
    fn rekey(&mut self, dev: &'d dyn SwapDev, key: &[u8; 32]) {
        self.dev = dev;
        if !cfg!(feature = "swap-key-reuse-canary") {
            let mut e = hmac_sha256(key, &[b"azos swap enc"]);
            self.mac = hmac_sha256(key, &[b"azos swap mac"]);
            let mut k16 = [0u8; 16];
            k16.copy_from_slice(&e[..16]);
            self.enc = Aes128::new(&k16);
            secure_zero(&mut k16);
            secure_zero(&mut e);
        }
        self.nonce = 0;
        self.recs.fill(Rec { nonce: 0, tag: [0; TAG] });
        self.trimming.fill(0);
        self.idle = 0;
        self.closing = false;
        self.closed = false;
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
    swap.with(|s| s.enter(true))?;
    let r = swap_out_step::<P, L, SL, B, SW, SEG>(pool, swap, bounce, grow);
    swap.with(|s| s.leave());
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
    let Some(img) = bounce.alloc(SEG) else {
        pool.with(|p| p.abort(&pick));
        return Err(SwapError::NoMemory);
    };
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
    bounce.free(img);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachError {
    /// No area is attached.
    NotAttached,
    /// A segment is parked in the area: taking it away would lose the pages in it.
    InUse,
    /// A step on the medium did not end while `idle` was willing to wait: the area is attached and its writes are on again.
    Draining,
}

/// Take the area away. A segment parked in it is looked for first: `Err(InUse)` at once, nothing stopped, so no page-in is refused for a detach that was going to fail. Then new writing steps stop, every step still on the medium ends (`idle` runs between looks, with no lock held, and says whether to look again: `false` ends the wait with `Err(Draining)`), and only then does `release` run: a write that lands after the extents are given back lands in blocks that are another file's. A segment that parked after the first look is `Err(InUse)` after the wait, and the writing steps stopped for it are on again; a page-in that met the stop waited (`Busy`).
pub fn swap_detach<'d, P, L, SL, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    idle: &dyn Fn() -> bool,
    release: &dyn Fn(),
) -> Result<(), DetachError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    if swap.with(|s| s.closed || s.closing) {
        return Err(DetachError::NotAttached);
    }
    if !cfg!(feature = "swap-detach-closes-first-canary") && pool.with(|p| p.slots().top) != 0 {
        return Err(DetachError::InUse);
    }
    if !swap.with(|s| {
        let ok = !s.closed && !s.closing;
        s.closing |= ok;
        ok
    }) {
        return Err(DetachError::NotAttached);
    }
    if !cfg!(feature = "swap-detach-no-drain-canary") {
        while swap.with(|s| s.inflight != 0) {
            if !idle() && !cfg!(feature = "swap-detach-waits-forever-canary") {
                if !cfg!(feature = "swap-detach-stays-closing-canary") {
                    swap.with(|s| s.closing = false);
                }
                swap.step_end();
                return Err(DetachError::Draining);
            }
        }
    }
    if !pool.with(|p| p.detach()) {
        swap.with(|s| s.closing = false);
        swap.step_end();
        return Err(DetachError::InUse);
    }
    swap.with(|s| {
        s.closed = true;
        s.closing = false;
        secure_zero(&mut s.mac);
        if !cfg!(feature = "swap-detach-keeps-key-canary") {
            s.enc = Aes128::new(&[0; 16]);
        }
    });
    release();
    swap.step_end();
    Ok(())
}

/// Stop every step that touches the medium, for a suspend that takes the device down: new steps are refused (a page-in is told `Busy` and waits, a storm stops), the ones on the medium end first (`idle` runs between looks with no lock held, and says whether to look again). `false`: `idle` gave up, nothing is held. An area that is not attached has nothing to hold.
pub fn swap_hold<'d, SL, const SW: usize, const SEG: usize>(swap: &SL, idle: &dyn Fn() -> bool) -> bool
where
    SL: Locked<Swap<'d, SW, SEG>>,
{
    if !swap.with(|s| {
        let ok = !s.closed && !s.held;
        s.held |= ok;
        ok
    }) {
        return swap.with(|s| s.closed);
    }
    if !cfg!(feature = "swap-hold-no-drain-canary") {
        while swap.with(|s| s.inflight != 0 || s.resizing) {
            if !idle() {
                swap.with(|s| s.held = false);
                swap.step_end();
                return false;
            }
        }
    }
    true
}

/// Let the steps in again and ring the page-ins that were told `Busy`.
pub fn swap_release<'d, SL, const SW: usize, const SEG: usize>(swap: &SL)
where
    SL: Locked<Swap<'d, SW, SEG>>,
{
    swap.with(|s| s.held = false);
    swap.step_end();
}

/// Bring the area back with a key drawn for this attach and no other. `Err(())`: still attached, the pool has parked segments, or no slot fits.
pub fn swap_reattach<'d, P, L, SL, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    dev: &'d dyn SwapDev,
    area_sectors: u64,
    draw: &dyn Fn(&mut [u8; 32]) -> bool,
) -> Result<usize, ()>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    let slots = slots_for(area_sectors, SEG, SW);
    if slots == 0 || !swap.with(|s| s.closed) {
        return Err(());
    }
    let mut key = [0u8; 32];
    if !draw(&mut key) {
        return Err(());
    }
    let ok = pool.with(|p| p.attach(slots));
    if ok {
        swap.with(|s| s.rekey(dev, &key));
    }
    secure_zero(&mut key);
    if ok { Ok(slots) } else { Err(()) }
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
        if !s.dev.resizable() || s.resizing || s.held || s.closed || s.closing {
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

/// Read the segment `sw` into `img`, verified and decrypted. `Ok(false)`: its pages left and the slot was written again, so what was
/// read is another segment's. The caller wipes `img` after any answer but `Ok(true)`.
fn read_segment<'d, P, L, SL, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    sw: &Swapped,
    img: &mut [u8],
) -> Result<bool, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    // The record of the slot as it is now. If `sw` left it before, the caller's look at the pool says so.
    let (dev, rec) = swap.with(|s| (s.dev, s.rec_of(sw.slot)));
    // The device wait: neither the swap lock nor the pool's is held.
    if dev.read(sector_of::<SEG>(sw.slot), img).is_err() {
        swap.with(|s| s.stats.io_errors += 1);
        return Err(SwapError::Io);
    }
    if let Err(e) = swap.with(|s| s.open(rec, sw.slot, img)) {
        // Tamper only if the segment is still the pool's.
        if !pool.with(|p| p.in_current(sw)) {
            return Ok(false);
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
    Ok(true)
}

/// Read out of the segment `sw` and leave it on the area: what a restore does when [`swap_in`] finds no room to bring it back whole.
/// It takes no slot of the pool or of the area, writes nothing out and allocates nothing, so a page that was kept can always be
/// read; the price is the read of a whole segment for each page. `copy` gets the pool and the segment's bytes, under the pool's lock.
/// `Ok(None)`: the segment is not `sw` any more, ask the pool again. `Err(Busy)`: another read has the buffer.
pub fn swap_read<'d, P, L, SL, T, const SW: usize, const SEG: usize>(
    pool: &L,
    swap: &SL,
    sw: &Swapped,
    copy: impl FnOnce(&P, &[u8]) -> T,
) -> Result<Option<T>, SwapError>
where
    P: Parkable,
    L: Locked<P>,
    SL: Locked<Swap<'d, SW, SEG>>,
{
    let buf = swap.with(|s| s.enter_read())?;
    let r = match read_segment::<P, L, SL, SW, SEG>(pool, swap, sw, buf) {
        Ok(true) => Ok(pool.with(|p| p.in_current(sw).then(|| copy(p, buf)))),
        r => r.map(|_| None),
    };
    // Pages of many Domains: they do not outlive the call.
    secure_zero(buf);
    swap.with(move |s| s.leave_read(buf));
    swap.step_end();
    r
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
    swap.with(|s| s.enter(false))?;
    let r = swap_in_step::<P, L, SL, B, SW, SEG>(pool, swap, bounce, sw);
    swap.with(|s| s.leave());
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
    let img = loop {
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
                    // A detach is draining: it ends, the segment may stay, and this page is asked for again.
                    let draining = e == SwapError::Pool(PoolError::NoSwap) && swap.with(|s| s.closing && !s.closed);
                    return Err(if draining { SwapError::Busy } else { e });
                }
            }
            Err(e) => {
                pool.with(|p| p.hold_room(false));
                return Err(e.into());
            }
        }
    };
    pool.with(|p| p.hold_room(false));
    match read_segment::<P, L, SL, SW, SEG>(pool, swap, sw, img) {
        Ok(true) => {}
        r => {
            secure_zero(img);
            pool.with(move |p| p.in_abort(img));
            return r.map(|_| ());
        }
    }
    // After the slot is reserved and before it is released: the medium does not order a discard against a later write. A `Gone` slot may already be someone else's.
    if DISCARD {
        swap.with(|s| s.trim_count(sw.slot, true));
    }
    let committed = pool.with(move |p| p.in_commit(sw, img));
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
