// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU trace rings (TRACE). The kernel tracer (`azos_trace`) writes them
//! and a ring-3 reader (`tracectl`) reads them. One shared region holds one
//! ring per CPU.
//!
//! ```text
//! region  [0..64)     header: magic, version, geometry, timebase, policy,
//!                     the compiled classes and the runtime mask (HDR_*)
//!         [56..64)    the timestamp of the last mask change (HDR_MASK_TS)
//!         [64..)      ring i at HDR_BYTES + i * stride, stride = RING_HDR_BYTES + entries * 32
//! ring    [0..4)      tail (u32, consumer written), its own 64-byte line
//!         [64..68)    drops (u32, producer written), its own line
//!         [128..)     entries x 32-byte records
//! record  [0..8)      ts (u64, the timebase the header names)
//!         [8..12)     seq (u32): the index the record was written at
//!         [12..14)    event id (u16, `azos_abi::trace::TRACE_EV_*`)
//!         [14]        cpu (u8)   [15] flags (u8, 0)
//!         [16..32)    four u32 arguments
//! ```
//!
//! No shared head and no doorbell, unlike [`super::SpscBytes`]. Publishing is
//! a Release store of the record's own `seq`, the index it was written at.
//! In the steady state the producer writes that line and nothing else. Head,
//! and a cached copy of the consumer's tail, live in producer memory. The
//! shared tail is re-read only when that copy says the ring is full. The
//! reader polls. A wake check on every event would cost more than the events.
//!
//! A slot's `seq` starts at `index - entries`, the previous lap. A reader at
//! tail `t` sees `seq == t` exactly when record `t` is published. `entries`
//! is a power of two and the slot is `index & (entries - 1)`, so the path
//! does not divide.
//!
//! [`POLICY_DROP`] is the default. A full ring refuses the newest record and
//! counts it in `drops`. Same reason as the stream rings: dropping the oldest
//! would race the reader on its slot. The producer never writes a slot the
//! reader has not released, so a record that comes out is not torn.
//!
//! [`POLICY_OVERWRITE`] is the flight recorder. The producer does not refuse.
//! It marks the slot in progress first (`seq = index ^ 1`, a value no reader
//! is waiting for there), then writes, then publishes. After the copy the
//! reader loads `seq` again, counts a record overwritten underneath it as
//! lost, and skips to the oldest record still there. `drops` counts unread
//! records the producer overwrote. One extra store and a store-store fence
//! on each record.
//!
//! The reader maps the region read-write because it stores its tails. The
//! producer trusts nothing in the region. The tail is only a number: garbage
//! reads as full and costs drops. Every slot address comes from the
//! producer's own `slots` base and mask. Nothing loaded from the region is
//! used as an address or a length. A hostile reader can lose its own events,
//! and nothing else.

use azos_abi::version::Version;
use super::trace_slot::{self, Put, Ring, Take};
use super::{SharedMap, SharedWords};
use crate::word::Word;
use core::sync::atomic::{AtomicU32, Ordering};

/// `"KTR1"`, as a little-endian word.
pub const TRACE_MAGIC: u32 = u32::from_le_bytes(*b"KTR1");
/// Layout version, `major.minor`. A reader takes any minor of its own major.
/// A newer minor only adds classes and events, which it skips. Another major
/// is refused.
pub const TRACE_VERSION_OF: Version = Version::new(1, 0);
/// [`TRACE_VERSION_OF`] packed into the [`HDR_VERSION`] word.
pub const TRACE_VERSION: u32 = TRACE_VERSION_OF.to_word();
pub const TRACE_REC_BYTES: usize = 32;
const REC_SHIFT: u32 = TRACE_REC_BYTES.trailing_zeros();
const _: () = assert!(TRACE_REC_BYTES == 1 << REC_SHIFT);
/// Rings a region may hold. A reader rejects more. The kernel makes at most
/// one ring per CPU, and `NR_CPUS` stops at this value (asserted in
/// `crates/core/trace`).
pub const TRACE_MAX_CPUS: u32 = 64;

pub const HDR_MAGIC: usize = 0;
pub const HDR_VERSION: usize = 4;
pub const HDR_REC_BYTES: usize = 8;
/// Rings in the region, one per CPU.
pub const HDR_NCPU: usize = 12;
/// Records per ring. A power of two.
pub const HDR_ENTRIES: usize = 16;
/// [`POLICY_DROP`] or [`POLICY_OVERWRITE`].
pub const HDR_POLICY: usize = 20;
/// Byte offset of ring 0 from the region base.
pub const HDR_RING_OFF: usize = 24;
/// Bytes from one ring's start to the next.
pub const HDR_RING_STRIDE: usize = 28;
/// Timestamp ticks per second. 0 means unknown, so the counts are raw.
pub const HDR_TS_HZ: usize = 32;
/// [`TS_TIMEBASE`] or [`TS_CYCLES`].
pub const HDR_TS_SOURCE: usize = 40;
/// Classes compiled into the kernel, `1 << TRACE_CLASS_*`.
pub const HDR_CLASSES: usize = 44;
/// Runtime class mask. A mirror the kernel stores on every change.
pub const HDR_MASK: usize = 48;
/// Timestamp of the last mask change, in the records' timebase. Two `u32`
/// words, low half first, written before [`HDR_MASK`] (the static keys). A
/// reader dates the change by the kernel's clock, not by when it noticed.
pub const HDR_MASK_TS: usize = 56;
pub const HDR_BYTES: usize = 64;

/// Consumer's tail. The reader is the only writer of this word.
pub const RING_TAIL_OFF: usize = 0;
/// Producer's drop count, or unread records overwritten. On its own line.
pub const RING_DROPS_OFF: usize = 64;
pub const RING_HDR_BYTES: usize = 128;

/// A full ring refuses the record that just arrived.
pub const POLICY_DROP: u32 = 0;
/// A full ring writes over the oldest record.
pub const POLICY_OVERWRITE: u32 = 1;
/// Timestamps come from the monotonic timebase the clock vDSO publishes.
pub const TS_TIMEBASE: u32 = 0;
/// Timestamps are the CPU cycle counter. Per CPU, not comparable across CPUs,
/// rate unknown. [`HDR_TS_HZ`] is 0.
pub const TS_CYCLES: u32 = 1;

/// Header, then `ncpu` rings, each ring's own header included.
pub const fn region_bytes(ncpu: u32, entries: u32) -> usize {
    HDR_BYTES + ncpu as usize * ring_stride(entries)
}

/// One ring header plus `entries` records of [`TRACE_REC_BYTES`].
pub const fn ring_stride(entries: u32) -> usize {
    RING_HDR_BYTES + entries as usize * TRACE_REC_BYTES
}

/// Whether a region of `ncpu` such rings lies in `len` bytes.
fn region_fits(ncpu: usize, entries: u32, len: usize) -> bool {
    ncpu.checked_mul(ring_stride(entries)).and_then(|rings| rings.checked_add(HDR_BYTES)).is_some_and(|end| end <= len)
}

/// The region's own header.
pub type TraceHead<'m> = SharedWords<'m, HDR_BYTES>;

fn get<const OFF: usize>(head: TraceHead<'_>) -> u32 {
    head.word::<AtomicU32, OFF>().load(Ordering::Relaxed)
}

/// A record pulled out of its slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceRecord {
    /// Timestamp, in the timebase the header names.
    pub ts: u64,
    /// Index this record was written at. Consecutive unless one was dropped.
    pub seq: u32,
    /// `azos_abi::trace::TRACE_EV_*`.
    pub event: u16,
    pub cpu: u8,
    /// Reserved. Producers store 0.
    pub flags: u8,
    pub args: [u32; 4],
}

/// Whether a ring may have this shape. Overwrite marks a slot in progress by flipping the low bit of
/// its index, which in a ring of one entry is another index of the same slot.
pub const fn entries_fit(entries: u32, policy: u32) -> bool {
    entries.is_power_of_two() && (policy != POLICY_OVERWRITE || entries >= 2)
}

/// Write the header and `ncpu` rings at the start of `map`, which holds [`region_bytes`]`(ncpu, entries)`. Each slot's `seq`
/// starts on its previous lap. Once, from the kernel, before any producer runs and before the region can be mapped.
pub fn region_init(map: SharedMap<'_>, ncpu: u32, entries: u32, policy: u32, ts_hz: u64, ts_source: u32, classes: u32) {
    assert!(entries_fit(entries, policy), "trace ring entries");
    assert!(region_fits(ncpu as usize, entries, map.len()), "trace region past its mapping");
    let Some(head): Option<TraceHead<'_>> = map.words() else { return };
    macro_rules! put {
        ($($off:expr => $v:expr),* $(,)?) => { $(head.word::<AtomicU32, { $off }>().store($v, Ordering::Relaxed);)* };
    }
    put! {
        HDR_VERSION => TRACE_VERSION,
        HDR_REC_BYTES => TRACE_REC_BYTES as u32,
        HDR_NCPU => ncpu,
        HDR_ENTRIES => entries,
        HDR_POLICY => policy,
        HDR_RING_OFF => HDR_BYTES as u32,
        HDR_RING_STRIDE => ring_stride(entries) as u32,
        HDR_TS_HZ => ts_hz as u32,
        HDR_TS_HZ + 4 => (ts_hz >> 32) as u32,
        HDR_TS_SOURCE => ts_source,
        HDR_CLASSES => classes,
        HDR_MASK => 0,
        HDR_MASK_TS => 0,
        HDR_MASK_TS + 4 => 0,
    }
    for ring in (0..ncpu).filter_map(|cpu| Place::of(map, cpu, entries)) {
        ring.tail().store(0, Ordering::Relaxed);
        ring.drops().store(0, Ordering::Relaxed);
        for i in 0..entries {
            ring.seq(i).store(i.wrapping_sub(entries), Ordering::Relaxed);
        }
    }
    // Magic last. A reader that sees it sees a finished header.
    head.word::<AtomicU32, HDR_MAGIC>().store(TRACE_MAGIC, Ordering::Release);
}

/// Where one ring sits.
#[derive(Clone, Copy, Debug)]
struct Place<'m> {
    /// Address of record 0 of this ring. 0: no ring.
    slots: usize,
    /// The ring header.
    ring: SharedWords<'m, RING_HDR_BYTES>,
    /// `entries - 1`, the index mask.
    mask: u32,
    /// `(entries - 1) * TRACE_REC_BYTES`, so a slot offset can be masked in bytes.
    mask_bytes: usize,
}

impl<'m> Place<'m> {
    /// `None` unless ring `cpu` and those before it lie in `map`.
    fn of(map: SharedMap<'m>, cpu: u32, entries: u32) -> Option<Place<'m>> {
        if !entries.is_power_of_two() || !region_fits(cpu as usize + 1, entries, map.len()) {
            return None;
        }
        let ring: SharedWords<'m, RING_HDR_BYTES> = map.words_at(HDR_BYTES + cpu as usize * ring_stride(entries))?;
        Some(Place { slots: ring.base() + RING_HDR_BYTES, ring, mask: entries - 1, mask_bytes: (entries as usize - 1) << REC_SHIFT })
    }

    /// Address of record `i`. `(i << 5) & (mask << 5)` is the slot's byte offset
    /// in two instructions. The zero-extension of `i` is masked off.
    ///
    /// Addresses wrap instead of being checked. Each one is an owned base plus
    /// a masked offset, inside the region by construction. A checked add would
    /// be a compare and a branch on every store, and this runs on every event.
    #[inline(always)]
    fn slot(&self, i: u32) -> usize {
        self.slots.wrapping_add(((i as usize) << REC_SHIFT) & self.mask_bytes)
    }

    fn record(&self, i: u32) -> TraceRecord {
        let s = self.slot(i);
        // SAFETY: `of` saw the ring inside its mapping, and `s` is one of its slots.
        unsafe {
            let meta = core::ptr::read_volatile((s + 12) as *const u32);
            let a01 = core::ptr::read_volatile((s + 16) as *const u64);
            let a23 = core::ptr::read_volatile((s + 24) as *const u64);
            TraceRecord {
                ts: core::ptr::read_volatile(s as *const u64),
                seq: core::ptr::read_volatile((s + 8) as *const u32),
                event: meta as u16,
                cpu: (meta >> 16) as u8,
                flags: (meta >> 24) as u8,
                args: [a01 as u32, (a01 >> 32) as u32, a23 as u32, (a23 >> 32) as u32],
            }
        }
    }
}

impl Ring for Place<'_> {
    #[inline(always)]
    fn mask(&self) -> u32 {
        self.mask
    }
    #[inline(always)]
    fn seq(&self, i: u32) -> impl Word<V = u32> {
        // SAFETY: `of` saw the ring inside its mapping, and the masked offset names one of its slots, 8-byte aligned.
        unsafe { &*(self.slot(i).wrapping_add(8) as *const AtomicU32) }
    }
    #[inline(always)]
    fn tail(&self) -> impl Word<V = u32> {
        self.ring.word::<AtomicU32, RING_TAIL_OFF>()
    }
    #[inline(always)]
    fn drops(&self) -> impl Word<V = u32> {
        self.ring.word::<AtomicU32, RING_DROPS_OFF>()
    }
}

/// Producer for one ring, kept in kernel memory. Head, cached tail, and the
/// drop count never live in the region.
#[derive(Debug)]
pub struct TraceProducer<'m> {
    at: Place<'m>,
    put: Put,
    /// This ring's CPU, already shifted into the record's event word (`cpu << 16`).
    cpu_meta: u32,
}

impl<'m> TraceProducer<'m> {
    /// Not attached. [`TraceProducer::is_live`] is false, and a push stores nothing.
    pub const fn empty() -> Self {
        TraceProducer { at: Place { slots: 0, ring: SharedWords::none(), mask: 0, mask_bytes: 0 }, put: Put::new(0), cpu_meta: 0 }
    }

    /// Ring `cpu` of the region in `map`, `None` when it is not inside. [`region_init`] has already run.
    pub fn attach(map: SharedMap<'m>, cpu: u32, entries: u32) -> Option<Self> {
        Some(TraceProducer { at: Place::of(map, cpu, entries)?, put: Put::new(0), cpu_meta: (cpu & 0xff) << 16 })
    }

    #[inline(always)]
    pub fn is_live(&self) -> bool {
        self.at.slots != 0
    }

    /// Records published. A dropped record does not advance this.
    pub fn head(&self) -> u32 {
        self.put.head
    }

    /// Records refused, or overwritten before they were read.
    pub fn drops(&self) -> u32 {
        self.put.drops
    }

    /// `OVERWRITE` is the policy, a constant at each call site, so the other
    /// branch is compiled out. Returns whether the record was stored. Under
    /// overwrite, an attached ring always stores it.
    #[inline(always)]
    pub fn push<const OVERWRITE: bool>(&mut self, ts: u64, event: u16, args: [u32; 4]) -> bool {
        if !self.is_live() {
            return false;
        }
        let (at, cpu_meta) = (&self.at, self.cpu_meta);
        trace_slot::push::<OVERWRITE>(at, &mut self.put, |h| {
            let s = at.slot(h);
            let p = s as *mut u32;
            // SAFETY: the slot is inside the ring by construction (masked index,
            // producer-owned base) and is not the reader's until `seq` says so.
            // Word stores: the arguments arrive as four registers, and packing
            // them into two doublewords costs more than the two extra stores.
            unsafe {
                core::ptr::write_volatile(s as *mut u64, ts);
                core::ptr::write_volatile(p.add(3), event as u32 | cpu_meta);
                core::ptr::write_volatile(p.add(4), args[0]);
                core::ptr::write_volatile(p.add(5), args[1]);
                core::ptr::write_volatile(p.add(6), args[2]);
                core::ptr::write_volatile(p.add(7), args[3]);
            }
        })
    }

    /// Record `i` as this producer wrote it, if it is still in the ring
    /// (`head - entries <= i < head`) and not mid-overwrite. The post-mortem
    /// dump reads this view, not the reader's tail.
    pub fn peek(&self, i: u32) -> Option<TraceRecord> {
        let back = self.put.head.wrapping_sub(i);
        if !self.is_live() || back == 0 || back > self.at.mask + 1 {
            return None;
        }
        let r = self.at.record(i);
        (r.seq == i).then_some(r)
    }
}

/// A record, nothing published yet, or how many were overwritten unread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pop {
    /// A published record.
    Rec(TraceRecord),
    /// Nothing published yet.
    Empty,
    /// `n` records were overwritten before they were read. Overwrite policy
    /// only. The tail has moved past them.
    Lost(u32),
}

/// Ring-3 reader of one ring.
#[derive(Clone, Copy, Debug)]
pub struct TraceConsumer<'m> {
    at: Place<'m>,
    tail: u32,
    overwrite: bool,
}

/// Geometry a header describes, once it has been checked against the mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceGeometry {
    pub ncpu: u32,
    pub entries: u32,
    /// [`POLICY_DROP`] or [`POLICY_OVERWRITE`].
    pub policy: u32,
    /// Timestamp ticks per second. 0 means the rate is unknown.
    pub ts_hz: u64,
    /// [`TS_TIMEBASE`] or [`TS_CYCLES`].
    pub ts_source: u32,
    /// Class bits compiled into the kernel.
    pub classes: u32,
}

/// Whether `word` is a minor of this reader's major.
fn version_readable(word: u32) -> bool {
    let rec = Version::from_word(word);
    if cfg!(feature = "trace-major-ignored-canary") {
        return true;
    }
    if cfg!(feature = "trace-minor-exact-canary") {
        return rec == TRACE_VERSION_OF;
    }
    TRACE_VERSION_OF.reads("trace", rec).is_ok()
}

impl TraceGeometry {
    /// The header of `map`, or `None` if it is not a trace region this reader
    /// accepts or it does not fit.
    pub fn from_header(map: SharedMap<'_>) -> Option<TraceGeometry> {
        let head: TraceHead<'_> = map.words()?;
        if head.word::<AtomicU32, HDR_MAGIC>().load(Ordering::Acquire) != TRACE_MAGIC {
            return None;
        }
        let g = TraceGeometry {
            ncpu: get::<HDR_NCPU>(head),
            entries: get::<HDR_ENTRIES>(head),
            policy: get::<HDR_POLICY>(head),
            ts_hz: get::<HDR_TS_HZ>(head) as u64 | (get::<{ HDR_TS_HZ + 4 }>(head) as u64) << 32,
            ts_source: get::<HDR_TS_SOURCE>(head),
            classes: get::<HDR_CLASSES>(head),
        };
        let ok = version_readable(get::<HDR_VERSION>(head))
            && get::<HDR_REC_BYTES>(head) == TRACE_REC_BYTES as u32
            && entries_fit(g.entries, g.policy)
            && g.ncpu >= 1
            && g.ncpu <= TRACE_MAX_CPUS
            && get::<HDR_RING_OFF>(head) == HDR_BYTES as u32
            && get::<HDR_RING_STRIDE>(head) as usize == ring_stride(g.entries)
            && (g.ncpu as u64) * (ring_stride(g.entries) as u64) + HDR_BYTES as u64 <= map.len() as u64;
        ok.then_some(g)
    }

    /// Runtime mask mirrored in the header.
    pub fn mask(head: TraceHead<'_>) -> u32 {
        head.word::<AtomicU32, HDR_MASK>().load(Ordering::Acquire)
    }

    /// Time of the last mask change ([`HDR_MASK_TS`]). 0 means there has not been one.
    pub fn mask_ts(head: TraceHead<'_>) -> u64 {
        get::<HDR_MASK_TS>(head) as u64
            | (get::<{ HDR_MASK_TS + 4 }>(head) as u64) << 32
    }

    /// Record a mask change at `ts`. The kernel calls this under its mask lock.
    pub fn set_mask(head: TraceHead<'_>, mask: u32, ts: u64) {
        head.word::<AtomicU32, HDR_MASK_TS>().store(ts as u32, Ordering::Relaxed);
        head.word::<AtomicU32, { HDR_MASK_TS + 4 }>().store((ts >> 32) as u32, Ordering::Relaxed);
        head.word::<AtomicU32, HDR_MASK>().store(mask, Ordering::Release);
    }
}

impl<'m> TraceConsumer<'m> {
    /// Reader of ring `cpu` in the region in `map`, which `g` describes. Starts at
    /// the tail stored in the ring, where the previous reader stopped.
    pub fn new(map: SharedMap<'m>, g: &TraceGeometry, cpu: u32) -> Self {
        assert!(cpu < g.ncpu, "trace consumer cpu past the region");
        let Some(at) = Place::of(map, cpu, g.entries) else { panic!("trace consumer ring past its mapping") };
        let tail = at.tail().load(Ordering::Relaxed);
        TraceConsumer { at, tail, overwrite: g.policy == POLICY_OVERWRITE }
    }

    /// Producer's drop count, or unread records it overwrote.
    pub fn drops(&self) -> u32 {
        self.at.drops().load(Ordering::Relaxed)
    }

    pub fn tail(&self) -> u32 {
        self.tail
    }

    /// Next published record. The slot stays taken until
    /// [`TraceConsumer::release`], once per batch.
    pub fn pop(&mut self) -> Pop {
        let at = &self.at;
        match trace_slot::pop(at, &mut self.tail, self.overwrite, |t| TraceRecord { seq: t, ..at.record(t) }) {
            Take::Rec(r) => Pop::Rec(r),
            Take::Empty => Pop::Empty,
            Take::Lost(n) => Pop::Lost(n),
        }
    }

    /// Hand the slots read so far back to the producer. One store for the batch.
    pub fn release(&self) {
        trace_slot::release(&self.at, self.tail);
    }
}
