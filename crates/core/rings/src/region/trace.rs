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
//! Unlike [`super::SpscBytes`], there is no shared head and no doorbell.
//! A record is published by a Release store of its own `seq`, the index it
//! was written at. In the steady state the producer writes that record's line
//! and nothing else. Its head, and a cached copy of the consumer's tail, live
//! in producer memory. The shared tail is re-read only when the cached copy
//! says the ring is full. The reader polls. A wake decision on every event
//! would cost more than the events.
//!
//! A slot's `seq` starts at `index - entries`, the previous lap. A reader at
//! tail `t` sees `seq == t` exactly when record `t` is published. `entries`
//! is a power of two and the slot is `index & (entries - 1)`, so the path
//! does not divide.
//!
//! [`POLICY_DROP`] is the default. A full ring refuses the newest record and
//! counts it in `drops`, for the same reason as the stream rings: dropping
//! the oldest would race the reader on its slot. The producer never writes a
//! slot the reader has not released, so a record that is read is not torn.
//!
//! [`POLICY_OVERWRITE`] is the flight recorder. The producer does not refuse.
//! It marks the slot in progress first (`seq = index ^ 1`, which no reader
//! expects at that slot), then writes, then publishes. The reader checks
//! `seq` again after the copy, counts a record overwritten underneath it as
//! lost, and skips to the oldest record still there. `drops` counts unread
//! records the producer overwrote. That is one more store and a store-store
//! fence per record.
//!
//! The reader maps the region read-write so it can store its tails, and the
//! producer trusts nothing in the region. The tail is only a number. Garbage
//! reads as full and costs drops. Every slot address comes from the
//! producer's own `slots` base and mask. Nothing read from the region is used
//! as an address or a length. A hostile reader can lose its own events, and
//! nothing else.

use azos_abi::version::Version;
use core::sync::atomic::{fence, AtomicU32, Ordering};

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

/// Header plus `ncpu` rings of `entries` records each.
pub const fn region_bytes(ncpu: u32, entries: u32) -> usize {
    HDR_BYTES + ncpu as usize * ring_stride(entries)
}

/// Bytes from the start of one ring to the start of the next.
pub const fn ring_stride(entries: u32) -> usize {
    RING_HDR_BYTES + entries as usize * TRACE_REC_BYTES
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

#[inline(always)]
fn word(addr: usize) -> &'static AtomicU32 {
    // Callers pass an address inside a region laid out as above, 4-byte
    // aligned. Every offset in this file is.
    super::atomic_at(addr, 0)
}

/// Write the header and reset every ring at `base` (`region_bytes(ncpu,
/// entries)` long, 64-byte aligned). Tails and drops go to 0. Each slot's
/// `seq` is set to its previous lap. Once, by the kernel, before any producer
/// runs and before the region can be mapped.
pub fn region_init(base: usize, ncpu: u32, entries: u32, policy: u32, ts_hz: u64, ts_source: u32, classes: u32) {
    debug_assert!(entries.is_power_of_two() && base % 64 == 0);
    let w = |off: usize, v: u32| word(base + off).store(v, Ordering::Relaxed);
    w(HDR_VERSION, TRACE_VERSION);
    w(HDR_REC_BYTES, TRACE_REC_BYTES as u32);
    w(HDR_NCPU, ncpu);
    w(HDR_ENTRIES, entries);
    w(HDR_POLICY, policy);
    w(HDR_RING_OFF, HDR_BYTES as u32);
    w(HDR_RING_STRIDE, ring_stride(entries) as u32);
    w(HDR_TS_HZ, ts_hz as u32);
    w(HDR_TS_HZ + 4, (ts_hz >> 32) as u32);
    w(HDR_TS_SOURCE, ts_source);
    w(HDR_CLASSES, classes);
    w(HDR_MASK, 0);
    w(HDR_MASK_TS, 0);
    w(HDR_MASK_TS + 4, 0);
    for cpu in 0..ncpu {
        let ring = base + HDR_BYTES + cpu as usize * ring_stride(entries);
        word(ring + RING_TAIL_OFF).store(0, Ordering::Relaxed);
        word(ring + RING_DROPS_OFF).store(0, Ordering::Relaxed);
        for i in 0..entries {
            let s = ring + RING_HDR_BYTES + i as usize * TRACE_REC_BYTES;
            word(s + 8).store(i.wrapping_sub(entries), Ordering::Relaxed);
        }
    }
    // Magic last. A reader that sees it sees a finished header.
    word(base + HDR_MAGIC).store(TRACE_MAGIC, Ordering::Release);
}

/// Producing side of one ring, kept in kernel memory. Head, the cached reader
/// tail and the drop count never live in the region.
#[derive(Debug)]
pub struct TraceProducer {
    /// Address of record 0 of this ring.
    slots: usize,
    /// Address of the ring header.
    ring: usize,
    /// `entries - 1`, the index mask.
    mask: u32,
    /// `(entries - 1) * TRACE_REC_BYTES`, so a slot offset can be masked in bytes.
    mask_bytes: usize,
    /// Next index to write. A refused record does not move it.
    head: u32,
    /// Reader tail from the last time it was loaded.
    ctail: u32,
    /// Records refused, or unread records overwritten.
    drops: u32,
    /// This ring's CPU, already shifted into the record's event word (`cpu << 16`).
    cpu_meta: u32,
}

impl TraceProducer {
    /// Not attached. [`TraceProducer::is_live`] is false.
    pub const fn empty() -> Self {
        TraceProducer { slots: 0, ring: 0, mask: 0, mask_bytes: 0, head: 0, ctail: 0, drops: 0, cpu_meta: 0 }
    }

    /// Attach to ring `cpu` of the region at `base`. [`region_init`] has already
    /// run.
    pub fn attach(base: usize, cpu: u32, entries: u32) -> Self {
        let ring = base + HDR_BYTES + cpu as usize * ring_stride(entries);
        TraceProducer {
            slots: ring + RING_HDR_BYTES,
            ring,
            mask: entries - 1,
            mask_bytes: (entries as usize - 1) << REC_SHIFT,
            head: 0,
            ctail: 0,
            drops: 0,
            cpu_meta: (cpu & 0xff) << 16,
        }
    }

    #[inline(always)]
    pub fn is_live(&self) -> bool {
        self.slots != 0
    }

    /// Records published. A dropped record does not advance this.
    pub fn head(&self) -> u32 {
        self.head
    }

    /// Records refused, or overwritten before they were read.
    pub fn drops(&self) -> u32 {
        self.drops
    }

    /// Write one record. `OVERWRITE` is the policy, a constant at every call
    /// site, so the other policy is not compiled in. Returns whether the
    /// record was stored. Under overwrite that is always.
    ///
    /// The address arithmetic wraps instead of checking. Every address is a
    /// producer-owned base plus a masked offset, inside the region by
    /// construction. A checked add would be a compare and a branch on every
    /// store, and this runs on every event.
    #[inline(always)]
    pub fn push<const OVERWRITE: bool>(&mut self, ts: u64, event: u16, args: [u32; 4]) -> bool {
        let h = self.head;
        if h.wrapping_sub(self.ctail) > self.mask {
            // The cached tail says full, so load the reader's real one. It is
            // untrusted. Garbage looks full (`h - garbage` is large), not like room.
            self.ctail = word(self.ring.wrapping_add(RING_TAIL_OFF)).load(Ordering::Acquire);
            if h.wrapping_sub(self.ctail) > self.mask {
                self.drops = self.drops.wrapping_add(1);
                word(self.ring.wrapping_add(RING_DROPS_OFF)).store(self.drops, Ordering::Relaxed);
                if !OVERWRITE {
                    return false;
                }
            }
        }
        // `(h << 5) & (mask << 5)` is the slot's byte offset in two
        // instructions. The zero-extension of `h` is masked off.
        let s = self.slots.wrapping_add(((h as usize) << REC_SHIFT) & self.mask_bytes);
        let seq = word(s.wrapping_add(8));
        if OVERWRITE {
            // In progress. `h ^ 1` differs from `h` modulo every power of two
            // at least 2, so no reader is waiting for that value at this slot.
            seq.store(h ^ 1, Ordering::Relaxed);
            fence(Ordering::Release);
        }
        let p = s as *mut u32;
        // SAFETY: the slot is inside the ring by construction (masked index,
        // producer-owned base) and is not the reader's until `seq` says so.
        // Word stores: the arguments arrive as four registers, and packing
        // them into two doublewords costs more than the two extra stores.
        unsafe {
            core::ptr::write_volatile(s as *mut u64, ts);
            core::ptr::write_volatile(p.add(3), event as u32 | self.cpu_meta);
            core::ptr::write_volatile(p.add(4), args[0]);
            core::ptr::write_volatile(p.add(5), args[1]);
            core::ptr::write_volatile(p.add(6), args[2]);
            core::ptr::write_volatile(p.add(7), args[3]);
        }
        seq.store(h, Ordering::Release);
        // The canary breaks the producer index: every record lands on one slot.
        self.head = if cfg!(feature = "trace-producer-canary") { h } else { h.wrapping_add(1) };
        true
    }

    /// Record `i` as this producer wrote it, when it is still in the ring
    /// (`head - entries <= i < head`) and not mid-overwrite. The kernel's
    /// post-mortem dump reads its own view, not the reader's tail.
    pub fn peek(&self, i: u32) -> Option<TraceRecord> {
        let back = self.head.wrapping_sub(i);
        if back == 0 || back > self.mask + 1 {
            return None;
        }
        let s = self.slots + ((i & self.mask) as usize) * TRACE_REC_BYTES;
        let r = read_record(s);
        (r.seq == i).then_some(r)
    }
}

fn read_record(s: usize) -> TraceRecord {
    // SAFETY: `s` is a slot address inside a mapped ring.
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

/// Reading side of one ring. This is the ring-3 half.
#[derive(Clone, Copy, Debug)]
pub struct TraceConsumer {
    slots: usize,
    ring: usize,
    mask: u32,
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
    /// Header at `base`, or `None` if it is not a trace region this reader
    /// accepts or it does not fit in `mapped`.
    pub fn from_header(base: usize, mapped: usize) -> Option<TraceGeometry> {
        if mapped < HDR_BYTES || word(base + HDR_MAGIC).load(Ordering::Acquire) != TRACE_MAGIC {
            return None;
        }
        let r = |off: usize| word(base + off).load(Ordering::Relaxed);
        let g = TraceGeometry {
            ncpu: r(HDR_NCPU),
            entries: r(HDR_ENTRIES),
            policy: r(HDR_POLICY),
            ts_hz: r(HDR_TS_HZ) as u64 | (r(HDR_TS_HZ + 4) as u64) << 32,
            ts_source: r(HDR_TS_SOURCE),
            classes: r(HDR_CLASSES),
        };
        let ok = version_readable(r(HDR_VERSION))
            && r(HDR_REC_BYTES) == TRACE_REC_BYTES as u32
            && g.entries.is_power_of_two()
            && g.ncpu >= 1
            && g.ncpu <= TRACE_MAX_CPUS
            && r(HDR_RING_OFF) == HDR_BYTES as u32
            && r(HDR_RING_STRIDE) as usize == ring_stride(g.entries)
            && (g.ncpu as u64) * (ring_stride(g.entries) as u64) + HDR_BYTES as u64 <= mapped as u64;
        ok.then_some(g)
    }

    /// Runtime mask mirrored in the header at `base`.
    pub fn mask(base: usize) -> u32 {
        word(base + HDR_MASK).load(Ordering::Acquire)
    }

    /// Time of the last mask change ([`HDR_MASK_TS`]). 0 means there has not been one.
    pub fn mask_ts(base: usize) -> u64 {
        word(base + HDR_MASK_TS).load(Ordering::Relaxed) as u64
            | (word(base + HDR_MASK_TS + 4).load(Ordering::Relaxed) as u64) << 32
    }

    /// Record a mask change at `ts`. The kernel calls this under its mask lock.
    pub fn set_mask(base: usize, mask: u32, ts: u64) {
        word(base + HDR_MASK_TS).store(ts as u32, Ordering::Relaxed);
        word(base + HDR_MASK_TS + 4).store((ts >> 32) as u32, Ordering::Relaxed);
        word(base + HDR_MASK).store(mask, Ordering::Release);
    }
}

impl TraceConsumer {
    /// Reader of ring `cpu` in the region at `base` described by `g`. Starts at
    /// the tail stored in the ring, where the previous reader stopped.
    pub fn new(base: usize, g: &TraceGeometry, cpu: u32) -> Self {
        let ring = base + HDR_BYTES + cpu as usize * ring_stride(g.entries);
        TraceConsumer {
            slots: ring + RING_HDR_BYTES,
            ring,
            mask: g.entries - 1,
            tail: word(ring + RING_TAIL_OFF).load(Ordering::Relaxed),
            overwrite: g.policy == POLICY_OVERWRITE,
        }
    }

    /// Producer's drop count, or unread records it overwrote.
    pub fn drops(&self) -> u32 {
        word(self.ring + RING_DROPS_OFF).load(Ordering::Relaxed)
    }

    pub fn tail(&self) -> u32 {
        self.tail
    }

    /// Take the next published record. Does not give the slot back. Call
    /// [`TraceConsumer::release`] after a batch.
    pub fn pop(&mut self) -> Pop {
        let t = self.tail;
        let s = self.slots + ((t & self.mask) as usize) * TRACE_REC_BYTES;
        let mut q = word(s + 8).load(Ordering::Acquire);
        if q != t {
            if (q ^ t) & self.mask != 0 {
                // An in-progress marker (`index ^ 1`). That index is being written.
                q ^= 1;
            }
            let ahead = q.wrapping_sub(t) as i32;
            if ahead <= 0 {
                return Pop::Empty;
            }
            // Lapped. Index `q` replaced `t`. The oldest record that can still
            // be there is `q - entries + 1`.
            let next = q.wrapping_sub(self.mask);
            let lost = next.wrapping_sub(t);
            self.tail = next;
            return Pop::Lost(lost);
        }
        let r = read_record(s);
        if self.overwrite {
            // Seqlock re-check. The copy above happened before this load.
            fence(Ordering::Acquire);
            if word(s + 8).load(Ordering::Relaxed) != t {
                self.tail = t.wrapping_add(1);
                return Pop::Lost(1);
            }
        }
        self.tail = t.wrapping_add(1);
        Pop::Rec(TraceRecord { seq: t, ..r })
    }

    /// Give every slot read so far back to the producer. One store per batch.
    pub fn release(&self) {
        word(self.ring + RING_TAIL_OFF).store(self.tail, Ordering::Release);
    }
}
