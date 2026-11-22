// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rings over a mapping two address spaces share: [`crate::Queue`] in shared
//! memory. The doorbell rings only when the other side said it may be asleep.
//!
//! [`crate::Queue`] and [`crate::Log`] are in-process values with a
//! compile-time capacity. A ring two tasks share, or a kernel producer with a
//! ring-3 consumer, is a header and slots at an address in a mapping. Capacity
//! comes from the mapping. Both sides compile this module, so the offsets, the
//! slot formats and the wake decisions are the contract. They live here once.
//! `azos_libsys` re-exports every item.
//!
//! [`SpscRing`] holds one `u64` per slot. [`SpscSlots`] holds `W` words, which
//! is how a 64-byte driver request is carried. [`SpscBytes`] holds a fixed-size
//! byte slot with a variable payload behind a [`SlotInfo`] header (frames and
//! scans). [`BytesProducer`] keeps its own head and does not block. All three
//! share the index protocol.
//!
//! [`SpscStream`] counts bytes. One head store publishes any run of bytes, and
//! one tail store takes any run, the way a POSIX pipe's buffer does.
//!
//! [`trace`] and [`record`] put a sequence stamp in each slot. [`trace`] is
//! the kernel tracer's per-CPU rings. [`record`] is the record substrate: the
//! kernel log, decisions and telemetry under one envelope, read by one merging
//! reader.
//!
//! No `ecall` in this module. Each decision is pure. The side that has to
//! enter the kernel is told so (`RingStep::DoneWake`, `RingSleep::Wait`).

// One producer task, one consumer task, one shared mapping (`SYS_MO_MAP`).
// The indices are free-running `u32`s, so `head - tail` (wrapping) is the
// fill. Capacity is a power of two no larger than 2^31.
//
// Neither side enters the kernel while the ring is between empty and full.
// The only calls are `SYS_FUTEX_WAIT`, when a side has to sleep (the consumer
// on empty, the producer on full), and `SYS_FUTEX_WAKE`, when the other side
// has said it may be sleeping (its `*_wait` flag). Both decisions are made
// here. The host suite drives them. The caller issues the calls these
// functions ask for.
//
// Lost wakeups are closed two ways. In ring 3 the handshake is Dekker. The
// sleeper stores its flag, fences, and re-reads the index. The waker stores
// the index, fences, and reads the flag. At least one of the two sees the
// other. In the kernel, `SYS_FUTEX_WAIT` compares the index word with the
// value the sleeper last saw, under the same lock `SYS_FUTEX_WAKE` takes, so
// a wake that raced the flag returns at once.

/// Header fields, one per 64-byte line, so the two sides do not false-share.
pub const RING_HEAD: usize = 0;
pub const RING_TAIL: usize = 64;
pub const RING_CONS_WAIT: usize = 128;
pub const RING_PROD_WAIT: usize = 192;
pub const RING_SLOTS: usize = 256;

/// One ring at `base`, a user address inside a shared mapping.
#[derive(Clone, Copy)]
pub struct SpscRing {
    pub base: usize,
    /// Slot count, one `u64` each. A power of two.
    pub cap: u32,
}

/// What to do after an index move, or after a move that could not happen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RingStep {
    /// Finished. Stay in this address space.
    Done,
    /// Finished, and the other side said it may be asleep. Issue
    /// `SYS_FUTEX_WAKE` on `addr`, the index word it waits on.
    DoneWake { addr: usize },
    /// The index did not move. Full on a push, empty on a pop.
    Blocked,
}

/// What to do after announcing a sleep on a ring that looked blocked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RingSleep {
    /// The index moved while the flag was being stored. Retry here.
    Retry,
    /// Sleep with `SYS_FUTEX_WAIT(addr, expected)`.
    Wait { addr: usize, expected: u32 },
}

// Index protocol for every slot width. A ring is the four header words at
// `base` and then `cap` slots of `slot_bytes`. The functions below move the
// indices and the flags. The caller copies the slot between reserve and
// publish, so the Dekker handshake exists once, whatever a slot holds.

/// An atomic a shared region keeps at a fixed offset. Every bit pattern is a
/// valid value, so a word the other side wrote, or never wrote, can be loaded.
/// Sealed. The region layouts use these two.
pub trait RegionWord: region_word::Sealed {}
mod region_word {
    pub trait Sealed {}
    impl Sealed for core::sync::atomic::AtomicU32 {}
    impl Sealed for core::sync::atomic::AtomicU64 {}
}
impl RegionWord for core::sync::atomic::AtomicU32 {}
impl RegionWord for core::sync::atomic::AtomicU64 {}

/// The atomic at byte `off` of the region at `base`. This is the one place a
/// region's address becomes a reference, for the rings here and for the other
/// layouts over a shared mapping (`azos_devif`'s event and console rings).
///
/// The contract is the one every region view carries, including an
/// [`SpscRing`]'s `base`. `base` is the start of a mapping this task keeps for
/// the rest of its life, zero when it was created, shared with tasks that use
/// the same layout. `off` names a word of that layout, aligned for `T`.
#[inline(always)]
pub fn atomic_at<T: RegionWord>(base: usize, off: usize) -> &'static T {
    debug_assert!((base + off) % core::mem::align_of::<T>() == 0, "unaligned region word");
    // SAFETY: the contract above: the address is mapped for `'static`, aligned
    // for `T`, and `T` is an atomic every bit pattern is valid for, so a
    // shared reference to it is sound whatever the other side stores.
    unsafe { &*((base + off) as *const T) }
}

#[inline(always)]
pub(crate) fn ring_word(base: usize, off: usize) -> &'static core::sync::atomic::AtomicU32 {
    // `base` starts a mapping at least `bytes(cap)` long and 64-byte aligned,
    // the constructor's contract. Exactly one other task shares it, and that
    // task uses this layout.
    atomic_at(base, off)
}

pub(crate) fn ring_init(base: usize) {
    use core::sync::atomic::Ordering::Relaxed;
    for off in [RING_HEAD, RING_TAIL, RING_CONS_WAIT, RING_PROD_WAIT] {
        ring_word(base, off).store(0, Relaxed);
    }
}

pub(crate) fn ring_len(base: usize) -> u32 {
    use core::sync::atomic::Ordering::Acquire;
    ring_word(base, RING_HEAD).load(Acquire).wrapping_sub(ring_word(base, RING_TAIL).load(Acquire))
}

/// Index the producer may fill. `None` when `head - tail` has reached `cap`.
#[inline(always)]
pub(crate) fn ring_push_reserve(base: usize, cap: u32) -> Option<u32> {
    use core::sync::atomic::Ordering::*;
    let h = ring_word(base, RING_HEAD).load(Relaxed);
    let t = ring_word(base, RING_TAIL).load(Acquire);
    if h.wrapping_sub(t) >= cap { None } else { Some(h) }
}

/// Slot `h` is full. Publish it and say whether the consumer needs a wake.
#[inline(always)]
pub(crate) fn ring_push_publish(base: usize, h: u32) -> RingStep {
    ring_push_publish_n(base, h, 1)
}

/// Publish `n` positions with one head store. A byte ring uses this for the
/// run it just copied.
#[inline(always)]
pub(crate) fn ring_push_publish_n(base: usize, h: u32, n: u32) -> RingStep {
    use core::sync::atomic::{fence, Ordering::*};
    ring_word(base, RING_HEAD).store(h.wrapping_add(n), Release);
    // Dekker: the head store above happens before the flag load below.
    fence(SeqCst);
    // Swap, not load-then-store. A plain `store(0)` that lands late can clear
    // the flag of the consumer's next sleep, and that sleeper then misses
    // every wake until it times out. The load first keeps the common case,
    // nobody asleep, off the atomic read-modify-write.
    let f = ring_word(base, RING_CONS_WAIT);
    if f.load(Relaxed) != 0 && f.swap(0, AcqRel) != 0 {
        return RingStep::DoneWake { addr: base + RING_HEAD };
    }
    RingStep::Done
}

/// Index the consumer may read. `None` when head and tail are equal.
#[inline(always)]
pub(crate) fn ring_pop_reserve(base: usize) -> Option<u32> {
    use core::sync::atomic::Ordering::*;
    let t = ring_word(base, RING_TAIL).load(Relaxed);
    // Acquire pairs with the producer's Release on head, so slot `t` is
    // complete before it is read.
    let h = ring_word(base, RING_HEAD).load(Acquire);
    if h == t { None } else { Some(t) }
}

/// Slot `t` has been read. Hand it back, and do not look at the producer
/// flag. [`ring_pop_release`] is the path that wakes. A producer that polls
/// ([`crate::Queue::push_wait`]) never announces a sleep, so there is nobody
/// to wake.
#[inline(always)]
pub(crate) fn ring_pop_commit(base: usize, t: u32) {
    ring_pop_commit_n(base, t, 1)
}

/// Hand back `n` positions with one tail store.
#[inline(always)]
pub(crate) fn ring_pop_commit_n(base: usize, t: u32, n: u32) {
    use core::sync::atomic::Ordering::Release;
    ring_word(base, RING_TAIL).store(t.wrapping_add(n), Release);
}

/// Slot `t` has been read. Release it and say whether the producer needs a wake.
#[inline(always)]
pub(crate) fn ring_pop_release(base: usize, t: u32) -> RingStep {
    ring_pop_release_n(base, t, 1)
}

/// Release `n` positions with one tail store, then the producer-wake check.
#[inline(always)]
pub(crate) fn ring_pop_release_n(base: usize, t: u32, n: u32) -> RingStep {
    use core::sync::atomic::{fence, Ordering::*};
    ring_pop_commit_n(base, t, n);
    fence(SeqCst);
    let f = ring_word(base, RING_PROD_WAIT);
    if f.load(Relaxed) != 0 && f.swap(0, AcqRel) != 0 {
        return RingStep::DoneWake { addr: base + RING_TAIL };
    }
    RingStep::Done
}

pub(crate) fn ring_consumer_sleep(base: usize) -> RingSleep {
    use core::sync::atomic::{fence, Ordering::*};
    let t = ring_word(base, RING_TAIL).load(Relaxed);
    ring_word(base, RING_CONS_WAIT).store(1, Relaxed);
    fence(SeqCst);
    let h = ring_word(base, RING_HEAD).load(Acquire);
    if h != t {
        ring_word(base, RING_CONS_WAIT).store(0, Relaxed);
        return RingSleep::Retry;
    }
    RingSleep::Wait { addr: base + RING_HEAD, expected: h }
}

pub(crate) fn ring_producer_sleep(base: usize, cap: u32) -> RingSleep {
    use core::sync::atomic::{fence, Ordering::*};
    let h = ring_word(base, RING_HEAD).load(Relaxed);
    ring_word(base, RING_PROD_WAIT).store(1, Relaxed);
    fence(SeqCst);
    let t = ring_word(base, RING_TAIL).load(Acquire);
    if h.wrapping_sub(t) < cap {
        ring_word(base, RING_PROD_WAIT).store(0, Relaxed);
        return RingSleep::Retry;
    }
    RingSleep::Wait { addr: base + RING_TAIL, expected: t }
}

impl SpscRing {
    /// Header plus `cap` slots.
    pub const fn bytes(cap: u32) -> usize { RING_SLOTS + cap as usize * 8 }

    #[inline(always)]
    fn slot(&self, i: u32) -> *mut u64 {
        (self.base + RING_SLOTS + ((i & (self.cap - 1)) as usize) * 8) as *mut u64
    }

    /// Zero the header. Once, by the side that creates the region, before the
    /// other side maps it.
    pub fn init(&self) { ring_init(self.base) }

    /// How full the ring looked at these two loads. Either index can move
    /// before the caller uses the number.
    pub fn len(&self) -> u32 { ring_len(self.base) }

    #[inline(always)]
    pub fn try_push(&self, v: u64) -> RingStep {
        let Some(h) = ring_push_reserve(self.base, self.cap) else { return RingStep::Blocked };
        // SAFETY: slot `h` is producer-owned until `head` passes it.
        unsafe { core::ptr::write_volatile(self.slot(h), v) };
        ring_push_publish(self.base, h)
    }

    #[inline(always)]
    pub fn try_pop(&self) -> (RingStep, u64) {
        let Some(t) = ring_pop_reserve(self.base) else { return (RingStep::Blocked, 0) };
        // SAFETY: slot `t` was published by the producer's Release on head.
        let v = unsafe { core::ptr::read_volatile(self.slot(t)) };
        (ring_pop_release(self.base, t), v)
    }

    /// Empty ring. Set the consumer flag, re-read the head, then sleep or retry.
    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.base) }

    /// Full ring. Set the producer flag, re-read the tail, then sleep or retry.
    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.base, self.cap) }

    /// The wait returned. Clear the consumer flag so the producer does not
    /// wake a sleeper that is already up.
    pub fn consumer_woke(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(0, core::sync::atomic::Ordering::Relaxed);
    }

    /// The producer's wait returned. Clear its flag for the same reason.
    pub fn producer_woke(&self) {
        ring_word(self.base, RING_PROD_WAIT).store(0, core::sync::atomic::Ordering::Relaxed);
    }
}

/// [`SpscRing`] with `W`-word slots. Same header, same indices, same wakes,
/// for a request that does not fit in one `u64`. A driver request's 64-byte
/// payload is `SpscSlots<8>`.
///
/// A slot is copied as `W` aligned words, so `base` has to be 8-byte aligned.
/// The header's contract already puts it on a 64-byte boundary.
#[derive(Clone, Copy)]
pub struct SpscSlots<const W: usize> {
    pub base: usize,
    /// Slot count, `W` words each. A power of two.
    pub cap: u32,
}

impl<const W: usize> SpscSlots<W> {
    /// Header plus `cap` slots of `W` words.
    pub const fn bytes(cap: u32) -> usize { RING_SLOTS + cap as usize * W * 8 }

    #[inline(always)]
    fn slot(&self, i: u32) -> *mut [u64; W] {
        (self.base + RING_SLOTS + ((i & (self.cap - 1)) as usize) * W * 8) as *mut [u64; W]
    }

    /// Zero the header once, before the other side maps the region.
    pub fn init(&self) { ring_init(self.base) }

    pub fn len(&self) -> u32 { ring_len(self.base) }

    #[inline(always)]
    pub fn try_push(&self, item: &[u64; W]) -> RingStep {
        let Some(h) = ring_push_reserve(self.base, self.cap) else { return RingStep::Blocked };
        // SAFETY: slot `h` is producer-owned until `head` passes it; the
        // Release on head in `ring_push_publish` orders this copy before it.
        // Word by word. A volatile store of a whole array can lower to a
        // byte-wise `memcpy`.
        let s = self.slot(h) as *mut u64;
        for (i, w) in item.iter().enumerate() {
            unsafe { core::ptr::write_volatile(s.add(i), *w) };
        }
        ring_push_publish(self.base, h)
    }

    #[inline(always)]
    pub fn try_pop(&self, out: &mut [u64; W]) -> RingStep {
        let Some(t) = ring_pop_reserve(self.base) else { return RingStep::Blocked };
        // SAFETY: slot `t` was published by the producer's Release on head.
        let s = self.slot(t) as *const u64;
        for (i, w) in out.iter_mut().enumerate() {
            *w = unsafe { core::ptr::read_volatile(s.add(i)) };
        }
        ring_pop_release(self.base, t)
    }

    /// Empty: flag, re-check, then sleep or retry. Same handshake as [`SpscRing`].
    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.base) }

    /// Full: flag, re-check, then sleep or retry.
    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.base, self.cap) }

    /// Clear the consumer flag after its wait returns.
    pub fn consumer_woke(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(0, core::sync::atomic::Ordering::Relaxed);
    }

    /// Clear the producer flag after its wait returns.
    pub fn producer_woke(&self) {
        ring_word(self.base, RING_PROD_WAIT).store(0, core::sync::atomic::Ordering::Relaxed);
    }
}

mod bytes;
pub use bytes::*;

/// Bytes rather than slots. The POSIX pipe ring, `azos_bytepipe`.
mod stream;
pub use stream::*;

pub mod record;
pub mod trace;
