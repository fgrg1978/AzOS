// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which MSI-X vector belongs to which NVMe queue, and whether a completion belongs to the queue it was read from.

use azos_drv_virtio::virtio::blk_proto::queue_of;
use core::sync::atomic::{AtomicU32, Ordering};

/// I/O queue pairs at most (Kconfig `NVME_QUEUES`).
pub const MAXQ: usize = azos_limits::NVME_QUEUES as usize;

/// Admin queue is MSI-X vector 0. I/O index `i` is queue id `i + 1` on vector `i + 1`.
pub const VEC_ADMIN: u16 = 0;
pub const fn qid_of(index: usize) -> u16 {
    index as u16 + 1
}

pub trait CpuVectors {
    /// Make vectors `0..n` deliverable. `false`: the caller does without all of them.
    fn prepare(&mut self, n: u16) -> bool;
    fn target(&self, vec: u16) -> (u64, u32);
    fn isr_token(&self, vec: u16) -> u32;
    /// The source is quiet: give the vectors back. Nothing for a route that was never prepared.
    fn release_quiesced(&mut self) {}
}

/// Vector 0 is the admin queue. Vector `q` (1-based) is I/O queue `q` on CPU `q - 1`.
pub trait QueueRoute {
    /// Admin vector plus up to `queues` I/O vectors. Returns how many I/O vectors work. 0 means poll.
    fn prepare(&mut self, queues: u16) -> u16;
    fn target(&self, vec: u16) -> (u64, u32);
    fn isr_token(&self, vec: u16) -> u32;
    /// Queue `q`'s vector is prepared on CPU `q - 1`. Otherwise every vector is on the boot CPU.
    fn per_cpu(&self) -> bool;
    /// The controller's MSI-X is off: give every vector back. Nothing for a route that was never prepared.
    fn release_quiesced(&mut self) {}
}

pub struct PerCpuRoute<R: CpuVectors, F: FnMut(usize) -> R> {
    make: F,
    routes: [Option<R>; MAXQ],
}

impl<R: CpuVectors, F: FnMut(usize) -> R> PerCpuRoute<R, F> {
    pub fn new(make: F) -> Self {
        PerCpuRoute { make, routes: [const { None }; MAXQ] }
    }

    /// Which route carries MSI-X vector `vec`, and that route's local vector.
    pub const fn locate(vec: u16) -> (usize, u16) {
        match vec {
            VEC_ADMIN => (0, 0),
            1 => (0, 1),
            v => (v as usize - 1, 0),
        }
    }
}

impl<R: CpuVectors, F: FnMut(usize) -> R> QueueRoute for PerCpuRoute<R, F> {
    fn prepare(&mut self, queues: u16) -> u16 {
        let mut routed = 0;
        for cpu in 0..(queues as usize).min(MAXQ) {
            let mut r = (self.make)(cpu);
            // A CPU whose route cannot be made ends the run. Queues are counted from CPU 0, so a gap would only be polled.
            if !r.prepare(if cpu == 0 { 2 } else { 1 }) {
                break;
            }
            self.routes[cpu] = Some(r);
            routed += 1;
        }
        routed
    }

    fn target(&self, vec: u16) -> (u64, u32) {
        let (route, local) = Self::locate(vec);
        self.routes.get(route).and_then(Option::as_ref).map_or((0, 0), |r| r.target(local))
    }

    fn isr_token(&self, vec: u16) -> u32 {
        let (route, local) = Self::locate(vec);
        self.routes.get(route).and_then(Option::as_ref).map_or(u32::MAX, |r| r.isr_token(local))
    }

    fn per_cpu(&self) -> bool {
        true
    }

    fn release_quiesced(&mut self) {
        self.routes.iter_mut().flatten().for_each(CpuVectors::release_quiesced);
    }
}

/// Min of `maxq`, slots and CPUs, and at least one.
pub fn queues_wanted(maxq: usize, slots: usize, cpus: usize) -> usize {
    maxq.min(slots).min(cpus).max(1)
}

/// One MSI-X vector per I/O queue, inside a table that also holds admin. Caller has checked `table_size >= 2`.
pub fn vectors_wanted(queues: usize, table_size: u16) -> u16 {
    (queues as u16).min(table_size - 1)
}

/// With interrupts, a queue without a vector would only be polled, so `routed` caps the pairs.
pub fn queues_routed(queues: usize, routed: usize, irq: bool) -> usize {
    if irq { queues.min(routed) } else { queues }
}

/// Pairs the controller granted. Submission and completion counts are separate, and a pair needs one of each.
pub fn queues_granted(queues: usize, nsq: u16, ncq: u16) -> usize {
    queues.min(nsq as usize).min(ncq as usize)
}

/// Bit `qi` when that queue's completions are taken: every queue if polled, else those whose vector lands on a CPU that runs (`taken`).
pub fn served_queues(queues: usize, irq: bool, taken: impl Fn(usize) -> bool) -> u32 {
    (0..queues).fold(0, |m, qi| if !irq || taken(qi) { m | 1 << qi } else { m })
}

/// Rank of slot `t` for a CPU that prefers queue `pref`: 0 its queue, 1 another served queue, 2 a queue only polling completes.
pub fn slot_rank(t: usize, queues: usize, pref: usize, served: u32) -> usize {
    let qi = queue_of(t, queues);
    if served & (1 << qi) == 0 {
        2
    } else if qi == pref {
        0
    } else {
        1
    }
}

/// Slot a completion names, if `sq_id` is queue `qi` and the slot sits on that queue. Otherwise the controller broke the protocol.
pub fn completion_slot(qi: usize, queues: usize, sq_id: u16, cid: u16, slots: usize) -> Option<usize> {
    let slot = cid as usize;
    (sq_id == qid_of(qi) && slot < slots && queue_of(slot, queues) == qi).then_some(slot)
}

/// Slots whose budget ran out, each with the generation of the command that ran out.
#[derive(Clone, Copy)]
pub struct Late<const N: usize> {
    mask: u32,
    gen: [u32; N],
}

impl<const N: usize> Late<N> {
    pub const fn new() -> Self {
        Late { mask: 0, gen: [0; N] }
    }

    pub fn add(&mut self, slot: usize, gen: u32) {
        self.mask |= 1 << slot;
        self.gen[slot] = gen;
    }

    pub const fn is_empty(&self) -> bool {
        self.mask == 0
    }

    pub const fn first(&self) -> usize {
        self.mask.trailing_zeros() as usize
    }

    /// The generation recorded for `slot`.
    pub fn get(&self, slot: usize) -> Option<u32> {
        (self.mask & (1 << slot) != 0).then(|| self.gen[slot])
    }

    /// The set holds `slot` for the command of generation `gen`, not for a later one that reuses the slot.
    pub fn names(&self, slot: usize, gen: u32) -> bool {
        self.get(slot) == Some(gen)
    }

    /// `slot` still runs the command the set recorded and nobody answered or reported it. `now` is read under
    /// the slot's queue lock, which orders it against the start of a command.
    pub fn waits(&self, slot: usize, now: &SlotNow) -> bool {
        self.names(slot, now.gen) && now.inflight && !now.done && !now.reported
    }
}

/// A slot's command state at one look.
#[derive(Clone, Copy)]
pub struct SlotNow {
    pub gen: u32,
    pub inflight: bool,
    pub done: bool,
    pub reported: bool,
}

/// A reap ends an unanswered command `Io` only on a dead device and only when no recovery claimed it as timed out:
/// a claimed command waits for its `Timeout`.
pub const fn unanswered_ends(dead: bool, claimed: bool) -> bool {
    dead && !claimed
}

/// The tokens a controller answers for: its admin vector and one per I/O queue. `u32::MAX` is none, and no token matches it.
pub struct QueueTokens {
    admin: AtomicU32,
    io: [AtomicU32; MAXQ],
}

impl QueueTokens {
    pub const fn new() -> Self {
        QueueTokens { admin: AtomicU32::new(u32::MAX), io: [const { AtomicU32::new(u32::MAX) }; MAXQ] }
    }

    pub fn arm_admin(&self, token: u32) {
        self.admin.store(token, Ordering::Relaxed);
    }

    pub fn arm_io(&self, queue: usize, token: u32) {
        self.io[queue].store(token, Ordering::Relaxed);
    }

    /// Every token armed, the admin queue's first.
    pub fn armed(&self, mut each: impl FnMut(u32)) {
        for t in core::iter::once(&self.admin).chain(&self.io) {
            let t = t.load(Ordering::Acquire);
            if t != u32::MAX {
                each(t);
            }
        }
    }

    /// I/O queue `queue`'s token, `u32::MAX` for none.
    pub fn io_token(&self, queue: usize) -> u32 {
        self.io.get(queue).map_or(u32::MAX, |t| t.load(Ordering::Acquire))
    }

    /// The controller stops answering: its vectors go back to the pool, and the next holder is not matched by this one.
    pub fn disarm(&self) {
        self.admin.store(u32::MAX, Ordering::Release);
        for t in &self.io {
            t.store(u32::MAX, Ordering::Release);
        }
    }

    /// `None` when `token` is not this controller's; `Some(true)` for an I/O queue's, `Some(false)` for the admin queue's.
    pub fn matches(&self, token: u32) -> Option<bool> {
        if token == u32::MAX {
            return None;
        }
        if self.io.iter().any(|t| t.load(Ordering::Acquire) == token) {
            Some(true)
        } else if self.admin.load(Ordering::Acquire) == token {
            Some(false)
        } else {
            None
        }
    }
}

impl Default for QueueTokens {
    fn default() -> Self {
        Self::new()
    }
}
