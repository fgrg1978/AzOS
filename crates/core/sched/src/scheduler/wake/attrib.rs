// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every Blocked to Ready transition is logged. The source is fixed at the wake.
//! `detail` is the IRQ line for `irq`, the caller or server TID for IPC, the waker TID for a task wake, and 0 for `timer`, `isr`, and `reap`.
//! Machine wakes (`timer`, `irq`, `isr`, `reap`) all go in the ring. Task wakes are logged one in `2^WAKE_RING_SAMPLE_LOG2` per woken Domain. `0` logs them all.
//! A wake that finds its target not yet asleep is stamped, not logged.
//! The IRQ line lives in a per-CPU cell around delivery. A wake from interrupt context with no cell is `isr` and names no waker.
//! The ring is lock-free, with a seqlock on each slot. The writer takes a ticket, swaps `tag` to busy, writes the words, and publishes `tag` last. A writer that arrives a lap late writes nothing. A reader drops an entry whose tag changed during the copy.

use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::task::WaitReason;

/// Slots of the ring (Kconfig `WAKE_RING_ENTRIES`); 0 is off.
pub const ENTRIES: usize = azos_limits::WAKE_RING_ENTRIES as usize;
/// Whether wakes are attributed at all.
pub const ENABLED: bool = ENTRIES != 0;
const _: () = assert!(ENTRIES == 0 || ENTRIES.is_power_of_two(), "WAKE_RING_ENTRIES must be a power of two");

/// Wake source. Numbers are published as `metrics/wake/r<N>`, names as `metrics/wake/sources`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Src {
    Timer = 0,
    Irq,
    Isr,
    IpcCall,
    IpcReply,
    Futex,
    Notify,
    Ring,
    Port,
    WaitQueue,
    Wake,
    Reap,
}

impl Src {
    /// Every source, in discriminant order. The index is the source number.
    pub const ALL: [Src; 12] = [
        Src::Timer, Src::Irq, Src::Isr, Src::IpcCall, Src::IpcReply, Src::Futex,
        Src::Notify, Src::Ring, Src::Port, Src::WaitQueue, Src::Wake, Src::Reap,
    ];

    /// The name the tree and `why woke` print.
    pub const fn name(self) -> &'static str {
        match self {
            Src::Timer => "timer",
            Src::Irq => "irq",
            Src::Isr => "isr",
            Src::IpcCall => "ipc_call",
            Src::IpcReply => "ipc_reply",
            Src::Futex => "futex",
            Src::Notify => "notify",
            Src::Ring => "ring",
            Src::Port => "port",
            Src::WaitQueue => "waitq",
            Src::Wake => "wake",
            Src::Reap => "reap",
        }
    }

    pub const fn from_u8(n: u8) -> Option<Src> {
        if (n as usize) < Self::ALL.len() { Some(Self::ALL[n as usize]) } else { None }
    }
}

/// What the woken task was blocked on. Read it before the wake clears the wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    None,
    Ring,
    Timer,
    Port,
    WaitQueue,
    FastIpcServer,
    FastIpcClient,
}

impl Reason {
    #[inline(always)]
    pub fn of(r: &WaitReason) -> Reason {
        match r {
            WaitReason::None => Reason::None,
            WaitReason::Ring(_) => Reason::Ring,
            WaitReason::Timer(_) => Reason::Timer,
            WaitReason::Port(_) => Reason::Port,
            WaitReason::WaitQueue => Reason::WaitQueue,
            WaitReason::FastIpcServer(_) => Reason::FastIpcServer,
            WaitReason::FastIpcClient(_) => Reason::FastIpcClient,
        }
    }
}

/// How the wake was made, as far as the call site knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Via {
    /// `wake_task_by_tid`. The addressee is known. The cause comes from the task's reason and the waker's context ([`classify_targeted`]).
    Targeted,
    /// `wake_task_by_tid_ipc`. The IPC hand-off.
    Ipc,
    /// `try_wake_task`. A sweep of the pool for a predicate: the tick's timer sweep, or a ring or port broadcast.
    Sweep,
    /// `wq_wake_by_tid`.
    WaitQueue,
    /// The reaper.
    Reap,
    /// The caller names the source (`wake_task_by_tid_as`).
    As(Src),
}

/// Source when [`Via`] already names one. Otherwise the wait reason. Interrupt context is decided in [`classify_targeted`].
#[inline(always)]
pub const fn classify(via: Via, reason: Reason) -> Src {
    match via {
        Via::Ipc => match reason {
            Reason::FastIpcClient => Src::IpcReply,
            _ => Src::IpcCall,
        },
        Via::Sweep => match reason {
            Reason::Timer => Src::Timer,
            Reason::Ring => Src::Ring,
            Reason::Port => Src::Port,
            Reason::WaitQueue => Src::WaitQueue,
            // The orphan sweep of a dead server's clients.
            Reason::FastIpcClient | Reason::FastIpcServer => Src::IpcReply,
            Reason::None => Src::Wake,
        },
        Via::WaitQueue => Src::WaitQueue,
        Via::Reap => Src::Reap,
        Via::As(s) => s,
        Via::Targeted => classify_targeted(reason, false, false),
    }
}

/// Source of a TID-directed wake that is not an IPC hand-off.
#[inline(always)]
pub const fn classify_targeted(reason: Reason, isr: bool, irq_line_in_flight: bool) -> Src {
    // The canary: the line is never recognised, so an interrupt-line wake is
    // taken for the port event of a task. `an_irq_wake_names_its_line` must fail.
    let irq_line_in_flight = irq_line_in_flight && !cfg!(feature = "wake-attrib-canary");
    if irq_line_in_flight {
        return Src::Irq;
    }
    if isr && !cfg!(feature = "wake-attrib-canary") {
        return Src::Isr;
    }
    match reason {
        Reason::Port => Src::Port,
        Reason::Ring => Src::Ring,
        Reason::FastIpcServer => Src::IpcCall,
        Reason::FastIpcClient => Src::IpcReply,
        Reason::WaitQueue => Src::WaitQueue,
        Reason::Timer | Reason::None => Src::Wake,
    }
}

/// Source of a wake on this path. Only a TID-directed wake that is not an IPC hand-off can come from an interrupt.
#[inline(always)]
pub const fn source(via: Via, reason: Reason, isr: bool, line_in_flight: bool) -> Src {
    match via {
        Via::Targeted => classify_targeted(reason, isr, line_in_flight),
        v => classify(v, reason),
    }
}

/// Whether a task made this wake and can name its waker.
#[inline(always)]
pub const fn names_waker(src: Src) -> bool {
    !matches!(src, Src::Timer | Src::Irq | Src::Isr | Src::Reap)
}

/// Task wakes are logged one in `2^SAMPLE_LOG2` per woken Domain (Kconfig `WAKE_RING_SAMPLE_LOG2`), starting with that Domain's first. Machine wakes are all logged. Every wake is still counted on its Domain.
pub const SAMPLE_LOG2: u32 = azos_limits::WAKE_RING_SAMPLE_LOG2 as u32;
const _: () = assert!(SAMPLE_LOG2 < 16);

/// Whether the `n`-th task wake of a Domain is logged. `n` counts from 0.
#[inline(always)]
pub const fn sampled_in(n: u64) -> bool {
    n & ((1u64 << SAMPLE_LOG2) - 1) == 0
}

/// Whether the ring logs this wake. `nth` counts from 0 in the Domain. `isr` runs only when the answer depends on it.
///
/// IPC, a named source, a wait queue, and a sweep of a ring, port, or wait queue are sampled.
/// A TID-directed wake is sampled too, unless an interrupt handler made it.
/// The reaper, an interrupt handler, and every other sweep are logged every time.
#[inline(always)]
pub fn logged(via: Via, reason: Reason, nth: u64, isr: impl FnOnce() -> bool) -> bool {
    match via {
        Via::Ipc | Via::As(_) | Via::WaitQueue => sampled_in(nth),
        Via::Targeted => sampled_in(nth) || isr(),
        Via::Sweep => match reason {
            Reason::Ring | Reason::Port | Reason::WaitQueue => sampled_in(nth),
            _ => true,
        },
        Via::Reap => true,
    }
}

/// `detail` for an entry. `irq` stores the line. A task's TID is read only when that task is the waker. Otherwise 0. In interrupt context the running task is not the waker.
#[inline(always)]
pub fn detail(src: Src, line: Option<u32>, isr: bool, waker: impl FnOnce() -> u32) -> u32 {
    match src {
        Src::Irq => line.unwrap_or(0),
        s if isr || !names_waker(s) => 0,
        _ => waker(),
    }
}

/// One logged wake, copied out for a reader.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Entry {
    /// The wake's number: 0 for the first of the boot.
    pub seq: u64,
    /// The clock, in ticks (`timebase::now`).
    pub at: u64,
    /// The task woken.
    pub tid: u32,
    /// Domain key of the woken task (`domain::Key`, 0 for a kernel task). Stored on the entry because the task may be gone when it is read.
    pub domain: u32,
    /// The line (`irq`), the waker's TID, or 0 ([`Src`]).
    pub detail: u32,
    pub src: u8,
    /// The CPU the woken task was queued on.
    pub target_cpu: u8,
    /// The CPU that made the wake.
    pub waker_cpu: u8,
}

#[repr(C, align(32))]
struct Slot {
    at: AtomicU64,
    /// `tid | detail << 32`.
    who: AtomicU64,
    domain: AtomicU64,
    /// The only word a reader trusts. [`EMPTY`], [`BUSY`] while a writer owns the words, or `(ticket + 1 as u32) << 32 | src << 16 | target_cpu << 8 | waker_cpu` once that ticket's entry is whole.
    tag: AtomicU64,
}

impl Slot {
    const EMPTY: Slot = Slot { at: AtomicU64::new(0), who: AtomicU64::new(0), domain: AtomicU64::new(0), tag: AtomicU64::new(EMPTY) };
}

const EMPTY: u64 = 0;
/// A writer owns the slot. A finished tag never equals this: its `src` byte (bits 16..24) is below 12.
const BUSY: u64 = u64::MAX;

/// Whether tag half `a` is later than `b`. Each half is `ticket + 1` mod 2^32, so the distance is signed.
#[inline(always)]
const fn later(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// A ring of `N` slots. `N` is a power of two.
pub struct Ring<const N: usize> {
    /// Tickets issued. Also the next wake's number.
    head: AtomicU64,
    slots: [Slot; N],
}

/// A slot held by its writer, from [`Ring::open`] until [`Open::commit`].
#[must_use = "a slot that is opened and never committed stays busy for ever"]
pub(crate) struct Open<'a> {
    slot: &'a Slot,
    ticket: u64,
}

impl Open<'_> {
    /// Write the entry and publish it. The tag store is last, with `Release`.
    #[inline(always)]
    pub(crate) fn commit(self, at: u64, tid: u32, domain: u32, detail: u32, src: Src, waker_cpu: u8, target_cpu: u8) {
        let s = self.slot;
        s.at.store(at, Ordering::Relaxed);
        s.who.store(u64::from(tid) | u64::from(detail) << 32, Ordering::Relaxed);
        s.domain.store(u64::from(domain), Ordering::Relaxed);
        let tag = (self.ticket.wrapping_add(1) << 32) | u64::from(src as u8) << 16 | u64::from(target_cpu) << 8 | u64::from(waker_cpu);
        s.tag.store(tag, Ordering::Release);
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        assert!(N.is_power_of_two());
        Ring { head: AtomicU64::new(0), slots: [Slot::EMPTY; N] }
    }

    /// Log one wake. It never waits. A wake that cannot take its slot ([`Ring::open`]) is not logged.
    #[inline(always)]
    pub fn push(&self, at: u64, tid: u32, domain: u32, detail: u32, src: Src, waker_cpu: u8, target_cpu: u8) {
        let ticket = self.claim();
        if let Some(w) = self.open(ticket) {
            w.commit(at, tid, domain, detail, src, waker_cpu, target_cpu);
        }
    }

    /// Take the next wake number. The entry will be written under that ticket.
    #[inline(always)]
    pub(crate) fn claim(&self) -> u64 {
        self.head.fetch_add(1, Ordering::Relaxed)
    }

    /// Take `ticket`'s slot for writing, or `None` if this wake must not write it.
    ///
    /// `None` if another writer owns the slot. That is the previous lap's writer, preempted between its stores, or a writer a lap ahead that has already arrived. Also `None` if the slot already holds a later ticket: this wake was preempted for a whole lap after the claim.
    ///
    /// Ownership starts when the tag is swapped to [`BUSY`] and ends when commit stores the tag. One wake writes the words at a time. A reader that copies a word stored after the swap sees a changed tag on the re-read (`snapshot`). Wakes that share a slot are tickets `t`, `t + N`, `t + 2N`. The swap orders them. The claim does not. A preempted wake can sit on its ticket for any length of time.
    #[inline(always)]
    pub(crate) fn open(&self, ticket: u64) -> Option<Open<'_>> {
        let slot = &self.slots[(ticket as usize) & (N - 1)];
        if cfg!(feature = "wake-ring-canary") {
            // The canary: the slot is written by whoever comes, as before the
            // exclusion. `a_late_writer_does_not_clobber_a_newer_entry` must fail.
            return Some(Open { slot, ticket });
        }
        let old = slot.tag.swap(BUSY, Ordering::Acquire);
        if old == BUSY || later((old >> 32) as u32, ticket.wrapping_add(1) as u32) {
            return Self::refuse(slot, old);
        }
        // The swap is seen before any word of the slot changes.
        fence(Ordering::Release);
        Some(Open { slot, ticket })
    }

    /// The slot is not this wake's. If the swap took a finished later entry, put it back. Nobody else wrote while the tag was [`BUSY`].
    #[cold]
    #[inline(never)]
    fn refuse(slot: &Slot, old: u64) -> Option<Open<'_>> {
        if old != BUSY {
            slot.tag.store(old, Ordering::Release);
        }
        None
    }

    /// Wakes sampling sent to the ring since boot. The ring keeps the last `N`. A wake that found its slot owned is counted and not logged, so `seq` has a gap. Published as `metrics/wake/offered`.
    pub fn offered(&self) -> u64 {
        self.head.load(Ordering::Acquire)
    }

    /// Copy the newest entries into `out`, newest first. Returns how many were copied.
    /// A slot a writer owns is skipped, and so is one a later wake took during the copy. In a storm the count can fall short of `min(out.len(), N, total)`. A mixed entry is never returned.
    pub fn snapshot(&self, out: &mut [Entry]) -> usize {
        let h = self.head.load(Ordering::Acquire);
        let want = out.len().min(N).min(h as usize);
        let mut n = 0;
        for k in 0..want {
            let ticket = h - 1 - k as u64;
            let s = &self.slots[(ticket as usize) & (N - 1)];
            let t1 = s.tag.load(Ordering::Acquire);
            if t1 == BUSY || (t1 >> 32) as u32 != ticket.wrapping_add(1) as u32 {
                continue;
            }
            let (at, who, domain) =
                (s.at.load(Ordering::Relaxed), s.who.load(Ordering::Relaxed), s.domain.load(Ordering::Relaxed));
            // A word stored after a writer took the slot shows up with the tag that writer left (BUSY, or its own). Drop the entry.
            fence(Ordering::Acquire);
            if s.tag.load(Ordering::Relaxed) != t1 {
                continue;
            }
            out[n] = Entry {
                seq: ticket,
                at,
                tid: who as u32,
                domain: domain as u32,
                detail: (who >> 32) as u32,
                src: (t1 >> 16) as u8,
                target_cpu: (t1 >> 8) as u8,
                waker_cpu: t1 as u8,
            };
            n += 1;
        }
        n
    }
}

/// Slots allocated. One when the ring is off, so the type stays inhabited.
const SLOTS: usize = if ENABLED { ENTRIES } else { 1 };

/// The machine's ring.
pub static RING: Ring<SLOTS> = Ring::new();

const LINE_SET: u64 = 1 << 32;
const NO_LINE: AtomicU64 = AtomicU64::new(0);
static IRQ_LINE: [AtomicU64; azos_limits::NR_CPUS as usize] = [NO_LINE; azos_limits::NR_CPUS as usize];

/// `irq_dispatch` on `cpu` is about to queue `line`. Wakes it makes belong to that line.
/// Interrupts stay masked on this CPU for the whole delivery, so the cell has one writer.
#[inline]
pub fn irq_enter(cpu: usize, line: u32) {
    if ENABLED {
        if let Some(c) = IRQ_LINE.get(cpu) {
            c.store(LINE_SET | u64::from(line), Ordering::Relaxed);
        }
    }
}

/// Delivery is finished. The cell is cleared so a later wake is not recorded as this line.
#[inline]
pub fn irq_leave(cpu: usize) {
    if ENABLED {
        if let Some(c) = IRQ_LINE.get(cpu) {
            c.store(0, Ordering::Relaxed);
        }
    }
}

/// The IRQ line in flight on `cpu`, if a delivery has one.
#[inline(always)]
pub fn irq_line(cpu: usize) -> Option<u32> {
    let v = IRQ_LINE.get(cpu)?.load(Ordering::Relaxed);
    if v & LINE_SET != 0 { Some(v as u32) } else { None }
}
