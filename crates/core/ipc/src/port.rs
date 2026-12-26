// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generation alone collides after a slot wraps. `epoch` separates two incarnations that drew the same generation, because bindings and waiters are not cleared by `sweep_index`.
//! A waiter is registered in the same lock hold as the empty poll, and a wake stamps a waiter that has not blocked yet, so an event between the poll and the block is not lost.
//! A full IRQ queue drops the delivery and still wakes. An io_ring event is one coalesced edge. A completion after the take sets the bit again, so the drain cannot lose one.
//! Doorbell wakes are filtered by a per-region count, so a word no doorbell names takes no lock. Clear-tid and robust wakes ring none. A full pressure queue drops the newest. A domain-death event rides in the slot and is not dropped.
//! IRQ events and table sources alternate, or one class starves the other.
//! A source with something to report is on a list of ready entries and a take reads its head, so the cost does not grow with the sources bound; timers are in deadline order. A bind past the port's own entries takes a chunk from the pool (`table`) and charges the binder's Domain; a post never takes memory.

use crate::cap::ty;
use crate::lend;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use azos_sync::SpinLock;
pub use azos_limits::MAX_PORTS;
use azos_limits::MAX_TASKS;

use crate::cap::objref;
use crate::cap::{CapError, CapPerms, CapType};
pub use crate::port_link::PortLink;

/// `objref::PORT`: edge 5 + 27, fleet 9 + 23.
const LAYOUT: objref::Layout = objref::PORT;
const _: () = assert!(MAX_PORTS as u64 <= 1u64 << LAYOUT.idx_bits());

/// The entries every port carries, and the depth of its queue of one-off notices.
pub const PORT_MAX_SOURCES: usize = azos_limits::MAX_PORT_SOURCES;
const _: () = assert!(PORT_MAX_SOURCES >= 2 && PORT_MAX_SOURCES <= 64);
/// Most sources one port holds: its own entries and the chunks it draws from the machine pool (Kconfig `PORT_SOURCES_MAX`, never below `PORT_MAX_SOURCES`).
pub const PORT_SOURCES_CAP: usize = if azos_limits::PORT_SOURCES_MAX > PORT_MAX_SOURCES {
    azos_limits::PORT_SOURCES_MAX
} else {
    PORT_MAX_SOURCES
};
/// Ends a list of entries: indices are `u16`.
const NIL: u16 = u16::MAX;

#[path = "port/table.rs"]
pub mod table;
use table::SourceTable;

// `PortEvent::source_type` values (`azos_abi::syscall_nr`, their one home):
// an io_ring, an IRQ (the value `irq_bind` writes), a timer, an
// endpoint's no-senders and call notices, a source that is gone, a
// Domain's change of memory pressure.
pub use azos_abi::syscall_nr::{
    PORT_EVENT_CALLS, PORT_EVENT_CALL_NOTICE, PORT_EVENT_DOORBELL, PORT_EVENT_FRAME, PORT_EVENT_IRQ, PORT_EVENT_OBJECT, PORT_EVENT_NO_SENDERS,
    PORT_EVENT_LAZY, PORT_EVENT_OVERFLOW, PORT_EVENT_PRESSURE, PORT_EVENT_RING, PORT_EVENT_SOURCE_GONE, PORT_EVENT_TIMER,
    PORT_EVENT_TIMER_CANCELLED,
};
use azos_abi::time::{ClockId, ClockOffsets};

/// The code of a no-senders notice (`PortEvent::code`, a positive errno).
const CODE_NO_SENDERS: u16 = azos_abi::error::Status::NoSenders as u16;

/// Runtime canary `port-no-vanish`: a gone source is left bound and silent
/// ([`port_source_gone`] and [`port_post_gone`] do nothing).
static CANARY_NO_VANISH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `port-no-vanish` canary (runtime `canary=` flag, boot only).
pub fn canary_no_vanish() {
    CANARY_NO_VANISH.store(true, Ordering::Relaxed);
}

/// What kind of source is bound to the port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortSourceKind {
    None,
    /// An io_ring, by its packed `(index, generation)` reference.
    Ring(u32),
    /// An interrupt line, by its number: reserved by `irq_bind` for the binder
    /// ([`port_reserve`]) and posted to by [`port_post_bound`]; the untyped
    /// [`port_bind`] stores it with no reservation.
    Irq(u32),
    /// An absolute deadline, in nanoseconds on the monotonic counter;
    /// what else the timer keeps is [`PortSource::timer`].
    Timer(u64),
    /// An endpoint's notices, by its packed `(index, generation)` reference
    /// pending when no send capability to it is left.
    Endpoint(u32),
    /// The calls queued on an endpoint, by its packed reference: pending
    /// when a call found its queue empty.
    Calls(u32),
    /// A doorbell word: a shm region's packed reference and the word's byte
    /// offset in it (the futex key `Key::Shared`).
    Doorbell { obj: u32, offset: u32 },
    /// A child Domain's end, by its key (`azos_sched::domain::Key`: index and
    /// generation): pending never, gone when its last member ends
    /// ([`port_domain_gone`]).
    Domain(u32),
    /// The lazy-start requests (`lazy_wake`): one entry for the component
    /// manager's binding; the row of each request is kept by `lazy_wake`.
    Lazy,
    /// A VM monitor's trap page, by its memory object's packed reference.
    Vm(u32),
    /// The display's frame events.
    Vsync,
    /// A memory object's losses, by its packed reference ([`port_object_lost`]).
    Object(u32),
}

impl PortSourceKind {
    /// The `PortEvent::source_type` this kind reports, 0 for `None`.
    pub const fn event_type(&self) -> u8 {
        match self {
            PortSourceKind::None => 0,
            PortSourceKind::Ring(_) => PORT_EVENT_RING,
            PortSourceKind::Irq(_) => PORT_EVENT_IRQ,
            PortSourceKind::Timer(_) => PORT_EVENT_TIMER,
            PortSourceKind::Endpoint(_) => PORT_EVENT_NO_SENDERS,
            PortSourceKind::Calls(_) => PORT_EVENT_CALLS,
            PortSourceKind::Doorbell { .. } => PORT_EVENT_DOORBELL,
            // Its one event is the gone slot's: the source is no more.
            PortSourceKind::Domain(_) => PORT_EVENT_SOURCE_GONE,
            PortSourceKind::Lazy => PORT_EVENT_LAZY,
            PortSourceKind::Vm(_) => PORT_EVENT_RING,
            PortSourceKind::Vsync => PORT_EVENT_FRAME,
            PortSourceKind::Object(_) => PORT_EVENT_OBJECT,
        }
    }
}

/// A source bound to a port.
#[derive(Clone, Copy)]
pub struct PortSource {
    pub kind: PortSourceKind,
    pub user_key: u64,    // opaque key returned with events
    /// Posts since the source's event was last taken, saturating at
    /// `u16::MAX`: 0 when there is nothing to report (see the module doc,
    /// "Sources"). The event's `code` for the kinds that coalesce.
    pub count: u16,
    /// The CPU of the last post, for the event's `cpu`.
    pub cpu: u8,
    /// In the port's ready list (a source with something to report) or, for a timer, in its deadline list.
    pub listed: bool,
    /// The entry after this one in the list it is in, `NIL` for none.
    pub next: u16,
    /// The Domain charged for this entry when it lies past the port's own, 0 for none.
    pub bill: u32,
    /// The most urgent urgency published to this entry and not yet taken ([`crate::lend`]), 0 for none.
    pub urge: u16,
    /// The task that reserved the entry ([`port_reserve`]) plus 1, 0 for an
    /// entry nobody reserved. Bounds what one binder holds of a port and frees
    /// the entry when the binder ends ([`port_release_all`]).
    pub reserved_by: u32,
    /// The capability handle the source was bound with, reported as the
    /// event's `source_id` (0 for a timer).
    pub handle: u64,
    /// Whose capability made this binding: the holder's
    /// cap-table slot + 1, `0` for none (a timer, an untyped or kernel bind).
    /// The binding dies when that capability is revoked or its table wiped,
    /// and follows it when it moves ([`port_cap_event`]).
    pub binder: u16,
    /// Not 0: the source is gone — destroyed (`Revoked`) or
    /// its owner died (`PeerDied`) — and this is the code its one
    /// `PORT_EVENT_SOURCE_GONE` event carries. The slot is ready until that
    /// event is taken, then freed; no producer reaches it meanwhile
    /// ([`link_slot_locked`] skips it).
    pub gone: u16,
    /// What a [`PortSourceKind::Timer`] keeps beyond its deadline; [`TimerAttr::ONE_SHOT`] for every other source.
    pub timer: TimerAttr,
}

/// A timer source's interval, clock and step behaviour (`PORT_SRC_TIMER`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimerAttr {
    /// Nanoseconds between expirations; 0 for a timer that fires once.
    pub period_ns: u64,
    /// The next deadline on `clock`, as the binder named it: what a step of
    /// the wall clock converts again. Not kept for the monotonic clock.
    pub target: u64,
    /// The `ClockId` kind the deadline is on: `KIND_MONO`, `KIND_REAL` or `KIND_BOOT`.
    pub clock: u8,
    /// A step of the wall clock ends the timer (`PORT_TIMER_F_CANCEL_ON_STEP`).
    pub cancel_on_step: bool,
    /// Ended by a step: due at once, reports [`PORT_EVENT_TIMER_CANCELLED`], then the entry is freed.
    pub cancelled: bool,
}

impl TimerAttr {
    /// A timer on the monotonic clock that fires once.
    pub const ONE_SHOT: TimerAttr =
        TimerAttr { period_ns: 0, target: 0, clock: ClockId::KIND_MONO, cancel_on_step: false, cancelled: false };

    /// Its monotonic deadline depends on the wall or boot offsets, so a step moves it.
    const fn follows_steps(&self) -> bool {
        self.clock != ClockId::KIND_MONO
    }
}

pub use azos_caps_ipc_api::PortEvent;

/// Kernel state for one port.
pub struct Port {
    pub sources: SourceTable,
    /// First and last entry of the ready list: sources with something to report, in the order they became so.
    pub ready_head: u16,
    pub ready_tail: u16,
    /// The timer due first; timers are in deadline order.
    pub timer_head: u16,
    /// A due timer goes before the ready list this time.
    pub timer_turn: bool,
    /// The urgency of the event the last take returned, for the taker to hold ([`take_lend`]).
    pub lend_taken: u16,
    /// The urgency handed over with each event of `pending`, by the same index: that event's take passes it to `lend_taken`, and no other does.
    pub pending_urge: [u16; PORT_MAX_SOURCES],
    /// Occupied entries of `sources` (kind not `None`).
    pub source_count: usize,
    /// The next delivery tries the source table before the IRQ queue: set
    /// after a queued event was delivered, cleared after a source's was.
    pub sources_first: bool,
    pub owner_task: usize,
    /// The Domain the port's record was charged to at create (`KmemClass::Port`).
    pub kmem_key: u32,
    pub active: bool,
    /// Pending events (written by wake, read by port_wait).
    pub pending: [PortEvent; PORT_MAX_SOURCES],
    /// Index of the oldest event in `pending`, a ring of `pending_count` events.
    pub pending_head: u8,
    pub pending_count: AtomicU32,
    // Every outstanding copy reserves room here in case its destination faults.
    copying: u8,
    /// Stamped at create from this slot's own entry in
    /// `SlotGens::next_gen`, 0 while the slot is free:
    /// per-slot, so this index's generation only ever grows
    /// *between wraps*. Within one wrap cycle no two incarnations at this
    /// index share a generation, but a wrap (this slot's own targeted sweep,
    /// `objref::sweep_index`) resets it to 1 —
    /// deliberately, so the slot is reused rather than lost — which is why
    /// `epoch` below still exists, scoped to this one slot now instead of the
    /// whole pool.
    pub generation: u32,
    /// This slot's own wrap counter, stamped at create from
    /// `SlotGens::epoch[i]`. Bumped only when slot `i` itself wraps (never on
    /// an ordinary create/destroy), so it is what tells apart two incarnations
    /// that legitimately drew the same post-wrap generation at the same
    /// index. Needed because a port binding
    /// ([`crate::irq_bind::IrqTarget::QueueToPortRef`]) or a waiter
    /// registration ([`PortWaiter`]) can outlive the port it names and is not
    /// reached by `sweep_index` (which clears `Cap<Port>` entries in cap
    /// tables, not these); `(index, generation)` alone would let a binding
    /// made before a wrap match an unrelated port made after it, at the same
    /// index and generation.
    pub epoch: u32,
    /// Head of this port's waiter list: a task-pool slot in
    /// `WAITERS`, or `NO_WAITER`.
    pub waiter_head: u16,
    /// Registrations on the list, at most [`PORT_MAX_WAITERS`].
    pub waiter_count: u8,
    /// Doorbell sources in `sources` ([`count_bell_locked`]).
    pub bells: u8,
    /// Events [`queue_locked`] dropped since the reader was last told, saturating:
    /// it gets one `PORT_EVENT_OVERFLOW` carrying the count once the queue and the sources are drained.
    pub lost: u16,
    /// A wait on this port acknowledges the interrupt lines it delivered to the waiter (`PORT_CREATE_F_ACK_ON_WAIT`).
    pub ack_on_wait: bool,
}

/// A free source-table entry.
const EMPTY_SRC: PortSource = PortSource {
    kind: PortSourceKind::None,
    user_key: 0,
    count: 0,
    cpu: 0,
    listed: false,
    next: NIL,
    bill: 0,
    urge: 0,
    reserved_by: 0,
    handle: 0,
    binder: 0,
    gone: 0,
    timer: TimerAttr::ONE_SHOT,
};

/// Timers whose deadline follows a clock other than the monotonic one, machine-wide; changed only with the lock of the port that holds the timer. Lets [`port_clock_stepped`], called on every step of the wall clock, return without walking the table when none is armed.
static STEP_TIMERS: AtomicUsize = AtomicUsize::new(0);

/// Sources whose `binder` is set, machine-wide; changed only with the lock
/// of the port that holds the source. Lets [`port_cap_event`] — called on every revoke, move and table
/// wipe (each task exit) — return without walking the table when no binding
/// was made through a capability.
static CAP_BOUND: AtomicUsize = AtomicUsize::new(0);

/// Sources of kind [`PortSourceKind::Domain`], machine-wide; changed only with
/// the port's lock held. A Domain's end ([`port_domain_gone`]) returns on one load of
/// it when no binding exists.
static DOMAIN_BOUND: AtomicUsize = AtomicUsize::new(0);
// `PortSource::binder` is a cap-table slot + 1 in a `u16`.
const _: () = assert!(MAX_TASKS < u16::MAX as usize);

/// Live ports made with `PORT_CREATE_F_ACK_ON_WAIT`, machine-wide; changed only with the port's lock held. A wait on any other port returns on one load of it.
static ACK_PORTS: AtomicUsize = AtomicUsize::new(0);

/// Sources of `port` bound through a capability.
fn cap_bound_in(port: &Port) -> usize {
    port.sources.count(|s| s.kind != PortSourceKind::None && s.binder != 0)
}

/// Kernel memory one entry past a port's own costs the Domain that bound it.
const SOURCE_KMEM_BYTES: u64 = core::mem::size_of::<PortSource>() as u64;

/// Give back what entry `s` cost `bill`; nothing for an entry of the port's own record.
fn discharge_entry(s: usize, bill: u32) {
    if s >= PORT_MAX_SOURCES && bill != 0 {
        crate::cap_store::kmem_discharge(bill, crate::cap_store::KMEM_PORT, SOURCE_KMEM_BYTES);
    }
}

/// Clear a port (`Port::empty()`), keeping [`CAP_BOUND`] exact. Its lock held.
fn clear_port_locked(port: &mut Held) {
    let n = cap_bound_in(port);
    if n != 0 {
        CAP_BOUND.fetch_sub(n, Ordering::Relaxed);
    }
    if port.ack_on_wait {
        ACK_PORTS.fetch_sub(1, Ordering::Relaxed);
    }
    let mut from = 0;
    while let Some(s) = port.sources.next_match(from, |src| src.kind != PortSourceKind::None) {
        let src = port.sources.get(s);
        count_bell_locked(port, src.kind, false);
        if let PortSourceKind::Domain(_) = src.kind {
            DOMAIN_BOUND.fetch_sub(1, Ordering::Relaxed);
        }
        if src.timer.follows_steps() {
            STEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
        }
        discharge_entry(s, src.bill);
        from = s + 1;
    }
    port.sources.release_all();
    // A live port gives its record back to the Domain it was charged to (atomic
    // subtractions, safe under the table lock).
    // From the key stored at create, not the owner's task slot (reused by then).
    if port.active && port.owner_task != usize::MAX {
        crate::cap_store::kmem_discharge(port.kmem_key, crate::cap_store::KMEM_PORT, PORT_KMEM_BYTES);
    }
    **port = Port::empty();
    port.publish();
}

impl Port {
    pub const fn empty() -> Self {
        const EMPTY_EVT: PortEvent = PortEvent { key: 0, source_type: 0, source_id: 0, code: 0, cpu: 0 };
        Self {
            sources: SourceTable::empty(),
            ready_head: NIL,
            ready_tail: NIL,
            timer_head: NIL,
            timer_turn: false,
            lend_taken: 0,
            pending_urge: [0; PORT_MAX_SOURCES],
            source_count: 0,
            sources_first: false,
            owner_task: usize::MAX,
            kmem_key: 0,
            active: false,
            pending: [EMPTY_EVT; PORT_MAX_SOURCES],
            pending_head: 0,
            pending_count: AtomicU32::new(0),
            copying: 0,
            generation: 0,
            epoch: 0,
            waiter_head: NO_WAITER,
            waiter_count: 0,
            bells: 0,
            lost: 0,
            ack_on_wait: false,
        }
    }
}

/// Most tasks one port may have waiting at once.
///
/// A task waits in one syscall at a time. The waiters of a port are kernel
/// callers and the holders of a `Cap<Port>` naming it, waiting in
/// `SYS_PORT_WAIT`, and they are bounded by this. It fixes the stack a wake needs (`[u32; PORT_MAX_WAITERS]`),
/// which runs in IRQ context (`irq_bind::irq_dispatch` → [`port_queue_event_bound`]).
/// A wait past it is refused with `Full` before the caller blocks.
pub const PORT_MAX_WAITERS: usize = 8;

/// The end of a port's waiter list.
const NO_WAITER: u16 = u16::MAX;
const _: () = assert!(MAX_TASKS < NO_WAITER as usize);
const _: () = assert!(PORT_MAX_WAITERS <= u8::MAX as usize);

/// Where a waiter registration stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum WaiterState {
    /// No registration in this task-pool slot.
    Free,
    /// On its port's waiter list.
    Waiting,
    /// Detached by an event queued on the port; its wake follows.
    Woken,
    /// Detached because the port was destroyed or released; the second half
    /// answers `Stale` without polling.
    Gone,
}

impl WaiterState {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Waiting,
            2 => Self::Woken,
            3 => Self::Gone,
            _ => Self::Free,
        }
    }
}

/// One task's registration as a waiter of a port, indexed by task-pool slot.
#[derive(Clone, Copy)]
struct PortWaiter {
    tid: u32,
    /// The packed `(index, generation)` reference the task blocks on.
    port: u32,
    /// The port's epoch at registration: with `port`, the incarnation. Needed
    /// because a wrap resets `generation` to 1 (per-slot, not pool-wide) —
    /// without this, a waiter registered before a wrap could match a
    /// different port that legitimately drew the same post-wrap generation
    /// at the same index.
    epoch: u32,
    /// Next slot on the same port's list, or `NO_WAITER`.
    next: u16,
    state: WaiterState,
    /// The task blocks on `WaitReason::Timer` (its wait has a deadline, or the
    /// port an armed timer), not on `WaitReason::Port`: its wake is
    /// `wake_port_timed_waiter`, whose predicate matches that reason.
    timed: bool,
}

impl PortWaiter {
    const fn empty() -> Self {
        Self { tid: 0, port: 0, epoch: 0, next: NO_WAITER, state: WaiterState::Free, timed: false }
    }
}

/// Waiter registry: one entry per task-pool slot, since a task waits in at
/// most one syscall: 16 B each, `MAX_TASKS` x 16 B = 512 B / 1 KiB / 64 KiB of
/// BSS for embedded / edge / fleet (32 / 64 / 4096 tasks). The registry
/// therefore cannot fill. Each port threads its waiters through `next`
/// (`Port::waiter_head: u16`, `Port::waiter_count: u8`).
///
/// An entry's `tid`, `port` and `epoch` are written by its task alone. While
/// the entry is `Waiting` it is on the list of the port `port` names, and
/// every other field is read and written only with that port's lock held;
/// `Woken` and `Gone` entries are off every list and read back only by their
/// task, which takes that same lock first.
struct WaiterCell {
    tid: AtomicU32,
    port: AtomicU32,
    epoch: AtomicU32,
    next: AtomicU16,
    state: AtomicU8,
    timed: AtomicBool,
}

impl WaiterCell {
    const fn empty() -> Self {
        Self {
            tid: AtomicU32::new(0),
            port: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            next: AtomicU16::new(NO_WAITER),
            state: AtomicU8::new(WaiterState::Free as u8),
            timed: AtomicBool::new(false),
        }
    }

    fn get(&self) -> PortWaiter {
        PortWaiter {
            tid: self.tid.load(Ordering::Relaxed),
            port: self.port.load(Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Relaxed),
            next: self.next.load(Ordering::Relaxed),
            state: WaiterState::from_u8(self.state.load(Ordering::Relaxed)),
            timed: self.timed.load(Ordering::Relaxed),
        }
    }

    fn set(&self, w: PortWaiter) {
        self.tid.store(w.tid, Ordering::Relaxed);
        self.port.store(w.port, Ordering::Relaxed);
        self.epoch.store(w.epoch, Ordering::Relaxed);
        self.next.store(w.next, Ordering::Relaxed);
        self.state.store(w.state as u8, Ordering::Relaxed);
        self.timed.store(w.timed, Ordering::Relaxed);
    }
}

static WAITERS: [WaiterCell; MAX_TASKS] = [const { WaiterCell::empty() }; MAX_TASKS];

/// Per-slot generation sources, under [`CREATE`].
struct SlotGens {
    /// Entry `i` is the generation index `i`'s *next* create will stamp.
    /// Starts at 1 (`0` doubles as "mid-sweep"), never reset by an ordinary
    /// destroy, only by that slot's own targeted wrap sweep. See `objref`'s
    /// module doc ("Per-slot generations...").
    next_gen: [u32; MAX_PORTS],
    /// Entry `i` is bumped only when slot `i` itself wraps, stamped into
    /// `Port::epoch` at create. See `Port::epoch`.
    epoch: [u32; MAX_PORTS],
}

/// One slot of the port table: the port behind its own lock, and what a scan
/// can read without taking it. The hints are published by [`Held::publish`],
/// still under the lock, so a scan that skips a slot on them misses at most a
/// port created after the scan began. Aligned to a cache line, so the lock
/// word of one slot never shares a line with the tail of its neighbour's.
#[cfg_attr(not(feature = "port-slot-unaligned-canary"), repr(align(64)))]
struct PortSlot {
    port: SpinLock<Port>,
    hints: AtomicU32,
    /// `Port::kmem_key`, the Domain it was made for.
    key: AtomicU32,
    owner: AtomicUsize,
}

/// `PortSlot::hints`: the slot holds a live port.
const HINT_LIVE: u32 = 1;
/// `PortSlot::hints`: the port has at least one source.
const HINT_SOURCES: u32 = 2;
/// `PortSlot::hints`: the port has at least one doorbell source.
const HINT_BELLS: u32 = 4;

impl PortSlot {
    const fn new() -> Self {
        Self {
            port: SpinLock::new(Port::empty()),
            hints: AtomicU32::new(0),
            key: AtomicU32::new(0),
            owner: AtomicUsize::new(usize::MAX),
        }
    }

    fn is_live(&self) -> bool {
        self.hints.load(Ordering::Acquire) & HINT_LIVE != 0
    }
}

/// A port's lock held.
struct Held<'a> {
    guard: azos_sync::IrqSaveGuard<'a, Port>,
    slot: &'a PortSlot,
    #[cfg(feature = "port-global-lock-canary")]
    _all: azos_sync::IrqSaveGuard<'a, ()>,
}

impl core::ops::Deref for Held<'_> {
    type Target = Port;
    #[inline]
    fn deref(&self) -> &Port {
        &self.guard
    }
}

impl core::ops::DerefMut for Held<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Port {
        &mut self.guard
    }
}

impl Held<'_> {
    /// Publish the slot's hints. Called by every function that changes what
    /// they name (`active`, `owner_task`, `source_count`, `bells`), before the
    /// lock is released, so the hot paths that change none of them read none.
    #[inline]
    fn publish(&self) {
        if cfg!(feature = "port-hints-stale-canary") {
            return;
        }
        let p = &*self.guard;
        let hints = if p.active { HINT_LIVE } else { 0 }
            | if p.source_count != 0 { HINT_SOURCES } else { 0 }
            | if p.bells != 0 { HINT_BELLS } else { 0 };
        self.slot.owner.store(if p.active { p.owner_task } else { usize::MAX }, Ordering::Relaxed);
        self.slot.key.store(p.kmem_key, Ordering::Relaxed);
        self.slot.hints.store(hints, Ordering::Release);
    }

    /// [`Self::publish`] for a hint that was just set, called before the
    /// machine-wide count a scan reads first is raised ([`CAP_BOUND`],
    /// [`DOMAIN_BOUND`], [`BELL_FILTER`]): the barrier makes the hint visible
    /// to every scan that sees the count, so a scan that skips a slot on its
    /// hint cannot miss a source bound before the count.
    #[inline]
    fn publish_raised(&self) {
        self.publish();
        core::sync::atomic::fence(Ordering::Release);
    }
}

/// Buckets of [`BELL_FILTER`].
const BELL_BUCKETS: usize = 64;

/// Doorbell sources bound, per bucket of the region they name
/// ([`bell_bucket`]); changed only with a port's lock held, read without it. A
/// futex wake of a word whose region's bucket is 0 reads one atomic and
/// takes no lock: the interrupt arm of a producer whose region no consumer
/// bound as a doorbell never meets a port lock.
static BELL_FILTER: [AtomicU32; BELL_BUCKETS] = [const { AtomicU32::new(0) }; BELL_BUCKETS];

/// The [`BELL_FILTER`] bucket of the region `obj` (its packed reference).
fn bell_bucket(obj: u32) -> usize {
    (obj.wrapping_mul(0x9E37_79B9) >> 26) as usize % BELL_BUCKETS
}

/// Account a doorbell source of `kind` added (`up`) or freed in `port`.
/// The port's lock held. Canary `port-bell-leak-canary` (host): a free leaves its
/// count behind.
fn count_bell_locked(port: &mut Held, kind: PortSourceKind, up: bool) {
    let PortSourceKind::Doorbell { obj, .. } = kind else { return };
    let f = &BELL_FILTER[bell_bucket(obj)];
    if up {
        port.bells += 1;
        port.publish_raised();
        f.fetch_add(1, Ordering::SeqCst);
        // An aarch64 LL/SC add has no trailing barrier: without the fence the
        // consumer's later relaxed sleep announcement can become visible before
        // the count, and a ringer that sees the sleeper reads the bucket as 0.
        core::sync::atomic::fence(Ordering::SeqCst);
    } else if !cfg!(feature = "port-bell-leak-canary") {
        port.bells -= 1;
        f.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The TIDs of the waiters detached from one port, woken after the port's lock is
/// released.
struct Detached {
    /// `(tid, timed)` of each detached waiter.
    tids: [(u32, bool); PORT_MAX_WAITERS],
    n: usize,
}

/// Wake one detached waiter the way it blocks: on `Timer` (a deadline) or on
/// `Port(r)`.
#[inline]
fn wake_waiter(tid: u32, timed: bool, r: u32) {
    if timed {
        azos_sched::wait::wake_port_timed_waiter(tid);
    } else {
        azos_sched::wait::wake_port_waiter(tid, r);
    }
}

impl Detached {
    const NONE: Detached = Detached { tids: [(0, false); PORT_MAX_WAITERS], n: 0 };

    /// Wake each detached waiter by TID with the reason it blocks on.
    /// Called with the port's lock released.
    fn wake(&self, r: u32) {
        for &(tid, timed) in &self.tids[..self.n] {
            wake_waiter(tid, timed, r);
        }
    }

    /// [`Self::wake`], each waiter first holding what `hand` names for the port `r` names.
    fn wake_handing(&self, r: u32, hand: lend::Hand) {
        if hand.now() {
            for &(tid, _) in &self.tids[..self.n] {
                lend::lend(tid, LAYOUT.idx(r) as usize, hand.urge());
            }
        }
        self.wake(r);
    }
}

/// The port table: [`SLOTS`], one lock per port.
///
/// **Lock order**, outermost first: the cap-table locks and `ENDPOINTS`, then
/// [`CREATE`], then one port's lock. No path holds two port locks: a scan over
/// the table (`port_release_all`, `port_cap_event`, `port_domain_gone`,
/// `port_ring_doorbell`) takes one, finishes with it and moves to the next, so
/// two scans cannot wait on each other. [`CREATE`] is taken only to create,
/// and only in front of the slot it fills. Nothing is taken while a port lock
/// is held: the memory ledger and the doorbell and binding counts are atomics.
///
/// The port locks are shared with IRQ context: `port_queue_event_bound()` is
/// called from `irq_bind::irq_dispatch()`, and the syscall side runs on the
/// same harts. Every accessor therefore uses `lock_irqsave()`, never plain
/// `lock()`: an IRQ on the hart that holds a plain lock would spin forever on
/// it.
///
/// **Wakes run after the port lock is released** (`Detached::wake`), never
/// under it: no path nests a port lock with the scheduler's `CPU_LOCKS`.
/// One scheduler path does take one, through a hook: a reservation that
/// ran out under a passive server (`Notices::tell` of `azos_sched::rt`, from the
/// pick and the tick of its CPU once its owner state is written and before a
/// run-queue lock is taken) reaches `fastcall::proxy_timed_out` and
/// `endpoint::post_call_notice`, which takes `ENDPOINTS`, then the port
/// ([`port_post_notice`]), and wakes after both are released. No other
/// does: `azos_sched` names no `azos_ipc` function
/// (`crates/core/sched/Cargo.toml`), and a doorbell is rung by the wakes'
/// producers, never from `futex::wake_key`.
///
/// Producers on different ports share no lock and no cache line of the table
/// (the waiter registry apart, which a producer reads only when it wakes one).
static SLOTS: [PortSlot; MAX_PORTS] = [const { PortSlot::new() }; MAX_PORTS];

/// Serialises port creation (the per-task quota count, the free-slot choice)
/// and holds the per-slot generation sources. Held in front of the slot a
/// create fills; never by the paths that use or free a port.
static CREATE: SpinLock<SlotGens> =
    SpinLock::new(SlotGens { next_gen: [1u32; MAX_PORTS], epoch: [0u32; MAX_PORTS] });

/// Take port `i`'s lock. `i < MAX_PORTS`. The caller of the three lockers is
/// the site lockdep and the latency trace name.
#[track_caller]
#[inline]
fn lock_slot(i: usize) -> Held<'static> {
    let slot = &SLOTS[i];
    #[cfg(feature = "port-global-lock-canary")]
    let _all = CANARY_ALL.lock_irqsave();
    Held {
        guard: slot.port.lock_irqsave(),
        slot,
        #[cfg(feature = "port-global-lock-canary")]
        _all,
    }
}

/// The host canary: every port lock is taken behind one lock shared by the
/// table, as the table was.
#[cfg(feature = "port-global-lock-canary")]
static CANARY_ALL: SpinLock<()> = SpinLock::new(());

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Create a new port. Returns port_id or None.
/// Most ports ONE task may hold at once.
///
/// **The obligation the minting rule creates.** The capability design states it
/// plainly: a task may be handed a capability over an object it just created,
/// and *minting without a per-task quota is exhaustion*. `MAX_PORTS` bounds
/// the pool for the WHOLE MACHINE, so before this a single ring-3 program
/// calling `port_create` in a loop took every slot and denied ports to
/// everyone — the kernel's own users included.
///
/// Half the pool, mirroring `MAX_SOCKETS_PER_TASK` and `FDS_PER_TASK`:
/// enough for a program doing ordinary work, never enough for one task to lock
/// the machine out.
pub const MAX_PORTS_PER_TASK: usize = MAX_PORTS / 2;

/// Places of the port table only a program that owns no port may take, and the kernel (Kconfig `PORT_RESERVED_SLOTS`).
pub const PORTS_RESERVED: usize = azos_limits::PORT_RESERVED_SLOTS;

/// May task `owner` of the Domain `key` take one of the `free` places of a table that keeps the last `kept` for a program with none
/// in it? `held`: the task and the Domain of each entry. The copies a program's forks made count as it (`domain::objects_of`), and
/// the kernel, which has no Domain, is not held back. Asked under the lock that claims the place.
pub(crate) fn may_take(owner: usize, key: u32, free: usize, kept: usize, mut held: impl Iterator<Item = (usize, u32)>) -> bool {
    use azos_sched::domain::{objects_of, NONE};
    if free > kept || key == NONE {
        return true;
    }
    let share = objects_of(key);
    !held.any(|(o, k)| o == owner || k == key || (k != NONE && objects_of(k) == share))
}

pub fn port_create(owner_task: usize) -> Option<u32> {
    create_core(owner_task).map(|(r, _)| LAYOUT.idx(r))
}

/// [`port_create_ref`] for a port that acknowledges on wait.
#[cfg(test)]
pub fn port_create_ref_acking(owner_task: usize) -> Option<u32> {
    create_core_with(owner_task, true).map(|(r, _)| r)
}

/// [`port_create`], answering the packed `(index, generation)` reference of
/// the new port: the value a `Cap<Port>` stores.
pub fn port_create_ref(owner_task: usize) -> Option<u32> {
    create_core(owner_task).map(|(r, _)| r)
}

/// The create body: `(packed reference, epoch)` — the epoch is this slot's
/// own wrap counter at the moment of this create (`Port::epoch`'s doc), which
/// a port binding or a waiter registration must carry alongside the
/// reference.
///
/// **Per-slot generation, swept only at its own index.**
/// Each slot's generation is its own
/// (`SlotGens::next_gen`); when slot `i`'s reaches `LAYOUT.gen_max()`, this
/// marks it mid-sweep (`next_gen[i] = 0`, which the free-slot scan already
/// treats as unavailable), releases `CREATE`, runs
/// `objref::sweep_index(ty::PORT, i)` — which revokes only the stale
/// `Cap<Port>`s left over at index `i`, nothing live — bumps `epoch[i]` (so a
/// binding or waiter recorded before the wrap cannot match the port that
/// reuses index `i` at the same post-wrap generation), resets `next_gen[i]`
/// to `1`, and retries. At most two passes: the second always finds `Gen(1)`.
/// See `objref`'s module doc for the full protocol and the accepted
/// O(`MAX_TASKS`) cost of that walk.
fn create_core(owner_task: usize) -> Option<(u32, u32)> {
    create_core_with(owner_task, false)
}

/// [`create_core`] for a port that acknowledges on wait when `ack_on_wait`.
fn create_core_with(owner_task: usize, ack_on_wait: bool) -> Option<(u32, u32)> {
    // The port's record is kernel memory kept for the creator's Domain: charged
    // before the table lock (a refusal writes a decision record) and given back
    // when the slot is cleared, or here if no slot is taken.
    let key = crate::cap_store::domain_key_of(owner_task as u32);
    if !crate::cap_store::kmem_charge(key, crate::cap_store::KMEM_PORT, PORT_KMEM_BYTES) {
        return None;
    }
    let made = create_slot(owner_task, key, ack_on_wait);
    if made.is_none() {
        crate::cap_store::kmem_discharge(key, crate::cap_store::KMEM_PORT, PORT_KMEM_BYTES);
    }
    made
}

/// Kernel memory a port keeps for its creator's Domain.
const PORT_KMEM_BYTES: u64 = core::mem::size_of::<Port>() as u64;

fn create_slot(owner_task: usize, kmem_key: u32, ack_on_wait: bool) -> Option<(u32, u32)> {
    // Two passes at most: the second runs only after this call's own
    // per-slot wrap sweep finishes.
    for _ in 0..2 {
        let mut gens = CREATE.lock_irqsave();
        // Counted under the lock every create takes. Checking the quota and
        // then creating would let two of a task's own threads both pass the
        // check and both allocate, which is the bug one level down. Same rule
        // and same reasoning as `socket_create`'s quota. A destroy racing the
        // count only ever lowers it.
        let held = || {
            let ports = SLOTS.iter().filter(|s| s.is_live());
            ports.map(|s| (s.owner.load(Ordering::Relaxed), s.key.load(Ordering::Relaxed)))
        };
        if held().filter(|&(owner, _)| owner == owner_task).count() >= MAX_PORTS_PER_TASK {
            return None;
        }
        // `next_gen[i] != 0` excludes a slot this call has marked mid-sweep.
        let mut free = (0..MAX_PORTS).filter(|&i| !SLOTS[i].is_live() && gens.next_gen[i] != 0);
        if !may_take(owner_task, kmem_key, free.clone().count(), PORTS_RESERVED, held()) {
            return None;
        }
        let slot = free.next()?;
        // Taken once a free slot is known, so a full table or a quota
        // refusal consumes none.
        let gen = match objref::take_slot_gen(gens.next_gen[slot], LAYOUT) {
            objref::SlotGen::Gen(g) => g,
            objref::SlotGen::Wrap => {
                gens.next_gen[slot] = 0;
                drop(gens);
                objref::sweep_index(ty::PORT, slot as u32);
                gens = CREATE.lock_irqsave();
                gens.epoch[slot] = gens.epoch[slot].wrapping_add(1);
                gens.next_gen[slot] = 1;
                continue;
            }
        };
        let mut port = lock_slot(slot);
        if port.active {
            // A destroy that has not published its hints yet cannot be seen
            // here: only creates make a slot live, and they hold `CREATE`.
            return None;
        }
        gens.next_gen[slot] = gen + 1;
        let epoch = gens.epoch[slot];
        *port = Port::empty();
        port.owner_task = owner_task;
        port.kmem_key = kmem_key;
        port.active = true;
        port.generation = gen;
        port.epoch = epoch;
        port.ack_on_wait = ack_on_wait;
        if ack_on_wait {
            ACK_PORTS.fetch_add(1, Ordering::Relaxed);
        }
        port.publish();
        return Some((LAYOUT.pack(slot as u32, gen), epoch));
    }
    None
}

/// Lock the port a packed reference names.
///
/// `Stale` unless the slot is active and carries the reference's generation: a
/// freed slot (generation 0), a slot reused by another port, and a bare
/// in-range index (generation 0) all answer `Stale`.
#[track_caller]
#[inline]
fn lock_live(r: u32) -> Result<Held<'static>, PortCapError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    if g == 0 || i >= MAX_PORTS {
        return Err(PortCapError::Cap(CapError::Stale));
    }
    let port = lock_slot(i);
    if !port.active || port.generation != g {
        return Err(PortCapError::Cap(CapError::Stale));
    }
    Ok(port)
}

/// The packed reference of live port `port_id`, or `None` if its slot is not
/// active: for a caller holding a validated index that needs the value a
/// `Cap<Port>` stores. Do not mint a capability from it (see
/// [`port_ref_epoch`]).
pub fn port_ref(port_id: u32) -> Option<u32> {
    port_ref_epoch(port_id).map(|(r, _)| r)
}

/// [`port_ref`] and this slot's own wrap epoch ([`Port::epoch`]), from one
/// port lock hold.
pub fn port_ref_epoch(port_id: u32) -> Option<(u32, u32)> {
    if port_id as usize >= MAX_PORTS { return None; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let port = lock_slot(port_id as usize);
    if port.active { Some((LAYOUT.pack(port_id, port.generation), port.epoch)) } else { None }
}

/// The epoch of the live port a packed reference names; `Stale` otherwise.
pub fn port_live_epoch(r: u32) -> Result<u32, PortCapError> {
    Ok(lock_live(r)?.epoch)
}

/// Detach every waiter of port `i`, marking each `state`; the TIDs are woken
/// after the port's lock is released ([`Detached::wake`]). Its lock held.
///
/// With nobody waiting this is one read of `waiter_head`: the gate that keeps
/// an event or a destroy from waking anyone.
#[inline]
fn detach_waiters_locked(port: &mut Port, state: WaiterState) -> Detached {
    let mut d = Detached::NONE;
    let mut cur = port.waiter_head;
    if cur == NO_WAITER {
        return d;
    }
    // The list never holds more than `PORT_MAX_WAITERS` (`port_wait_begin`).
    while cur != NO_WAITER && d.n < PORT_MAX_WAITERS {
        let w = &WAITERS[cur as usize];
        d.tids[d.n] = (w.tid.load(Ordering::Relaxed), w.timed.load(Ordering::Relaxed));
        d.n += 1;
        w.state.store(state as u8, Ordering::Relaxed);
        cur = w.next.load(Ordering::Relaxed);
        w.next.store(NO_WAITER, Ordering::Relaxed);
    }
    port.waiter_head = NO_WAITER;
    port.waiter_count = 0;
    d
}

/// Remove the registration in task-pool slot `slot`, unlinking it from `port`'s
/// list if it is still on one (a `Woken` or `Gone` registration is detached
/// already). `port` is the port the registration names (`PortWaiter::port`),
/// locked by the caller.
fn clear_waiter_locked(port: &mut Port, slot: usize) {
    let w = WAITERS[slot].get();
    if w.state == WaiterState::Waiting {
        // A `Waiting` registration is on the list of the port its reference
        // indexes: every path that frees a port detaches its waiters first.
        let mut prev = NO_WAITER;
        let mut cur = port.waiter_head;
        let mut steps = 0;
        while cur != NO_WAITER && steps < PORT_MAX_WAITERS {
            let next = WAITERS[cur as usize].next.load(Ordering::Relaxed);
            if cur as usize == slot {
                if prev == NO_WAITER {
                    port.waiter_head = next;
                } else {
                    WAITERS[prev as usize].next.store(next, Ordering::Relaxed);
                }
                port.waiter_count = port.waiter_count.saturating_sub(1);
                break;
            }
            prev = cur;
            cur = next;
            steps += 1;
        }
    }
    WAITERS[slot].set(PortWaiter::empty());
}

/// Remove the registration in task-pool slot `slot` wherever it stands: the
/// port it names is locked first. Called by the slot's task, the only writer
/// of the fields that name that port.
fn clear_waiter(slot: usize) {
    let w = WAITERS[slot].get();
    if w.state == WaiterState::Free {
        return;
    }
    let i = LAYOUT.idx(w.port) as usize;
    if w.state == WaiterState::Waiting && i < MAX_PORTS {
        clear_waiter_locked(&mut lock_slot(i), slot);
    } else {
        WAITERS[slot].set(PortWaiter::empty());
    }
}

/// Destroy a port.
///
/// Its registered waiters are detached as gone and woken after the port's lock is
/// released; their [`port_wait_end`] answers `Stale` (`CapStale` from
/// `SYS_PORT_WAIT`) instead of sleeping on a reference nothing will ever wake
/// again.
pub fn port_destroy(port_id: u32) {
    if port_id as usize >= MAX_PORTS { return; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let (r, gone) = {
        let mut port = lock_slot(port_id as usize);
        let r = LAYOUT.pack(port_id, port.generation);
        // A port that is not active has no waiters: the detach reads the gate.
        let gone = detach_waiters_locked(&mut port, WaiterState::Gone);
        clear_port_locked(&mut port);
        (r, gone)
    };
    gone.wake(r);
}

/// [`port_destroy`] through a packed reference: `Stale` if the port at its
/// index is not the one it names (nothing is destroyed, nobody is woken).
pub fn port_destroy_ref(r: u32) -> Result<(), PortCapError> {
    destroy_in_epoch(r, None)
}

/// [`port_destroy_ref`], and with `Some(epoch)` only the incarnation drawn under that wrap epoch: a rollback must not take a port that reused the same generation after a wrap.
fn destroy_in_epoch(r: u32, epoch: Option<u32>) -> Result<(), PortCapError> {
    let gone = {
        let mut port = lock_live(r)?;
        if epoch.is_some_and(|e| e != port.epoch) && !cfg!(feature = "create-rollback-epochless-canary") {
            return Err(PortCapError::Cap(CapError::Stale));
        }
        let gone = detach_waiters_locked(&mut port, WaiterState::Gone);
        clear_port_locked(&mut port);
        gone
    };
    gone.wake(r);
    Ok(())
}

/// Bind a source to a port.
pub fn port_bind(port_id: u32, kind: PortSourceKind, user_key: u64) -> bool {
    if port_id as usize >= MAX_PORTS { return false; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let mut port = lock_slot(port_id as usize);
    if !port.active { return false; }
    insert_source_locked(&mut port, kind, user_key, 0, 0, 0).is_some()
}

/// [`port_bind`] through a packed reference: `Stale` for another incarnation,
/// `Full` when the port already has `PORT_MAX_SOURCES` sources.
pub fn port_bind_ref(r: u32, kind: PortSourceKind, user_key: u64) -> Result<(), PortCapError> {
    let mut port = lock_live(r)?;
    insert_source_locked(&mut port, kind, user_key, 0, 0, 0)
        .map(|_| ())
        .ok_or(PortCapError::Full)
}

/// The Domain the calling task's binds are charged to.
fn caller_bill() -> u32 {
    crate::cap_store::domain_key_of(azos_sched::current_task_tid())
}

/// Store a source in the first free entry of `port`'s table, taking a chunk of the pool when its own are used; its index, or `None` when the port is at its ceiling, the pool is empty or `bill` (the binder's Domain, 0 for nobody's) holds its share of the pool or cannot pay for an entry past the port's own. The port's lock held.
fn insert_source_locked(port: &mut Held, kind: PortSourceKind, user_key: u64, handle: u64, binder: u16, bill: u32) -> Option<usize> {
    let s = match port.sources.position(|src| src.kind == PortSourceKind::None) {
        Some(s) => s,
        None => {
            let first = port.sources.limit();
            if !port.sources.grow(bill) {
                return None;
            }
            first
        }
    };
    if s >= PORT_MAX_SOURCES && bill != 0 && !crate::cap_store::kmem_charge_atomic(bill, crate::cap_store::KMEM_PORT, SOURCE_KMEM_BYTES) {
        port.sources.trim();
        return None;
    }
    port.sources.put(s, PortSource { kind, user_key, count: 0, cpu: 0, listed: false, next: NIL, bill, urge: 0, reserved_by: 0, handle, binder, gone: 0, timer: TimerAttr::ONE_SHOT });
    if let PortSourceKind::Timer(_) = kind {
        timer_link(port, s);
    }
    port.source_count += 1;
    port.publish_raised();
    if binder != 0 {
        CAP_BOUND.fetch_add(1, Ordering::Relaxed);
    }
    count_bell_locked(port, kind, true);
    if let PortSourceKind::Domain(_) = kind {
        DOMAIN_BOUND.fetch_add(1, Ordering::Relaxed);
        // Before the binder looks at whether the Domain was told already
        // (`azos_sched::domain::exit_code`): the exiting member stores that
        // and then reads this count, as `count_bell_locked` orders a bell.
        core::sync::atomic::fence(Ordering::SeqCst);
    }
    Some(s)
}

/// Free source slot `s` of `port`, off its list, its cost given back to the Domain that bound it, and its chunk to the pool when it was the last entry of the last. Its lock held.
fn free_source_locked(port: &mut Held, s: usize) {
    let src = port.sources.get(s);
    if src.kind == PortSourceKind::None {
        return;
    }
    if src.listed {
        list_unlink(port, matches!(src.kind, PortSourceKind::Timer(_)), s);
    }
    if src.binder != 0 {
        CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
    }
    if src.timer.follows_steps() {
        STEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    }
    count_bell_locked(port, src.kind, false);
    if let PortSourceKind::Domain(_) = src.kind {
        DOMAIN_BOUND.fetch_sub(1, Ordering::Relaxed);
    }
    discharge_entry(s, src.bill);
    port.sources.put(s, EMPTY_SRC);
    port.source_count -= 1;
    if s >= PORT_MAX_SOURCES {
        port.sources.trim();
    }
    port.publish();
}

/// Put entry `s` at the end of the ready list unless it is on it. Its lock held.
fn ready_push(port: &mut Port, s: usize) {
    let mut src = port.sources.get(s);
    if src.listed || src.kind == PortSourceKind::None {
        return;
    }
    src.listed = true;
    src.next = NIL;
    port.sources.put(s, src);
    if port.ready_tail == NIL {
        port.ready_head = s as u16;
    } else {
        let tail = port.ready_tail as usize;
        port.sources.edit(tail, |x| x.next = s as u16);
    }
    port.ready_tail = s as u16;
}

/// Take the first entry off the ready list. Its lock held.
fn ready_pop(port: &mut Port) -> Option<usize> {
    if port.ready_head == NIL {
        return None;
    }
    let s = port.ready_head as usize;
    let next = port.sources.get(s).next;
    port.ready_head = next;
    if next == NIL {
        port.ready_tail = NIL;
    }
    port.sources.edit(s, |x| {
        x.listed = false;
        x.next = NIL;
    });
    Some(s)
}

/// Take entry `s` off the ready list, or off the deadline list when `timers`. Its lock held.
fn list_unlink(port: &mut Port, timers: bool, s: usize) {
    let target = s as u16;
    let (head, tail) = if timers { (port.timer_head, NIL) } else { (port.ready_head, port.ready_tail) };
    let mut prev = NIL;
    let mut cur = head;
    let mut bound = port.sources.limit();
    while cur != NIL && cur != target && bound != 0 {
        prev = cur;
        cur = port.sources.get(cur as usize).next;
        bound -= 1;
    }
    if cur != target {
        return;
    }
    let next = port.sources.get(s).next;
    if prev != NIL {
        port.sources.edit(prev as usize, |x| x.next = next);
    }
    let new_head = if prev == NIL { next } else { head };
    if timers {
        port.timer_head = new_head;
    } else {
        port.ready_head = new_head;
        if tail == target {
            port.ready_tail = prev;
        }
    }
    port.sources.edit(s, |x| {
        x.listed = false;
        x.next = NIL;
    });
}

/// Put timer `s` in the deadline list, after the timers due no later. Its lock held.
fn timer_link(port: &mut Port, s: usize) {
    let PortSourceKind::Timer(due) = port.sources.get(s).kind else { return };
    let mut prev = NIL;
    let mut cur = port.timer_head;
    let mut bound = port.sources.limit();
    while cur != NIL && bound != 0 {
        let c = port.sources.get(cur as usize);
        match c.kind {
            PortSourceKind::Timer(d) if d <= due => {
                prev = cur;
                cur = c.next;
            }
            _ => break,
        }
        bound -= 1;
    }
    port.sources.edit(s, |x| {
        x.listed = true;
        x.next = cur;
    });
    if prev == NIL {
        port.timer_head = s as u16;
    } else {
        port.sources.edit(prev as usize, |x| x.next = s as u16);
    }
}

/// Bind an io_ring (`kind` names it by packed reference) to the port
/// `r` names, with `user_key` and the capability `handle` it was bound
/// through; answers the [`PortLink`] the object stores, and whether this call
/// added the source (`false`: the object was bound already and only its key
/// and handle changed — one object occupies one slot of a port).
///
/// `Stale` for another incarnation of the port, `Full` when the table has no
/// free slot. The caller stores the link in the object; if that fails it
/// undoes an added source with [`port_unbind_link`].
///
/// No binder: the binding outlives every capability. The syscall binds with
/// [`port_bind_object_as`].
pub fn port_bind_object(r: u32, kind: PortSourceKind, handle: u64, user_key: u64) -> Result<(PortLink, bool), PortCapError> {
    port_bind_object_as(r, kind, handle, user_key, None)
}

/// Recheck the authorized source after publishing its binding. The deferred-charge
/// lookup validates the live warrant without spending another use. Its op mask
/// is checked here against the same operation that paid the quota.
pub fn source_still_held<T: crate::cap::CapTarget>(
    table: &crate::cap::CapTable, cap: crate::cap::Cap<T>, resource: u32, op: u16,
) -> bool {
    table.get_hosted_uncontained(cap, CapPerms::READ) == Ok(resource)
        && table.hosted_op_mask(cap.raw()) & (1 << azos_abi::invoke::op_class(op)) != 0
}

/// [`port_bind_object`] made through the capability held in cap-table slot
/// `binder`: the binding is removed when that capability is
/// revoked or the table wiped, and follows it when it moves
/// ([`port_cap_event`]). The caller re-checks its capability after the bind
/// (a revoke between its resolve and this store found no binding to remove).
pub fn port_bind_object_as(
    r: u32, kind: PortSourceKind, handle: u64, user_key: u64, binder: Option<usize>,
) -> Result<(PortLink, bool), PortCapError> {
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let bill = caller_bill();
    let mut port = lock_live(r)?;
    let epoch = port.epoch;
    let link = |s: usize| PortLink { port: r, epoch, slot: s as u16 };
    if let Some(s) = port.sources.position(|src| src.kind == kind && src.gone == 0) {
        let old = port.sources.get(s).binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        port.sources.edit(s, |x| {
            x.user_key = user_key;
            x.handle = handle;
            x.binder = binder;
        });
        return Ok((link(s), false));
    }
    let s = insert_source_locked(&mut port, kind, user_key, handle, binder, bill).ok_or(PortCapError::Full)?;
    Ok((link(s), true))
}

/// The [`crate::cap_store::CapEventHook`] the kernel registers (owner
/// decision): an io_ring binding dies
/// with the capability it was made through and survives a move of it.
///
///  * `Revoked` of a `Cap<IoRing>`: every source that names
///    the same object and was bound from that table is freed. The object's
///    stored link then names a free slot, so its next send signals nothing
///    (`port_signal` answers false) and clears it.
///  * `Moved`: those sources now name the receiver's table, so a later revoke
///    there removes them.
///  * Neither, for a capability without `READ`: every bind takes `READ`
///    (`PORT_BIND`), so such a capability made no binding and its
///    revoke or move leaves the table's bindings alone. A task that serves
///    an endpoint and also holds a send capability (`WRITE` only) to it keeps
///    the binding its receive capability made when it revokes the send one,
///    so the endpoint's no-senders notice still reaches the port.
///  * Neither, for a capability without `READ`: every bind takes `READ`
///    ([`port_bind_object`]'s callers), so such a capability made no binding
///    and its revoke or move leaves the table's bindings alone. A server
///    that holds a send capability (`WRITE` only) to its own endpoint and
///    revokes it keeps the binding its receive capability made, so the
///    no-senders notice reaches its port.
///  * `Wiped` (the exit reset, a reused slot): every source bound from that
///    table is freed.
///
/// Runs with the cap-table lock(s) held; takes the ports' locks one at a time, wakes
/// nobody. A port waiter keeps waiting for its other sources. With no
/// capability-made binding anywhere it is one atomic load.
pub fn port_cap_event(e: crate::cap_store::CapEvent) {
    use crate::cap_store::CapEvent;
    // The host canary: nothing follows or dies with the capability.
    if cfg!(feature = "port-revoke-canary") || CAP_BOUND.load(Ordering::Acquire) == 0 {
        return;
    }
    // The object a capability of `kind` names: an endpoint is the object of
    // both its notices and its calls, a region of its doorbells.
    #[derive(Clone, Copy)]
    enum Object {
        Ring(u32),
        Endpoint(u32),
        Region(u32),
        Domain(u32),
    }
    impl Object {
        fn names(self, k: PortSourceKind) -> bool {
            match (self, k) {
                (Object::Ring(r), PortSourceKind::Ring(x)) => r == x,
                (Object::Endpoint(r), PortSourceKind::Endpoint(x) | PortSourceKind::Calls(x)) => r == x,
                (Object::Region(r), PortSourceKind::Doorbell { obj, .. } | PortSourceKind::Object(obj)) => r == obj,
                (Object::Domain(k), PortSourceKind::Domain(x)) => k == x,
                _ => false,
            }
        }
    }
    let object = |kind: CapType, resource: u32| match kind {
        ty::IORING => Some(Object::Ring(resource)),
        ty::ENDPOINT => Some(Object::Endpoint(resource)),
        ty::SHM => Some(Object::Region(resource)),
        ty::DOMAIN => Some(Object::Domain(resource)),
        _ => None,
    };
    let tag = |slot: usize| (slot as u16).wrapping_add(1);
    let (from, to, kind) = match e {
        CapEvent::Revoked { slot, kind, perms, resource } => match object(kind, resource) {
            Some(k) if perms.contains(CapPerms::READ) => (tag(slot), 0u16, Some(k)),
            _ => return,
        },
        CapEvent::Moved { from, to, kind, perms, resource } => match object(kind, resource) {
            Some(k) if perms.contains(CapPerms::READ) => (tag(from), tag(to), Some(k)),
            _ => return,
        },
        CapEvent::Wiped { slot } => (tag(slot), 0u16, None),
    };
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_SOURCES == 0 {
            continue;
        }
        let mut port = lock_slot(i);
        if !port.active || port.source_count == 0 {
            continue;
        }
        let end = port.sources.limit();
        for s in 0..end {
            let src = port.sources.get(s);
            if src.kind == PortSourceKind::None || src.binder != from {
                continue;
            }
            if kind.is_some_and(|k| !k.names(src.kind)) {
                continue;
            }
            if to != 0 {
                port.sources.edit(s, |x| x.binder = to);
            } else {
                free_source_locked(&mut port, s);
            }
        }
    }
}

/// Sources bound through a capability, machine-wide (diagnostic, host tests).
pub fn port_cap_bound_count() -> usize {
    CAP_BOUND.load(Ordering::Relaxed)
}

/// Free the source `link` names, if its slot still holds `kind` in the port
/// incarnation it names (the undo of an added [`port_bind_object`]).
pub fn port_unbind_link(link: PortLink, kind: PortSourceKind) {
    let Some((mut port, s)) = lock_link(link, kind) else { return };
    free_source_locked(&mut port, s);
}

/// Lock the port `link` names, and answer it with the source slot the link
/// names, if the port is live, of the link's epoch, and the slot holds `kind`.
#[track_caller]
fn lock_link(link: PortLink, kind: PortSourceKind) -> Option<(Held<'static>, usize)> {
    let port = lock_live(link.port).ok()?;
    let s = link.slot as usize;
    if port.epoch != link.epoch || s >= port.sources.limit() {
        return None;
    }
    let src = port.sources.get(s);
    if src.kind != kind || src.gone != 0 {
        return None;
    }
    Some((port, s))
}

/// Does `link` still name a live source slot holding `kind`? The binder asks
/// before replacing a link an object already stores (`port_link::LinkSet::Busy`):
/// a link to a destroyed port, or to a slot since freed or reused, is dead and
/// may be replaced; a live one makes the object busy.
pub fn port_link_valid(link: PortLink, kind: PortSourceKind) -> bool {
    if link.is_none() {
        return false;
    }
    lock_link(link, kind).is_some()
}

/// The producer side of an io_ring source: mark the source `link`
/// names pending and wake the port's registered waiters (after releasing
/// the port's lock). Called after the producer's own lock is released, never under it.
///
/// Answers whether the link named a live source holding `kind`; `false`
/// (nothing marked, nobody woken) tells the producer its link is dead, and it
/// may clear it.
///
/// With nobody waiting, the cost is one port lock hold, the generation, epoch
/// and kind compares, and one read of the waiter-list head.
pub fn port_signal(link: PortLink, kind: PortSourceKind) -> bool {
    port_signal_handing(link, kind, lend::Hand::NOTHING)
}

/// [`port_signal`] that hands the task serving the port the urgency `hand` names ([`crate::lend`]): the source keeps the most urgent one not yet taken.
pub fn port_signal_handing(link: PortLink, kind: PortSourceKind, hand: lend::Hand) -> bool {
    let woken = {
        let Some((mut port, s)) = lock_link(link, kind) else { return false };
        port.sources.edit(s, |x| {
            x.count = x.count.saturating_add(1);
            x.urge = lend::more_urgent(x.urge, hand.urge());
        });
        ready_push(&mut port, s);
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake_handing(link.port, hand);
    true
}

/// [`port_signal_handing`] for io_ring `ring_ref` (its packed reference): a pass wrote
/// at least one completion (`io_ring.rs`, after the claim is released). `hand` is the ring
/// owner's, never the task that ran the pass.
pub fn port_signal_ring(link: PortLink, ring_ref: u32, hand: lend::Hand) -> bool {
    let hand = if cfg!(feature = "port-lend-ring-worker-canary") { lend::Hand::Now(lend::publisher()) } else { hand };
    port_signal_handing(link, PortSourceKind::Ring(ring_ref), hand)
}

/// Entries one task other than the port's owner may reserve, and the share of
/// the table the owner keeps for itself.
pub(crate) const BINDER_QUOTA: usize = if PORT_SOURCES_CAP / 4 > 1 { PORT_SOURCES_CAP / 4 } else { 1 };
const _: () = assert!(BINDER_QUOTA < PORT_SOURCES_CAP);

/// The live reserved entry of `kind` that the task tagged `tag` holds.
fn reserved_slot(port: &Port, kind: PortSourceKind, tag: u32) -> Option<usize> {
    port.sources.position(|src| src.kind == kind && src.reserved_by == tag && src.gone == 0)
}

/// Reserve the table entry of a bound producer: from now on `kind` posts to
/// this port for `binder` ([`port_post_bound`]) and cannot find the table
/// full. `Ok(true)` when an entry was taken, `Ok(false)` when the binder
/// already held one for `kind` (its key is replaced). `Full` when the table,
/// the binder's quota or the owner's share leaves no room: it is the binder's
/// bind that fails, never a later post. A binder that is not the port's owner
/// holds at most `BINDER_QUOTA` entries and all such binders together leave
/// the owner `BINDER_QUOTA`.
pub fn port_reserve(r: u32, epoch: u32, kind: PortSourceKind, key: u64, binder: u32) -> Result<bool, PortCapError> {
    reserve(r, epoch, kind, key, binder, true)
}

/// [`port_reserve`] that leaves the key of an entry the binder already holds as it is: a binder whose bind can still be refused after
/// the reservation sets it with [`port_rekey_bound`] once the bind holds, so a refused bind leaves the events keyed as before.
pub fn port_reserve_keeping_key(r: u32, epoch: u32, kind: PortSourceKind, key: u64, binder: u32) -> Result<bool, PortCapError> {
    reserve(r, epoch, kind, key, binder, false)
}

/// Set the key of the entry [`port_reserve`] took for `binder`; nothing when there is none.
pub fn port_rekey_bound(r: u32, epoch: u32, kind: PortSourceKind, binder: u32, key: u64) {
    let Some(tag) = binder.checked_add(1) else { return };
    let Ok(mut port) = lock_live(r) else { return };
    if port.epoch != epoch {
        return;
    }
    if let Some(s) = reserved_slot(&port, kind, tag) {
        port.sources.edit(s, |x| x.user_key = key);
    }
}

fn reserve(r: u32, epoch: u32, kind: PortSourceKind, key: u64, binder: u32, rekey: bool) -> Result<bool, PortCapError> {
    let tag = binder.checked_add(1).ok_or(PortCapError::Full)?;
    let bill = crate::cap_store::domain_key_of(binder);
    let mut port = lock_live(r)?;
    if port.epoch != epoch {
        return Err(PortCapError::Cap(CapError::Stale));
    }
    if let Some(s) = reserved_slot(&port, kind, tag) {
        if rekey {
            port.sources.edit(s, |x| x.user_key = key);
        }
        return Ok(false);
    }
    if port.owner_task != binder as usize {
        let owner_tag = port.owner_task.wrapping_add(1);
        let mine = port.sources.count(|src| src.reserved_by == tag);
        let foreign = port.sources.count(|src| src.reserved_by != 0 && src.reserved_by as usize != owner_tag);
        if mine >= BINDER_QUOTA || foreign + BINDER_QUOTA >= PORT_SOURCES_CAP {
            return Err(PortCapError::Full);
        }
    }
    let s = insert_source_locked(&mut port, kind, key, 0, 0, bill).ok_or(PortCapError::Full)?;
    port.sources.edit(s, |x| x.reserved_by = tag);
    Ok(true)
}

/// A bound producer posts: the entry [`port_reserve`] took is marked pending
/// and its count rises (saturating), `id` becomes the event's `source_id` and
/// `cpu` its CPU. Never queues: nothing can be dropped here. `Gone` when the
/// port, its epoch or the entry is gone, the one case where the producer
/// should stop posting.
pub fn port_post_bound(r: u32, epoch: u32, kind: PortSourceKind, binder: u32, id: u64, cpu: u8) -> PortPost {
    post_bound(r, epoch, kind, binder, id, cpu, lend::Hand::NOTHING)
}

/// [`port_post_bound`] from a task, which lends its urgency to the task that serves the port (`crate::lend`): to each waiter it wakes, and to the task that takes the event. Not for an interrupt, where the current task is not the publisher.
pub fn port_post_bound_lending(r: u32, epoch: u32, kind: PortSourceKind, binder: u32, id: u64, cpu: u8) -> PortPost {
    post_bound(r, epoch, kind, binder, id, cpu, lend::Hand::Now(lend::publisher()))
}

fn post_bound(r: u32, epoch: u32, kind: PortSourceKind, binder: u32, id: u64, cpu: u8, hand: lend::Hand) -> PortPost {
    let Some(tag) = binder.checked_add(1) else { return PortPost::Gone };
    if cfg!(feature = "port-bound-post-fifo-canary") {
        let event = PortEvent { key: 0, source_type: kind.event_type(), source_id: id, code: 0, cpu };
        return port_post_event_bound(r, epoch, event);
    }
    let woken = {
        let Ok(mut port) = lock_live(r) else { return PortPost::Gone };
        if port.epoch != epoch {
            return PortPost::Gone;
        }
        let Some(s) = reserved_slot(&port, kind, tag) else { return PortPost::Gone };
        port.sources.edit(s, |x| {
            x.count = x.count.saturating_add(1);
            x.handle = id;
            x.cpu = cpu;
            x.urge = lend::more_urgent(x.urge, hand.urge());
        });
        ready_push(&mut port, s);
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake_handing(r, hand);
    PortPost::Queued
}

/// Give back the entry [`port_reserve`] took for `binder`; nothing when there is none.
pub fn port_release_bound(r: u32, epoch: u32, kind: PortSourceKind, binder: u32) {
    let Some(tag) = binder.checked_add(1) else { return };
    let Ok(mut port) = lock_live(r) else { return };
    if port.epoch != epoch {
        return;
    }
    if let Some(s) = reserved_slot(&port, kind, tag) {
        free_source_locked(&mut port, s);
    }
}

/// A bound producer ends: its reserved entry becomes the one
/// `PORT_EVENT_SOURCE_GONE` event, which no full queue can lose. With no entry
/// it is [`port_post_gone`]. With notices off the entry is only given back.
pub fn port_bound_gone(r: u32, epoch: u32, kind: PortSourceKind, binder: u32, key: u64, handle: u64, code: u16) -> bool {
    if !azos_limits::IPC_PORT_NOTICES || CANARY_NO_VANISH.load(Ordering::Relaxed) {
        port_release_bound(r, epoch, kind, binder);
        return false;
    }
    let Some(tag) = binder.checked_add(1) else { return false };
    let woken = {
        let Ok(mut port) = lock_live(r) else { return false };
        if port.epoch != epoch {
            return false;
        }
        let Some(s) = reserved_slot(&port, kind, tag) else {
            drop(port);
            return port_post_gone(r, epoch, kind, key, handle, code);
        };
        port.sources.edit(s, |x| {
            x.gone = code.max(1);
            x.user_key = key;
            x.handle = handle;
            x.count = 0;
        });
        ready_push(&mut port, s);
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(r);
    true
}

/// The source `link` names (holding `kind`) is gone: its
/// object was destroyed (`code` = `Revoked`) or its owner died
/// (`PeerDied`). The slot is marked gone, so the next poll or wait takes
/// one `PORT_EVENT_SOURCE_GONE` event with the binding's key and handle and
/// `code`, and frees the slot; the port's waiters are woken. Never dropped:
/// the event rides in the source's own slot, not the bounded IRQ queue.
///
/// Called by the object's destroy paths after the object's own lock is
/// released, never under it (`port_signal`'s rule). `false` when the link
/// named no live source (unbound, or the port is gone). Canary
/// `port-no-vanish`: nothing is marked.
pub fn port_source_gone(link: PortLink, kind: PortSourceKind, code: u16) -> bool {
    if !azos_limits::IPC_PORT_NOTICES || link.is_none() || CANARY_NO_VANISH.load(Ordering::Relaxed) {
        return false;
    }
    let woken = {
        let Some((mut port, s)) = lock_link(link, kind) else { return false };
        port.sources.edit(s, |x| {
            x.gone = code.max(1);
            x.count = 0;
        });
        ready_push(&mut port, s);
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(link.port);
    true
}

/// The source `link` names (holding `kind`) has a notice for its port: one
/// event of type `source_type`, with `code` and `id` as its code and
/// `source_id` and the binding's key, on the port's bounded queue, and the
/// port's waiters woken. `false` when the link named no live source, or the
/// queue was full and the notice was dropped (the waiters are woken anyway).
/// Safe where an interrupt's delivery is ([`port_queue_event_bound`]): the
/// scheduler's pick and tick post a call's timeout notice through it, with a
/// `hand` that lends later. A queued notice keeps its urgency for its own
/// take; a dropped one leaves none.
pub fn port_post_notice(link: PortLink, kind: PortSourceKind, source_type: u8, code: u16, id: u64, hand: lend::Hand) -> bool {
    if link.is_none() {
        return false;
    }
    let (queued, woken) = {
        let Some((mut port, s)) = lock_link(link, kind) else { return false };
        let key = port.sources.get(s).user_key;
        let queued = queue_urging_locked(&mut port, PortEvent { key, source_type, source_id: id, code, cpu: 0 }, hand.urge());
        (queued, detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake_handing(link.port, hand);
    queued
}

/// [`port_source_gone`] for a source that has no slot of its own: an IRQ
/// binding (`irq_bind`) to the port `r` names, under `epoch`, removed because
/// its owner exited. A gone slot is added for it (`key`, `handle` = the
/// line), so the event is not lost; with the table full it is queued
/// instead, as the line's own events are. `false` when the port is gone, or
/// the table and the queue are both full.
pub fn port_post_gone(r: u32, epoch: u32, kind: PortSourceKind, key: u64, handle: u64, code: u16) -> bool {
    if !azos_limits::IPC_PORT_NOTICES || CANARY_NO_VANISH.load(Ordering::Relaxed) {
        return false;
    }
    let (posted, woken) = {
        let Ok(mut port) = lock_live(r) else { return false };
        if port.epoch != epoch {
            return false;
        }
        let posted = match insert_source_locked(&mut port, kind, key, handle, 0, 0) {
            Some(s) => {
                port.sources.edit(s, |x| x.gone = code.max(1));
                ready_push(&mut port, s);
                true
            }
            None => queue_locked(
                &mut port,
                PortEvent { key, source_type: PORT_EVENT_SOURCE_GONE, source_id: handle, code: code.max(1), cpu: 0 },
            ),
        };
        (posted, detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake(r);
    posted
}

/// Arm (or re-arm) the one-shot timer source keyed `user_key` on the port `r` names, to
/// fire at `deadline_ns` (absolute, nanoseconds on the time counter). A timer
/// already armed with that key gets the new deadline; otherwise a free slot
/// takes it (`Full` when there is none).
///
/// The port's registered waiters are detached and woken: each computed the
/// deadline its sleep ends at from the timers armed when it registered, and
/// goes round to compute it again.
pub fn port_arm_timer(r: u32, user_key: u64, deadline_ns: u64) -> Result<(), PortCapError> {
    port_arm_timer_attr(r, user_key, deadline_ns, TimerAttr::ONE_SHOT)
}

/// [`port_arm_timer`] for a timer with an interval, a clock or a step behaviour: `deadline_ns` is its first deadline on the monotonic counter, `attr` what the binder asked for ([`TimerAttr`]; for a clock other than the monotonic one, `target` is the deadline on that clock).
pub fn port_arm_timer_attr(r: u32, user_key: u64, deadline_ns: u64, attr: TimerAttr) -> Result<(), PortCapError> {
    let bill = caller_bill();
    let woken = {
        let mut port = lock_live(r)?;
        let armed = port.sources.position(|src| {
            matches!(src.kind, PortSourceKind::Timer(_)) && src.user_key == user_key && !src.timer.cancelled
        });
        match armed {
            Some(s) => {
                list_unlink(&mut port, true, s);
                let was = port.sources.get(s).timer.follows_steps();
                port.sources.edit(s, |x| {
                    x.kind = PortSourceKind::Timer(deadline_ns);
                    x.timer = attr;
                });
                timer_link(&mut port, s);
                if attr.follows_steps() && !was {
                    STEP_TIMERS.fetch_add(1, Ordering::Relaxed);
                } else if was && !attr.follows_steps() {
                    STEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
                }
            }
            None => {
                let s = insert_source_locked(&mut port, PortSourceKind::Timer(deadline_ns), user_key, 0, 0, bill)
                    .ok_or(PortCapError::Full)?;
                port.sources.edit(s, |x| x.timer = attr);
                if attr.follows_steps() {
                    STEP_TIMERS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(r);
    Ok(())
}

/// The clock of `kind` moved: the wall clock stepped (`KIND_REAL`), or the machine
/// slept and the boot offset grew (`KIND_BOOT`). Each timer bound to that clock either
/// ends, when it was bound to cancel on a step of the wall clock (one
/// [`PORT_EVENT_TIMER_CANCELLED`], due at once; a sleep never cancels), or has its
/// monotonic deadline taken again from the deadline its binder named, so a BOOT timer
/// whose deadline the sleep passed is due at once. The waiters of a port that
/// changed are woken to compute their sleep again. With no such timer armed it is one atomic load.
/// Canary `port-timer-cancel-skip-canary`: a timer bound to cancel is moved like the others.
pub fn port_clock_stepped(offsets: &ClockOffsets, kind: u8) {
    if STEP_TIMERS.load(Ordering::Acquire) == 0 {
        return;
    }
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_SOURCES == 0 {
            continue;
        }
        let (r, woken) = {
            let mut port = lock_slot(i);
            if !port.active {
                continue;
            }
            let mut changed = false;
            let end = port.sources.limit();
            for s in 0..end {
                let src = port.sources.get(s);
                if !matches!(src.kind, PortSourceKind::Timer(_)) || src.timer.clock != kind || src.timer.cancelled {
                    continue;
                }
                list_unlink(&mut port, true, s);
                let cancels = src.timer.cancel_on_step
                    && src.timer.clock == ClockId::KIND_REAL
                    && !cfg!(feature = "port-timer-cancel-skip-canary");
                if cancels {
                    port.sources.edit(s, |x| {
                        x.kind = PortSourceKind::Timer(0);
                        x.timer.cancelled = true;
                    });
                } else {
                    let due = offsets.mono_of(src.timer.clock, src.timer.target).unwrap_or(src.timer.target);
                    port.sources.edit(s, |x| x.kind = PortSourceKind::Timer(due));
                }
                timer_link(&mut port, s);
                changed = true;
            }
            if !changed {
                continue;
            }
            (LAYOUT.pack(i as u32, port.generation), detach_waiters_locked(&mut port, WaiterState::Woken))
        };
        woken.wake(r);
    }
}

/// Bind the doorbell word `offset` of the shm region `obj` (its packed
/// reference) to the port `r` names, with `user_key`, through the capability
/// `handle` held in cap-table slot `binder`: a slot of the port's own table.
/// A word already bound to this port gets the new key and handle. `Stale`
/// for another incarnation of the port, `Full` when the port's table has no
/// room (other tasks' doorbells never take it). Canary
/// `port-bells-shared-canary` (host): a bind is refused once the machine
/// holds a port's worth of doorbells, as one table shared by every task was.
pub fn port_bind_doorbell(
    r: u32, obj: u32, offset: u32, handle: u64, user_key: u64, binder: Option<usize>,
) -> Result<(), PortCapError> {
    let kind = PortSourceKind::Doorbell { obj, offset };
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let bill = caller_bill();
    let mut t = lock_live(r)?;
    if let Some(s) = t.sources.position(|src| src.kind == kind && src.gone == 0) {
        let old = t.sources.get(s).binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        t.sources.edit(s, |x| {
            x.user_key = user_key;
            x.handle = handle;
            x.binder = binder;
        });
        return Ok(());
    }
    if cfg!(feature = "port-bells-shared-canary")
        && BELL_FILTER.iter().map(|f| f.load(Ordering::Relaxed) as usize).sum::<usize>() >= PORT_MAX_SOURCES
    {
        return Err(PortCapError::Full);
    }
    insert_source_locked(&mut t, kind, user_key, handle, binder, bill).ok_or(PortCapError::Full)?;
    Ok(())
}

/// Bind the end of the Domain `domain` to the port `r` names, with `user_key`,
/// through the capability `handle` held in cap-table slot `binder`: a slot of
/// the port's own table. A Domain already bound to this port gets the new key
/// and handle. `Stale` for another incarnation of the port, `Full` when the
/// port's table has no room.
pub fn port_bind_domain(
    r: u32, domain: u32, handle: u64, user_key: u64, binder: Option<usize>,
) -> Result<(), PortCapError> {
    let kind = PortSourceKind::Domain(domain);
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let bill = caller_bill();
    let mut t = lock_live(r)?;
    if let Some(s) = t.sources.position(|src| src.kind == kind && src.gone == 0) {
        let old = t.sources.get(s).binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        t.sources.edit(s, |x| {
            x.user_key = user_key;
            x.handle = handle;
            x.binder = binder;
        });
        return Ok(());
    }
    insert_source_locked(&mut t, kind, user_key, handle, binder, bill).ok_or(PortCapError::Full)?;
    Ok(())
}

/// The Domain `domain` has ended with exit code `code` (the sched crate's death
/// hook): every port source bound to it is marked gone, `PeerDied`, with the
/// code as the event's `source_id`, and its port's waiters are woken. Each
/// binding reports once. One atomic load when no Domain is bound anywhere.
/// Interrupt context is safe (a port lock is taken with interrupts masked and
/// nothing sleeps). Canary `port-no-vanish`: nothing is marked.
pub fn port_domain_gone(domain: u32, code: i32) {
    if !azos_limits::DOMAIN_DEATH_NOTICE
        || DOMAIN_BOUND.load(Ordering::Acquire) == 0
        || CANARY_NO_VANISH.load(Ordering::Relaxed)
    {
        return;
    }
    let kind = PortSourceKind::Domain(domain);
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_SOURCES == 0 {
            continue;
        }
        let (r, woken) = {
            let mut port = lock_slot(i);
            if !port.active || port.sources.position(|src| src.kind == kind && src.gone == 0).is_none() {
                continue;
            }
            let end = port.sources.limit();
            for s in 0..end {
                let src = port.sources.get(s);
                if src.kind != kind || src.gone != 0 {
                    continue;
                }
                let epeerdied = azos_abi::error::Status::PeerDied as u16;
                if cfg!(feature = "domain-gone-queued-canary") {
                    // The notice joins the bounded queue, where a full one drops it.
                    let event = PortEvent {
                        key: src.user_key, source_type: PORT_EVENT_SOURCE_GONE, source_id: u64::from(code as u32),
                        code: epeerdied, cpu: 0,
                    };
                    let _ = queue_locked(&mut port, event);
                    free_source_locked(&mut port, s);
                } else {
                    port.sources.edit(s, |x| {
                        x.gone = epeerdied;
                        x.handle = u64::from(code as u32);
                    });
                    ready_push(&mut port, s);
                }
            }
            (LAYOUT.pack(i as u32, port.generation), detach_waiters_locked(&mut port, WaiterState::Woken))
        };
        woken.wake(r);
    }
}

/// Could a wake of a word of the region `obj` reach a doorbell? `false`: no
/// doorbell names a region of its bucket, and a ring takes no lock.
pub fn port_doorbell_bucket_live(obj: u32) -> bool {
    BELL_FILTER[bell_bucket(obj)].load(Ordering::SeqCst) != 0
}

/// Free the source of the port `r` names that holds `kind` (the undo of a
/// bind whose capability went meanwhile): `false` when there was none to free,
/// for a stale `r` too.
pub fn port_unbind_kind(r: u32, kind: PortSourceKind) -> bool {
    let Ok(mut t) = lock_live(r) else { return false };
    // A slot already gone holds an event not yet taken, and is not the bind
    // being undone.
    let Some(s) = t.sources.position(|src| src.kind == kind && src.gone == 0) else { return false };
    free_source_locked(&mut t, s);
    true
}

/// Wake up to `n` waiters on (`region`, `offset`) from kernel code, an
/// interrupt handler included: a kernel producer of a shm ring (the table
/// is only ever locked with interrupts off, and the wake is by TID). The
/// region is the packed reference `Cap<Shm>` stores; the key is the one
/// [`SYS_FUTEX_WAIT`](azos_abi::syscall_nr::SYS_FUTEX_WAIT) files a word of
/// that region under. `#[inline]`, with the two below: the device hosts and
/// the dispatcher call them from other crates on a queue's push and pop.
#[inline]
pub fn notify_wake_kernel(region: u32, offset: u32, n: u32) -> u32 {
    wake_word(azos_sched::futex::Key::Shared { obj: region, offset }, n).max(0) as u32
}

/// Wake up to `n` waiters on `key` (`azos_sched::futex::wake_key`), and, for
/// a word of a shm region, the port sources bound to it as a doorbell
/// (`PORT_SRC_DOORBELL`), after the futex table is released. Every futex wake
/// of a shared word that ring 3 or a kernel producer makes comes here.
#[inline]
pub fn wake_word(key: azos_sched::futex::Key, n: u32) -> i64 {
    let woken = azos_sched::futex::wake_key(key, n);
    ring_word(key);
    woken
}

/// The doorbell half of a wake of `key` made some other way (a requeue's
/// wake): the port sources bound to it, for a word of a shm region.
#[inline]
pub fn ring_word(key: azos_sched::futex::Key) {
    if let azos_sched::futex::Key::Shared { obj, offset } = key {
        port_ring_doorbell(obj, offset);
    }
}

/// The word `offset` of the shm region `obj` (its packed reference) was
/// woken (`azos_sched::futex::wake_key`; called after the futex table is
/// released): mark every doorbell source bound to it pending and wake its
/// port's waiters. Interrupt context included (a kernel producer's
/// `notify_wake_kernel`). One atomic load when no doorbell names a region of
/// `obj`'s bucket; otherwise one port lock hold per port with a doorbell.
pub fn port_ring_doorbell(obj: u32, offset: u32) {
    // The host canary: no wake reaches a doorbell.
    if cfg!(feature = "port-doorbell-canary") || !port_doorbell_bucket_live(obj) {
        return;
    }
    let kind = PortSourceKind::Doorbell { obj, offset };
    let hand = lend::Hand::Now(lend::publisher());
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_BELLS == 0 {
            continue;
        }
        let (r, woken) = {
            let mut t = lock_slot(i);
            if !t.active || t.bells == 0 {
                continue;
            }
            let mut from = 0;
            let mut rung = false;
            while let Some(s) = t.sources.next_match(from, |src| src.kind == kind && src.gone == 0) {
                t.sources.edit(s, |x| {
                    x.count = x.count.saturating_add(1);
                    x.urge = lend::more_urgent(x.urge, hand.urge());
                });
                ready_push(&mut t, s);
                rung = true;
                from = s + 1;
            }
            if !rung {
                continue;
            }
            (LAYOUT.pack(i as u32, t.generation), detach_waiters_locked(&mut t, WaiterState::Woken))
        };
        woken.wake_handing(r, hand);
    }
}

/// Contents of the memory object `obj` (its packed reference) are lost: tell every port that watches it. Any context that holds
/// no port lock. Rare, so it looks at every port with a source. Canary `port-object-silent-canary`: nobody is told.
pub fn port_object_lost(obj: u32) {
    if cfg!(feature = "port-object-silent-canary") {
        return;
    }
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_SOURCES == 0 {
            continue;
        }
        let (r, woken) = {
            let mut t = lock_slot(i);
            if !t.active {
                continue;
            }
            let Some(s) = t.sources.position(|src| src.kind == PortSourceKind::Object(obj) && src.gone == 0) else { continue };
            t.sources.edit(s, |x| x.count = x.count.saturating_add(1));
            ready_push(&mut t, s);
            (LAYOUT.pack(i as u32, t.generation), detach_waiters_locked(&mut t, WaiterState::Woken))
        };
        woken.wake(r);
    }
}

/// A revoke is about to take the write mapping of the memory object `obj` that the Domain whose capability table is `table` holds: its
/// bindings of the object end now with `PORT_EVENT_SOURCE_GONE` (`Revoked`), while its capability still unmaps. `true` when one was
/// marked. Any context that holds no port lock.
pub fn port_object_going(obj: u32, table: usize) -> bool {
    if !azos_limits::IPC_PORT_NOTICES {
        return false;
    }
    let tag = (table as u16).wrapping_add(1);
    let mut told = false;
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_SOURCES == 0 {
            continue;
        }
        let (r, woken) = {
            let mut t = lock_slot(i);
            if !t.active {
                continue;
            }
            let mut marked = false;
            let mut from = 0;
            while let Some(s) = t.sources.next_match(from, |src| src.kind == PortSourceKind::Object(obj) && src.binder == tag && src.gone == 0) {
                t.sources.edit(s, |x| {
                    x.gone = azos_abi::error::Status::Revoked as u16;
                    x.count = 0;
                });
                ready_push(&mut t, s);
                marked = true;
                from = s + 1;
            }
            if !marked {
                continue;
            }
            told = true;
            (LAYOUT.pack(i as u32, t.generation), detach_waiters_locked(&mut t, WaiterState::Woken))
        };
        woken.wake(r);
    }
    told
}

/// The sources [`port_unbind_key`] removed: for each io_ring, its
/// packed reference and the link it stored, so the caller can clear the
/// object's side (a timer has no object side).
pub struct Unbound {
    /// `(kind, link)` of each removed source.
    pub items: [(PortSourceKind, PortLink); PORT_MAX_SOURCES],
    /// How many entries of `items` are filled.
    pub n: usize,
}

/// Remove every source of event type `event_type` (`PORT_EVENT_RING`,
/// `PORT_EVENT_RING` or `PORT_EVENT_TIMER`) bound with `user_key` from the
/// port `r` names. `Stale` for another incarnation of the port.
pub fn port_unbind_key(r: u32, event_type: u8, user_key: u64) -> Result<Unbound, PortCapError> {
    let mut out = Unbound { items: [(PortSourceKind::None, PortLink::NONE); PORT_MAX_SOURCES], n: 0 };
    let mut port = lock_live(r)?;
    let epoch = port.epoch;
    let mut from = 0;
    while let Some(s) = port.sources.next_match(from, |src| {
        src.kind != PortSourceKind::None
            && src.reserved_by == 0
            && src.kind.event_type() == event_type
            && src.user_key == user_key
    }) {
        let src = port.sources.get(s);
        if out.n < PORT_MAX_SOURCES {
            out.items[out.n] = (src.kind, PortLink { port: r, epoch, slot: s as u16 });
            out.n += 1;
        }
        free_source_locked(&mut port, s);
        from = s + 1;
    }
    Ok(out)
}

/// The earliest deadline of a timer armed on `port`, `u64::MAX` for none.
/// The port's lock held.
fn next_timer_locked(port: &Port) -> u64 {
    if port.source_count == 0 || port.copying as usize == PORT_MAX_WAITERS {
        return u64::MAX;
    }
    first_deadline(port).unwrap_or(u64::MAX)
}

/// The deadline of the timer due first.
fn first_deadline(port: &Port) -> Option<u64> {
    if port.timer_head == NIL {
        return None;
    }
    match port.sources.get(port.timer_head as usize).kind {
        PortSourceKind::Timer(d) => Some(d),
        _ => None,
    }
}

/// Is the timer due first at or before `now_ns`?
fn timer_due(port: &Port, now_ns: u64) -> bool {
    first_deadline(port).is_some_and(|d| d <= now_ns)
}

/// Take the timer due first, at `now_ns`. A one-shot timer's entry is freed;
/// a timer ended by a step reports that and is freed; a periodic one is linked
/// again at its next deadline after `now_ns`, `first + k * period`, and
/// reports how many deadlines passed since it last did. Its lock held.
fn take_timer_locked(port: &mut Held, now_ns: u64) -> PortEvent {
    let s = port.timer_head as usize;
    let src = port.sources.get(s);
    let key = src.user_key;
    let due = if let PortSourceKind::Timer(d) = src.kind { d } else { now_ns };
    let t = src.timer;
    if t.cancelled {
        free_source_locked(port, s);
        return PortEvent { key, source_type: PORT_EVENT_TIMER_CANCELLED, source_id: src.handle, code: 0, cpu: src.cpu };
    }
    if t.period_ns == 0 {
        free_source_locked(port, s);
        return PortEvent { key, source_type: PORT_EVENT_TIMER, source_id: src.handle, code: 0, cpu: src.cpu };
    }
    let periods = (now_ns.saturating_sub(due) / t.period_ns).saturating_add(1);
    let advance = periods.saturating_mul(t.period_ns);
    let next = if cfg!(feature = "port-timer-drift-canary") { now_ns.saturating_add(t.period_ns) } else { due.saturating_add(advance) };
    list_unlink(port, true, s);
    port.sources.edit(s, |x| {
        x.kind = PortSourceKind::Timer(next);
        x.timer.target = if t.clock == ClockId::KIND_MONO { 0 } else { t.target.saturating_add(advance) };
    });
    timer_link(port, s);
    let code = u16::try_from(periods).unwrap_or(u16::MAX);
    PortEvent { key, source_type: PORT_EVENT_TIMER, source_id: src.handle, code, cpu: src.cpu }
}

/// Take the event of the first entry of the ready list: a source with posts
/// (its count reset) or one that is gone (its entry freed), or a timer whose
/// deadline is at or before `now_ns` (its entry freed); a due timer and the
/// ready list take turns. One entry is visited. The port's lock held.
fn take_source_locked(port: &mut Held, now_ns: u64) -> Option<PortEvent> {
    if port.source_count == 0 {
        return None;
    }
    if cfg!(feature = "port-ready-scan-canary") {
        let _ = port.sources.next_match(0, |src| src.count != 0 || src.gone != 0);
    }
    let due = timer_due(port, now_ns);
    if due && (port.timer_turn || port.ready_head == NIL) {
        port.timer_turn = false;
        return Some(take_timer_locked(port, now_ns));
    }
    while let Some(s) = ready_pop(port) {
        let src = port.sources.get(s);
        if src.kind == PortSourceKind::None || (src.gone == 0 && src.count == 0) {
            continue;
        }
        let event = if src.gone != 0 {
            // The source is gone: its one event, then the slot is free.
            free_source_locked(port, s);
            PortEvent { key: src.user_key, source_type: PORT_EVENT_SOURCE_GONE, source_id: src.handle, code: src.gone, cpu: 0 }
        } else if src.kind == PortSourceKind::Lazy {
            let Some((row, more)) = crate::lazy_wake::take_queued() else {
                port.sources.edit(s, |x| x.count = 0);
                continue;
            };
            port.sources.edit(s, |x| {
                x.count = u16::from(more);
                x.urge = 0;
            });
            if more {
                ready_push(port, s);
            }
            PortEvent { key: src.user_key, source_type: PORT_EVENT_LAZY, source_id: u64::from(row), code: 1, cpu: 0 }
        } else {
            let code = if let PortSourceKind::Endpoint(_) = src.kind { CODE_NO_SENDERS } else { src.count };
            port.sources.edit(s, |x| {
                x.count = 0;
                x.urge = 0;
            });
            PortEvent { key: src.user_key, source_type: src.kind.event_type(), source_id: src.handle, code, cpu: src.cpu }
        };
        port.timer_turn = due;
        port.lend_taken = lend::more_urgent(port.lend_taken, src.urge);
        return Some(event);
    }
    if due {
        port.timer_turn = false;
        return Some(take_timer_locked(port, now_ns));
    }
    None
}

/// The next event of `port` at `now_ns`: a queued IRQ event or a ready
/// source, alternating between the two when both have one (see the module
/// doc). The port's lock held.
fn take_event_locked(port: &mut Held, now_ns: u64) -> Option<PortEvent> {
    let taken = if port.sources_first {
        take_source_locked(port, now_ns).map(|e| (e, true)).or_else(|| dequeue_locked(port).map(|e| (e, false)))
    } else {
        dequeue_locked(port).map(|e| (e, false)).or_else(|| take_source_locked(port, now_ns).map(|e| (e, true)))
    };
    let Some((event, from_table)) = taken else { return overflow_locked(port) };
    port.sources_first = !from_table;
    Some(event)
}

/// What a reader that drained the port is owed for the events a full queue dropped, once.
fn overflow_locked(port: &mut Port) -> Option<PortEvent> {
    if port.lost == 0 || cfg!(feature = "port-overflow-silent-canary") {
        return None;
    }
    let code = core::mem::take(&mut port.lost);
    Some(PortEvent { key: 0, source_type: PORT_EVENT_OVERFLOW, source_id: 0, code, cpu: 0 })
}

/// Events a full queue dropped since boot.
static QUEUE_DROPS: AtomicU32 = AtomicU32::new(0);

/// How many events [`queue_locked`] dropped because the queue was full.
pub fn port_queue_drops() -> u32 {
    QUEUE_DROPS.load(Ordering::Relaxed)
}

/// Append `event` to `port`'s pending queue; `false` (counted, and owed to the reader as an overflow event) when it is full. Its lock held.
#[inline]
#[must_use]
fn queue_locked(port: &mut Port, event: PortEvent) -> bool {
    queue_urging_locked(port, event, lend::NONE)
}

/// [`queue_locked`] with the urgency whoever takes this event holds ([`crate::lend`]); a dropped event keeps none.
#[inline]
#[must_use]
fn queue_urging_locked(port: &mut Port, event: PortEvent, urge: u16) -> bool {
    let held = port.pending_count.load(Ordering::Relaxed) as usize;
    if held >= PORT_MAX_SOURCES {
        QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
        port.lost = port.lost.saturating_add(1);
        return false;
    }
    let at = (port.pending_head as usize + held) % PORT_MAX_SOURCES;
    port.pending[at] = event;
    let keep = if cfg!(feature = "port-lend-queue-shared-canary") { port.pending_head as usize } else { at };
    port.pending_urge[keep] = lend::more_urgent(port.pending_urge[keep], urge);
    port.pending_count.store((held + 1) as u32, Ordering::Release);
    true
}

/// Queue an event on a port, by index, and wake the port's registered waiters
/// (after releasing the port's lock). `false` when nothing was queued: the
/// port is not live, or its queue is full (the waiters are woken then).
///
/// Must use the same `lock_irqsave()` discipline as the syscall-side
/// accessors — see the comment on `SLOTS`. The IRQ path uses
/// [`port_queue_event_bound`].
pub fn port_queue_event(port_id: u32, event: PortEvent) -> bool {
    if port_id as usize >= MAX_PORTS { return false; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let (queued, r, woken) = {
        let mut port = lock_slot(port_id as usize);
        if !port.active { return false; }
        let queued = queue_locked(&mut port, event);
        let r = LAYOUT.pack(port_id, port.generation);
        (queued, r, detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake(r);
    queued
}

/// Queue an event through a packed reference and wake the port's registered
/// waiters. `Stale` (nothing queued, nobody woken) for another incarnation;
/// `Full` when the queue had no room and the event was dropped (the waiters
/// are woken anyway, to drain it).
pub fn port_queue_event_ref(r: u32, event: PortEvent) -> Result<(), PortCapError> {
    let (queued, woken) = {
        let mut port = lock_live(r)?;
        (queue_locked(&mut port, event), detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake(r);
    if queued { Ok(()) } else { Err(PortCapError::Full) }
}

/// Kernel provider for events addressed to an existing port binding.
pub struct BoundPort;

impl azos_caps_ipc_api::BoundPortEvents for BoundPort {
    fn queue_event_bound(port: u32, epoch: u32, event: PortEvent) -> bool {
        port_queue_event_bound(port, epoch, event)
    }
}

/// The IRQ binding's delivery (`irq_bind::irq_dispatch`, IRQ context): queue
/// `event` only if the port `r` names is live **and** its slot's generation
/// was taken under `epoch`, then wake the tasks blocked on `r`. Answers
/// whether the binding named the live port ([`port_post_event_bound`] tells a
/// full queue from a gone port); `false` queues and wakes nothing.
///
/// The epoch is compared because a binding outlives its port (it is removed
/// only when its owner exits) and is not reached by `objref::sweep_index`
/// (which clears `Cap<Port>` entries in cap tables, not bindings): after that
/// slot's own wrap, a later port at the same index can draw the same
/// post-wrap generation, and only the epoch tells the two apart.
///
/// Cost in the PLIC handler: with nobody waiting, one read of the port's
/// waiter-list head inside the lock hold that queues. With `k` registered
/// waiters, `k` TID-directed wakes after the hold, each a scan of the task
/// pool that stops at the addressee plus a CAS. The first delivery detaches
/// the waiters, so further bindings of the same IRQ to the same port read the
/// gate only.
pub fn port_queue_event_bound(r: u32, epoch: u32, event: PortEvent) -> bool {
    port_post_event_bound(r, epoch, event) != PortPost::Gone
}

/// What [`port_post_event_bound`] did with an event.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortPost {
    /// On the queue.
    Queued,
    /// The port is live but its queue was full: the event is dropped and the waiters are woken.
    Full,
    /// The reference or its epoch names no live port: nothing queued, nobody woken.
    Gone,
}

/// [`port_queue_event_bound`] that says why an event did not queue.
pub fn port_post_event_bound(r: u32, epoch: u32, event: PortEvent) -> PortPost {
    let (queued, woken) = {
        let Ok(mut port) = lock_live(r) else { return PortPost::Gone };
        if port.epoch != epoch {
            return PortPost::Gone;
        }
        (queue_locked(&mut port, event), detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake(r);
    if queued { PortPost::Queued } else { PortPost::Full }
}

/// Dequeue the oldest pending event of `port`. Its lock held.
#[inline]
fn dequeue_locked(port: &mut Port) -> Option<PortEvent> {
    let count = port.pending_count.load(Ordering::Acquire);
    if count == 0 { return None; }
    let head = port.pending_head as usize;
    let event = port.pending[head];
    port.pending_head = ((head + 1) % PORT_MAX_SOURCES) as u8;
    port.pending_count.store(count - 1, Ordering::Release);
    port.lend_taken = lend::more_urgent(port.lend_taken, core::mem::take(&mut port.pending_urge[head]));
    Some(event)
}

/// Dequeue one event from a port. Returns None if no events pending.
pub fn port_poll(port_id: u32) -> Option<PortEvent> {
    if port_id as usize >= MAX_PORTS { return None; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let mut port = lock_slot(port_id as usize);
    if !port.active { return None; }
    let event = take_event_locked(&mut port, 0);
    let urge = take_lend(&mut port);
    drop(port);
    lend::lend(azos_sched::current_task_tid(), port_id as usize, urge);
    event
}

/// What the last take returned for the taker to hold ([`crate::lend`]), read once.
fn take_lend(port: &mut Port) -> u16 {
    core::mem::take(&mut port.lend_taken)
}

/// [`port_poll`] through a packed reference: `Stale` for another incarnation,
/// `Empty` when nothing is pending. No clock: only a timer armed at 0 is due.
pub fn port_poll_ref(r: u32) -> Result<PortEvent, PortCapError> {
    port_poll_ref_at(r, 0)
}

/// [`port_poll_ref`] at `now_ns` (the time counter, in nanoseconds): a timer
/// whose deadline is at or before it is due.
pub fn port_poll_ref_at(r: u32, now_ns: u64) -> Result<PortEvent, PortCapError> {
    let mut port = lock_live(r)?;
    let event = take_event_locked(&mut port, now_ns);
    let urge = take_lend(&mut port);
    drop(port);
    lend::lend(azos_sched::current_task_tid(), LAYOUT.idx(r) as usize, urge);
    event.ok_or(PortCapError::Empty)
}

fn requeue_front_locked(port: &mut Port, event: PortEvent) {
    let held = port.pending_count.load(Ordering::Relaxed) as usize;
    let kept = held.min(PORT_MAX_SOURCES - 1);
    if kept < held {
        QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
        port.lost = port.lost.saturating_add(1);
    }
    let head = (port.pending_head as usize + PORT_MAX_SOURCES - 1) % PORT_MAX_SOURCES;
    port.pending_head = head as u8;
    port.pending[head] = event;
    port.pending_urge[head] = lend::NONE;
    port.pending_count.store((kept + 1) as u32, Ordering::Release);
}
fn reserve_event(port: &mut Held, now: u64, epoch: &mut u32) -> Option<PortEvent> {
    if port.copying as usize == PORT_MAX_WAITERS {
        return None;
    }
    let event = take_event_locked(port, now)?;
    port.copying += 1;
    *epoch = port.epoch;
    Some(event)
}

/// Hand `event` to `by` (0: no thread) through `copy`. A copied interrupt event of a port that acknowledges on wait is booked to `by`: its next wait on the port acknowledges the line.
fn deliver_event(r: u32, epoch: u32, event: PortEvent, by: u32, copy: impl FnOnce(&PortEvent) -> bool) -> bool {
    let copied = copy(&event);
    let (woken, book) = {
        let Ok(mut port) = lock_live(r) else { return copied };
        if port.epoch != epoch {
            return copied;
        }
        let book = copied && by != 0 && port.ack_on_wait;
        let saturated = port.copying as usize == PORT_MAX_WAITERS;
        port.copying -= 1;
        if !copied {
            requeue_front_locked(&mut port, event);
        } else if !saturated {
            drop(port);
            if book {
                crate::irq_bind::irq_book_delivered(r, by, &event);
            }
            return true;
        }
        (detach_waiters_locked(&mut port, WaiterState::Woken), book)
    };
    woken.wake(r);
    if book {
        crate::irq_bind::irq_book_delivered(r, by, &event);
    }
    copied
}

/// Does a wait on the port `r` names acknowledge the interrupt lines it delivered?
pub fn port_acks_on_wait(r: u32) -> bool {
    ACK_PORTS.load(Ordering::Relaxed) != 0 && lock_live(r).is_ok_and(|p| p.ack_on_wait)
}

/// Poll with a fallible copy. A fault leaves the event first in line for the next reader.
pub fn port_poll_deliver(r: u32, now: u64, copy: impl FnOnce(&PortEvent) -> bool) -> Result<bool, PortCapError> {
    port_poll_deliver_to(r, 0, now, copy)
}

/// [`port_poll_deliver`] for thread `tid`, which an interrupt event it takes is booked to.
pub fn port_poll_deliver_to(r: u32, tid: u32, now: u64, copy: impl FnOnce(&PortEvent) -> bool) -> Result<bool, PortCapError> {
    let mut epoch = 0;
    let (event, urge) = {
        let mut port = lock_live(r)?;
        let event = reserve_event(&mut port, now, &mut epoch).ok_or(PortCapError::Empty)?;
        (event, take_lend(&mut port))
    };
    lend::lend(azos_sched::current_task_tid(), LAYOUT.idx(r) as usize, urge);
    Ok(deliver_event(r, epoch, event, tid, copy))
}

/// What the first half of a port wait found ([`port_wait_begin_at`]).
#[derive(Debug, PartialEq, Eq)]
pub enum PortWaitStart {
    /// An event was taken and is returned; nothing was registered.
    Event(PortEvent),
    /// Nothing was ready and the deadline had passed; nothing was registered.
    TimedOut,
    /// Nothing was ready; the caller is registered and blocks next, until the
    /// wake or `until` (nanoseconds on the time counter): the earlier of its
    /// own deadline and the port's earliest armed timer. `u64::MAX` means no
    /// deadline at all: the caller blocks on `WaitReason::Port(r)`, and on
    /// `WaitReason::Timer` otherwise (the registration records which, so the
    /// wake matches the reason).
    Registered { slot: PortWaitSlot, until: u64 },
}

/// A waiter registration made by [`port_wait_begin_at`] (the waiter's
/// task-pool slot), to hand to [`port_wait_end_at`] after the block.
#[must_use = "a registered waiter is deregistered by port_wait_end_at"]
#[derive(Debug, PartialEq, Eq)]
pub struct PortWaitSlot(u16);

/// Host-test seam for the race between the first half's check and the block:
/// called once per [`port_wait_begin_at`] that registers, after the empty
/// check. With `port-recheck-canary` it runs inside the gap the canary opens
/// between the check and the registration; without it, after the hold that
/// did both, before the caller blocks. Either way "after the check, before the
/// sleep".
#[cfg(test)]
pub static WAIT_RACE_HOOK: crate::port_link::TestHook = crate::port_link::TestHook::new();

#[cfg(test)]
fn wait_race_hook() {
    WAIT_RACE_HOOK.run(false);
}

/// First half of a wait on the port `r` names, at `now_ns`, ending at
/// `deadline_ns` (both nanoseconds on the time counter): take an event if one
/// is ready and, when none is and the deadline has not passed, register `tid`
/// as a waiter of `r` **in the same port lock hold**. An event that arrives
/// after this check — queued by an IRQ or a ring completion
/// (`port_signal`), or a destroy — finds the registration and wakes `tid` by
/// TID, which stamps a task that has not blocked yet, so its block returns at
/// once: the check and the sleep cannot be separated by a lost wakeup.
///
/// The caller blocks per `until` and then calls [`port_wait_end_at`] with the
/// slot, on every path. Answers:
/// - `Ok(Event)`: taken; nothing registered, do not block;
/// - `Ok(TimedOut)`: nothing ready and `now_ns >= deadline_ns`;
/// - `Ok(Registered)`: registered;
/// - `Err(Cap(Stale))`: `r` is not the live port at its index;
/// - `Err(Full)`: [`PORT_MAX_WAITERS`] tasks already wait on the port, or
///   `tid` has no task-pool slot (`idx_for_tid`); nothing registered, do not
///   block.
///
/// A registration still in `tid`'s slot (left by the slot's previous tenant)
/// is removed first. Call with no cap-table lock held: the caller blocks next.
pub fn port_wait_begin_at(r: u32, tid: u32, now_ns: u64, deadline_ns: u64) -> Result<PortWaitStart, PortCapError> {
    wait_begin(r, tid, now_ns, deadline_ns, take_event_locked)
}

fn wait_begin(r: u32, tid: u32, now_ns: u64, deadline_ns: u64,
    take: impl FnOnce(&mut Held, u64) -> Option<PortEvent>,
) -> Result<PortWaitStart, PortCapError> {
    // Resolved before the port's lock: `idx_for_tid` is an unlocked task-pool scan.
    let slot = match azos_sched::idx_for_tid(tid) {
        Some(s) if s < MAX_TASKS => s,
        _ => return Err(PortCapError::Full),
    };
    // A registration left by the slot's previous tenant, on whatever port.
    clear_waiter(slot);
    lend::unlend(tid, LAYOUT.idx(r) as usize);
    let mut port = lock_live(r)?;
    if let Some(event) = take(&mut port, now_ns) {
        let urge = take_lend(&mut port);
        drop(port);
        lend::lend(tid, LAYOUT.idx(r) as usize, urge);
        return Ok(PortWaitStart::Event(event));
    }
    if now_ns >= deadline_ns {
        return Ok(PortWaitStart::TimedOut);
    }
    // The canary: the check above and the registration below in two holds.
    // An event in the gap finds no waiter to wake and only sets its bit; the
    // caller then registers and sleeps past it.
    #[cfg(all(test, feature = "port-recheck-canary"))]
    let mut port = {
        drop(port);
        wait_race_hook();
        lock_live(r)?
    };
    if port.waiter_count as usize >= PORT_MAX_WAITERS {
        return Err(PortCapError::Full);
    }
    let until = deadline_ns.min(next_timer_locked(&port));
    WAITERS[slot].set(PortWaiter {
        tid,
        port: r,
        epoch: port.epoch,
        next: port.waiter_head,
        state: WaiterState::Waiting,
        timed: until != u64::MAX,
    });
    port.waiter_head = slot as u16;
    port.waiter_count += 1;
    drop(port);
    #[cfg(all(test, not(feature = "port-recheck-canary")))]
    wait_race_hook();
    Ok(PortWaitStart::Registered { slot: PortWaitSlot(slot as u16), until })
}

/// Second half of a port wait: deregister the slot [`port_wait_begin_at`]
/// returned and, in the same port lock hold, take one event at `now_ns`.
///
/// - `Ok(event)`: taken;
/// - `Err(Empty)`: the port is live and nothing is ready (another waiter
///   took the event, the wake was spurious or a timer re-arm's, the block
///   was refused, or a deadline ended it);
/// - `Err(Cap(Stale))`: the port was destroyed or released while this task
///   was registered (answered without polling); `r` no longer names the live
///   port; the port at `r` drew its generation under another epoch (a later
///   port after that slot's own wrap); or the slot does not hold `tid`'s
///   registration for `r` (nothing is touched then).
pub fn port_wait_end_at(slot: PortWaitSlot, tid: u32, r: u32, now_ns: u64) -> Result<PortEvent, PortCapError> {
    wait_end(slot, tid, r, now_ns, take_event_locked)
}

fn wait_end(slot: PortWaitSlot, tid: u32, r: u32, now_ns: u64,
    take: impl FnOnce(&mut Held, u64) -> Option<PortEvent>,
) -> Result<PortEvent, PortCapError> {
    const STALE: PortCapError = PortCapError::Cap(CapError::Stale);
    let s = slot.0 as usize;
    if s >= MAX_TASKS {
        return Err(STALE);
    }
    let w = WAITERS[s].get();
    let i = LAYOUT.idx(r) as usize;
    if w.state == WaiterState::Free || w.tid != tid || w.port != r || i >= MAX_PORTS {
        return Err(STALE);
    }
    // The port's lock first: a detach writes the state under it. The slot is
    // locked even when its port was destroyed or reused, and then only read.
    let mut port = lock_slot(i);
    let w = WAITERS[s].get();
    clear_waiter_locked(&mut port, s);
    if w.state == WaiterState::Gone {
        return Err(STALE);
    }
    if !port.active || port.generation != LAYOUT.gen(r) || LAYOUT.gen(r) == 0 || port.epoch != w.epoch {
        return Err(STALE);
    }
    let event = take(&mut port, now_ns);
    let urge = take_lend(&mut port);
    drop(port);
    lend::lend(tid, i, urge);
    event.ok_or(PortCapError::Empty)
}

/// [`port_wait_begin_at`] with no clock and no deadline, for callers that
/// block on `WaitReason::Port` and ports with no timer (the host suites).
#[cfg(test)]
pub fn port_wait_begin(r: u32, tid: u32) -> Result<PortWaitStart, PortCapError> {
    port_wait_begin_at(r, tid, 0, u64::MAX)
}

/// [`port_wait_end_at`] with no clock (only a timer armed at 0 is due).
pub fn port_wait_end(slot: PortWaitSlot, tid: u32, r: u32) -> Result<PortEvent, PortCapError> {
    port_wait_end_at(slot, tid, r, 0)
}

/// A wait on the port `r` names that ends at `deadline_ns` (absolute,
/// nanoseconds on the time counter; `u64::MAX` for none, any instant already
/// passed for a poll), for `SYS_PORT_WAIT`.
///
/// Loops [`port_wait_begin_at`] / `block(until)` / [`port_wait_end_at`] until
/// an event is taken or the deadline passes. `block` receives `None` to block
/// on `WaitReason::Port(r)`, `Some(until)` to block on `WaitReason::Timer`
/// until that instant, and answers whether the scheduler **refused** the block
///. `now` reads the time counter in nanoseconds. The number of turns is not bounded: every turn is a
/// block, and the deadline bounds them. Answers:
/// - `Ok(Some(event))`: taken;
/// - `Ok(None)`: the deadline passed with nothing ready;
/// - `Err(Refused)`: a block was refused (preemption disabled) and nothing was
///   ready after it: answered at once instead of spinning to the deadline;
/// - `Err(Cap(Stale))`: `r` is not the live port, or the port was destroyed or
///   released while the caller was registered; answered at once;
/// - `Err(Full)`: no room to register ([`port_wait_begin_at`]); nothing blocked.
pub fn port_wait_until_ref(
    r: u32,
    tid: u32,
    deadline_ns: u64,
    now: impl Fn() -> u64,
    block: impl FnMut(Option<u64>) -> bool,
) -> Result<Option<PortEvent>, PortCapError> {
    wait_until(r, tid, deadline_ns, now, block, take_event_locked)
}

/// Wait for an event and retain it on the port if the copy fails.
pub fn port_wait_deliver(
    r: u32, tid: u32, deadline_ns: u64, now: impl Fn() -> u64,
    block: impl FnMut(Option<u64>) -> bool, copy: impl FnOnce(&PortEvent) -> bool,
) -> Result<Option<bool>, PortCapError> {
    let mut epoch = 0;
    let event = wait_until(r, tid, deadline_ns, now, block, |port, now| reserve_event(port, now, &mut epoch))?;
    Ok(event.map(|e| deliver_event(r, epoch, e, tid, copy)))
}

fn wait_until(
    r: u32,
    tid: u32,
    deadline_ns: u64,
    now: impl Fn() -> u64,
    mut block: impl FnMut(Option<u64>) -> bool,
    mut take: impl FnMut(&mut Held, u64) -> Option<PortEvent>,
) -> Result<Option<PortEvent>, PortCapError> {
    loop {
        match wait_begin(r, tid, now(), deadline_ns, &mut take)? {
            PortWaitStart::Event(event) => return Ok(Some(event)),
            PortWaitStart::TimedOut => return Ok(None),
            PortWaitStart::Registered { slot, until } => {
                let refused = block(if until == u64::MAX { None } else { Some(until) });
                match wait_end(slot, tid, r, now(), &mut take) {
                    Ok(event) => return Ok(Some(event)),
                    Err(PortCapError::Empty) if refused => return Err(PortCapError::Refused),
                    Err(PortCapError::Empty) => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

/// Check if a port has pending events: a queued IRQ event, an overflow notice or a pending
/// io_ring source (timers need a clock and are not counted).
pub fn port_has_events(port_id: u32) -> bool {
    if port_id as usize >= MAX_PORTS { return false; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let port = lock_slot(port_id as usize);
    port.active
        && (port.pending_count.load(Ordering::Relaxed) > 0 || port.lost != 0 || port.ready_head != NIL)
}

/// Release every port owned by `tid` — task-exit hook (IPC-3).
///
/// **WHY this exists (IPC-3):** the port table is a fixed `MAX_PORTS`-entry BSS
/// table and nothing ever reclaimed it. `task_release_all` called only
/// `handle_revoke_all`, `cap_store::reset` and `memobj_release_all`, so a task
/// that died holding a port burned that slot for the life of the board:
/// `port_create` scans for `!active` and simply starts returning `None`.
/// There is no diagnostic for that — a robot that has restarted a crashing
/// driver `MAX_PORTS` times silently loses the ability to create event ports
/// at all.
///
/// It also bounds an inheritance hazard. `owner_task` holds a **TID**. TIDs are
/// monotone and a value is reissued only after `NEXT_TID` wraps at 2^32 (see
/// `cap_store.rs`'s module doc), so a dead task's port left active would be
/// inherited — bound sources and the opaque `user_key`s the original owner
/// used to correlate events included — only by the task that draws that TID
/// after the wrap.
///
/// Freeing the slot clears its generation (`Port::empty()`), so a `Cap<Port>`
/// or IRQ binding naming one of these ports answers `Stale` / is dropped from
/// here on.
///
/// **Waiters.** The dying task's own registration, if one is left, is removed
/// first. The exit hook runs on the dying task's own context
/// (`scheduler::task_exit_with_code`), outside `SYS_PORT_WAIT`, whose
/// [`port_wait_until_ref`] deregisters on every return, so none is left on the paths
/// in the tree; the
/// removal keeps a registration from outliving its task however it exits.
/// The waiters of each port freed here are detached as gone and woken, as
/// [`port_destroy`] does: they are other tasks holding a capability to the
/// port, and none is left asleep on a freed reference.
///
/// Cost: exit path only. One read of the hints of each of the `MAX_PORTS`
/// slots, one lock hold per port the task owns (its waiters woken after the
/// hold), plus one `idx_for_tid` scan and hold for the dying task's own
/// registration. Nothing added to `port_poll`.
pub fn port_release_all(tid: u32) {
    if let Some(slot) = azos_sched::idx_for_tid(tid) {
        if slot < MAX_TASKS {
            let w = WAITERS[slot].get();
            if w.state != WaiterState::Free && w.tid == tid {
                clear_waiter(slot);
            }
        }
    }
    for i in 0..MAX_PORTS {
        // `owner_task` is a TID widened to `usize` (`port_create(tid as usize)`
        // at every call site, `port_create_cap` here included). Compare in `usize` so the `usize::MAX`
        // "unowned" sentinel can never alias a real u32 TID.
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_LIVE == 0
            || SLOTS[i].owner.load(Ordering::Relaxed) != tid as usize
        {
            continue;
        }
        let (r, gone) = {
            let mut port = lock_slot(i);
            if !(port.active && port.owner_task == tid as usize) {
                continue;
            }
            let r = LAYOUT.pack(i as u32, port.generation);
            let gone = detach_waiters_locked(&mut port, WaiterState::Gone);
            clear_port_locked(&mut port);
            (r, gone)
        };
        gone.wake(r);
    }
    let tag = tid.wrapping_add(1);
    if tag == 0 {
        return;
    }
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & (HINT_LIVE | HINT_SOURCES) != HINT_LIVE | HINT_SOURCES {
            continue;
        }
        let mut port = lock_slot(i);
        if !port.active {
            continue;
        }
        let mut from = 0;
        while let Some(s) = port.sources.next_match(from, |src| src.reserved_by == tag && src.gone == 0) {
            free_source_locked(&mut port, s);
            from = s + 1;
        }
    }
}

/// Get the owner task of a port.
pub fn port_owner(port_id: u32) -> usize {
    if port_id as usize >= MAX_PORTS { return usize::MAX; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    lock_slot(port_id as usize).owner_task
}

// ──────────────────────────────────────────────────────────────────────────
// Cap<Port> typed wrappers
// ──────────────────────────────────────────────────────────────────────────
//
// Mirrors the pattern established by `channel_send_cap` in W3:
// the typed entry validates the cap against the calling task's
// `CapTable`, then resolves the packed reference it stores inside the
// pool lock that does the work.

/// Errors returned by the typed `port_*_cap` functions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortCapError {
    /// Capability dereference failed (stale, wrong kind, missing perms). A
    /// reference to a destroyed or reused port is `Cap(Stale)`.
    Cap(crate::cap::CapError),
    /// Underlying port slot is full / port slot table exhausted.
    Full,
    /// No events pending for receive.
    Empty,
    /// Port doesn't exist or isn't active.
    Closed,
    /// The scheduler refused to block the waiter (K-C29: preemption disabled
    /// on its hart) and nothing was ready: `Busy` from 604.
    Refused,
}

impl From<crate::cap::CapError> for PortCapError {
    fn from(e: crate::cap::CapError) -> Self {
        Self::Cap(e)
    }
}

/// Typed `port_create`: allocates a port and mints a `Cap<Port>`
/// into the calling task's cap-table with `RW` permissions.
///
/// Returns the cap handle on success, or `None` if the port table (or every
/// remaining slot) is full, or the cap-table is full.
///
/// **A refused grant destroys the port it was for.** The port is allocated
/// first, so a full cap table used to leave it allocated and owned with no
/// capability anywhere to reach it — one leaked slot per call, and the port
/// table is machine-wide. `sys_shm_create_typed` and
/// `sys_ioring_create_typed` already roll back this way.
///
/// The capability stores the packed `(index, generation)`, minted through
/// `objref::grant_packed`. Must not be called with a cap-table lock held.
pub fn port_create_cap(tid: u32) -> Option<crate::cap::Cap<crate::cap::targets::Port>> {
    port_create_cap_with(tid, false)
}

/// [`port_create_cap`] for a port whose waits acknowledge the interrupt lines they delivered (`ack_on_wait`).
pub fn port_create_cap_with(tid: u32, ack_on_wait: bool) -> Option<crate::cap::Cap<crate::cap::targets::Port>> {
    // `RW_DELEGATE`: the creator may copy and gift its own port.
    create_granted(tid, ack_on_wait, |r| objref::grant_packed::<crate::cap::targets::Port>(tid, CapPerms::RW_DELEGATE, r))
}

/// Create a port for `tid`, then `grant` its reference. A refused grant destroys the port it drew, and only that incarnation.
fn create_granted(
    tid: u32,
    ack_on_wait: bool,
    grant: impl FnOnce(u32) -> Option<crate::cap::Cap<crate::cap::targets::Port>>,
) -> Option<crate::cap::Cap<crate::cap::targets::Port>> {
    let (r, epoch) = create_core_with(tid as usize, ack_on_wait)?;
    let cap = grant(r);
    if cap.is_none() {
        let _ = destroy_in_epoch(r, Some(epoch));
    }
    cap
}

/// Typed `port_poll`: validates the cap (requires `READ`) and dequeues one
/// event; the port's generation is compared inside the port lock hold that
/// dequeues.
pub fn port_poll_cap(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Port>,
) -> Result<PortEvent, PortCapError> {
    port_poll_cap_at(table, cap, 0, azos_abi::invoke::PORT_POLL)
}

/// [`port_poll_cap`] at `now_ns` (nanoseconds on the time counter): a timer
/// source due at or before it fires. `op` is the op the poll performs
/// (`PORT_POLL`): it discharges an `OP_MASK` caveat of the capability.
pub fn port_poll_cap_at(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Port>,
    now_ns: u64,
    op: u16,
) -> Result<PortEvent, PortCapError> {
    let r = table.get_op(cap, CapPerms::READ, op)?;
    port_poll_ref_at(r, now_ns)
}

/// Typed `port_destroy`: validates the cap (requires `WRITE`), frees the
/// port slot, **and revokes the cap**.
///
/// **WHY the revoke is here (W3-F5):** `port_create` allocates the
/// first free index, and destroying a port does not touch the *cap table*
/// slot's generation — which is the only thing `CapTable::get` validates.
/// So a cap left live after its port is destroyed kept dereferencing to the
/// same integer id, and the next `port_create` by any task handed that id
/// straight back out. Since handles are generation-stamped the port's own generation refuses
/// such a cap in every table; the revoke still frees the caller's slot, and it
/// is applied for a `Stale` answer too (the capability names nothing).
///
/// **Not contained.** Destroying is a release, so it resolves through
/// `CapTable::get_op_uncontained`: it still needs `WRITE`, and it stays live
/// while degraded-mode containment is armed, the way closing a socket does.
/// The untyped `SYS_PORT_UNBIND` it paired with was
/// retired with the move to generation-stamped handles. `op` is the op the call performs
/// (`PORT_DESTROY`): it discharges an `OP_MASK` caveat.
pub fn port_destroy_cap(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::Port>,
    op: u16,
) -> Result<(), PortCapError> {
    let r = table.get_op_uncontained(cap, CapPerms::WRITE, op)?;
    let destroyed = port_destroy_ref(r);
    table.delete(cap);
    destroyed
}

/// Wipe the port table and its per-slot generation sources. Host-test hygiene
/// only — the suite shares one static port table. Never built into the kernel: a
/// reachable "destroy every port on the board" entry point is the DoS
/// a port's capability exists to prevent.
#[cfg(test)]
pub fn __port_reset_for_tests() {
    CAP_BOUND.store(0, Ordering::Relaxed);
    QUEUE_DROPS.store(0, Ordering::Relaxed);
    DOMAIN_BOUND.store(0, Ordering::Relaxed);
    STEP_TIMERS.store(0, Ordering::Relaxed);
    let mut gens = CREATE.lock_irqsave();
    for i in 0..MAX_PORTS {
        let mut port = lock_slot(i);
        *port = Port::empty();
        port.publish();
        gens.next_gen[i] = 1;
        gens.epoch[i] = 0;
    }
    for w in WAITERS.iter() {
        w.set(PortWaiter::empty());
    }
    for f in BELL_FILTER.iter() {
        f.store(0, Ordering::Relaxed);
    }
    table::reset_pool();
}

/// Most sources one port holds in this build while the pool is untouched (host tests).
#[cfg(test)]
pub fn __table_room_for_tests() -> usize {
    let pooled = PORT_MAX_SOURCES + table::POOL_CHUNKS * table::CHUNK;
    if pooled < PORT_SOURCES_CAP {
        pooled
    } else {
        PORT_SOURCES_CAP
    }
}

/// Fast-forward slot `i`'s own generation source, so a host test reaches its
/// wrap without `LAYOUT.gen_max()` create/destroy cycles at that index.
#[cfg(test)]
pub fn __port_set_next_gen_for_tests(i: usize, next_gen: u32) {
    CREATE.lock_irqsave().next_gen[i] = next_gen;
}

/// The generation stamped in slot `port_id` (host tests).
#[cfg(test)]
pub fn __port_generation_for_tests(port_id: u32) -> u32 {
    lock_slot(port_id as usize).generation
}

#[cfg(test)]
#[path = "port/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "port/timer_tests.rs"]
mod timer_tests;
