// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generation alone collides after a slot wraps. `epoch` separates two incarnations that drew the same generation, because bindings and waiters are not cleared by `sweep_index`.
//! A waiter is registered in the same lock hold as the empty poll, and a wake stamps a waiter that has not blocked yet, so an event between the poll and the block is not lost.
//! A full IRQ queue drops the delivery and still wakes. An io_ring event is one coalesced edge. A completion after the take sets the bit again, so the drain cannot lose one.
//! Doorbell wakes are filtered by a per-region count, so a word no doorbell names takes no lock. Clear-tid and robust wakes ring none. A full pressure queue drops the newest. A domain-death event rides in the slot and is not dropped.
//! IRQ events and table sources alternate, or one class starves the other.

use crate::cap::ty;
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

/// Also the IRQ queue depth. A source slot is a `u8`.
pub const PORT_MAX_SOURCES: usize = azos_limits::MAX_PORT_SOURCES;
const _: () = assert!(PORT_MAX_SOURCES >= 2 && PORT_MAX_SOURCES <= 64);

// `PortEvent::source_type` values (`azos_abi::syscall_nr`, their one home):
// an io_ring, an IRQ (the value `irq_bind` writes), a timer, an
// endpoint's no-senders and call notices, a source that is gone, a
// Domain's change of memory pressure.
pub use azos_abi::syscall_nr::{
    PORT_EVENT_CALLS, PORT_EVENT_CALL_NOTICE, PORT_EVENT_DOORBELL, PORT_EVENT_IRQ, PORT_EVENT_NO_SENDERS,
    PORT_EVENT_LAZY, PORT_EVENT_PRESSURE, PORT_EVENT_RING, PORT_EVENT_SOURCE_GONE, PORT_EVENT_TIMER,
};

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
    /// A PLIC IRQ number. Only the untyped [`port_bind`] stores it; the typed
    /// bind keeps IRQ bindings in `irq_bind`, which queues events instead.
    Irq(u32),
    /// An absolute deadline, in nanoseconds on the time counter.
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
        }
    }
}

/// A source bound to a port.
#[derive(Clone, Copy)]
pub struct PortSource {
    pub kind: PortSourceKind,
    pub user_key: u64,    // opaque key returned with events
    /// An io_ring source has something to report (see the module
    /// doc, "Sources").
    pub pending: bool,
    /// The capability handle the source was bound with, reported as the
    /// event's `source_id` (0 for a timer).
    pub handle: u32,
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
}

pub use azos_caps_ipc_api::PortEvent;

/// Kernel state for one port.
pub struct Port {
    pub sources: [PortSource; PORT_MAX_SOURCES],
    /// Occupied entries of `sources` (kind not `None`).
    pub source_count: usize,
    /// The source-table slot the next scan starts from.
    pub cursor: u8,
    /// The next delivery tries the source table before the IRQ queue: set
    /// after a queued event was delivered, cleared after a source's was.
    pub sources_first: bool,
    pub owner_task: usize,
    /// The Domain the port's record was charged to at create (`KmemClass::Port`).
    pub kmem_key: u32,
    pub active: bool,
    /// Pending events (written by wake, read by port_wait).
    pub pending: [PortEvent; PORT_MAX_SOURCES],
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
}

/// A free source-table entry.
const EMPTY_SRC: PortSource = PortSource {
    kind: PortSourceKind::None,
    user_key: 0,
    pending: false,
    handle: 0,
    binder: 0,
    gone: 0,
};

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

/// Sources of `port` bound through a capability.
fn cap_bound_in(port: &Port) -> usize {
    port.sources.iter().filter(|s| s.kind != PortSourceKind::None && s.binder != 0).count()
}

/// Clear a port (`Port::empty()`), keeping [`CAP_BOUND`] exact. Its lock held.
fn clear_port_locked(port: &mut Held) {
    let n = cap_bound_in(port);
    if n != 0 {
        CAP_BOUND.fetch_sub(n, Ordering::Relaxed);
    }
    for s in 0..PORT_MAX_SOURCES {
        let kind = port.sources[s].kind;
        count_bell_locked(port, kind, false);
        if let PortSourceKind::Domain(_) = kind {
            DOMAIN_BOUND.fetch_sub(1, Ordering::Relaxed);
        }
    }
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
            sources: [EMPTY_SRC; PORT_MAX_SOURCES],
            source_count: 0,
            cursor: 0,
            sources_first: false,
            owner_task: usize::MAX,
            kmem_key: 0,
            active: false,
            pending: [EMPTY_EVT; PORT_MAX_SOURCES],
            pending_count: AtomicU32::new(0),
            copying: 0,
            generation: 0,
            epoch: 0,
            waiter_head: NO_WAITER,
            waiter_count: 0,
            bells: 0,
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
        Self { port: SpinLock::new(Port::empty()), hints: AtomicU32::new(0), owner: AtomicUsize::new(usize::MAX) }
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
/// ran out under a passive server (`azos_sched::rt::flush_timeout`, from the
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

pub fn port_create(owner_task: usize) -> Option<u32> {
    create_core(owner_task).map(|(r, _)| LAYOUT.idx(r))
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
    // The port's record is kernel memory kept for the creator's Domain: charged
    // before the table lock (a refusal writes a decision record) and given back
    // when the slot is cleared, or here if no slot is taken.
    let key = crate::cap_store::domain_key_of(owner_task as u32);
    if !crate::cap_store::kmem_charge(key, crate::cap_store::KMEM_PORT, PORT_KMEM_BYTES) {
        return None;
    }
    let made = create_slot(owner_task, key);
    if made.is_none() {
        crate::cap_store::kmem_discharge(key, crate::cap_store::KMEM_PORT, PORT_KMEM_BYTES);
    }
    made
}

/// Kernel memory a port keeps for its creator's Domain.
const PORT_KMEM_BYTES: u64 = core::mem::size_of::<Port>() as u64;

fn create_slot(owner_task: usize, kmem_key: u32) -> Option<(u32, u32)> {
    // Two passes at most: the second runs only after this call's own
    // per-slot wrap sweep finishes.
    for _ in 0..2 {
        let mut gens = CREATE.lock_irqsave();
        // Counted under the lock every create takes. Checking the quota and
        // then creating would let two of a task's own threads both pass the
        // check and both allocate, which is the bug one level down. Same rule
        // and same reasoning as `socket_create`'s quota. A destroy racing the
        // count only ever lowers it.
        let held = SLOTS
            .iter()
            .filter(|s| s.hints.load(Ordering::Acquire) & HINT_LIVE != 0 && s.owner.load(Ordering::Relaxed) == owner_task)
            .count();
        if held >= MAX_PORTS_PER_TASK {
            return None;
        }
        // `next_gen[i] != 0` excludes a slot this call has marked mid-sweep.
        let slot = (0..MAX_PORTS)
            .find(|&i| SLOTS[i].hints.load(Ordering::Acquire) & HINT_LIVE == 0 && gens.next_gen[i] != 0)?;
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
/// an event or a destroy from waking anyone. (Before the registry each of
/// them ran `wake_by_port`'s sweep of all `MAX_TASKS` slots.)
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
    let gone = {
        let mut port = lock_live(r)?;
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
    insert_source_locked(&mut port, kind, user_key, 0, 0).is_some()
}

/// [`port_bind`] through a packed reference: `Stale` for another incarnation,
/// `Full` when the port already has `PORT_MAX_SOURCES` sources.
pub fn port_bind_ref(r: u32, kind: PortSourceKind, user_key: u64) -> Result<(), PortCapError> {
    let mut port = lock_live(r)?;
    insert_source_locked(&mut port, kind, user_key, 0, 0)
        .map(|_| ())
        .ok_or(PortCapError::Full)
}

/// Store a source in the first free slot of `port`'s table; its index, or
/// `None` when every slot is taken. The port's lock held.
fn insert_source_locked(port: &mut Held, kind: PortSourceKind, user_key: u64, handle: u32, binder: u16) -> Option<usize> {
    let s = port.sources.iter().position(|src| src.kind == PortSourceKind::None)?;
    port.sources[s] = PortSource { kind, user_key, pending: false, handle, binder, gone: 0 };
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

/// Free source slot `s` of `port`. Its lock held.
fn free_source_locked(port: &mut Held, s: usize) {
    if port.sources[s].kind != PortSourceKind::None {
        if port.sources[s].binder != 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        }
        let kind = port.sources[s].kind;
        count_bell_locked(port, kind, false);
        if let PortSourceKind::Domain(_) = kind {
            DOMAIN_BOUND.fetch_sub(1, Ordering::Relaxed);
        }
        port.sources[s] = EMPTY_SRC;
        port.source_count -= 1;
        port.publish();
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
pub fn port_bind_object(r: u32, kind: PortSourceKind, handle: u32, user_key: u64) -> Result<(PortLink, bool), PortCapError> {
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
    r: u32, kind: PortSourceKind, handle: u32, user_key: u64, binder: Option<usize>,
) -> Result<(PortLink, bool), PortCapError> {
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let mut port = lock_live(r)?;
    let epoch = port.epoch;
    let link = |s: usize| PortLink { port: r, epoch, slot: s as u8 };
    if let Some(s) = port.sources.iter().position(|src| src.kind == kind && src.gone == 0) {
        let old = port.sources[s].binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        port.sources[s].user_key = user_key;
        port.sources[s].handle = handle;
        port.sources[s].binder = binder;
        return Ok((link(s), false));
    }
    let s = insert_source_locked(&mut port, kind, user_key, handle, binder).ok_or(PortCapError::Full)?;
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
                (Object::Region(r), PortSourceKind::Doorbell { obj, .. }) => r == obj,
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
        for s in 0..PORT_MAX_SOURCES {
            let src = port.sources[s];
            if src.kind == PortSourceKind::None || src.binder != from {
                continue;
            }
            if kind.is_some_and(|k| !k.names(src.kind)) {
                continue;
            }
            if to != 0 {
                port.sources[s].binder = to;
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
    if port.epoch != link.epoch || s >= PORT_MAX_SOURCES || port.sources[s].kind != kind
        || port.sources[s].gone != 0
    {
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
    let woken = {
        let Some((mut port, s)) = lock_link(link, kind) else { return false };
        port.sources[s].pending = true;
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(link.port);
    true
}

/// [`port_signal`] for io_ring `ring_ref` (its packed reference): a pass wrote
/// at least one completion (`io_ring.rs`, after the claim is released).
pub fn port_signal_ring(link: PortLink, ring_ref: u32) -> bool {
    port_signal(link, PortSourceKind::Ring(ring_ref))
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
        port.sources[s].gone = code.max(1);
        port.sources[s].pending = false;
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
/// scheduler's pick and tick post a call's timeout notice through it.
pub fn port_post_notice(link: PortLink, kind: PortSourceKind, source_type: u8, code: u16, id: u32) -> bool {
    if link.is_none() {
        return false;
    }
    let (queued, woken) = {
        let Some((mut port, s)) = lock_link(link, kind) else { return false };
        let key = port.sources[s].user_key;
        let queued = queue_locked(&mut port, PortEvent { key, source_type, source_id: id, code, cpu: 0 });
        (queued, detach_waiters_locked(&mut port, WaiterState::Woken))
    };
    woken.wake(link.port);
    queued
}

/// [`port_source_gone`] for a source that has no slot of its own: an IRQ
/// binding (`irq_bind`) to the port `r` names, under `epoch`, removed because
/// its owner exited. A gone slot is added for it (`key`, `handle` = the
/// line), so the event is not lost; with the table full it is queued
/// instead, as the line's own events are. `false` when the port is gone, or
/// the table and the queue are both full.
pub fn port_post_gone(r: u32, epoch: u32, kind: PortSourceKind, key: u64, handle: u32, code: u16) -> bool {
    if !azos_limits::IPC_PORT_NOTICES || CANARY_NO_VANISH.load(Ordering::Relaxed) {
        return false;
    }
    let (posted, woken) = {
        let Ok(mut port) = lock_live(r) else { return false };
        if port.epoch != epoch {
            return false;
        }
        let posted = match insert_source_locked(&mut port, kind, key, handle, 0) {
            Some(s) => {
                port.sources[s].gone = code.max(1);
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

/// Arm (or re-arm) the timer source keyed `user_key` on the port `r` names, to
/// fire at `deadline_ns` (absolute, nanoseconds on the time counter). A timer
/// already armed with that key gets the new deadline; otherwise a free slot
/// takes it (`Full` when there is none).
///
/// The port's registered waiters are detached and woken: each computed the
/// deadline its sleep ends at from the timers armed when it registered, and
/// goes round to compute it again.
pub fn port_arm_timer(r: u32, user_key: u64, deadline_ns: u64) -> Result<(), PortCapError> {
    let woken = {
        let mut port = lock_live(r)?;
        let armed = port.sources.iter().position(|src| {
            matches!(src.kind, PortSourceKind::Timer(_)) && src.user_key == user_key
        });
        match armed {
            Some(s) => port.sources[s].kind = PortSourceKind::Timer(deadline_ns),
            None => {
                insert_source_locked(&mut port, PortSourceKind::Timer(deadline_ns), user_key, 0, 0)
                    .ok_or(PortCapError::Full)?;
            }
        }
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(r);
    Ok(())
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
    r: u32, obj: u32, offset: u32, handle: u32, user_key: u64, binder: Option<usize>,
) -> Result<(), PortCapError> {
    let kind = PortSourceKind::Doorbell { obj, offset };
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let mut t = lock_live(r)?;
    if let Some(s) = t.sources.iter().position(|src| src.kind == kind && src.gone == 0) {
        let old = t.sources[s].binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        let src = &mut t.sources[s];
        src.user_key = user_key;
        src.handle = handle;
        src.binder = binder;
        return Ok(());
    }
    if cfg!(feature = "port-bells-shared-canary")
        && BELL_FILTER.iter().map(|f| f.load(Ordering::Relaxed) as usize).sum::<usize>() >= PORT_MAX_SOURCES
    {
        return Err(PortCapError::Full);
    }
    insert_source_locked(&mut t, kind, user_key, handle, binder).ok_or(PortCapError::Full)?;
    Ok(())
}

/// Bind the end of the Domain `domain` to the port `r` names, with `user_key`,
/// through the capability `handle` held in cap-table slot `binder`: a slot of
/// the port's own table. A Domain already bound to this port gets the new key
/// and handle. `Stale` for another incarnation of the port, `Full` when the
/// port's table has no room.
pub fn port_bind_domain(
    r: u32, domain: u32, handle: u32, user_key: u64, binder: Option<usize>,
) -> Result<(), PortCapError> {
    let kind = PortSourceKind::Domain(domain);
    let binder = binder.map_or(0u16, |b| (b as u16).wrapping_add(1));
    let mut t = lock_live(r)?;
    if let Some(s) = t.sources.iter().position(|src| src.kind == kind && src.gone == 0) {
        let old = t.sources[s].binder;
        if old != 0 && binder == 0 {
            CAP_BOUND.fetch_sub(1, Ordering::Relaxed);
        } else if old == 0 && binder != 0 {
            CAP_BOUND.fetch_add(1, Ordering::Relaxed);
        }
        let src = &mut t.sources[s];
        src.user_key = user_key;
        src.handle = handle;
        src.binder = binder;
        return Ok(());
    }
    insert_source_locked(&mut t, kind, user_key, handle, binder).ok_or(PortCapError::Full)?;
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
            if !port.active || !port.sources.iter().any(|src| src.kind == kind && src.gone == 0) {
                continue;
            }
            for s in 0..PORT_MAX_SOURCES {
                let src = port.sources[s];
                if src.kind != kind || src.gone != 0 {
                    continue;
                }
                let epeerdied = azos_abi::error::Status::PeerDied as u16;
                if cfg!(feature = "domain-gone-queued-canary") {
                    // The notice joins the bounded queue, where a full one drops it.
                    let event = PortEvent {
                        key: src.user_key, source_type: PORT_EVENT_SOURCE_GONE, source_id: code as u32,
                        code: epeerdied, cpu: 0,
                    };
                    let _ = queue_locked(&mut port, event);
                    free_source_locked(&mut port, s);
                } else {
                    port.sources[s].gone = epeerdied;
                    port.sources[s].handle = code as u32;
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
/// bind whose capability went meanwhile). Nothing for a stale `r`.
pub fn port_unbind_kind(r: u32, kind: PortSourceKind) {
    let Ok(mut t) = lock_live(r) else { return };
    // A slot already gone holds an event not yet taken, and is not the bind
    // being undone.
    if let Some(s) = t.sources.iter().position(|src| src.kind == kind && src.gone == 0) {
        free_source_locked(&mut t, s);
    }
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
    for i in 0..MAX_PORTS {
        if SLOTS[i].hints.load(Ordering::Acquire) & HINT_BELLS == 0 {
            continue;
        }
        let (r, woken) = {
            let mut t = lock_slot(i);
            if !t.active || t.bells == 0 || !t.sources.iter().any(|src| src.kind == kind && src.gone == 0) {
                continue;
            }
            for src in t.sources.iter_mut().filter(|src| src.kind == kind && src.gone == 0) {
                src.pending = true;
            }
            (LAYOUT.pack(i as u32, t.generation), detach_waiters_locked(&mut t, WaiterState::Woken))
        };
        woken.wake(r);
    }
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
    for s in 0..PORT_MAX_SOURCES {
        let src = port.sources[s];
        if src.kind != PortSourceKind::None
            && src.kind.event_type() == event_type
            && src.user_key == user_key
        {
            out.items[out.n] = (src.kind, PortLink { port: r, epoch, slot: s as u8 });
            out.n += 1;
            free_source_locked(&mut port, s);
        }
    }
    Ok(out)
}

/// The earliest deadline of a timer armed on `port`, `u64::MAX` for none.
/// The port's lock held.
fn next_timer_locked(port: &Port) -> u64 {
    if port.source_count == 0 || port.copying as usize == PORT_MAX_WAITERS {
        return u64::MAX;
    }
    let mut next = u64::MAX;
    for src in port.sources.iter() {
        if let PortSourceKind::Timer(d) = src.kind {
            next = next.min(d);
        }
    }
    next
}

/// Take the event of the first ready source-table entry at or after the
/// cursor: a pending io_ring (its bit cleared) or a timer whose
/// deadline is at or before `now_ns` (its slot freed). The port's lock held.
fn take_source_locked(port: &mut Held, now_ns: u64) -> Option<PortEvent> {
    if port.source_count == 0 {
        return None;
    }
    let start = port.cursor as usize;
    for k in 0..PORT_MAX_SOURCES {
        let s = (start + k) % PORT_MAX_SOURCES;
        let src = port.sources[s];
        let ready = src.kind != PortSourceKind::None && src.gone != 0 || match src.kind {
            PortSourceKind::Ring(_)
            | PortSourceKind::Endpoint(_)
            | PortSourceKind::Calls(_)
            | PortSourceKind::Doorbell { .. } => src.pending,
            PortSourceKind::Timer(d) => d <= now_ns,
            PortSourceKind::Irq(_) | PortSourceKind::Domain(_) | PortSourceKind::None => false,
        };
        if !ready {
            continue;
        }
        let event = if src.gone != 0 {
            // The source's last event: it is gone, and so is its slot.
            PortEvent { key: src.user_key, source_type: PORT_EVENT_SOURCE_GONE, source_id: src.handle, code: src.gone, cpu: 0 }
        } else {
            let code = if let PortSourceKind::Endpoint(_) = src.kind { CODE_NO_SENDERS } else { 0 };
            PortEvent { key: src.user_key, source_type: src.kind.event_type(), source_id: src.handle, code, cpu: 0 }
        };
        if src.gone != 0 || matches!(src.kind, PortSourceKind::Timer(_)) {
            free_source_locked(port, s);
        } else {
            port.sources[s].pending = false;
        }
        port.cursor = ((s + 1) % PORT_MAX_SOURCES) as u8;
        return Some(event);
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
    let (event, from_table) = taken?;
    port.sources_first = !from_table;
    Some(event)
}

/// Events a full queue dropped since boot.
static QUEUE_DROPS: AtomicU32 = AtomicU32::new(0);

/// How many events [`queue_locked`] dropped because the queue was full.
pub fn port_queue_drops() -> u32 {
    QUEUE_DROPS.load(Ordering::Relaxed)
}

/// Append `event` to `port`'s pending queue; `false` (counted) when it is full. Its lock held.
#[inline]
#[must_use]
fn queue_locked(port: &mut Port, event: PortEvent) -> bool {
    let idx = port.pending_count.load(Ordering::Relaxed) as usize;
    if idx >= PORT_MAX_SOURCES {
        QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    port.pending[idx] = event;
    port.pending_count.store((idx + 1) as u32, Ordering::Release);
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
    let event = port.pending[0];
    // Shift remaining events down
    for i in 1..count as usize {
        port.pending[i - 1] = port.pending[i];
    }
    port.pending_count.store(count - 1, Ordering::Release);
    Some(event)
}

/// Dequeue one event from a port. Returns None if no events pending.
pub fn port_poll(port_id: u32) -> Option<PortEvent> {
    if port_id as usize >= MAX_PORTS { return None; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let mut port = lock_slot(port_id as usize);
    if !port.active { return None; }
    take_event_locked(&mut port, 0)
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
    take_event_locked(&mut port, now_ns).ok_or(PortCapError::Empty)
}

fn requeue_front_locked(port: &mut Port, event: PortEvent) {
    let kept = (port.pending_count.load(Ordering::Relaxed) as usize).min(PORT_MAX_SOURCES - 1);
    port.pending.copy_within(0..kept, 1);
    port.pending[0] = event;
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

fn deliver_event(r: u32, epoch: u32, event: PortEvent, copy: impl FnOnce(&PortEvent) -> bool) -> bool {
    let copied = copy(&event);
    let woken = {
        let Ok(mut port) = lock_live(r) else { return copied };
        if port.epoch != epoch {
            return copied;
        }
        let saturated = port.copying as usize == PORT_MAX_WAITERS;
        port.copying -= 1;
        if !copied {
            requeue_front_locked(&mut port, event);
        } else if !saturated {
            return true;
        }
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(r);
    copied
}

/// Poll with a fallible copy. A fault leaves the event first in line for the next reader.
pub fn port_poll_deliver(r: u32, now: u64, copy: impl FnOnce(&PortEvent) -> bool) -> Result<bool, PortCapError> {
    let mut epoch = 0;
    let event = reserve_event(&mut lock_live(r)?, now, &mut epoch).ok_or(PortCapError::Empty)?;
    Ok(deliver_event(r, epoch, event, copy))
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
    let mut port = lock_live(r)?;
    if let Some(event) = take(&mut port, now_ns) {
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
    take(&mut port, now_ns).ok_or(PortCapError::Empty)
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
    Ok(event.map(|e| deliver_event(r, epoch, e, copy)))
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

/// Check if a port has pending events: a queued IRQ event or a pending
/// io_ring source (timers need a clock and are not counted).
pub fn port_has_events(port_id: u32) -> bool {
    if port_id as usize >= MAX_PORTS { return false; }
    let port_id = azos_limits::nospec::array_index_nospec(port_id as usize, MAX_PORTS) as u32;
    let port = lock_slot(port_id as usize);
    port.active
        && (port.pending_count.load(Ordering::Relaxed) > 0 || port.sources.iter().any(|s| s.pending))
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
    let (r, _epoch) = create_core(tid as usize)?;
    // `RW_DELEGATE`: the creator may copy and
    // gift its own port.
    match objref::grant_packed::<crate::cap::targets::Port>(tid, CapPerms::RW_DELEGATE, r) {
        Some(cap) => Some(cap),
        None => {
            let _ = port_destroy_ref(r);
            None
        }
    }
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
