// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One descriptor per hardware interrupt number, indexed by it: owner, port, route, budget and counters.
//! The interrupt path reads and delivers without a lock. Bind, unbind, ACK and a move take the descriptor's own hold.
//! A descriptor that was unbound is reused only after the grace period the caller names, so a reader that
//! already holds its old contents never meets a new owner's.
//! The hold masks interrupts on its CPU while it is taken. A delivery that finds a line of [`Spec::edge`] in service or held marks it
//! pending, and the ACK answers with [`Ack::Replay`] instead of unmasking: nothing else would remember that signal.
//!
//! Ordering, the same on riscv64, aarch64 and x86_64 because it is stated in the language's model and no ISA's own order is
//! assumed. A write bumps `seq` to odd, then a release fence, then the fields, then `seq` to even with a release store: a reader
//! that loads `seq` with acquire, reads the fields, takes an acquire fence and finds `seq` unchanged and even read one write's
//! fields whole. The fences cost nothing on x86_64 beyond a compiler barrier, `fence rw,w` and `fence r,rw` on riscv64, `dmb ish`
//! and `dmb ishld` on aarch64; a release store is a `stlr` there and a plain store on x86_64. Every field is an atomic read
//! relaxed, never a plain load, so a torn read is a retry and not a data race. The in-service and held bits are not behind
//! `seq`: delivery sets them with one compare-and-swap (acquire-release) and the hold's owner clears them; a delivery marks only the generation it read:
//! the bits carry the binding's generation, so a mark made for a binding that has gone fails to apply and the delivery reads again.
//!
//! A line holds a kernel handler or a ring-3 binding, never both, except a [`THREADABLE`] handler: the IRQ thread binds the line to its
//! own port and runs the handler there, so the two coexist and each keeps its own fields. A handler is read under the same sequence as a
//! binding and carries the era of its own (`hera`) it was read in; [`DescTable::dispatch`] counts itself in before it reads and runs the handler only if the era is still the one it
//! read. [`DescTable::unregister`] advances the era, drops the hold, then waits for the dispatches already inside, so once it returns `Ok` no
//! call of the old handler is running or can start. A released line keeps [`RETIRING`] until the grace period the next owner names, a
//! handler's release included, and no owner takes it while a call is inside.

use azos_common::hook::AtomicFn;
use azos_sync::spinlock::IrqSaveGuard;
use azos_sync::SpinLock;
use core::hint::spin_loop;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// `bits`, behind `seq`.
const BOUND: u32 = 1;
const BUDGETED: u32 = 2;
const RETIRING: u32 = 4;
const EDGE: u32 = 8;
/// A kernel handler, not a ring-3 binding, holds the line. Its flags sit in the two bits from `FLAG_SHIFT`.
const KERNEL: u32 = 16;
const FLAG_SHIFT: u32 = 5;
/// The bits a handler owns, kept by every write of a binding.
const KMASK: u32 = KERNEL | (FLAGS_ALL << FLAG_SHIFT);
/// Set by the first binding write and kept: the descriptor was bound at least once.
const USED: u32 = 1 << 8;
/// Low bits of `state`, changed by delivery without the hold. The high 32 bits are the binding's generation.
const IN_SERVICE: u64 = 1;
const HELD: u64 = 2;
/// A delivery came while the line was in service: the ACK answers it with a replay.
const PENDING: u64 = 4;
const FLAGS: u64 = 0xFFFF_FFFF;

/// Deliveries that find the descriptor rebound between the read and the mark read again this many times.
const DELIVER_TRIES: u32 = 8;

/// Reads that find a write in progress before the descriptor reads as unbound.
const READ_TRIES: u32 = 4096;

/// A kernel handler: `Some(true)` the line was ours and it woke a thread, `Some(false)` ours and nobody woke, `None` not ours.
pub type HandlerFn = fn(u32) -> Option<bool>;

/// The handler is never run from a thread: the line's work is done in the interrupt, as the GPIO kill switch's is.
pub const NEVER_DEFER: u32 = 1;
/// The handler may run on the line's IRQ thread instead of in the interrupt. Not with [`NEVER_DEFER`].
pub const THREADABLE: u32 = 2;
const FLAGS_ALL: u32 = NEVER_DEFER | THREADABLE;

/// What a driver registers for its line. `token` is whatever the driver needs to find itself again; the registry does not read it.
#[derive(Clone, Copy, Debug)]
pub struct Handler {
    pub func: HandlerFn,
    pub token: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dispatch {
    /// No handler and no ring-3 binding: counted as spurious.
    Unclaimed,
    /// A ring-3 binding holds the line: the caller delivers it ([`DescTable::deliver`]).
    User,
    /// The handler ran and answered.
    Ran(Option<bool>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegisterError {
    /// Past the table.
    Range,
    /// A handler or a ring-3 binding holds the line.
    Busy,
    /// Released, and the grace period since has not ended.
    Retiring,
    /// A call of the last handler is still inside: try again.
    Inside,
    /// An undefined flag, or both [`NEVER_DEFER`] and [`THREADABLE`].
    Flags,
}

impl RegisterError {
    /// The refusal leaves the line with no owner at all, so nobody serves it. Any other refusal means the line has one, and it is not
    /// the refused caller's to mask.
    pub const fn leaves_unserved(self) -> bool {
        matches!(self, RegisterError::Range | RegisterError::Flags)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnregisterError {
    /// No handler holds the line.
    Absent,
    /// The line is released, but a call of the old handler is still inside after the wait: its token is not free yet.
    Busy,
}

/// Where in a delivery [`DescTable::deliver_at`] calls back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// The descriptor is read and its state is not.
    Read,
    /// The state is read and nothing is written yet.
    Loaded,
}

/// The delivery state of a line: delivered and not yet acknowledged, kept masked by the budget, a delivery waiting behind the first.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LineState {
    pub in_service: bool,
    pub held: bool,
    pub pending: bool,
}

/// What a bound descriptor holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spec {
    pub owner: u32,
    /// Packed port reference.
    pub port: u32,
    /// Epoch of the slot `port` was taken under.
    pub epoch: u32,
    /// Stamped on every event of this binding.
    pub key: u64,
    /// CPU the line is routed to.
    pub cpu: u32,
    /// The owner serves the line on its reservation.
    pub budgeted: bool,
    /// Nothing but the pending mark remembers a second signal: a message, or an edge the controller loses while the line is masked
    /// ([`IrqChip::loses_masked_edge`](crate::IrqChip::loses_masked_edge)). Such a line stays open while it is served, so only its
    /// deliveries are marked pending. Every other line is masked until the ACK, and an edge the controller latched comes at the unmask.
    pub edge: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Delivery {
    /// Nobody holds the line, or it is past the table: counted, nothing queued.
    Spurious,
    /// Delivered already and not ACKed. The line is marked pending and its ACK replays it.
    Busy,
    Taken(Spec),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ack {
    /// Not bound, or bound to another owner.
    NotBound,
    /// Nothing was delivered: nothing is unmasked.
    Idle,
    /// The budget keeps the line masked.
    Held,
    Unmask,
    /// A delivery came in between: this is its event, to queue now. The line stays in service.
    Replay(Spec),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BindError {
    /// Past the table.
    Range,
    /// Bound already, to this owner or another.
    Taken,
    /// Unbound, and the grace period since has not ended.
    Retiring,
    /// A call of the last kernel handler is still inside: try again.
    Inside,
}

struct Desc {
    /// Odd while a write is in progress.
    seq: AtomicU32,
    bits: AtomicU32,
    owner: AtomicU32,
    port: AtomicU32,
    epoch: AtomicU32,
    key: AtomicU64,
    cpu: AtomicU32,
    /// Bumped by every bind and unbind, inside the write that makes them visible.
    era: AtomicU32,
    /// The handler's own era, bumped by every register and unregister.
    hera: AtomicU32,
    /// `era << 32 | flags`: a mark made for a binding that has gone fails to apply to the next.
    state: AtomicU64,
    retired_at: AtomicU64,
    delivered: AtomicU64,
    handler: AtomicFn<HandlerFn>,
    token: AtomicU32,
    /// Dispatches inside, counted before they read the handler.
    inflight: AtomicU32,
    lock: SpinLock<()>,
}

/// Interrupts off on this CPU while held: a tick or a handler that comes in never waits for a hold its own CPU took.
type Hold<'a> = IrqSaveGuard<'a, ()>;

impl Desc {
    const fn new() -> Self {
        Desc {
            seq: AtomicU32::new(0),
            bits: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            port: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            key: AtomicU64::new(0),
            cpu: AtomicU32::new(0),
            era: AtomicU32::new(0),
            hera: AtomicU32::new(0),
            state: AtomicU64::new(0),
            retired_at: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            handler: AtomicFn::new(),
            token: AtomicU32::new(0),
            inflight: AtomicU32::new(0),
            lock: SpinLock::new(()),
        }
    }

    fn hold(&self) -> Hold<'_> {
        self.lock.lock_irqsave()
    }

    fn read(&self) -> Option<Spec> {
        self.snapshot().map(|(spec, _)| spec)
    }

    /// The contents and the generation of the binding they belong to.
    fn snapshot(&self) -> Option<(Spec, u32)> {
        for _ in 0..READ_TRIES {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                spin_loop();
                continue;
            }
            let bits = self.bits.load(Ordering::Relaxed);
            let era = self.era.load(Ordering::Relaxed);
            let spec = Spec {
                owner: self.owner.load(Ordering::Relaxed),
                port: self.port.load(Ordering::Relaxed),
                epoch: self.epoch.load(Ordering::Relaxed),
                key: self.key.load(Ordering::Relaxed),
                cpu: self.cpu.load(Ordering::Relaxed),
                budgeted: bits & BUDGETED != 0,
                edge: bits & EDGE != 0,
            };
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == before {
                return (bits & BOUND != 0).then_some((spec, era));
            }
        }
        None
    }

    /// Under the hold. `Some` binds, `None` leaves the descriptor retiring. `rebind` starts a new generation with no flags.
    fn write(&self, spec: Option<Spec>, rebind: bool) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let s = spec.unwrap_or(Spec { owner: 0, port: 0, epoch: 0, key: 0, cpu: 0, budgeted: false, edge: false });
        self.owner.store(s.owner, Ordering::Relaxed);
        self.port.store(s.port, Ordering::Relaxed);
        self.epoch.store(s.epoch, Ordering::Relaxed);
        self.key.store(s.key, Ordering::Relaxed);
        self.cpu.store(s.cpu, Ordering::Relaxed);
        if rebind {
            let era = self.era.load(Ordering::Relaxed).wrapping_add(1);
            self.era.store(era, Ordering::Relaxed);
            self.state.store((era as u64) << 32, Ordering::Relaxed);
        }
        let bits = USED | match spec {
            Some(s) => BOUND | if s.budgeted { BUDGETED } else { 0 } | if s.edge { EDGE } else { 0 },
            None => RETIRING,
        } | (self.bits.load(Ordering::Relaxed) & KMASK);
        self.bits.store(bits, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// The handler and the era it belongs to.
    fn snapshot_kernel(&self) -> Option<(Handler, u32)> {
        for _ in 0..READ_TRIES {
            let before = self.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                spin_loop();
                continue;
            }
            let bits = self.bits.load(Ordering::Relaxed);
            let era = self.hera.load(Ordering::Relaxed);
            let token = self.token.load(Ordering::Relaxed);
            let func = self.handler.get_relaxed();
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == before {
                let flags = (bits >> FLAG_SHIFT) & FLAGS_ALL;
                return match func {
                    Some(func) if bits & KERNEL != 0 => Some((Handler { func, token, flags }, era)),
                    _ => None,
                };
            }
        }
        None
    }

    /// Under the hold. `Some` installs the handler, `None` clears it and leaves the line retiring. Both start a new handler era, so a dispatch
    /// made for the old one fails. The binding's own fields stay, and so do its bits but the retiring one.
    fn write_handler(&self, h: Option<Handler>) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.token.store(h.map_or(0, |h| h.token), Ordering::Relaxed);
        self.handler.set(h.map(|h| h.func));
        let era = self.hera.load(Ordering::Relaxed);
        let era = if cfg!(feature = "irq-desc-unregister-same-era-canary") && h.is_none() { era } else { era.wrapping_add(1) };
        self.hera.store(era, Ordering::Relaxed);
        let old = self.bits.load(Ordering::Relaxed) & !(KMASK | RETIRING);
        let bits = old | h.map_or(RETIRING, |h| KERNEL | h.flags << FLAG_SHIFT);
        self.bits.store(bits, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }
}

/// `N` descriptors, indexed by hardware interrupt number.
pub struct DescTable<const N: usize> {
    descs: [Desc; N],
    spurious: AtomicU64,
}

impl<const N: usize> DescTable<N> {
    pub const fn new() -> Self {
        DescTable { descs: [const { Desc::new() }; N], spurious: AtomicU64::new(0) }
    }

    fn miss(&self) -> Delivery {
        self.spurious.fetch_add(1, Ordering::Relaxed);
        Delivery::Spurious
    }

    /// Deliveries nobody could take, since boot.
    pub fn spurious(&self) -> u64 {
        self.spurious.load(Ordering::Relaxed)
    }

    /// Deliveries `hwirq` has taken since it was last bound.
    pub fn delivered(&self, hwirq: u32) -> u64 {
        self.descs.get(hwirq as usize).map_or(0, |d| d.delivered.load(Ordering::Relaxed))
    }

    /// What `hwirq` holds, without a lock. `None` when it is unbound, retiring or past the table.
    pub fn read(&self, hwirq: u32) -> Option<Spec> {
        self.descs.get(hwirq as usize)?.read()
    }

    /// The interrupt path: reads the descriptor and marks it in service. Takes no lock.
    pub fn deliver(&self, hwirq: u32) -> Delivery {
        self.deliver_at(hwirq, |_| {})
    }

    /// [`deliver`](Self::deliver), calling `between` after the descriptor is read and again after its state is, for a test to rebind or ACK there.
    pub fn deliver_at(&self, hwirq: u32, mut between: impl FnMut(Step)) -> Delivery {
        let Some(d) = self.descs.get(hwirq as usize) else { return self.miss() };
        for _ in 0..DELIVER_TRIES {
            let Some((spec, era)) = d.snapshot() else { return self.miss() };
            between(Step::Read);
            let cur = d.state.load(Ordering::Acquire);
            between(Step::Loaded);
            if (cur >> 32) as u32 != era && !cfg!(feature = "irq-desc-stale-mark-canary") {
                continue;
            }
            // A held level line is masked at the controller. A held edge line is open, and its delivery waits for the budget.
            if cur & IN_SERVICE != 0 || (spec.edge && cur & HELD != 0) {
                if !spec.edge || cfg!(feature = "irq-desc-pending-lost-canary") {
                    return Delivery::Busy;
                }
                if d.state.compare_exchange(cur, cur | PENDING, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return Delivery::Busy;
                }
                continue;
            }
            if d.state.compare_exchange(cur, cur | IN_SERVICE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                d.delivered.fetch_add(1, Ordering::Relaxed);
                return Delivery::Taken(spec);
            }
        }
        self.miss()
    }

    /// Run `mask` inside the hold if a delivery of `hwirq` still waits behind the one in service: an ACK that has already answered it left
    /// the line open for good.
    pub fn while_pending(&self, hwirq: u32, mask: impl FnOnce()) {
        let Some(d) = self.descs.get(hwirq as usize) else { return };
        let _hold = d.hold();
        if d.state.load(Ordering::Acquire) & PENDING != 0 || cfg!(feature = "irq-edge-mask-unchecked-canary") {
            mask();
        }
    }

    /// Mark that `hwirq` has a delivery to answer once the budget allows.
    pub fn mark_pending(&self, hwirq: u32) {
        if let Some(d) = self.descs.get(hwirq as usize) {
            let _hold = d.hold();
            if d.read().is_some() {
                d.state.fetch_or(PENDING, Ordering::AcqRel);
            }
        }
    }

    /// Take the pending mark of a line nobody is serving: `true` when there was one, and the caller raises the line again.
    pub fn take_pending(&self, hwirq: u32) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let _hold = d.hold();
        if d.state.load(Ordering::Acquire) & IN_SERVICE != 0 {
            return false;
        }
        d.state.fetch_and(!PENDING, Ordering::AcqRel) & PENDING != 0
    }

    /// Give `hwirq` to a kernel handler. A line with a handler or a ring-3 binding is `Busy`: nothing is overwritten. `grace(at)` says whether
    /// a grace period has ended since the epoch `at` an earlier release named, as for [`bind`](Self::bind); a call of the last handler still
    /// inside is `Inside`.
    pub fn register(&self, hwirq: u32, h: Handler, grace: impl Fn(u64) -> bool) -> Result<(), RegisterError> {
        if h.flags & !FLAGS_ALL != 0 || h.flags == FLAGS_ALL {
            return Err(RegisterError::Flags);
        }
        let d = self.descs.get(hwirq as usize).ok_or(RegisterError::Range)?;
        let _hold = d.hold();
        let bits = d.bits.load(Ordering::Relaxed);
        if bits & KERNEL != 0 || (bits & BOUND != 0 && h.flags != THREADABLE) {
            return Err(RegisterError::Busy);
        }
        if d.inflight.load(Ordering::Acquire) != 0 {
            return Err(RegisterError::Inside);
        }
        if bits & RETIRING != 0 && !(cfg!(feature = "irq-desc-stale-read-canary") || grace(d.retired_at.load(Ordering::Relaxed))) {
            return Err(RegisterError::Retiring);
        }
        d.delivered.store(0, Ordering::Relaxed);
        d.write_handler(Some(h));
        Ok(())
    }

    /// Release `hwirq`'s handler. `now` is the epoch a later bind's or register's `grace` is asked about. Then, with the hold dropped and
    /// interrupts as the caller had them, wait for the dispatches already inside, until `expired` says to stop. `Ok` means no call of it is
    /// running and none can start. `Busy` means the line is released but a call is still inside (a handler that unregisters its own line,
    /// or one that runs long): the token stays the driver's until [`quiet`](Self::quiet) says so.
    pub fn unregister(&self, hwirq: u32, now: u64, mut expired: impl FnMut() -> bool) -> Result<(), UnregisterError> {
        let Some(d) = self.descs.get(hwirq as usize) else { return Err(UnregisterError::Absent) };
        let era = {
            let _hold = d.hold();
            if d.bits.load(Ordering::Relaxed) & KERNEL == 0 {
                return Err(UnregisterError::Absent);
            }
            d.retired_at.store(now, Ordering::Relaxed);
            d.write_handler(None);
            d.hera.load(Ordering::Relaxed)
        };
        fence(Ordering::SeqCst);
        loop {
            // A later register saw no call inside, so the one this waited for is over.
            if d.inflight.load(Ordering::Acquire) == 0 || d.hera.load(Ordering::Acquire) != era {
                return Ok(());
            }
            if expired() {
                return Err(UnregisterError::Busy);
            }
            spin_loop();
        }
    }

    /// No dispatch of `hwirq` is inside.
    pub fn quiet(&self, hwirq: u32) -> bool {
        self.descs.get(hwirq as usize).is_none_or(|d| d.inflight.load(Ordering::Acquire) == 0)
    }

    /// Numbers in quarantine: the handler is gone and a call of it is still inside. None is reused until that call leaves.
    pub fn quarantined(&self) -> usize {
        self.descs.iter().filter(|d| d.bits.load(Ordering::Relaxed) & KERNEL == 0 && d.inflight.load(Ordering::Acquire) != 0).count()
    }

    /// The flags `hwirq`'s handler registered with, without a lock. `None` when no handler holds it.
    pub fn handler_flags(&self, hwirq: u32) -> Option<u32> {
        self.descs.get(hwirq as usize)?.snapshot_kernel().map(|(h, _)| h.flags)
    }

    /// The interrupt path of a kernel line: runs the handler registered for `hwirq`. A ring-3 binding is [`Dispatch::User`]. Takes no lock.
    pub fn dispatch(&self, hwirq: u32) -> Dispatch {
        self.dispatch_at(hwirq, || {})
    }

    /// [`dispatch`](Self::dispatch), calling `between` after the handler is read (for a line with none, where the call would have been counted in), for a test to unregister or rebind there.
    pub fn dispatch_at(&self, hwirq: u32, mut between: impl FnMut()) -> Dispatch {
        let Some(d) = self.descs.get(hwirq as usize) else {
            self.miss();
            return Dispatch::Unclaimed;
        };
        if d.bits.load(Ordering::Acquire) & KERNEL == 0 {
            // No handler to call, so no call to wait for: an interrupt of a ring-3 line never makes a bind of it refuse as `Inside`.
            between();
            if d.read().is_some() {
                return Dispatch::User;
            }
            self.miss();
            return Dispatch::Unclaimed;
        }
        d.inflight.fetch_add(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let out = self.run(d, &mut between);
        d.inflight.fetch_sub(1, Ordering::Release);
        out
    }

    fn run(&self, d: &Desc, between: &mut impl FnMut()) -> Dispatch {
        for _ in 0..DELIVER_TRIES {
            let Some((h, era)) = d.snapshot_kernel() else {
                if d.read().is_some() {
                    return Dispatch::User;
                }
                self.miss();
                return Dispatch::Unclaimed;
            };
            between();
            if d.hera.load(Ordering::Acquire) != era {
                continue;
            }
            d.delivered.fetch_add(1, Ordering::Relaxed);
            if cfg!(feature = "irq-desc-handler-skip-canary") {
                return Dispatch::Ran(Some(false));
            }
            return Dispatch::Ran((h.func)(h.token));
        }
        self.miss();
        Dispatch::Unclaimed
    }

    /// Give `hwirq` to `spec.owner`. `grace(at)` says whether a grace period has ended since the epoch `at` an earlier unbind named.
    pub fn bind(&self, hwirq: u32, spec: Spec, grace: impl Fn(u64) -> bool) -> Result<(), BindError> {
        self.bind_era(hwirq, spec, grace, u32::MAX).map(|_| ())
    }

    /// [`bind`](Self::bind), answering the era the binding took and whether `era & mask` came round to 1 again: a capability stamped
    /// with that part of an earlier era may still be held, and the caller revokes it before the new binding is reachable.
    pub fn bind_era(&self, hwirq: u32, spec: Spec, grace: impl Fn(u64) -> bool, mask: u32) -> Result<(u32, bool), BindError> {
        self.rebind_era(hwirq, None, spec, grace, mask)
    }

    /// [`bind_era`](Self::bind_era), replacing in the same hold the binding `replacing` holds, if it is the one that holds the line: a
    /// refusal leaves that binding as it was.
    pub fn rebind_era(
        &self, hwirq: u32, replacing: Option<u32>, spec: Spec, grace: impl Fn(u64) -> bool, mask: u32,
    ) -> Result<(u32, bool), BindError> {
        let d = self.descs.get(hwirq as usize).ok_or(BindError::Range)?;
        let _hold = d.hold();
        let mut bits = d.bits.load(Ordering::Relaxed);
        let replace = bits & BOUND != 0 && replacing.is_some_and(|o| d.read().is_some_and(|s| s.owner == o));
        if (bits & BOUND != 0 && !replace) || (bits & KERNEL != 0 && (bits >> FLAG_SHIFT) & FLAGS_ALL != THREADABLE) {
            return Err(BindError::Taken);
        }
        if d.inflight.load(Ordering::Acquire) != 0 {
            return Err(BindError::Inside);
        }
        if !replace && bits & RETIRING != 0 && !(cfg!(feature = "irq-desc-stale-read-canary") || grace(d.retired_at.load(Ordering::Relaxed))) {
            return Err(BindError::Retiring);
        }
        if replace {
            d.retired_at.store(0, Ordering::Relaxed);
            d.write(None, true);
            bits = d.bits.load(Ordering::Relaxed);
        }
        d.delivered.store(0, Ordering::Relaxed);
        d.write(Some(spec), true);
        let era = d.era.load(Ordering::Relaxed);
        let wrapped = bits & USED != 0 && era & mask == 1 && !cfg!(feature = "irq-era-wrap-unswept-canary");
        Ok((era, wrapped))
    }

    /// Whether the next [`bind_era`](Self::bind_era) of `hwirq` would report a wrap, after an unbind first when `bound`. Exact while the caller
    /// is the only one who binds and unbinds.
    pub fn would_wrap(&self, hwirq: u32, mask: u32, bound: bool) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let next = d.era.load(Ordering::Relaxed).wrapping_add(if bound { 2 } else { 1 });
        d.bits.load(Ordering::Relaxed) & USED != 0 && next & mask == 1
    }

    /// The binding that holds `hwirq` and its era, in one read.
    pub fn bound(&self, hwirq: u32) -> Option<(Spec, u32)> {
        self.descs.get(hwirq as usize)?.snapshot()
    }

    /// Where the line is in its delivery, read without a hold.
    pub fn line_state(&self, hwirq: u32) -> LineState {
        let cur = self.descs.get(hwirq as usize).map_or(0, |d| d.state.load(Ordering::Acquire));
        LineState { in_service: cur & IN_SERVICE != 0, held: cur & HELD != 0, pending: cur & PENDING != 0 }
    }

    /// The era of the binding that holds `hwirq`: it advances at every bind and every unbind, so it is odd while bound.
    pub fn era(&self, hwirq: u32) -> Option<u32> {
        self.descs.get(hwirq as usize)?.snapshot().map(|(_, era)| era)
    }

    /// Release `hwirq` if `owner` holds it. `now` is the epoch a later bind's `grace` is asked about.
    pub fn unbind(&self, hwirq: u32, owner: u32, now: u64) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let _hold = d.hold();
        if d.read().is_none_or(|s| s.owner != owner) {
            return false;
        }
        d.retired_at.store(now, Ordering::Relaxed);
        d.write(None, true);
        true
    }

    /// The owner's ACK. `unmask` runs inside the hold, so a bind, an unbind or a move cannot come between the check and the unmask.
    pub fn ack(&self, hwirq: u32, owner: u32, unmask: impl FnOnce()) -> Ack {
        let Some(d) = self.descs.get(hwirq as usize) else { return Ack::NotBound };
        let _hold = d.hold();
        let Some(spec) = d.read().filter(|s| s.owner == owner) else { return Ack::NotBound };
        let mut cur = d.state.load(Ordering::Acquire);
        let prev = loop {
            if cur & IN_SERVICE == 0 {
                return Ack::Idle;
            }
            let next = if cur & PENDING != 0 { cur & !PENDING } else { cur & !IN_SERVICE };
            match d.state.compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break cur & FLAGS,
                Err(now) => cur = now,
            }
        };
        if prev & PENDING != 0 {
            d.delivered.fetch_add(1, Ordering::Relaxed);
            return Ack::Replay(spec);
        }
        if prev & HELD != 0 {
            return Ack::Held;
        }
        unmask();
        Ack::Unmask
    }

    /// The owner's reservation ran out: its line stays masked past the next ACK. `false` if `hwirq` is not bound.
    pub fn throttle(&self, hwirq: u32) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let _hold = d.hold();
        if d.read().is_none() {
            return false;
        }
        d.state.fetch_or(HELD, Ordering::AcqRel);
        true
    }

    /// The reservation is replenished. A held line nobody is serving is unmasked, inside the hold. `true` if it was held.
    pub fn replenish(&self, hwirq: u32, unmask: impl FnOnce()) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let _hold = d.hold();
        if d.read().is_none() {
            return false;
        }
        let prev = d.state.fetch_and(!HELD, Ordering::AcqRel) & FLAGS;
        if prev & HELD != 0 && prev & IN_SERVICE == 0 {
            unmask();
        }
        prev & HELD != 0
    }

    /// Route `hwirq` to `cpu`. `enable` runs inside the hold, and only for a line nobody is serving and the budget is not holding:
    /// a level line in service stays masked until its ACK, whatever moved. `false` if `hwirq` is not bound.
    pub fn move_cpu(&self, hwirq: u32, cpu: u32, enable: impl FnOnce()) -> bool {
        let Some(d) = self.descs.get(hwirq as usize) else { return false };
        let _hold = d.hold();
        let Some(spec) = d.read() else { return false };
        d.write(Some(Spec { cpu, ..spec }), false);
        if d.state.load(Ordering::Acquire) & (IN_SERVICE | HELD) == 0 {
            enable();
        }
        true
    }

    /// Forget every binding, and the eras with them.
    #[cfg(not(target_os = "none"))]
    pub fn reset_for_host_tests(&self) {
        for d in &self.descs {
            for a in [&d.seq, &d.bits, &d.owner, &d.port, &d.epoch, &d.cpu, &d.era, &d.hera, &d.token, &d.inflight] {
                a.store(0, Ordering::Relaxed);
            }
            for a in [&d.key, &d.state, &d.retired_at, &d.delivered] {
                a.store(0, Ordering::Relaxed);
            }
            d.handler.set(None);
        }
        self.spurious.store(0, Ordering::Relaxed);
    }

    /// Attach or drop the reservation of a bound line without rebinding it.
    #[cfg(not(target_os = "none"))]
    pub fn set_budgeted_for_host_tests(&self, hwirq: u32, budgeted: bool) {
        let Some(d) = self.descs.get(hwirq as usize) else { return };
        let _hold = d.hold();
        if let Some(spec) = d.read() {
            d.write(Some(Spec { budgeted, ..spec }), false);
        }
    }

    /// Put `hwirq`'s era at `era`, for a test that would otherwise bind and unbind it millions of times.
    #[cfg(not(target_os = "none"))]
    pub fn set_era_for_host_tests(&self, hwirq: u32, era: u32) {
        if let Some(d) = self.descs.get(hwirq as usize) {
            d.era.store(era, Ordering::Relaxed);
            d.state.store(u64::from(era) << 32, Ordering::Relaxed);
        }
    }

    /// Whether `hwirq`'s hold is taken. For tests that check a call runs inside it.
    #[cfg(any(test, feature = "ktest"))]
    pub fn locked(&self, hwirq: u32) -> bool {
        self.descs.get(hwirq as usize).is_some_and(|d| d.lock.try_lock_irqsave().is_none())
    }
}

/// First INTID of the GICv3 LPI range. The INTIDs below it are SGIs, PPIs, SPIs (32 to 1019), the special 1020 to 1023 and reserved ones; the
/// GICv3.1 extended ranges in that gap have no descriptor.
pub const LPI_INTID_FIRST: u32 = 8192;

/// The LPI pool's identities: `IRQ_MSI_IDS_MAX`, rounded to the pool's 64.
pub const LPI_POOL: usize = azos_limits::IRQ_MSI_IDS_MAX.div_ceil(64) * 64;

/// Descriptors for LPIs, past the wired ones, on a controller that has LPIs.
pub const LPI_DESCS: usize = <crate::Chip as crate::IrqChip>::LPI_DESCS;

/// Descriptors of the build: `IRQ_DESC_MAX` wired ones, then the LPI ones.
pub const DESC_COUNT: usize = azos_limits::IRQ_DESC_MAX + LPI_DESCS;

/// The descriptor of `hwirq` among `wired` wired descriptors followed by `lpis` LPI ones. A number below the first LPI INTID is its own
/// index; an LPI INTID is its distance from the first, after the wired descriptors. A number in the gap, or past either range, has none.
pub const fn index_in(hwirq: u32, wired: usize, lpis: usize) -> Option<usize> {
    let n = hwirq as usize;
    if hwirq < LPI_INTID_FIRST || cfg!(feature = "irq-desc-lpi-by-intid-canary") {
        if n < wired { Some(n) } else { None }
    } else {
        let off = n - LPI_INTID_FIRST as usize;
        if off < lpis { Some(wired + off) } else { None }
    }
}

/// [`index_in`] for this build.
pub const fn index(hwirq: u32) -> Option<u32> {
    match index_in(hwirq, azos_limits::IRQ_DESC_MAX, LPI_DESCS) {
        Some(i) => Some(i as u32),
        None => None,
    }
}

/// Descriptors of the build, indexed by [`index`]: a hardware interrupt number with none is counted as spurious.
pub static DESCS: DescTable<{ DESC_COUNT }> = DescTable::new();

/// Ticks a release waits for the calls inside before it leaves the number in quarantine: 10 ms at `freq` ticks a second.
pub const fn leave_ticks(freq: u64) -> u64 {
    freq / 100
}

/// Take the kernel handler off `hwirq`, which nothing raises any more. `expired` bounds the wait for the calls inside. `false` when it ran
/// out with one still running: the number is then in quarantine, and it and what the handler uses stay as they are until [`settled`].
pub fn retire(hwirq: u32, expired: impl FnMut() -> bool) -> bool {
    index(hwirq).is_none_or(|i| DESCS.unregister(i, 0, expired) != Err(UnregisterError::Busy))
}

/// No call of a kernel handler is inside `hwirq`: the number may go to another owner.
pub fn settled(hwirq: u32) -> bool {
    index(hwirq).is_none_or(|i| DESCS.quiet(i))
}
