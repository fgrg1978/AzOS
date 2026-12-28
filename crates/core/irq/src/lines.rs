// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds each ring-3 line, where it is routed, and the budget state that keeps a storm inside the handler's reservation.
//! A wired line's owner, port, key, route, reservation and delivery state live in its descriptor ([`crate::desc::DESCS`]) and nowhere
//! else; the table entry holds what a descriptor does not (the serial, the Domain's charge, the budget flag, a deferred move, the drop
//! counts). A message-signalled vector has no descriptor of its own, so its entry holds its facts. [`IrqBinding`] is both put together:
//! the value a bind states and a read shows. The caller brings its own [`IrqChip`].

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::desc::{Spec, DESCS};
use crate::IrqChip;
use azos_decision::{Rule, Verdict};
use azos_sync::SpinLock;

pub const IRQ_LINE_BITS: u32 = 10;
/// The generation a binding capability carries: the low bits of its line's descriptor era, never 0 (a bound era is odd).
pub const IRQ_GEN_MAX: u32 = (1 << (31 - IRQ_LINE_BITS)) - 1;

/// A message-signalled slot that is vector `k` of the PCI function `rid`: bits 0 to 10 are `k` (a table has at most 2048
/// entries), 11 to 26 the requester id. Bit 31 is every message-signalled slot's.
const FUNCTION_SLOT: u32 = 0b11 << 30;
const VECTOR_BITS: u32 = 11;
/// Numbers a function's message binding may have, from 1.
pub const MESSAGE_GEN_MAX: u32 = !FUNCTION_SLOT;
/// The line whose sweep is that of every message's handle: 0, which nothing binds.
pub const MESSAGE_SWEEP: u32 = 0;

pub const fn function_slot(rid: u16, k: u16) -> Option<u32> {
    if (k as u32) < 1 << VECTOR_BITS { Some(FUNCTION_SLOT | (rid as u32) << VECTOR_BITS | k as u32) } else { None }
}

/// The function and the vector `slot` names, if it is one.
pub const fn slot_function(slot: u32) -> Option<(u16, u16)> {
    if slot & FUNCTION_SLOT != FUNCTION_SLOT {
        return None;
    }
    Some(((slot >> VECTOR_BITS) as u16, (slot & ((1 << VECTOR_BITS) - 1)) as u16))
}

/// Wired lines that can hold a binding: the descriptors, up to what a capability's line field names. Line `n` has its entry at index `n`.
pub const WIRED_LINES: usize = if azos_limits::IRQ_DESC_MAX < 1 << IRQ_LINE_BITS { azos_limits::IRQ_DESC_MAX } else { 1 << IRQ_LINE_BITS };
/// Message-signalled bindings: a slot's vectors at most, after the wired entries.
pub const MSI_BINDINGS: usize = azos_limits::IRQ_MSI_SLOTS as usize * azos_limits::IRQ_MSI_PER_SLOT as usize;
/// Entries of the table. No ceiling of its own: the lines the board has, and the vectors its slots may hold.
pub const MAX_IRQ_BINDINGS: usize = WIRED_LINES + MSI_BINDINGS;

/// Bindings one hold of the table looks at in a walk of it: interrupts are off meanwhile.
const HOLD_BINDINGS: usize = 64;

/// A binding as a bind states it and a read shows it: the descriptor's facts and the entry's, together. Nothing stores this whole.
#[derive(Clone, Copy)]
pub struct IrqBinding {
    pub active: bool,
    /// Slot and incarnation of this binding. Zero is reserved for a seed capability.
    pub gen: u32,
    /// Kernel cookie for work that drops the binding lock (delivery, bind setup and rollback).
    pub serial: u64,
    /// Where to route at the next enable. Routing at the controller also enables the line.
    pub pending_cpu: Option<u32>,
    /// PLIC/APLIC source, GIC INTID, or IOAPIC GSI.
    pub irq: u32,
    /// Task that bound the line: the handler.
    pub owner_task: u32,
    /// Packed port reference (`objref::PORT`).
    pub port: u32,
    /// Epoch of the slot `port` was taken under.
    pub epoch: u32,
    /// Key stamped on every event of this binding.
    pub key: u64,
    pub cpu: u32,
    /// CPU the bind asked for. A line [`irq_move_cpu`] took off a stopped CPU comes back here when that CPU returns.
    pub home: u32,
    /// Owner serves the line on its reservation (counted in its SC). Set only with `IRQ_THREADED`.
    pub budgeted: bool,
    /// Delivered, and the owner has not ACKed. Delivery masked the line.
    pub in_service: bool,
    pub throttled: bool,
    /// Budget is holding the line masked. Set if the reservation was throttled while the line was idle, or the ACK arrived then. Cleared on replenish.
    pub held: bool,
    /// Message-signalled slot. `hw` is its vector.
    pub msi: bool,
    /// Vector or identity of an MSI binding; the line of a shared-line sharer ([`shared`](Self::shared)); 0 otherwise.
    pub hw: u32,
    /// A sharer of a legacy line the kernel mediates (also `msi`: no descriptor, no generation, one entry per slot). `irq` is its slot, `hw` its line.
    pub shared: bool,
    /// The place of a sharer in the mediator ([`crate::intx::Mediator::join`]); 0 for any other binding.
    pub place: u32,
    /// A sharer that answered without a delivery: it lost its place, and the tick removes this binding.
    pub lost: bool,
    /// [`irq_move_cpu`] enabled this MSI vector on another CPU, and the owner has not been told ([`take_moved`]).
    pub moved: bool,
    /// MSI deliveries dropped since the last throttle, still waiting on [`msi_dropped`].
    pub msi_dropped: u32,
    /// Events a full queue dropped and the kernel re-armed the line for, since the owner last ACKed ([`rearm_dropped`]).
    pub drops: u32,
    /// The Domain whose kernel memory this binding is charged to; 0 names none.
    pub domain: u32,
    /// The thread that took this binding's delivery from a port that acknowledges on wait, until its next wait there ([`ack_delivered`]). 0 for none.
    pub delivered_to: u32,
    /// The controller loses an edge of the line while it is masked ([`Spec::edge`]).
    pub edge: bool,
}

impl IrqBinding {
    pub const fn empty() -> Self {
        Self {
            active: false,
            gen: 0,
            serial: 0,
            pending_cpu: None,
            irq: 0,
            owner_task: 0,
            port: 0,
            epoch: 0,
            key: 0,
            cpu: 0,
            home: 0,
            budgeted: false,
            in_service: false,
            throttled: false,
            held: false,
            msi: false,
            hw: 0,
            shared: false,
            place: 0,
            lost: false,
            moved: false,
            msi_dropped: 0,
            drops: 0,
            domain: 0,
            delivered_to: 0,
            edge: false,
        }
    }
}

/// What the table holds of a wired line's binding: only what its descriptor does not.
#[derive(Clone, Copy)]
pub struct Entry {
    pub active: bool,
    /// Kernel cookie for work that drops the binding lock (bind setup and rollback).
    pub serial: u64,
    pub irq: u32,
    /// CPU the bind asked for.
    pub home: u32,
    /// Where to route at the next enable. Routing at the controller also enables the line.
    pub pending_cpu: Option<u32>,
    /// The owner's reservation is spent.
    pub throttled: bool,
    /// The [`THROTTLE_CLOCK`] stamp of the throttle or unthrottle that last wrote `throttled`.
    pub throttled_at: u64,
    /// Events a full queue dropped and the kernel re-armed the line for, since the owner last ACKed ([`rearm_dropped`]).
    pub drops: u32,
    /// The Domain whose kernel memory this binding is charged to; 0 names none.
    pub domain: u32,
    /// The thread that took this binding's delivery from a port that acknowledges on wait, until its next wait there ([`ack_delivered`]).
    pub delivered_to: u32,
}

impl Entry {
    pub const fn empty() -> Self {
        Self {
            active: false, serial: 0, irq: 0, home: 0, pending_cpu: None, throttled: false, throttled_at: 0, drops: 0, domain: 0, delivered_to: 0,
        }
    }

    /// The owner, route and reservation of the binding, from the line's descriptor.
    pub fn facts(&self) -> Option<Spec> {
        if self.active { DESCS.read(self.irq) } else { None }
    }

    /// Delivered and not yet acknowledged.
    pub fn in_service(&self) -> bool {
        DESCS.line_state(self.irq).in_service
    }

    /// The binding whole.
    pub fn view(&self) -> IrqBinding {
        let mut b = IrqBinding {
            active: self.active, serial: self.serial, pending_cpu: self.pending_cpu, irq: self.irq, home: self.home,
            throttled: self.throttled, drops: self.drops, domain: self.domain, delivered_to: self.delivered_to, ..IrqBinding::empty()
        };
        if !self.active {
            return b;
        }
        if let Some((spec, era)) = DESCS.bound(self.irq) {
            (b.owner_task, b.port, b.epoch, b.key, b.cpu, b.budgeted, b.edge, b.gen) =
                (spec.owner, spec.port, spec.epoch, spec.key, spec.cpu, spec.budgeted, spec.edge, era & IRQ_GEN_MAX);
        }
        let st = DESCS.line_state(self.irq);
        (b.in_service, b.held) = (st.in_service, st.held);
        b
    }
}

/// A message-signalled binding. A vector has no descriptor, and its slot has several holders, so the entry holds all its facts.
#[derive(Clone, Copy)]
pub struct MsiEntry {
    pub active: bool,
    pub serial: u64,
    /// The slot.
    pub irq: u32,
    pub home: u32,
    pub throttled: bool,
    pub throttled_at: u64,
    /// [`irq_move_cpu`] enabled this vector on another CPU, and the owner has not been told ([`take_moved`]).
    pub moved: bool,
    /// Deliveries dropped since the last throttle, still waiting on [`msi_dropped`].
    pub msi_dropped: u32,
    pub domain: u32,
    /// Live ACK handles. A binding awaiting its first handle has zero.
    handles: u32,
    /// The last handle went. The retirement runs outside capability table locks.
    retiring: bool,
    /// The number of a function's message ([`slot_function`]); 0 for a slot the topology names.
    pub gen: u32,
    /// The vector or identity.
    pub hw: u32,
    pub owner: u32,
    pub port: u32,
    pub epoch: u32,
    pub key: u64,
    pub cpu: u32,
    pub budgeted: bool,
    /// A sharer of a legacy line the kernel mediates ([`crate::intx`]): `irq` is its slot, `hw` its line, `place` its place in the mediator.
    pub shared: bool,
    pub place: u32,
    /// The sharer answered without a delivery: it lost its place, and the tick removes this binding.
    pub lost: bool,
}

impl MsiEntry {
    pub const fn empty() -> Self {
        Self {
            active: false, serial: 0, irq: 0, home: 0, throttled: false, throttled_at: 0, moved: false, msi_dropped: 0, domain: 0, handles: 0, retiring: false, gen: 0, hw: 0, owner: 0, port: 0,
            epoch: 0, key: 0, cpu: 0, budgeted: false, shared: false, place: 0, lost: false,
        }
    }

    pub fn facts(&self) -> Option<Spec> {
        self.active.then_some(Spec {
            owner: self.owner, port: self.port, epoch: self.epoch, key: self.key, cpu: self.cpu, budgeted: self.budgeted, edge: true,
        })
    }

    pub fn view(&self) -> IrqBinding {
        IrqBinding {
            active: self.active, serial: self.serial, irq: self.irq, home: self.home, throttled: self.throttled, moved: self.moved,
            msi_dropped: self.msi_dropped, domain: self.domain, msi: true, gen: self.gen, hw: self.hw, owner_task: self.owner, port: self.port,
            epoch: self.epoch, key: self.key, cpu: self.cpu, budgeted: self.budgeted, shared: self.shared, place: self.place,
            lost: self.lost, ..IrqBinding::empty()
        }
    }
}

/// An entry of the table, of whichever kind.
pub enum Slot<'a> {
    Wired(&'a mut Entry),
    Msi(&'a mut MsiEntry),
}

/// Wired line `n` is `wired[n]`; message-signalled bindings are in their own array. A table index counts the wired entries first.
pub struct BindingTable {
    wired: [Entry; WIRED_LINES],
    msis: [MsiEntry; MSI_BINDINGS],
    last_serial: u64,
    /// The number the last function's message took.
    last_message: u32,
    /// The line whose earlier capabilities are being revoked: no bind of it meanwhile, and no second sweep.
    sweeping: Option<u32>,
    /// Table indexes whose binding runs on its owner's reservation: what a throttle looks at, from the tick with interrupts off.
    budgeted: [u64; MAX_IRQ_BINDINGS.div_ceil(64)],
}

impl BindingTable {
    const EMPTY: Self = Self { wired: [Entry::empty(); WIRED_LINES], msis: [MsiEntry::empty(); MSI_BINDINGS], last_serial: 0, last_message: 0, sweeping: None, budgeted: [0; MAX_IRQ_BINDINGS.div_ceil(64)] };

    fn mark_budgeted(&mut self, i: usize, on: bool) {
        let bit = 1u64 << (i % 64);
        if on { self.budgeted[i / 64] |= bit } else { self.budgeted[i / 64] &= !bit }
    }

    /// The first budgeted binding at table index `from` or after it.
    fn next_budgeted(&self, from: usize) -> Option<usize> {
        let mut w = from / 64;
        let mut word = self.budgeted.get(w)? & (u64::MAX << (from % 64));
        while word == 0 {
            w += 1;
            word = *self.budgeted.get(w)?;
        }
        Some(w * 64 + word.trailing_zeros() as usize)
    }

    /// The binding of wired line `irq`.
    pub fn wired(&self, irq: u32) -> Option<&Entry> {
        self.wired.get(wired_index(irq)?).filter(|e| e.active)
    }

    pub fn wired_mut(&mut self, irq: u32) -> Option<&mut Entry> {
        self.wired.get_mut(wired_index(irq)?).filter(|e| e.active)
    }

    /// The message-signalled bindings.
    pub fn msis_mut(&mut self) -> impl Iterator<Item = &mut MsiEntry> {
        self.msis.iter_mut().filter(|m| m.active)
    }

    /// The binding that names `irq`, wired or message-signalled slot.
    pub fn find_mut(&mut self, irq: u32) -> Option<Slot<'_>> {
        match wired_index(irq) {
            Some(i) => self.wired.get_mut(i).filter(|e| e.active).map(Slot::Wired),
            None => self.msis_mut().find(|m| m.irq == irq).map(Slot::Msi),
        }
    }

    /// The binding that names `irq`, whole.
    pub fn find_view(&self, irq: u32) -> Option<IrqBinding> {
        match wired_index(irq) {
            Some(i) => self.wired.get(i).filter(|e| e.active).map(Entry::view),
            None => self.msis.iter().find(|m| m.active && m.irq == irq).map(MsiEntry::view),
        }
    }

    /// How many bindings name `irq`.
    pub fn count_of(&self, irq: u32) -> usize {
        match wired_index(irq) {
            Some(i) => usize::from(self.wired[i].active),
            None => self.msis.iter().filter(|m| m.active && m.irq == irq).count(),
        }
    }

    /// The table index of a binding of `irq` that `pred` accepts, judged on the binding whole.
    pub fn position_of(&self, irq: u32, pred: impl Fn(&IrqBinding) -> bool) -> Option<usize> {
        match wired_index(irq) {
            Some(i) => (self.wired[i].active && pred(&self.wired[i].view())).then_some(i),
            None => Some(WIRED_LINES + self.msis.iter().position(|m| m.active && m.irq == irq && pred(&m.view()))?),
        }
    }

    /// Table index `i`.
    pub fn slot_mut(&mut self, i: usize) -> Slot<'_> {
        if i < WIRED_LINES { Slot::Wired(&mut self.wired[i]) } else { Slot::Msi(&mut self.msis[i - WIRED_LINES]) }
    }

    /// Owner, route and reservation of the binding at table index `i`, if there is one.
    pub fn facts(&self, i: usize) -> Option<Spec> {
        if i < WIRED_LINES { self.wired[i].facts() } else { self.msis[i - WIRED_LINES].facts() }
    }

    /// The most recent binding serial, including entries since removed.
    pub fn last_serial(&self) -> u64 {
        self.last_serial
    }

    /// The serial of the binding at table index `i`, if there is one.
    pub fn serial(&self, i: usize) -> Option<u64> {
        let (active, serial) = if i < WIRED_LINES {
            (self.wired[i].active, self.wired[i].serial)
        } else {
            (self.msis[i - WIRED_LINES].active, self.msis[i - WIRED_LINES].serial)
        };
        active.then_some(serial)
    }

    pub fn active_count(&self) -> usize {
        self.wired.iter().filter(|e| e.active).count() + self.msis.iter().filter(|m| m.active).count()
    }

    /// The binding at table index `i` as a value.
    pub fn view(&self, i: usize) -> IrqBinding {
        if i < WIRED_LINES { self.wired[i].view() } else { self.msis[i - WIRED_LINES].view() }
    }

    /// Take the binding at table index `i` out of the table, and a wired line's descriptor with it, and answer what it was. The caller
    /// has released the line.
    pub fn clear(&mut self, i: usize) -> IrqBinding {
        let was = self.view(i);
        self.mark_budgeted(i, false);
        if i < WIRED_LINES {
            self.wired[i] = Entry::empty();
        } else {
            self.msis[i - WIRED_LINES] = MsiEntry::empty();
        }
        if was.active && !was.msi {
            DESCS.unbind(was.irq, was.owner_task, 0);
        }
        was
    }
}

const fn wired_index(irq: u32) -> Option<usize> {
    if (irq as usize) < WIRED_LINES { Some(irq as usize) } else { None }
}

/// Delivery, bind, ACK, unbind, and [`irq_sc_throttle`] share this, IRQs off (same-hart deadlock, as with `PORTS`).
/// Never nest with `PORTS`: bind reads the epoch first, and delivery drops this lock before it queues.
/// Nothing here takes a scheduler or CPU lock. The scheduler tail enters with its CPU lock already held.
pub static IRQ_BINDINGS: SpinLock<BindingTable> = SpinLock::new(BindingTable::EMPTY);

static IRQ_OVERRUNS: AtomicU32 = AtomicU32::new(0);

/// Overruns of a reservation that serves lines, since boot.
pub fn irq_overruns() -> u32 {
    IRQ_OVERRUNS.load(Ordering::Relaxed)
}

static IRQ_MSI_DROPS: AtomicU32 = AtomicU32::new(0);

/// MSI deliveries dropped for a handler out of budget, since boot.
pub fn irq_msi_drops() -> u32 {
    IRQ_MSI_DROPS.load(Ordering::Relaxed)
}

/// Count one dropped MSI on `e` (handler out of budget), on the boot counter and on the binding.
/// Caller holds `IRQ_BINDINGS`. The record waits for [`msi_dropped`].
pub fn msi_drop(e: &mut MsiEntry) {
    IRQ_MSI_DROPS.fetch_add(1, Ordering::Relaxed);
    if !cfg!(feature = "msi-drop-unrecorded-canary") {
        e.msi_dropped = e.msi_dropped.saturating_add(1);
    }
}

/// `Rule::MsiDrop` for one episode, written outside the hold: at the replenishment that ends it, or when the binding goes first.
pub fn msi_dropped(tid: u32, irq: u32, dropped: u32) {
    if dropped != 0 {
        azos_decision::record(Rule::MsiDrop, Verdict::Deny, tid, [irq as u64, dropped as u64, irq_msi_drops() as u64]);
    }
}

/// Runtime canary `irq-storm`: the budget rule is off. A throttle leaves an idle line live, and an ACK unmasks a line whose budget is spent.
/// Test builds only (canary row): no other image can switch storm containment off.
#[cfg(any(test, feature = "ktest"))]
static CANARY_STORM: AtomicBool = AtomicBool::new(false);

/// Arm or disarm runtime canary `irq-storm`.
#[cfg(any(test, feature = "ktest"))]
pub fn canary_storm(on: bool) {
    CANARY_STORM.store(on, Ordering::Relaxed);
}

/// Budget rule off (canary `irq-storm`)? Constant `false` outside test builds, so throttle and ACK load nothing for it.
#[inline(always)]
pub fn storm_canary() -> bool {
    #[cfg(any(test, feature = "ktest"))]
    {
        CANARY_STORM.load(Ordering::Relaxed)
    }
    #[cfg(not(any(test, feature = "ktest")))]
    {
        false
    }
}

/// One line no controller has (`u32::MAX` means none). A mask flag stands in here, so every other line still reaches the controller.
#[cfg(any(test, feature = "ktest"))]
static TEST_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
#[cfg(any(test, feature = "ktest"))]
static TEST_LINE_MASKED: AtomicBool = AtomicBool::new(false);

/// A line for [`set_test_line`]: the last one that has a descriptor, past what the test machines wire. A number beyond it cannot be bound.
#[cfg(any(test, feature = "ktest"))]
pub const SPARE_LINE: u32 = WIRED_LINES as u32 - 1;

/// Install `irq` as the test line, unmasked. `None` clears it.
#[cfg(any(test, feature = "ktest"))]
pub fn set_test_line(irq: Option<u32>) {
    TEST_LINE_MASKED.store(false, Ordering::Release);
    TEST_LINE.store(irq.unwrap_or(u32::MAX), Ordering::Release);
}

/// Whether the test line is masked. The device behind it reads this as its controller.
#[cfg(any(test, feature = "ktest"))]
pub fn test_line_masked() -> bool {
    TEST_LINE_MASKED.load(Ordering::Acquire)
}

/// The test device's own top half: mask-until-ACK.
#[cfg(any(test, feature = "ktest"))]
pub fn test_line_set_masked(masked: bool) {
    TEST_LINE_MASKED.store(masked, Ordering::Release);
}

/// `irq` is the test line: remember `masked` and skip the controller.
#[inline(always)]
fn test_line(irq: u32, masked: bool) -> bool {
    #[cfg(any(test, feature = "ktest"))]
    if irq == TEST_LINE.load(Ordering::Acquire) {
        TEST_LINE_MASKED.store(masked, Ordering::Release);
        return true;
    }
    let _ = (irq, masked);
    false
}

/// `irq` is the test line, which no controller routes.
#[inline(always)]
fn test_line_owned(irq: u32) -> bool {
    #[cfg(any(test, feature = "ktest"))]
    {
        irq == TEST_LINE.load(Ordering::Acquire)
    }
    #[cfg(not(any(test, feature = "ktest")))]
    {
        let _ = irq;
        false
    }
}

/// Last binding is gone: masked, and no longer ring 3's.
#[inline]
pub fn line_released<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, true) {
        chip.release_user(irq);
    }
}

/// Unbind hands the line back masked. A delayed move belongs to the binding being released.
pub fn release_binding<C: IrqChip>(chip: &C, e: &mut Entry) {
    #[cfg(all(not(target_os = "none"), feature = "irq-move-deferred-kept-on-unbind-canary"))]
    crate::fake::keep_move(e.irq, e.pending_cpu);
    e.pending_cpu = None;
    if !cfg!(all(not(target_os = "none"), feature = "irq-move-leaves-line-canary")) {
        line_released(chip, e.irq);
    }
}

/// The budget is holding the line, so mask it.
#[inline]
pub fn line_masked<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, true) {
        chip.mask(irq);
    }
}

/// A held line may be delivered again.
#[inline]
pub fn line_unmasked<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, false) {
        chip.unmask(irq);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// Another task already binds the line.
    Busy,
    /// The line's capabilities are being revoked before its generation comes round: try again.
    Sweeping,
    /// No free entry for a message-signalled vector.
    Full,
    /// The owner's Domain has no kernel memory left for a new entry.
    Quota,
    /// The line has no descriptor.
    Range,
    /// The CPU asked for has gone offline, and this binding belongs on no other one.
    CpuGone,
}

/// Check before publishing a binding capability: the binding is still the one stored.
pub fn generation_live(irq: u32, serial: u64) -> bool {
    let table = IRQ_BINDINGS.lock_irqsave();
    table.sweeping != Some(irq) && table.wired(irq).is_some_and(|e| e.serial == serial)
}

/// Validate a named binding while its ACK handle is being minted under the capability table lock.
pub fn message_generation_live(slot: u32, serial: u64) -> bool {
    let table = IRQ_BINDINGS.lock_irqsave();
    table.sweeping != Some(MESSAGE_SWEEP) && table.msis.iter().any(|m| {
        m.active && !m.retiring && m.gen != 0 && m.irq == slot && m.serial == serial
    })
}

/// The number the last function's message took, for a host test of the wrap.
#[cfg(not(target_os = "none"))]
pub fn set_messages_taken_for_tests(n: u32) {
    IRQ_BINDINGS.lock_irqsave().last_message = n;
}

/// A copy of the first live message-signalled binding `f` accepts.
pub fn message_where(f: impl Fn(&IrqBinding) -> bool) -> Option<IrqBinding> {
    IRQ_BINDINGS.lock_irqsave().msis.iter().filter(|m| m.active).map(MsiEntry::view).find(|b| f(b))
}

/// Account for a newly stored or cleared ACK handle. Only the last one orders retirement.
pub fn message_handle_delta(gen: u32, change: i32) -> bool {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(m) = bindings.msis.iter_mut().find(|m| m.active && !m.retiring && gen != 0 && m.gen == gen) else { return false };
    if change > 0 {
        m.handles += 1;
    } else if m.handles != 0 {
        m.handles -= 1;
        m.retiring = m.handles == 0;
    }
    m.retiring
}

/// A binding whose final ACK handle was cleared, tagged against a concurrent rebind.
pub fn retiring_message() -> Option<IrqBinding> {
    IRQ_BINDINGS.lock_irqsave().msis.iter().find(|m| m.active && m.retiring).map(MsiEntry::view)
}

/// Return the replaced binding and the new binding's capability generation and kernel serial. A wired line's generation is its descriptor's
/// era. When the era comes round to a generation an old capability may still carry, the line is reserved and every capability of it is
/// revoked, without the binding lock, before the new binding is stored. A charge the bind took and then lost to the descriptor goes back
/// through `refund`.
/// The binding of a function's vector takes a number of its own, which its handle carries; before the numbers come round, the handles of
/// every message are revoked, and a driver that still holds one binds its vector again.
pub fn store_with_wrap(
    fresh: IrqBinding, mut purge_line: impl FnMut(u32), charge: impl FnOnce(u32) -> bool, refund: impl FnOnce(u32),
) -> Result<(IrqBinding, u32, u64), StoreError> {
    let message = fresh.msi && slot_function(fresh.irq).is_some();
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    if bindings.sweeping == Some(fresh.irq) {
        return Err(StoreError::Sweeping);
    }
    let (i, existing) = match wired_index(fresh.irq).filter(|_| !fresh.msi) {
        Some(i) => (i, bindings.wired[i].active),
        None if fresh.msi => {
            // One device writes the message of a function's vector, so one task holds it, as a line.
            let single = message && !cfg!(feature = "msi-vector-shared-canary");
            match bindings.msis.iter().position(|m| m.active && m.irq == fresh.irq && (single || m.owner == fresh.owner_task)) {
                Some(at) => (WIRED_LINES + at, true),
                None => (WIRED_LINES + bindings.msis.iter().position(|m| !m.active).ok_or(StoreError::Full)?, false),
            }
        }
        None => return Err(StoreError::Range),
    };
    let was = bindings.view(i);
    if existing && was.owner_task != fresh.owner_task && !cfg!(feature = "irq-store-takes-busy-canary") {
        return Err(StoreError::Busy);
    }
    let wraps = |t: &BindingTable| match message {
        true => t.last_message >= MESSAGE_GEN_MAX,
        false => !fresh.msi && DESCS.would_wrap(fresh.irq, IRQ_GEN_MAX, existing),
    };
    let swept = if message { MESSAGE_SWEEP } else { fresh.irq };
    if bindings.sweeping.is_some() && wraps(&bindings) {
        return Err(StoreError::Sweeping);
    }
    let mut domain = was.domain;
    if !existing {
        domain = fresh.domain;
        if cfg!(feature = "irq-binding-global-cap-canary") && bindings.active_count() >= 32 {
            return Err(StoreError::Full);
        } else if !cfg!(feature = "irq-store-skips-charge-canary") && !charge(domain) {
            return Err(StoreError::Quota);
        }
    }
    if wraps(&bindings) {
        // The old binding stays whole, in its descriptor and its entry, until the capabilities of the generation about to come round are gone.
        bindings.sweeping = Some(swept);
        drop(bindings);
        purge_line(swept);
        azos_decision::record(Rule::LineGrant, Verdict::Place, fresh.owner_task, [u64::from(fresh.irq), 0, azos_decision::numbers::LineWhy::SlotWrapped.code()]);
        bindings = IRQ_BINDINGS.lock_irqsave();
        bindings.sweeping = None;
        if message {
            for m in &mut bindings.msis {
                m.gen = 0;
            }
            bindings.last_message = 0;
        }
        if message && !existing && bindings.serial(i).is_some() {
            // Another slot's bind took the free entry meanwhile.
            if !cfg!(feature = "irq-store-skips-charge-canary") {
                refund(domain);
            }
            return Err(StoreError::Busy);
        }
        if existing && bindings.serial(i) != Some(was.serial) {
            // Exit or unbind won while the sweep ran. Its binding must stay gone.
            return Err(StoreError::Busy);
        }
    }
    // The CPU was chosen before this hold. If its interrupts have left it since, no later scan would find this one there.
    let cpu = crate::hotplug::landing(fresh.cpu);
    if cpu != fresh.cpu && (fresh.msi || fresh.budgeted) {
        // A message names its CPU already, and a reservation is on one.
        if !existing && !cfg!(feature = "irq-store-skips-charge-canary") {
            refund(domain);
        }
        return Err(StoreError::CpuGone);
    }
    let mut gen = 0;
    if message {
        bindings.last_message += 1;
        gen = bindings.last_message;
    }
    if !fresh.msi {
        let spec = Spec {
            owner: fresh.owner_task, port: fresh.port, epoch: fresh.epoch, key: fresh.key, cpu, budgeted: fresh.budgeted,
            edge: fresh.edge,
        };
        let replacing = existing.then_some(was.owner_task);
        // No grace period before a ring-3 line is bound again: a delivery that read the old descriptor cannot mark or post for the new
        // binding. Its mark is made only if the state still carries the era it read (`DESCS.deliver`), and its post goes to the old port
        // reference, which the port refuses unless its epoch and the reserved entry still name the old binding.
        match DESCS.rebind_era(fresh.irq, replacing, spec, |_| true, IRQ_GEN_MAX) {
            Ok((era, _)) => gen = era & IRQ_GEN_MAX,
            Err(e) => {
                if !existing && !cfg!(feature = "irq-store-skips-charge-canary") {
                    refund(domain);
                }
                return Err(match e {
                    crate::desc::BindError::Range => StoreError::Range,
                    _ => StoreError::Busy,
                });
            }
        }
    }
    bindings.last_serial = bindings.last_serial.wrapping_add(1).max(1);
    let serial = bindings.last_serial;
    bindings.mark_budgeted(i, fresh.budgeted);
    if fresh.msi {
        bindings.msis[i - WIRED_LINES] = MsiEntry {
            active: true, serial, irq: fresh.irq, home: fresh.home, domain, gen, hw: fresh.hw, owner: fresh.owner_task, port: fresh.port,
            epoch: fresh.epoch, key: fresh.key, cpu: fresh.cpu, budgeted: fresh.budgeted, shared: fresh.shared, place: fresh.place,
            ..MsiEntry::empty()
        };
    } else {
        bindings.wired[i] = Entry { active: true, serial, irq: fresh.irq, home: fresh.home, domain, ..Entry::empty() };
        #[cfg(all(not(target_os = "none"), feature = "irq-move-deferred-kept-on-unbind-canary"))]
        { bindings.wired[i].pending_cpu = crate::fake::take_move(fresh.irq); }
    }
    Ok((was, gen, serial))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ack {
    /// No task binds the line.
    NotBound,
    /// Deliver again from now on: the line was unmasked, where the ACK is one that unmasks.
    Unmask,
    /// The owner's budget is spent. The line stays masked until the reservation is replenished ([`irq_sc_throttle`] unmasks it).
    Held,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaleBinding;

/// Any holder of a Cap<Irq> of the live binding may ACK. Validation and the chip write share one hold.
pub fn ack_unmask_cap<C: IrqChip>(chip: &C, irq: u32, gen: u32, enable: bool) -> Result<Ack, StaleBinding> {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let e = bindings.wired_mut(irq).ok_or(StaleBinding)?;
    let (_, era) = DESCS.bound(irq).ok_or(StaleBinding)?;
    let seed_canary = gen == 0 && cfg!(all(not(target_os = "none"), feature = "irq-ack-seed-cap-acks-canary"));
    let stale_canary = gen != 0 && cfg!(all(not(target_os = "none"), feature = "irq-ack-stale-binding-canary"));
    if era & IRQ_GEN_MAX != gen && !seed_canary && !stale_canary {
        return Err(StaleBinding);
    }
    let st = DESCS.line_state(irq);
    if !st.in_service && !cfg!(feature = "irq-ack-idle-line-canary") {
        return Ok(if st.held { Ack::Held } else { Ack::Unmask });
    }
    let owned = test_line_owned(irq) || chip.owned(irq);
    #[cfg(all(not(target_os = "none"), feature = "irq-ack-unmask-outside-hold-canary"))]
    if !e.throttled && enable && owned {
        let mut saved = *e;
        end_service(irq);
        drop(bindings);
        enable_binding(chip, &mut saved);
        return Ok(Ack::Unmask);
    }
    Ok(finish_ack(chip, e, None, enable && owned))
}

/// Thread `tid` took the delivery of the binding of `irq` on port `port` (key `key`) from that port. Only a binding that is in service
/// and still the one the event named is booked, so the next wait of `tid` on that port acknowledges exactly it.
pub fn book_delivered(irq: u32, port: u32, key: u64, tid: u32) -> bool {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(e) = bindings.wired_mut(irq) else { return false };
    if !DESCS.read(irq).is_some_and(|s| s.port == port && s.key == key) || !DESCS.line_state(irq).in_service {
        return false;
    }
    e.delivered_to = tid;
    true
}

/// The wait of thread `tid` on port `port` acknowledges the lines booked to it there, each through the hold that checks it. Returns how many were in service.
pub fn ack_delivered<C: IrqChip>(chip: &C, tid: u32, port: u32) -> usize {
    if cfg!(feature = "irq-ack-on-wait-skip-canary") {
        return 0;
    }
    let any = cfg!(feature = "irq-ack-on-wait-stale-binding-canary");
    let mut acked = 0;
    let mut at = 0;
    while at < WIRED_LINES {
        let end = (at + HOLD_BINDINGS).min(WIRED_LINES);
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        for e in bindings.wired[at..end].iter_mut() {
            if !e.active || !DESCS.read(e.irq).is_some_and(|s| s.port == port) || !(any || e.delivered_to == tid) {
                continue;
            }
            e.delivered_to = 0;
            if !e.in_service() {
                continue;
            }
            let owned = test_line_owned(e.irq) || chip.owned(e.irq);
            finish_ack(chip, e, None, owned);
            acked += 1;
        }
        at = end;
    }
    acked
}

/// The ACK of a PCI function's message by the generation of its binding, whoever holds its handle. There is nothing to unmask:
/// [`Ack::Held`] while the owner's reservation is throttled and messages are dropped.
pub fn ack_message(gen: u32) -> Result<Ack, StaleBinding> {
    let bindings = IRQ_BINDINGS.lock_irqsave();
    let e = bindings.msis.iter().find(|m| m.active && !m.retiring && gen != 0 && m.gen == gen).ok_or(StaleBinding)?;
    Ok(if e.throttled { Ack::Held } else { Ack::Unmask })
}

/// A line `owner` was told of and has not acknowledged. It is masked: it rings no more until then.
pub fn unacknowledged(owner: u32) -> Option<u32> {
    let bindings = IRQ_BINDINGS.lock_irqsave();
    let e = bindings.wired.iter().find(|e| e.in_service() && e.facts().is_some_and(|s| s.owner == owner))?;
    Some(e.irq)
}

/// An MSI has no mask to release. Its device slot is per owner.
pub fn ack_msi(irq: u32, tid: u32) -> Ack {
    if IRQ_BINDINGS.lock_irqsave().msis_mut().any(|m| m.irq == irq && m.owner == tid) {
        Ack::Unmask
    } else {
        Ack::NotBound
    }
}

/// A kernel handler may ACK only its own binding: a queued event can outlive an unbind.
pub fn ack_unmask<C: IrqChip>(chip: &C, irq: u32, tid: u32) -> Ack {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    match bindings.find_mut(irq) {
        Some(Slot::Wired(e)) if e.facts().is_some_and(|f| f.owner == tid) => finish_ack(chip, e, None, true),
        Some(Slot::Msi(m)) if m.owner == tid => Ack::Unmask,
        _ => Ack::NotBound,
    }
}

/// Give back a delivery its port dropped, at most `limit` times until the handler ACKs.
pub fn rearm_dropped<C: IrqChip>(chip: &C, irq: u32, serial: u64, limit: u32) -> Ack {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    match bindings.wired_mut(irq).filter(|e| e.serial == serial && e.in_service()) {
        Some(e) => finish_ack(chip, e, Some(limit), true),
        None => Ack::NotBound,
    }
}

/// Clear the line's in-service mark. `true` when an edge came while the line was served: the caller opens the line, then raises it again.
fn end_service(irq: u32) -> bool {
    let Some(spec) = DESCS.read(irq) else { return false };
    let mut again = false;
    while let crate::desc::Ack::Replay(_) = DESCS.ack(irq, spec.owner, || {}) {
        again = true;
    }
    again && !cfg!(feature = "irq-edge-repeat-lost-canary")
}

/// Raise edge line `irq` again on the CPU it is routed to: its signal was taken while nobody could be told.
fn raise_again<C: IrqChip>(chip: &C, irq: u32) {
    if let Some(spec) = DESCS.read(irq).filter(|_| !test_line_owned(irq)) {
        chip.retrigger(irq, spec.cpu);
    }
}

/// The entry leaves `irq` open when it takes it: masked, its next edge would be lost ([`deliver`] masks it at a second one).
pub fn stays_open(irq: u32) -> bool {
    DESCS.read(irq).is_some_and(|s| s.edge) && !cfg!(feature = "x86-edge-mask-canary")
}

fn finish_ack<C: IrqChip>(chip: &C, e: &mut Entry, dropped: Option<u32>, enable: bool) -> Ack {
    match dropped {
        None => e.drops = 0,
        Some(limit) => {
            if e.drops >= limit {
                return Ack::Held;
            }
            e.drops += 1;
        }
    }
    let irq = e.irq;
    // An edge whose event the port dropped comes once: no level raises it again.
    let again = end_service(irq) || (dropped.is_some() && DESCS.read(irq).is_some_and(|s| s.edge));
    if e.throttled && !storm_canary() && !cfg!(feature = "irq-ack-ignores-budget-canary") {
        DESCS.throttle(irq);
        if again {
            DESCS.mark_pending(irq);
        }
        return Ack::Held;
    }
    if enable {
        enable_binding(chip, e);
        if again {
            raise_again(chip, irq);
        }
    }
    Ack::Unmask
}

/// Route the line onto `dest`, or the CPU the controller takes for it: that CPU.
fn route_binding<C: IrqChip>(chip: &C, irq: u32, dest: u32) -> Option<u32> {
    let cpu = if test_line_owned(irq) { dest } else { chip.route_user(irq, dest)? };
    DESCS.move_cpu(irq, if cfg!(feature = "irq-move-records-asked-canary") { dest } else { cpu }, || {});
    // The controller entry was masked while it was rewritten.
    if stays_open(irq) {
        raise_again(chip, irq);
    }
    Some(cpu)
}

/// Unmask the line, on the CPU a deferred move left for it. A CPU the controller refuses leaves the line where it is.
fn enable_binding<C: IrqChip>(chip: &C, e: &mut Entry) {
    let moving = e.pending_cpu.take();
    match moving {
        // Routing at the controller also enables the line. A refused CPU leaves it masked, and masked is what a refusal must not leave.
        Some(dest) if route_binding(chip, e.irq, dest).is_some() => {
            test_line(e.irq, false);
        }
        Some(_) if cfg!(feature = "irq-move-refused-masked-canary") => {}
        _ => {
            line_unmasked(chip, e.irq);
            if moving.is_some() {
                name_if_stranded(e);
            }
        }
    }
}

/// The controller refused to move the line, and the CPU it is on may be gone: then its device is not heard until that CPU is back, and
/// the owner is named. A `Deny` stays in the lock-free ring, so it is written under the table's hold.
fn name_if_stranded(e: &Entry) {
    let Some(f) = e.facts().filter(|f| crate::hotplug::is_away(f.cpu)) else { return };
    azos_decision::record(Rule::LineGrant, Verdict::Deny, f.owner, [u64::from(e.irq), 0, azos_decision::numbers::LineWhy::CpuGone.code()]);
}

/// From the tick of the owner's CPU, interrupts off. The cost is the budgeted bindings of the machine, not the table: a word per 64
/// indexes, and at most [`HOLD_BINDINGS`] bindings a hold.
/// `throttled`: mask and hold `tid`'s idle budgeted lines. A line already masked by delivery waits for its ACK. Other lines of `tid`
/// are left alone. One `Rule::IrqBudget` per overrun, and at replenishment one `Rule::MsiDrop` per binding that dropped. The scheduler calls it.
pub fn irq_sc_throttle<C: IrqChip>(chip: &C, tid: u32, throttled: bool) {
    sc_throttle(chip, tid, throttled, true);
}

/// Mask and hold `tid`'s idle lines, and record no overrun: the bind found the reservation already throttled.
pub fn irq_hold_lines<C: IrqChip>(chip: &C, tid: u32) {
    sc_throttle(chip, tid, true, false);
}

/// Notices of dropped vectors one hold of an unthrottle takes before it lets go of the table.
const THROTTLE_NOTICES: usize = 16;

/// Host suites: how many notices end a hold, and what runs after the first hold of an unthrottle (once), so a test can throttle again
/// between two holds.
#[cfg(not(target_os = "none"))]
static THROTTLE_CHUNK: SpinLock<(usize, Option<fn()>)> = SpinLock::new((THROTTLE_NOTICES, None));

#[cfg(not(target_os = "none"))]
pub fn set_throttle_chunk_for_host_tests(notices: usize, after_first: Option<fn()>) {
    *THROTTLE_CHUNK.lock_irqsave() = (notices.clamp(1, THROTTLE_NOTICES), after_first);
}

/// Bindings the throttles and unthrottles looked at, and the most in one hold. Host suites only.
#[cfg(not(target_os = "none"))]
pub static THROTTLE_LOOKS: AtomicU32 = AtomicU32::new(0);
#[cfg(not(target_os = "none"))]
pub static THROTTLE_LONGEST: AtomicU32 = AtomicU32::new(0);

/// The reservation of `irq`'s owner is attached to its bound line, which is not bound again.
#[cfg(not(target_os = "none"))]
pub fn attach_reservation_for_host_tests(irq: u32) {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    DESCS.set_budgeted_for_host_tests(irq, true);
    if let Some(i) = wired_index(irq) {
        bindings.mark_budgeted(i, true);
    }
}

fn throttle_notices() -> usize {
    #[cfg(not(target_os = "none"))]
    {
        THROTTLE_CHUNK.lock_irqsave().0
    }
    #[cfg(target_os = "none")]
    {
        THROTTLE_NOTICES
    }
}

/// Gives every throttle and unthrottle its own stamp. An entry keeps the stamp of the last one that wrote it and an older one leaves it
/// alone, so an unthrottle that takes the table in several holds and a throttle that lands between them end with the newer one on every
/// entry. Every comparison is made under `IRQ_BINDINGS`, so the stamp itself needs no ordering.
static THROTTLE_CLOCK: AtomicU64 = AtomicU64::new(0);

fn throttle_stamp() -> u64 {
    THROTTLE_CLOCK.fetch_add(1, Ordering::Relaxed) + 1
}

fn sc_throttle<C: IrqChip>(chip: &C, tid: u32, throttled: bool, overrun: bool) {
    sc_throttle_stamped(chip, tid, throttled, overrun, throttle_stamp());
}

/// A throttle (`throttled`) or unthrottle that took its stamp now and scans later. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn throttle_stamp_for_host_tests() -> u64 {
    throttle_stamp()
}

/// The scan of a throttle or unthrottle stamped earlier by [`throttle_stamp_for_host_tests`]. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn throttle_scan_for_host_tests<C: IrqChip>(chip: &C, tid: u32, throttled: bool, clock: u64) {
    sc_throttle_stamped(chip, tid, throttled, false, clock);
}

fn sc_throttle_stamped<C: IrqChip>(chip: &C, tid: u32, throttled: bool, overrun: bool, clock: u64) {
    let limit = throttle_notices();
    let stale = |at: u64| at > clock && !(throttled && cfg!(feature = "irq-throttle-ignores-stamp-canary"));
    let mut first = 0u32;
    let mut masked = 0u64;
    let mut at = Some(0);
    while let Some(from) = at {
        let mut ended = [(0u32, 0u32); THROTTLE_NOTICES];
        let mut n = 0;
        {
            let mut bindings = IRQ_BINDINGS.lock_irqsave();
            at = bindings.next_budgeted(from);
            for _look in 1..=HOLD_BINDINGS {
                let Some(i) = at.filter(|_| n < limit) else { break };
                at = bindings.next_budgeted(i + 1);
                #[cfg(not(target_os = "none"))]
                {
                    THROTTLE_LOOKS.fetch_add(1, Ordering::Relaxed);
                    THROTTLE_LONGEST.fetch_max(_look as u32, Ordering::Relaxed);
                }
                if i >= WIRED_LINES {
                    let m = &mut bindings.msis[i - WIRED_LINES];
                    if !(m.active && m.budgeted && m.owner == tid) {
                        continue;
                    }
                    if stale(m.throttled_at) {
                        continue;
                    }
                    (m.throttled, m.throttled_at) = (throttled, clock);
                    if !throttled && m.msi_dropped != 0 {
                        ended[n] = (m.irq, m.msi_dropped);
                        n += 1;
                        m.msi_dropped = 0;
                    }
                    if throttled && first == 0 {
                        first = m.irq;
                    }
                    continue;
                }
                let e = &mut bindings.wired[i];
                if !e.facts().is_some_and(|f| f.budgeted && f.owner == tid) {
                    continue;
                }
                if stale(e.throttled_at) {
                    continue;
                }
                (e.throttled, e.throttled_at) = (throttled, clock);
                let st = DESCS.line_state(e.irq);
                if throttled {
                    if first == 0 {
                        first = e.irq;
                    }
                    // While `throttled` a line that is idle is held masked; one in service is held at its ACK.
                    if !st.in_service && !st.held && !storm_canary() && !cfg!(feature = "irq-throttle-no-mask-canary") {
                        DESCS.throttle(e.irq);
                        if !stays_open(e.irq) {
                            line_masked(chip, e.irq);
                        }
                        masked += 1;
                    }
                } else if st.held {
                    DESCS.replenish(e.irq, || {});
                    if !st.in_service {
                        enable_binding(chip, e);
                        if DESCS.take_pending(e.irq) {
                            raise_again(chip, e.irq);
                        }
                    }
                }
            }
        }
        for &(irq, dropped) in &ended[..n] {
            msi_dropped(tid, irq, dropped);
        }
        #[cfg(not(target_os = "none"))]
        if !throttled {
            let after = THROTTLE_CHUNK.lock_irqsave().1.take();
            if let Some(f) = after {
                f();
            }
        }
    }
    if throttled && overrun && first != 0 {
        let overruns = IRQ_OVERRUNS.fetch_add(1, Ordering::Relaxed) + 1;
        azos_decision::record(Rule::IrqBudget, Verdict::Deny, tid, [first as u64, masked, overruns as u64]);
    }
}

/// Per-ISA MSI ops, installed once at boot.
#[derive(Clone, Copy)]
pub struct MsiOps {
    pub supported: fn() -> bool,
    pub alloc: fn() -> Option<u32>,
    pub free: fn(u32),
    /// Retire the translation for this requester and identity; keep the identity reserved on failure.
    pub unroute: fn(rid: u32, id: u32) -> bool,
    /// Make vector `id` deliverable on CPU `cpu`. `false` if it cannot (riscv64: an IMSIC file is enabled by its own hart only).
    pub enable: fn(u32, u32) -> bool,
    /// Address and data the function with requester id `rid` writes to raise `id` on `cpu`.
    pub message: fn(u32, u32, u32) -> Option<(u64, u32)>,
}

static MSI_OPS: SpinLock<Option<MsiOps>> = SpinLock::new(None);

/// Install [`MsiOps`]. Once, at boot.
pub fn set_msi_ops(ops: MsiOps) {
    *MSI_OPS.lock_irqsave() = Some(ops);
}

pub fn msi_ops() -> Option<MsiOps> {
    *MSI_OPS.lock_irqsave()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Moved {
    /// Controller lines routed onto the new CPU.
    pub lines: usize,
    /// MSI vectors enabled on the new CPU. Owners are told through [`take_moved`].
    pub msis: usize,
    /// Interrupts that did not move. They stay where they are.
    pub failed: usize,
    /// The first line or message slot among them. `None` with `failed` set: a queue's vector.
    pub stuck: Option<u32>,
}

impl Moved {
    pub(crate) fn stays(&mut self, irq: u32) {
        self.failed += 1;
        self.stuck.get_or_insert(irq);
    }
}

/// Move the bindings of CPU `from` to CPU `to`, so an interrupt raised after `from` stopped lands on a CPU that runs.
/// With `back`, bindings whose `home` is `from` and that sit elsewhere return there. A budgeted binding keeps its reservation's CPU
/// online unless it is a sharer. Sharers follow the controller route of their common line.
pub fn irq_move_cpu<C: IrqChip>(chip: &C, from: u32, to: u32, back: bool) -> Moved {
    const VECTORS: usize = 16;
    let dest = if back { from } else { to };
    let mut at = 0;
    let ops = msi_ops();
    let shared = if (canary_move_skip() && !back) || cfg!(feature = "intx-move-skips-line-canary") {
        crate::shared::Moves::default()
    } else {
        crate::shared::move_lines(chip, from, to, back)
    };
    let mut out = shared.summary;
    if out.lines != 0 {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        for m in bindings.msis_mut().filter(|m| m.shared) {
            if let Some((_, cpu)) = shared.moved.iter().flatten().find(|(line, _)| *line == m.hw) {
                m.cpu = *cpu;
            }
        }
    }
    while at < MAX_IRQ_BINDINGS {
        let mut vectors = [(0usize, 0u64, 0u32); VECTORS];
        let mut n = 0;
        {
            let mut bindings = IRQ_BINDINGS.lock_irqsave();
            while at < MAX_IRQ_BINDINGS && n < VECTORS {
                let i = at;
                at += 1;
                let Some(f) = bindings.facts(i) else { continue };
                if f.budgeted {
                    if !back && f.cpu == from {
                        let b = bindings.view(i);
                        if !b.shared {
                            out.stays(b.irq);
                        }
                    }
                    continue;
                }
                if canary_move_skip() && !back {
                    continue;
                }
                match bindings.slot_mut(i) {
                    Slot::Msi(m) => {
                        let hit = if back { m.home == from && m.cpu != from } else { m.cpu == from };
                        if hit && !m.shared {
                            vectors[n] = (i, m.serial, m.hw);
                            n += 1;
                        }
                    }
                    Slot::Wired(e) => {
                        let target = e.pending_cpu.unwrap_or(f.cpu);
                        if !(if back { e.home == from && target != from } else { target == from }) {
                            continue;
                        }
                        let st = DESCS.line_state(e.irq);
                        if (st.in_service || st.held) && !cfg!(all(not(target_os = "none"), feature = "irq-move-in-service-canary")) {
                            e.pending_cpu = (dest != f.cpu).then_some(dest);
                        } else if route_binding(chip, e.irq, dest).is_some_and(|cpu| back || cpu != from) {
                            out.lines += 1;
                        } else {
                            out.stays(e.irq);
                        }
                    }
                }
            }
        }
        for &(i, serial, hw) in &vectors[..n] {
            if !ops.is_some_and(|o| (o.enable)(hw, dest)) {
                let bindings = IRQ_BINDINGS.lock_irqsave();
                if bindings.serial(i) == Some(serial) {
                    out.stays(bindings.view(i).irq);
                }
                continue;
            }
            let mut bindings = IRQ_BINDINGS.lock_irqsave();
            if let Slot::Msi(m) = bindings.slot_mut(i) {
                if m.active && m.serial == serial {
                    m.cpu = dest;
                    m.moved = true;
                    out.msis += 1;
                }
            }
        }
    }
    out
}

/// Up to `out.len()` MSI bindings [`irq_move_cpu`] moved since the last call, from table index `*at` on, then cleared; `*at` follows the
/// scan. Each tuple is `(port, epoch, key, slot, cpu, serial)`. The port side tells the owner that its device still holds the old message.
pub fn take_moved(out: &mut [(u32, u32, u64, u32, u32, u64)], at: &mut usize) -> usize {
    let mut n = 0;
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    *at = (*at).max(WIRED_LINES);
    while *at < MAX_IRQ_BINDINGS && n < out.len() {
        let m = &mut bindings.msis[*at - WIRED_LINES];
        *at += 1;
        if m.active && m.moved {
            m.moved = false;
            out[n] = (m.port, m.epoch, m.key, m.irq, m.cpu, m.serial);
            n += 1;
        }
    }
    n
}

/// CPU `irq` is routed to. `None` when no task binds it.
pub fn irq_binding_cpu(irq: u32) -> Option<u32> {
    IRQ_BINDINGS.lock_irqsave().find_view(irq).map(|b| b.cpu)
}

/// What a delivery of wired line `irq` finds: the binding that takes it. Nothing is locked: the descriptor is read and its state marked
/// with one compare-and-swap, so the interrupt never waits for a bind, an ACK or a throttle. A line already in service takes the
/// delivery too, as a count on its port's event. A line that [`stays_open`] is masked at its second edge instead, and its ACK raises it
/// again: a storm costs one interrupt per ACK, as on a line masked at the first.
pub fn deliver<C: IrqChip>(chip: &C, irq: u32) -> Option<Spec> {
    #[cfg(all(not(target_os = "none"), feature = "irq-dispatch-locks-table-canary"))]
    let _table = IRQ_BINDINGS.lock_irqsave();
    match DESCS.deliver(irq) {
        crate::desc::Delivery::Taken(spec) => Some(spec),
        crate::desc::Delivery::Busy => {
            let spec = DESCS.read(irq)?;
            if spec.edge {
                DESCS.while_pending(irq, || line_masked(chip, irq));
                return None;
            }
            Some(spec)
        }
        crate::desc::Delivery::Spurious => None,
    }
}

/// What a delivery of message vector `hw` finds. The vector of a budgeted binding whose reservation is spent is dropped and counted.
pub enum VectorDelivery {
    /// No binding holds the vector.
    Nobody,
    /// The handler, this task, is out of budget.
    Dropped(u32),
    /// The binding that takes it: the slot, and its facts.
    Taken(u32, Spec),
}

pub fn deliver_vector(hw: u32, sharers: bool) -> VectorDelivery {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(m) = bindings.msis_mut().find(|m| !m.retiring && m.hw == hw && (!m.shared || sharers)) else { return VectorDelivery::Nobody };
    if m.throttled {
        msi_drop(m);
        return VectorDelivery::Dropped(m.owner);
    }
    match m.facts() {
        Some(f) => VectorDelivery::Taken(m.irq, f),
        None => VectorDelivery::Nobody,
    }
}

/// The binding of `irq` whole (the first, for a slot with several holders). Tests read through it.
pub fn binding_of(irq: u32) -> Option<IrqBinding> {
    IRQ_BINDINGS.lock_irqsave().find_view(irq)
}

/// Runtime canary `irq-move-skip`: the offline path leaves every binding on the CPU it stops.
static CANARY_MOVE_SKIP: AtomicBool = AtomicBool::new(false);

/// Arm runtime canary `irq-move-skip`.
pub fn canary_move_skip_arm() {
    CANARY_MOVE_SKIP.store(true, Ordering::Relaxed);
}

#[inline(always)]
fn canary_move_skip() -> bool {
    CANARY_MOVE_SKIP.load(Ordering::Relaxed)
}

/// Put line `irq`'s descriptor era at `era`, so a test reaches a wrap without a million binds. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn set_era_for_host_tests(irq: u32, era: u32) {
    crate::desc::DESCS.set_era_for_host_tests(irq, era);
}

/// Wipe the table, the overrun count, the MSI ops, and the test line. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn reset_for_host_tests() {
    *IRQ_BINDINGS.lock_irqsave() = BindingTable::EMPTY;
    crate::desc::DESCS.reset_for_host_tests();
    crate::shared::reset_for_host_tests();
    crate::hotplug::reset_for_host_tests();
    IRQ_OVERRUNS.store(0, Ordering::Relaxed);
    IRQ_MSI_DROPS.store(0, Ordering::Relaxed);
    *MSI_OPS.lock_irqsave() = None;
    CANARY_MOVE_SKIP.store(false, Ordering::Relaxed);
    *THROTTLE_CHUNK.lock_irqsave() = (THROTTLE_NOTICES, None);
    #[cfg(any(test, feature = "ktest"))]
    {
        CANARY_STORM.store(false, Ordering::Relaxed);
        set_test_line(None);
    }
}
