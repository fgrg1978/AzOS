// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 lines: who holds each, where it is routed, and the budget state
//! that keeps a storm on it inside its handler's reservation.
//!
//! The table is the interrupt layer's, below the scheduler and IPC: the
//! scheduler's throttle and replenishment edges ([`irq_sc_throttle`]) and CPU
//! hotplug ([`irq_move_cpu`]) end here, and the port side of a
//! binding (`azos_ipc::irq_bind`: the bind, the delivery, the ACK, the unbind)
//! takes the same lock. The port's reference, epoch and key ride in the entry
//! as plain words, so one hold covers a binding's line and its port.
//!
//! Every controller access goes through the [`IrqChip`] the caller passes:
//! the kernel's implementer ([`CHIP`](crate::CHIP)), or a host suite's
//! fake. A function that touches no line takes none.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::IrqChip;
use azos_decision::{Rule, Verdict};
use azos_sync::SpinLock;

/// Maximum number of IRQ bindings system-wide.
pub const MAX_IRQ_BINDINGS: usize = 32;

/// An IRQ binding entry: one line, one owner, one port.
#[derive(Clone, Copy)]
pub struct IrqBinding {
    /// Whether this slot is used.
    pub active: bool,
    /// The PLIC/APLIC source, GIC INTID or IOAPIC GSI.
    pub irq: u32,
    /// The task that bound the line: the handler.
    pub owner_task: u32,
    /// The port's packed reference (`objref::PORT`).
    pub port: u32,
    /// The epoch of the slot `port` was taken under.
    pub epoch: u32,
    /// The key every event of this binding carries.
    pub key: u64,
    /// The CPU the line is routed to.
    pub cpu: u32,
    /// The CPU the bind asked for: where a line that [`irq_move_cpu`] took off
    /// a stopped CPU goes back to when that CPU returns.
    pub home: u32,
    /// The owner serves the line on its reservation (counted in its SC);
    /// only with `IRQ_THREADED`.
    pub budgeted: bool,
    /// Delivered, and the owner has not ACKed yet: the delivery masked the
    /// line.
    pub in_service: bool,
    /// The owner's reservation is throttled right now.
    pub throttled: bool,
    /// The line is held masked by the budget: set when the reservation was
    /// throttled while the line was idle, or when the ACK came in while it
    /// was; cleared when it is replenished.
    pub held: bool,
    /// A message-signalled slot: `hw` is its vector.
    pub msi: bool,
    /// The vector or identity of an MSI binding, 0 otherwise.
    pub hw: u32,
    /// An MSI vector [`irq_move_cpu`] enabled on another CPU, whose owner is
    /// not told yet ([`take_moved`]).
    pub moved: bool,
    /// MSI deliveries dropped since the owner's reservation was last
    /// throttled, not yet recorded ([`msi_dropped`]).
    pub msi_dropped: u32,
}

impl IrqBinding {
    pub const fn empty() -> Self {
        Self {
            active: false,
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
            moved: false,
            msi_dropped: 0,
        }
    }
}

/// Global IRQ binding table.
///
/// The external-interrupt handler marks a delivery under this lock, the bind,
/// the ACK and the unbind run from syscall context on any CPU, and
/// [`irq_sc_throttle`] from the scheduler's dispatch tail on the CPU the
/// reservation runs on. `lock_irqsave()` throughout, for the same-hart
/// deadlock reason `PORTS` has.
///
/// **Lock order.** This lock and `PORTS` are never nested: the bind reads the
/// port's epoch before it takes this lock, and a delivery releases it before
/// it queues. Nothing under it takes a scheduler lock: the controller calls
/// are register writes. The scheduler's tail takes it with its CPU lock held,
/// which is why nothing here may take a CPU lock.
pub static IRQ_BINDINGS: SpinLock<[IrqBinding; MAX_IRQ_BINDINGS]> =
    SpinLock::new([IrqBinding::empty(); MAX_IRQ_BINDINGS]);

/// Times a reservation that serves lines ran out of budget since boot.
static IRQ_OVERRUNS: AtomicU32 = AtomicU32::new(0);

/// Overruns of a reservation that serves lines since boot.
pub fn irq_overruns() -> u32 {
    IRQ_OVERRUNS.load(Ordering::Relaxed)
}

/// MSI deliveries dropped because their handler was out of budget.
static IRQ_MSI_DROPS: AtomicU32 = AtomicU32::new(0);

/// MSI deliveries dropped for a handler out of budget since boot.
pub fn irq_msi_drops() -> u32 {
    IRQ_MSI_DROPS.load(Ordering::Relaxed)
}

/// A delivery to `b`, an MSI binding whose handler is out of budget, is
/// dropped: counted since boot and in the binding's episode. Under the
/// `IRQ_BINDINGS` hold; the record waits for [`msi_dropped`].
pub fn msi_drop(b: &mut IrqBinding) {
    IRQ_MSI_DROPS.fetch_add(1, Ordering::Relaxed);
    if !cfg!(feature = "msi-drop-unrecorded-canary") {
        b.msi_dropped = b.msi_dropped.saturating_add(1);
    }
}

/// The `Rule::MsiDrop` record of a binding's episode of dropped deliveries,
/// written outside the hold: at the replenishment that ends it, or when the
/// binding goes before it.
pub fn msi_dropped(tid: u32, irq: u32, dropped: u32) {
    if dropped != 0 {
        azos_decision::record(Rule::MsiDrop, Verdict::Deny, tid, [irq as u64, dropped as u64, irq_msi_drops() as u64]);
    }
}

/// Runtime canary `irq-storm` (ktest `irq_storm_is_contained`, the gate's
/// canary row): the budget rule is off. A throttle leaves an idle line live
/// and an ACK unmasks a line whose owner's budget is spent, as a binding
/// without the rule would. Test builds only: no other image can switch storm
/// containment off.
#[cfg(any(test, feature = "ktest"))]
static CANARY_STORM: AtomicBool = AtomicBool::new(false);

/// Arm or disarm runtime canary `irq-storm`.
#[cfg(any(test, feature = "ktest"))]
pub fn canary_storm(on: bool) {
    CANARY_STORM.store(on, Ordering::Relaxed);
}

/// Is the budget rule off (canary `irq-storm`)? The constant `false` outside
/// test builds, so the throttle and the ACK load nothing for it.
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

// ---------------------------------------------------------------------------
// The test line
// ---------------------------------------------------------------------------

/// Test builds only: one line no controller has, answered by a mask flag
/// here instead of the controller, so a test can drive a line while every
/// other line still reaches the controller (ktest `irq_storm_is_contained`).
/// `u32::MAX`: no test line.
#[cfg(any(test, feature = "ktest"))]
static TEST_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
#[cfg(any(test, feature = "ktest"))]
static TEST_LINE_MASKED: AtomicBool = AtomicBool::new(false);

/// Make `irq` the test line, unmasked (`None`: no test line).
#[cfg(any(test, feature = "ktest"))]
pub fn set_test_line(irq: Option<u32>) {
    TEST_LINE_MASKED.store(false, Ordering::Release);
    TEST_LINE.store(irq.unwrap_or(u32::MAX), Ordering::Release);
}

/// Is the test line masked? The device behind it reads this as its
/// controller; it sets it with [`test_line_set_masked`] when it asserts.
#[cfg(any(test, feature = "ktest"))]
pub fn test_line_masked() -> bool {
    TEST_LINE_MASKED.load(Ordering::Acquire)
}

/// The test device's own top half: mask-until-ACK.
#[cfg(any(test, feature = "ktest"))]
pub fn test_line_set_masked(masked: bool) {
    TEST_LINE_MASKED.store(masked, Ordering::Release);
}

/// `irq` is the test line: record `masked` and do not reach the controller.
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

/// Is `irq` the test line, which no controller routes?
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

/// A line's last binding went: masked and no longer ring 3's.
#[inline]
pub fn line_released<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, true) {
        chip.release_user(irq);
    }
}

/// The budget holds a line: masked.
#[inline]
pub fn line_masked<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, true) {
        chip.mask(irq);
    }
}

/// A held line is delivered again.
#[inline]
pub fn line_unmasked<C: IrqChip>(chip: &C, irq: u32) {
    if !test_line(irq, false) {
        chip.unmask(irq);
    }
}

// ---------------------------------------------------------------------------
// Bind and ACK
// ---------------------------------------------------------------------------

/// Why [`store`] refused a binding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// Another task binds the line.
    Busy,
    /// Every entry is taken.
    Full,
}

/// Store `fresh`, replacing the same owner's binding of the line (an MSI slot
/// is one binding per owner; any other line, one in all). The binding it
/// replaced, if any, is returned for the caller to give back what it held.
pub fn store(fresh: IrqBinding) -> Result<IrqBinding, StoreError> {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let existing = bindings
        .iter_mut()
        .find(|b| b.active && b.irq == fresh.irq && (!fresh.msi || b.owner_task == fresh.owner_task));
    if let Some(b) = existing {
        if b.owner_task != fresh.owner_task && !cfg!(feature = "irq-store-takes-busy-canary") {
            return Err(StoreError::Busy);
        }
        let was = *b;
        *b = fresh;
        return Ok(was);
    }
    match bindings.iter_mut().find(|b| !b.active) {
        Some(b) => {
            *b = fresh;
            Ok(IrqBinding::empty())
        }
        None => Err(StoreError::Full),
    }
}

/// What an ACK found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ack {
    /// No task binds the line.
    NotBound,
    /// The line is delivered again from now on: unmask it.
    Unmask,
    /// The owner's budget is spent: the line stays masked until the
    /// reservation is replenished ([`irq_sc_throttle`] unmasks it).
    Held,
}

/// `tid` acknowledges `irq`. Any task holding the line's capability may ACK
/// (a handler with several threads): the binding is the line's, not the
/// thread's, except for an MSI slot, which is each holder's own. The caller
/// unmasks on [`Ack::Unmask`] (an MSI has nothing to unmask).
pub fn ack(irq: u32, tid: u32) -> Ack {
    ack_with(irq, tid, |_| {})
}

/// [`ack`] for a handler in the kernel: on [`Ack::Unmask`] the line is
/// unmasked at `chip` inside the same hold, so a throttle cannot land between
/// the decision and the unmask.
pub fn ack_unmask<C: IrqChip>(chip: &C, irq: u32, tid: u32) -> Ack {
    ack_with(irq, tid, |line| line_unmasked(chip, line))
}

fn ack_with(irq: u32, tid: u32, unmask: impl FnOnce(u32)) -> Ack {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(b) = bindings
        .iter_mut()
        .find(|b| b.active && b.irq == irq && (!b.msi || b.owner_task == tid))
    else {
        return Ack::NotBound;
    };
    b.in_service = false;
    if b.throttled && !b.msi && !storm_canary() && !cfg!(feature = "irq-ack-ignores-budget-canary") {
        b.held = true;
        Ack::Held
    } else {
        if !b.msi {
            unmask(irq);
        }
        Ack::Unmask
    }
}

// ---------------------------------------------------------------------------
// The budget
// ---------------------------------------------------------------------------

/// `tid`'s reservation was throttled (`throttled`: its budget ran out) or
/// replenished. Called by the scheduler (`rt.rs`) on the CPU the reservation
/// runs on, only for a task whose SC serves a line.
///
/// Throttled: every budgeted line of `tid` that is idle is masked and held; a
/// line a delivery masked is left for its ACK to hold. Replenished: every
/// held line is unmasked unless its handler still owes the ACK. One
/// `Rule::IrqBudget` record per overrun, and at the replenishment one
/// `Rule::MsiDrop` record per MSI binding that dropped deliveries in it.
pub fn irq_sc_throttle<C: IrqChip>(chip: &C, tid: u32, throttled: bool) {
    sc_throttle(chip, tid, throttled, true);
}

/// Mask `tid`'s idle lines now and hold them until its reservation is
/// replenished, without an overrun to record: a bind that found the
/// reservation throttled already.
pub fn irq_hold_lines<C: IrqChip>(chip: &C, tid: u32) {
    sc_throttle(chip, tid, true, false);
}

fn sc_throttle<C: IrqChip>(chip: &C, tid: u32, throttled: bool, overrun: bool) {
    let mut first = 0u32;
    let mut masked = 0u64;
    let mut ended = [(0u32, 0u32); MAX_IRQ_BINDINGS];
    let mut n = 0;
    {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        for b in bindings.iter_mut().filter(|b| b.active && b.budgeted && b.owner_task == tid) {
            b.throttled = throttled;
            if !throttled && b.msi_dropped != 0 {
                ended[n] = (b.irq, b.msi_dropped);
                n += 1;
                b.msi_dropped = 0;
            }
            if throttled {
                if first == 0 {
                    first = b.irq;
                }
                // An MSI cannot be masked: its deliveries are dropped while
                // `throttled` (`irq_bind::irq_msi_dispatch`).
                if !b.msi && !b.in_service && !b.held && !storm_canary()
                    && !cfg!(feature = "irq-throttle-no-mask-canary")
                {
                    b.held = true;
                    line_masked(chip, b.irq);
                    masked += 1;
                }
            } else if b.held {
                b.held = false;
                if !b.in_service {
                    line_unmasked(chip, b.irq);
                }
            }
        }
    }
    if throttled && overrun && first != 0 {
        let overruns = IRQ_OVERRUNS.fetch_add(1, Ordering::Relaxed) + 1;
        azos_decision::record(Rule::IrqBudget, Verdict::Deny, tid, [first as u64, masked, overruns as u64]);
    }
    for &(irq, dropped) in &ended[..n] {
        msi_dropped(tid, irq, dropped);
    }
}

// ---------------------------------------------------------------------------
// Message-signalled vectors
// ---------------------------------------------------------------------------

/// What the kernel does for a message-signalled slot, per ISA, set once at
/// boot: whether the platform has MSI for ring 3, take a vector, give one
/// back, enable a vector on a CPU, and the message that raises it there.
#[derive(Clone, Copy)]
pub struct MsiOps {
    pub supported: fn() -> bool,
    pub alloc: fn() -> Option<u32>,
    pub free: fn(u32),
    /// Make vector `id` deliverable on CPU `cpu`; `false` if it cannot be
    /// there (riscv64: an IMSIC file is enabled by its own hart only).
    pub enable: fn(u32, u32) -> bool,
    /// The address and data a device writes to raise `id` on `cpu`.
    pub message: fn(u32, u32) -> Option<(u64, u32)>,
}

static MSI_OPS: SpinLock<Option<MsiOps>> = SpinLock::new(None);

/// Install the MSI ops ([`MsiOps`]). Once, at boot.
pub fn set_msi_ops(ops: MsiOps) {
    *MSI_OPS.lock_irqsave() = Some(ops);
}

pub fn msi_ops() -> Option<MsiOps> {
    *MSI_OPS.lock_irqsave()
}

// ---------------------------------------------------------------------------
// CPU hotplug
// ---------------------------------------------------------------------------

/// What [`irq_move_cpu`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Moved {
    /// Controller lines routed to the new CPU.
    pub lines: usize,
    /// MSI vectors enabled on the new CPU (their owners are told through
    /// [`take_moved`]).
    pub msis: usize,
    /// Bindings the controller would not move; they stay where they are.
    pub failed: usize,
}

/// CPU hotplug: take the bindings of CPU `from` to CPU `to`, so an interrupt
/// raised after `from` stopped is delivered on a CPU that runs. With `back`,
/// the bindings whose `home` is `from` and that sit elsewhere return to it
/// instead. A binding on an owner's reservation stays: the CPU that holds one
/// is never taken offline.
pub fn irq_move_cpu<C: IrqChip>(chip: &C, from: u32, to: u32, back: bool) -> Moved {
    let dest = if back { from } else { to };
    let mut pick = [(0usize, 0u32, false, 0u32); MAX_IRQ_BINDINGS];
    let mut n = 0;
    {
        let bindings = IRQ_BINDINGS.lock_irqsave();
        for (i, b) in bindings.iter().enumerate() {
            let hit = if back { b.home == from && b.cpu != from } else { b.cpu == from };
            if b.active && !b.budgeted && hit && !(canary_move_skip() && !back) {
                pick[n] = (i, b.irq, b.msi, b.hw);
                n += 1;
            }
        }
    }
    let ops = msi_ops();
    let mut out = Moved::default();
    for &(i, irq, msi, hw) in &pick[..n] {
        // The controller may route a line elsewhere than asked (riscv64: a
        // hart without external interrupts); the binding records where.
        let routed = if msi {
            ops.is_some_and(|o| (o.enable)(hw, dest)).then_some(dest)
        } else if test_line_owned(irq) {
            Some(dest)
        } else {
            chip.route_user(irq, dest)
        };
        let Some(cpu) = routed else {
            out.failed += 1;
            continue;
        };
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        if !(bindings[i].active && bindings[i].irq == irq) {
            // Unbound meanwhile: routing re-owned the line; hand it back unless rebound.
            if !msi
                && !cfg!(feature = "irq-move-leaves-line-canary")
                && !bindings.iter().any(|b| b.active && !b.msi && b.irq == irq)
            {
                line_released(chip, irq);
            }
            continue;
        }
        let b = &mut bindings[i];
        b.cpu = if cfg!(feature = "irq-move-records-asked-canary") { dest } else { cpu };
        if msi {
            b.moved = true;
            out.msis += 1;
        } else {
            out.lines += 1;
        }
    }
    out
}

/// The MSI bindings [`irq_move_cpu`] moved since the last call, cleared:
/// `(port, epoch, key, slot, cpu)` each, into `out`; how many. The port side
/// tells each owner that its device still holds the old message.
pub fn take_moved(out: &mut [(u32, u32, u64, u32, u32); MAX_IRQ_BINDINGS]) -> usize {
    let mut n = 0;
    for b in IRQ_BINDINGS.lock_irqsave().iter_mut().filter(|b| b.active && b.moved) {
        b.moved = false;
        out[n] = (b.port, b.epoch, b.key, b.irq, b.cpu);
        n += 1;
    }
    n
}

/// The CPU `irq` is routed to, `None` when no task binds it.
pub fn irq_binding_cpu(irq: u32) -> Option<u32> {
    IRQ_BINDINGS.lock_irqsave().iter().find(|b| b.active && b.irq == irq).map(|b| b.cpu)
}

/// Runtime canary `irq-move-skip` (ktest `hotplug_irq_line_moves_off_the_stopped_cpu`):
/// the offline path leaves every binding on the CPU it stops.
static CANARY_MOVE_SKIP: AtomicBool = AtomicBool::new(false);

/// Arm runtime canary `irq-move-skip`.
pub fn canary_move_skip_arm() {
    CANARY_MOVE_SKIP.store(true, Ordering::Relaxed);
}

#[inline(always)]
fn canary_move_skip() -> bool {
    CANARY_MOVE_SKIP.load(Ordering::Relaxed)
}

/// Wipe the table, the overrun count, the MSI ops and the test line. Host
/// suites only.
#[cfg(not(target_os = "none"))]
pub fn reset_for_host_tests() {
    for b in IRQ_BINDINGS.lock_irqsave().iter_mut() {
        *b = IrqBinding::empty();
    }
    IRQ_OVERRUNS.store(0, Ordering::Relaxed);
    IRQ_MSI_DROPS.store(0, Ordering::Relaxed);
    *MSI_OPS.lock_irqsave() = None;
    CANARY_MOVE_SKIP.store(false, Ordering::Relaxed);
    #[cfg(any(test, feature = "ktest"))]
    {
        CANARY_STORM.store(false, Ordering::Relaxed);
        set_test_line(None);
    }
}
