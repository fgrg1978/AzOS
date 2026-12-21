// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who holds each ring-3 line, where it is routed, and the budget state that keeps a storm inside the handler's reservation.
//! Port ref, epoch, and key sit in the entry, so one hold covers the line and its port. The caller brings its own [`IrqChip`].

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::IrqChip;
use azos_decision::{Rule, Verdict};
use azos_sync::SpinLock;

/// Cap on IRQ bindings, system-wide.
pub const MAX_IRQ_BINDINGS: usize = 32;

#[derive(Clone, Copy)]
pub struct IrqBinding {
    pub active: bool,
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
    /// Vector or identity of an MSI binding, 0 otherwise.
    pub hw: u32,
    /// [`irq_move_cpu`] enabled this MSI vector on another CPU, and the owner has not been told ([`take_moved`]).
    pub moved: bool,
    /// MSI deliveries dropped since the last throttle, still waiting on [`msi_dropped`].
    pub msi_dropped: u32,
    /// Events a full queue dropped and the kernel re-armed the line for, since the owner last ACKed ([`rearm_dropped`]).
    pub drops: u32,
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
            drops: 0,
        }
    }
}

/// Delivery, bind, ACK, unbind, and [`irq_sc_throttle`] share this, IRQs off (same-hart deadlock, as with `PORTS`).
/// Never nest with `PORTS`: bind reads the epoch first, and delivery drops this lock before it queues.
/// Nothing here takes a scheduler or CPU lock. The scheduler tail enters with its CPU lock already held.
pub static IRQ_BINDINGS: SpinLock<[IrqBinding; MAX_IRQ_BINDINGS]> =
    SpinLock::new([IrqBinding::empty(); MAX_IRQ_BINDINGS]);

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

/// Count one dropped MSI on `b` (handler out of budget), on the boot counter and on the binding.
/// Caller holds `IRQ_BINDINGS`. The record waits for [`msi_dropped`].
pub fn msi_drop(b: &mut IrqBinding) {
    IRQ_MSI_DROPS.fetch_add(1, Ordering::Relaxed);
    if !cfg!(feature = "msi-drop-unrecorded-canary") {
        b.msi_dropped = b.msi_dropped.saturating_add(1);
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
    /// No free entry.
    Full,
}

/// Store `fresh`, or replace this owner's binding of the line. An MSI slot is one binding per owner. Any other line, one in all.
/// The binding it replaced, if any, comes back so the caller can give back what it held.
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ack {
    /// No task binds the line.
    NotBound,
    /// Deliver again from now on: unmask it.
    Unmask,
    /// The owner's budget is spent. The line stays masked until the reservation is replenished ([`irq_sc_throttle`] unmasks it).
    Held,
}

/// `tid` acknowledges `irq`. Any holder of the line's capability may ACK. An MSI slot is each holder's own.
/// The caller unmasks on [`Ack::Unmask`]. An MSI has nothing to unmask.
pub fn ack(irq: u32, tid: u32) -> Ack {
    ack_with(irq, |b| !b.msi || b.owner_task == tid, |_| {}, None)
}

/// A kernel handler may ACK only its own binding: a queued event can outlive an unbind. The check and the unmask share the lock.
pub fn ack_unmask<C: IrqChip>(chip: &C, irq: u32, tid: u32) -> Ack {
    ack_with(irq, |b| b.owner_task == tid, |line| line_unmasked(chip, line), None)
}

/// The kernel's ACK for an event a full queue dropped: the owner never saw it, so it would never ACK it. The line is given back as by
/// [`ack_unmask`], at most `limit` times until the owner ACKs; after that it stays masked and in service, and the owner's own ACK re-arms it.
/// A level line the owner's device keeps asserted would otherwise fire again at once, for as long as the owner does not drain.
pub fn rearm_dropped<C: IrqChip>(chip: &C, irq: u32, tid: u32, limit: u32) -> Ack {
    ack_with(irq, |b| b.owner_task == tid, |line| line_unmasked(chip, line), Some(limit))
}

fn ack_with(irq: u32, may_ack: impl Fn(&IrqBinding) -> bool, unmask: impl FnOnce(u32), dropped: Option<u32>) -> Ack {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(b) = bindings.iter_mut().find(|b| b.active && b.irq == irq && may_ack(b)) else {
        return Ack::NotBound;
    };
    match dropped {
        None => b.drops = 0,
        Some(limit) => {
            if b.drops >= limit {
                return Ack::Held;
            }
            b.drops += 1;
        }
    }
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

/// `throttled`: mask and hold `tid`'s idle budgeted lines. A line already masked by delivery waits for its ACK. Otherwise unmask held lines whose ACK is done.
/// One `Rule::IrqBudget` per overrun, and at replenishment one `Rule::MsiDrop` per binding that dropped. The scheduler calls this on that CPU, only for an SC that serves a line.
pub fn irq_sc_throttle<C: IrqChip>(chip: &C, tid: u32, throttled: bool) {
    sc_throttle(chip, tid, throttled, true);
}

/// Mask and hold `tid`'s idle lines, and record no overrun: the bind found the reservation already throttled.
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
                // An MSI has no mask. While `throttled`, its deliveries are dropped.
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

/// Per-ISA MSI ops, installed once at boot.
#[derive(Clone, Copy)]
pub struct MsiOps {
    pub supported: fn() -> bool,
    pub alloc: fn() -> Option<u32>,
    pub free: fn(u32),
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
    /// Bindings the controller would not move. They stay where they are.
    pub failed: usize,
}

/// Move the bindings of CPU `from` to CPU `to`, so an interrupt raised after `from` stopped lands on a CPU that runs.
/// With `back`, bindings whose `home` is `from` and that sit elsewhere return there. A budgeted binding stays: that CPU is never taken offline.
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
        // The controller may route a line somewhere other than asked (riscv64: a hart without external interrupts). The binding records where.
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
            // Unbound in the meantime. Routing re-owned the line; hand it back unless it was rebound.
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

/// MSI bindings [`irq_move_cpu`] moved since the last call, then cleared. Each tuple is `(port, epoch, key, slot, cpu)`.
/// The port side tells the owner that its device still holds the old message.
pub fn take_moved(out: &mut [(u32, u32, u64, u32, u32); MAX_IRQ_BINDINGS]) -> usize {
    let mut n = 0;
    for b in IRQ_BINDINGS.lock_irqsave().iter_mut().filter(|b| b.active && b.moved) {
        b.moved = false;
        out[n] = (b.port, b.epoch, b.key, b.irq, b.cpu);
        n += 1;
    }
    n
}

/// CPU `irq` is routed to. `None` when no task binds it.
pub fn irq_binding_cpu(irq: u32) -> Option<u32> {
    IRQ_BINDINGS.lock_irqsave().iter().find(|b| b.active && b.irq == irq).map(|b| b.cpu)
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

/// Wipe the table, the overrun count, the MSI ops, and the test line. Host suites only.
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
