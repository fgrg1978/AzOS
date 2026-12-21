// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A hardware line bound to an event port stays masked until `DEVICE_IRQ_ACK`.
//! With `IRQ_THREADED` the owner must hold a hard reservation. A line whose handler ran out of budget stays masked until replenishment ([`Ack::Held`]).
//! An MSI slot keeps its vector after unbind ([`MSI_KEPT`]): the device may still write the old message. Out of budget the delivery is dropped. An MSI cannot be masked.
//! The binding stores the port epoch. `objref::sweep_index` resets a slot's generation and does not reach a binding.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::port::{port_live_epoch, port_post_event_bound, PortCapError, PortEvent, PortPost};
use azos_abi::syscall_nr::PORT_EVENT_IRQ;
use azos_decision::{Rule, Verdict};
use azos_irq::lines::{self, line_released, StoreError, IRQ_BINDINGS};
use azos_irq::IrqChip;
use azos_sched::rt::IrqScRefusal;
use azos_sync::SpinLock;

pub use azos_irq::lines::{
    canary_move_skip_arm, irq_binding_cpu, irq_hold_lines, irq_move_cpu, irq_msi_drops, irq_overruns,
    irq_sc_throttle, set_msi_ops, Ack, IrqBinding, Moved, MsiOps, MAX_IRQ_BINDINGS,
};
#[cfg(any(test, feature = "ktest"))]
pub use azos_irq::lines::{canary_storm, set_test_line, test_line_masked, test_line_set_masked};

/// Set in a line number that names a message-signalled slot (`msi.<k>`,
/// `MSI_LINE | k`) rather than a controller input.
pub const MSI_LINE: u32 = azos_abi::cap::IRQ_MSI_LINE;

/// The message a device writes to raise a bound MSI: `data` to the physical
/// `address` (an MSI-X table entry or the MSI capability takes both), and the
/// vector or identity `id` it lands on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Msi {
    pub address: u64,
    pub data: u32,
    pub id: u32,
}

/// Why a bind was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BindError {
    /// The port is not live, or the binding table is full (`PortCapError`).
    Port(PortCapError),
    /// `IRQ_THREADED`: the owner has no hard reservation to run the handler on.
    Budget(IrqScRefusal),
    /// `IRQ_THREADED`: the line was asked on a CPU other than the one the
    /// owner's reservation runs on.
    Route,
    /// Another task already binds the line.
    Busy,
    /// An MSI slot on a platform without message-signalled interrupts for ring
    /// 3, or with none left.
    NoMsi,
}

/// Where a line is routed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// Anywhere the caller likes: the CPU named is the default (the owner's
    /// pin, else the CPU it binds from). With `IRQ_THREADED` the reservation's
    /// CPU wins.
    Any(u32),
    /// This CPU. With `IRQ_THREADED` it must be the reservation's.
    Cpu(u32),
}

/// What a bind decided: where the line goes, and whether the owner's
/// reservation is throttled at this instant (the caller then tells
/// [`irq_sc_throttle`] once the line is routed, so the line is masked rather
/// than enabled).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bound {
    pub cpu: u32,
    pub throttled: bool,
    /// An MSI binding: what the device must write.
    pub msi: Option<Msi>,
}

/// Port deliveries dropped because the binding's reference no longer named the
/// live port (destroyed, or its index reused). Diagnostic, relaxed.
static IRQ_PORT_DROPS: AtomicU32 = AtomicU32::new(0);

/// MSI deliveries of a kept vector, which no binding holds: a device its
/// last holder programmed still raises it.
static IRQ_MSI_STRAY: AtomicU32 = AtomicU32::new(0);

/// Bind `irq` to the port a packed reference names (the reference a
/// `Cap<Port>` stores), with user key `key`, for `owner_task`. Returns where
/// the line must be routed (the caller programs the controller).
///
/// The binding stores the reference and the epoch read from the live port.
/// With `IRQ_THREADED` the owner must hold a hard reservation
/// ([`BindError::Budget`]) and the line goes to its CPU ([`Route`]). A repeat
/// bind of `irq` by `owner_task` replaces its binding; a line another task
/// binds is [`BindError::Busy`].
pub fn irq_bind_port(
    irq: u32,
    owner_task: u32,
    port_ref: u32,
    key: u64,
    route: Route,
) -> Result<Bound, BindError> {
    bind_ring3(irq, owner_task, port_ref, key, route, azos_limits::IRQ_THREADED)
}

/// [`bind`] for a ring-3 handler: a refusal is recorded.
fn bind_ring3(irq: u32, owner_task: u32, port_ref: u32, key: u64, route: Route, threaded: bool) -> Result<Bound, BindError> {
    bind(irq, owner_task, port_ref, key, route, threaded).inspect_err(|e| bind_refused(owner_task, irq, e))
}

/// `line-grant` `why`: 7 no hard reservation, 8 not the reservation's CPU, 9 another task binds the line, 10 the table is full.
fn bind_refused(tid: u32, line: u32, e: &BindError) {
    let why = match e {
        BindError::Budget(_) => 7,
        BindError::Route => 8,
        BindError::Busy => 9,
        BindError::Port(PortCapError::Full) => 10,
        BindError::Port(_) | BindError::NoMsi => return,
    };
    line_refused(tid, line, why);
}

/// [`irq_bind_port`] on a reservation whatever `IRQ_THREADED` says: the
/// handler is a thread that holds a hard reservation by construction (the IRQ
/// thread) or by the test's own admission (ktest `irq_storm_is_contained`).
pub fn irq_bind_port_budgeted(
    irq: u32,
    owner_task: u32,
    port_ref: u32,
    key: u64,
    route: Route,
) -> Result<Bound, BindError> {
    bind(irq, owner_task, port_ref, key, route, true)
}

/// [`irq_bind_port`] with `IRQ_THREADED` as an argument (the host suite runs
/// both).
fn bind(
    irq: u32,
    owner_task: u32,
    port_ref: u32,
    key: u64,
    route: Route,
    threaded: bool,
) -> Result<Bound, BindError> {
    let epoch = port_live_epoch(port_ref).map_err(BindError::Port)?;
    let (cpu, throttled, budgeted) = if threaded {
        let (cpu, throttled) = azos_sched::rt::irq_attach(owner_task).map_err(BindError::Budget)?;
        if let Route::Cpu(want) = route {
            if want as usize != cpu {
                azos_sched::rt::irq_detach(owner_task);
                return Err(BindError::Route);
            }
        }
        (cpu as u32, throttled, true)
    } else {
        match route {
            Route::Any(cpu) | Route::Cpu(cpu) => (cpu, false, false),
        }
    };
    // An MSI slot takes its vector now, enabled on `cpu`; it goes back with
    // the binding.
    let msi = if irq & MSI_LINE != 0 {
        match msi_take(owner_task, irq, cpu) {
            Ok(m) => Some(m),
            Err(e) => {
                if budgeted {
                    azos_sched::rt::irq_detach(owner_task);
                }
                return Err(e);
            }
        }
    } else {
        None
    };
    let fresh = IrqBinding {
        active: true,
        irq,
        owner_task,
        port: port_ref,
        epoch,
        key,
        cpu,
        home: cpu,
        budgeted,
        in_service: false,
        throttled: false,
        held: false,
        msi: msi.is_some(),
        hw: msi.map_or(0, |(m, _)| m.id),
        moved: false,
        msi_dropped: 0,
        drops: 0,
    };
    match store(fresh) {
        // A replaced binding gave up its place on the owner's SC.
        Ok(replaced) => {
            if replaced.budgeted {
                azos_sched::rt::irq_detach(owner_task);
            }
            if replaced.msi {
                msi_keep(replaced.irq, replaced.hw);
                msi_kept_note(owner_task, replaced.irq, replaced.hw);
                lines::msi_dropped(owner_task, replaced.irq, replaced.msi_dropped);
            }
        }
        Err(e) => {
            if budgeted {
                azos_sched::rt::irq_detach(owner_task);
            }
            if let Some((m, reused)) = msi {
                // The message was never handed out, unless this vector was a
                // kept one: that one the old device may still raise.
                msi_unissue(irq, m.id, reused);
            }
            return Err(e);
        }
    }
    if msi.is_some() {
        crate::cap_store::note_msi_bound(owner_task);
    }
    Ok(Bound { cpu, throttled, msi: msi.map(|(m, _)| m) })
}

/// [`lines::store`], with its refusals as a bind's.
fn store(fresh: IrqBinding) -> Result<IrqBinding, BindError> {
    lines::store(fresh).map_err(|e| match e {
        StoreError::Busy => BindError::Busy,
        StoreError::Full => BindError::Port(PortCapError::Full),
    })
}

/// `tid` acknowledges `irq`: the line may be delivered again. [`Ack::Held`]
/// when the owner's reservation is throttled — the line stays masked and the
/// replenishment unmasks it. Any task holding the line's capability may ACK (a
/// handler with several threads); the binding is the line's, not the thread's,
/// except for an MSI slot, which is each holder's own. The caller unmasks the
/// line on [`Ack::Unmask`] (the controller half is per ISA,
/// `handlers::arch_irq_unmask`; an MSI has none).
pub fn irq_ack(irq: u32, tid: u32) -> Ack {
    lines::ack(irq, tid)
}

/// [`irq_ack`] for a handler that lives in the kernel (the IRQ thread): on
/// [`Ack::Unmask`] the line is unmasked here, at the controller, inside the
/// same hold, so a throttle cannot land between the decision and the unmask.
pub fn irq_ack_unmask<C: IrqChip>(chip: &C, irq: u32, tid: u32) -> Ack {
    lines::ack_unmask(chip, irq, tid)
}

/// Unbind all IRQ bindings for a task (called on task exit).
///
/// A line whose binding goes here is handed back to the interrupt controller
/// at the controller (`IrqChip::release_user`): masked and no longer ring-3
/// owned. The release runs inside the same `IRQ_BINDINGS` hold as the
/// removal: a bind stores under this lock and only then enables the line
/// (`arch_irq_bound`), so a release can never land after a newer binding's
/// enable — either that binding was stored first (and this line is not
/// released) or its enable follows this release.
///
/// A binding tells its port: after the hold, the port gets one
/// `PORT_EVENT_SOURCE_GONE` (code `PeerDied`, the binding's key, the line)
/// through `port::port_post_gone`, so a task waiting there for the line is not
/// left waiting for a source that no longer exists.
pub fn irq_unbind_all<C: IrqChip>(chip: &C, owner_task: u32) {
    let mut gone = [(0u32, 0u32, 0u64, 0u32); MAX_IRQ_BINDINGS];
    let mut kept = [None; MAX_IRQ_BINDINGS];
    let mut dropped = [0u32; MAX_IRQ_BINDINGS];
    let mut n = 0usize;
    let mut budgeted = 0usize;
    {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        for b in bindings.iter_mut().filter(|b| b.active && b.owner_task == owner_task) {
            gone[n] = (b.port, b.epoch, b.key, b.irq);
            kept[n] = b.msi.then_some(b.hw);
            dropped[n] = b.msi_dropped;
            n += 1;
            budgeted += b.budgeted as usize;
            release_line(chip, b);
            *b = IrqBinding::empty();
        }
    }
    // The SC gives back the lines it counted (a task that is exiting has its
    // SC reset with its slot; this is for one that is not).
    for _ in 0..budgeted {
        azos_sched::rt::irq_detach(owner_task);
    }
    let code = azos_abi::error::Status::PeerDied as u16;
    for ((&(port, epoch, key, irq), vector), &d) in gone[..n].iter().zip(&kept[..n]).zip(&dropped[..n]) {
        if let Some(hw) = *vector {
            msi_kept_note(owner_task, irq, hw);
            lines::msi_dropped(owner_task, irq, d);
        }
        let _ = crate::port::port_post_gone(port, epoch, crate::port::PortSourceKind::Irq(irq), key, irq, code);
    }
}

/// A task takes another row's authority (a Linux `execve` into another row):
/// its interrupt bindings go as at exit, a message-signalled slot's vector kept
/// for the slot, and its domain no longer counts as driving one. The new row
/// starts with the authority its own grants give and nothing the old row bound.
pub fn irq_release_for_new_row<C: IrqChip>(chip: &C, owner_task: u32) {
    if !cfg!(feature = "exec-keeps-binding-canary") {
        irq_unbind_all(chip, owner_task);
        crate::cap_store::forget_msi_bound(owner_task);
    }
}

/// Drop `owner_task`'s binding of `irq`: the undo of a bind whose line the
/// interrupt controller refused (`PORT_SRC_IRQ` answers `NoDevice`). The
/// line is handed back, as in [`irq_unbind_all`]. `false` when
/// there was no such binding.
pub fn irq_unbind<C: IrqChip>(chip: &C, irq: u32, owner_task: u32) -> bool {
    let (budgeted, vector, dropped) = {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        let Some(b) = bindings.iter_mut().find(|b| b.active && b.irq == irq && b.owner_task == owner_task) else {
            return false;
        };
        let (budgeted, vector, dropped) = (b.budgeted, b.msi.then_some(b.hw), b.msi_dropped);
        release_line(chip, b);
        *b = IrqBinding::empty();
        (budgeted, vector, dropped)
    };
    if let Some(hw) = vector {
        msi_kept_note(owner_task, irq, hw);
        lines::msi_dropped(owner_task, irq, dropped);
    }
    if budgeted {
        azos_sched::rt::irq_detach(owner_task);
    }
    true
}

/// The holder's own remove of its binding of `irq` (`PORT_BIND_F_REMOVE` of
/// `PORT_SRC_IRQ`): the binding goes as in [`irq_unbind`], and its port gets
/// one `PORT_EVENT_SOURCE_GONE` (code `Revoked`, the binding's key, the
/// line), so another thread waiting there for the line learns it is gone.
/// `false` when there was no such binding.
pub fn irq_remove<C: IrqChip>(chip: &C, irq: u32, owner_task: u32) -> bool {
    let found = IRQ_BINDINGS
        .lock_irqsave()
        .iter()
        .find(|b| b.active && b.irq == irq && b.owner_task == owner_task)
        .map(|b| (b.port, b.epoch, b.key));
    let Some((port, epoch, key)) = found else { return false };
    if !irq_unbind(chip, irq, owner_task) {
        return false;
    }
    let code = azos_abi::error::Status::Revoked as u16;
    let _ = crate::port::port_post_gone(port, epoch, crate::port::PortSourceKind::Irq(irq), key, irq, code);
    true
}

/// A binding goes: a controller line is handed back (masked, ring-3 ownership
/// forgotten); an MSI's vector is kept for its slot ([`msi_keep`]).
fn release_line<C: IrqChip>(chip: &C, b: &IrqBinding) {
    if b.msi {
        msi_keep(b.irq, b.hw);
    } else {
        line_released(chip, b.irq);
    }
}

/// How many bindings of `irq` are stored (0 or 1; an MSI slot, one per
/// holder).
pub fn irq_bindings_of(irq: u32) -> usize {
    IRQ_BINDINGS.lock_irqsave().iter().filter(|b| b.active && b.irq == irq).count()
}

/// Port deliveries dropped since boot: a stale binding reference, or a full port queue.
pub fn irq_port_drops() -> u32 {
    IRQ_PORT_DROPS.load(Ordering::Relaxed)
}

/// Deliveries since boot of a vector kept for its slot while no binding held
/// it: a device that outlived its driver and still raises its interrupt.
pub fn irq_msi_stray() -> u32 {
    IRQ_MSI_STRAY.load(Ordering::Relaxed)
}

/// Vectors a holder gave back, `(slot, vector)`: the device the holder
/// programmed may still hold the message, so a vector is reissued only to a
/// bind of the slot it was taken for ([`msi_take`]) and is never freed.
static MSI_KEPT: SpinLock<[Option<(u32, u32)>; MSI_SLOTS * azos_limits::IRQ_MSI_PER_SLOT as usize]> =
    SpinLock::new([None; MSI_SLOTS * azos_limits::IRQ_MSI_PER_SLOT as usize]);

/// Slots that hold vectors at once (Kconfig `IRQ_MSI_SLOTS`).
const MSI_SLOTS: usize = azos_limits::IRQ_MSI_SLOTS as usize;

/// Keep `vector`, given back by a holder of `slot`.
fn msi_keep(slot: u32, vector: u32) {
    if cfg!(feature = "msi-reissue-canary") {
        if let Some(ops) = lines::msi_ops() {
            (ops.free)(vector);
        }
        msi_out_release(slot);
        return;
    }
    // Room is certain: MSI_OUT counts every vector a slot holds, live or kept,
    // and holds it to IRQ_MSI_PER_SLOT in at most MSI_SLOTS slots at once.
    if let Some(k) = MSI_KEPT.lock_irqsave().iter_mut().find(|k| k.is_none()) {
        *k = Some((slot, vector));
    }
}

/// The kept vector of `slot`, if there is one.
fn msi_reuse(slot: u32) -> Option<u32> {
    let mut kept = MSI_KEPT.lock_irqsave();
    let k = kept.iter_mut().find(|k| matches!(k, Some((s, _)) if *s == slot))?;
    k.take().map(|(_, v)| v)
}

/// A vector nobody was told about goes back to the pool; a kept one goes back
/// to the keep.
fn msi_unissue(slot: u32, vector: u32, reused: bool) {
    if reused {
        msi_keep(slot, vector);
    } else if let Some(ops) = lines::msi_ops() {
        (ops.free)(vector);
        msi_out_release(slot);
    }
}

/// Say a vector was kept (outside every lock: the decision log may write).
fn msi_kept_note(owner: u32, slot: u32, vector: u32) {
    azos_decision::record(Rule::MsiVector, Verdict::Place, owner, [u64::from(vector), u64::from(slot), 0]);
}

/// A line grant refused: recorded (`Rule::LineGrant`, `why` as its `RuleInfo`
/// lists them).
pub(crate) fn line_refused(tid: u32, line: u32, why: u64) {
    if !cfg!(feature = "line-grant-silent-canary") {
        azos_decision::record(Rule::LineGrant, Verdict::Refuse, tid, [u64::from(line), 0, why]);
    }
}

/// Vectors issued per slot and not given back to the pool: live and kept
/// ones, `(slot, count)`. A slot never holds more than `IRQ_MSI_PER_SLOT`,
/// and an entry lasts while its slot holds any.
static MSI_OUT: SpinLock<[Option<(u32, u32)>; MSI_SLOTS]> = SpinLock::new([None; MSI_SLOTS]);

/// Why a slot may not take another vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutFull {
    /// The slot holds `IRQ_MSI_PER_SLOT` already.
    Slot,
    /// `IRQ_MSI_SLOTS` other slots hold vectors.
    Table,
}

/// Room for one more vector of `slot`: counted, or refused.
fn msi_out_reserve(slot: u32) -> Result<(), OutFull> {
    let mut out = MSI_OUT.lock_irqsave();
    let limit = azos_limits::IRQ_MSI_PER_SLOT as u32;
    if let Some((_, n)) = out.iter_mut().flatten().find(|(s, _)| *s == slot) {
        if *n >= limit && !cfg!(feature = "msi-slot-unbounded-canary") {
            return Err(OutFull::Slot);
        }
        *n += 1;
        return Ok(());
    }
    let free = out.iter_mut().find(|e| e.is_none()).ok_or(OutFull::Table)?;
    *free = Some((slot, 1));
    Ok(())
}

/// A vector of `slot` went back to the pool; the slot's entry goes with its
/// last one.
fn msi_out_release(slot: u32) {
    let mut out = MSI_OUT.lock_irqsave();
    let Some(e) = out.iter_mut().find(|e| matches!(e, Some((s, _)) if *s == slot)) else { return };
    if let Some((_, n)) = e {
        *n = n.saturating_sub(1);
        if *n == 0 && !cfg!(feature = "msi-out-leak-canary") {
            *e = None;
        }
    }
}

/// Take a vector for a binding of `slot` on `cpu`, with its message, and
/// whether it is a kept one: the slot's own kept vector first, else a fresh
/// one from the pool.
fn msi_take(owner: u32, slot: u32, cpu: u32) -> Result<(Msi, bool), BindError> {
    let ops = lines::msi_ops().ok_or(BindError::NoMsi)?;
    let kept = msi_reuse(slot);
    let id = match kept {
        Some(id) => id,
        None => {
            // A slot holds at most IRQ_MSI_PER_SLOT vectors, live and kept,
            // and at most IRQ_MSI_SLOTS slots hold any.
            if let Err(full) = msi_out_reserve(slot) {
                let why = match full {
                    OutFull::Slot => 1,
                    OutFull::Table => 2,
                };
                azos_decision::record(Rule::MsiVector, Verdict::Refuse, owner, [0, u64::from(slot), why]);
                return Err(BindError::Busy);
            }
            match (ops.alloc)() {
                Some(id) => id,
                None => {
                    msi_out_release(slot);
                    return Err(BindError::NoMsi);
                }
            }
        }
    };
    if !(ops.enable)(id, cpu) {
        msi_unissue(slot, id, kept.is_some());
        return Err(BindError::Route);
    }
    match (ops.message)(id, cpu, azos_arch_api::MSI_RID_NONE) {
        Some((address, data)) => Ok((Msi { address, data, id }, kept.is_some())),
        None => {
            msi_unissue(slot, id, kept.is_some());
            Err(BindError::NoMsi)
        }
    }
}

/// Lines a bind will take. riscv64: PLIC/APLIC source `1..MAX_IRQS` (0 means none). aarch64: SPI INTID 32..=1019. Host: `1..1024`.
#[cfg(target_arch = "riscv64")]
const fn irq_line_grantable(irq: u32) -> bool {
    irq != 0 && irq < azos_arch::irq::plic::MAX_IRQS
}
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const fn irq_line_grantable(irq: u32) -> bool {
    azos_arch::irq::gic::user_spi_in_range(irq)
}
#[cfg(not(any(target_arch = "riscv64", all(target_arch = "aarch64", target_os = "none"))))]
const fn irq_line_grantable(irq: u32) -> bool {
    irq != 0 && irq < 1024
}

// The aarch64 kernel build proves its own bound: the special INTIDs and the
// per-PE lines are never grantable, the SPI range ends are.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const _: () = {
    assert!(!irq_line_grantable(0) && !irq_line_grantable(31), "an SGI/PPI is grantable");
    assert!(!irq_line_grantable(1020) && !irq_line_grantable(1023), "a special INTID is grantable");
    assert!(irq_line_grantable(32) && irq_line_grantable(1019), "an SPI is not grantable");
};

/// Mint a `Cap<Irq>` for line `irq`. Out of range is refused here. The resource is the bare line number. `Cap<Irq>` is not a packed kind.
pub fn irq_grant_cap(
    tid: u32,
    irq: u32,
    perms: crate::cap::CapPerms,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    if !irq_line_grantable(irq) {
        line_refused(tid, irq, 5);
        return None;
    }
    crate::cap_store::grant::<crate::cap::targets::Irq>(tid, perms, irq)
}


/// Mint a `Cap<Irq>` naming message-signalled slot `k` (`msi.<k>` in a
/// topology row): resource `MSI_LINE | k`. Refused where the platform has no
/// MSI for ring 3 and for a slot past 16 bits.
pub fn irq_grant_msi_cap(
    tid: u32,
    k: u32,
    perms: crate::cap::CapPerms,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    if k > 0xFFFF || !lines::msi_ops().is_some_and(|o| (o.supported)()) {
        line_refused(tid, k, 6);
        return None;
    }
    crate::cap_store::grant::<crate::cap::targets::Irq>(tid, perms, MSI_LINE | k)
}

/// How many times in a row the kernel gives a line back after a full queue dropped its event, until its owner ACKs. Past it the line stays
/// masked: an owner that does not drain cannot make a level line fire without end.
pub const FULL_QUEUE_REARMS: u32 = 8;

/// After the line was masked and completed: mark the binding in service and queue one `PORT_EVENT_IRQ`. A delivery that raced an unbind is dropped.
/// An event a full queue drops would never be ACKed, so the line is ACKed here, at most [`FULL_QUEUE_REARMS`] times until the owner ACKs (a throttled owner still holds it): it fires again for the owner to find the queue drained.
pub fn irq_dispatch(irq: u32) {
    // The binding is read under the lock and the event queued after it:
    // `port_queue_event_bound` takes the port's own lock.
    let (port, epoch, key, cpu, owner) = {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        let Some(b) = bindings.iter_mut().find(|b| b.active && !b.msi && b.irq == irq) else {
            return;
        };
        b.in_service = true;
        (b.port, b.epoch, b.key, b.cpu, b.owner_task)
    };
    if queue(port, epoch, key, irq, cpu) == PortPost::Full {
        let _ = lines::rearm_dropped(&azos_irq::CHIP, irq, owner, FULL_QUEUE_REARMS);
    }
    if azos_sched::scheduler::freezer::pending() {
        azos_sched::scheduler::freezer::irq_delivered(owner);
    }
}

/// A message-signalled interrupt on vector or identity `hw` reached the
/// external-interrupt handler (x86_64: the MSI vector; riscv64 with AIA: the
/// IMSIC identity): queue the event on the port of the binding that holds it.
/// `false` when no ring-3 binding holds `hw`, or its handler is out of budget
/// and the delivery is dropped ([`irq_msi_drops`], and the episode's
/// `Rule::MsiDrop` record); an MSI cannot be masked, so the top half drops
/// instead of the line being held.
pub fn irq_msi_dispatch(hw: u32) -> bool {
    let held = {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        match bindings.iter_mut().find(|b| b.active && b.msi && b.hw == hw) {
            Some(b) if b.throttled => {
                lines::msi_drop(b);
                return false;
            }
            Some(b) => Some((b.port, b.epoch, b.key, b.irq, b.cpu, b.owner_task)),
            None => None,
        }
    };
    let Some((port, epoch, key, irq, cpu, owner)) = held else {
        if msi_is_kept(hw) && !cfg!(feature = "msi-stray-silent-canary") {
            IRQ_MSI_STRAY.fetch_add(1, Ordering::Relaxed);
        }
        return false;
    };
    let queued = queue(port, epoch, key, irq, cpu) == PortPost::Queued;
    if azos_sched::scheduler::freezer::pending() {
        azos_sched::scheduler::freezer::irq_delivered(owner);
    }
    queued
}

/// Is `vector` one a slot keeps?
fn msi_is_kept(vector: u32) -> bool {
    MSI_KEPT.lock_irqsave().iter().flatten().any(|&(_, v)| v == vector)
}

/// Queue the event of a delivery on its binding's port.
fn queue(port: u32, epoch: u32, key: u64, irq: u32, cpu: u32) -> PortPost {
    queue_coded(port, epoch, key, irq, cpu, 0)
}

fn queue_coded(port: u32, epoch: u32, key: u64, irq: u32, cpu: u32, code: u16) -> PortPost {
    // The event carries the CPU the line is routed to (`PortEvent::cpu`): where
    // the handler, pinned there under `IRQ_THREADED`, is woken.
    let event = PortEvent { key, source_type: PORT_EVENT_IRQ, source_id: irq, code, cpu: cpu as u8 };
    // The wakes this delivery makes are the line's: the scheduler logs them
    // with `irq` as their source (`azos_sched::wake_log`).
    azos_sched::wake_irq_enter(irq);
    // Queues and wakes the port's sleepers only when the reference and its
    // epoch still name the live port.
    let posted = port_post_event_bound(port, epoch, event);
    azos_sched::wake_irq_leave();
    if posted != PortPost::Queued {
        IRQ_PORT_DROPS.fetch_add(1, Ordering::Relaxed);
    }
    posted
}

/// `PortEvent::code` of an MSI binding whose vector was moved to another CPU
/// ([`irq_move_cpu`]): the device still holds the old message; bind again for
/// the new one.
pub const IRQ_EVENT_MOVED: u16 = 1;

/// Tell the owner of every MSI binding [`irq_move_cpu`] moved since the last
/// call: one `IRQ_EVENT_MOVED` event on its port, naming the new CPU. The
/// hotplug requester calls it once the CPU change returned (the move runs on
/// the stopping CPU, below the ports).
pub fn post_moved() {
    let mut moved = [(0u32, 0u32, 0u64, 0u32, 0u32); MAX_IRQ_BINDINGS];
    let n = lines::take_moved(&mut moved);
    for &(port, epoch, key, irq, cpu) in &moved[..n] {
        let _ = queue_coded(port, epoch, key, irq, cpu, IRQ_EVENT_MOVED);
    }
}

/// Bind `irq` on `route` whatever `IRQ_THREADED` says, with no reservation
/// behind it (the ktests of CPU hotplug: a line that moves).
#[cfg(any(test, feature = "ktest"))]
pub fn irq_bind_port_plain(irq: u32, owner_task: u32, port_ref: u32, key: u64, route: Route) -> Result<Bound, BindError> {
    bind(irq, owner_task, port_ref, key, route, false)
}

/// Wipe the binding table and the counters. Host-test hygiene only.
#[cfg(test)]
pub fn __irq_bind_reset_for_tests() {
    lines::reset_for_host_tests();
    azos_irq::fake::reset();
    IRQ_PORT_DROPS.store(0, Ordering::Relaxed);
    IRQ_MSI_STRAY.store(0, Ordering::Relaxed);
    *MSI_KEPT.lock_irqsave() = [None; MSI_SLOTS * azos_limits::IRQ_MSI_PER_SLOT as usize];
    *MSI_OUT.lock_irqsave() = [None; MSI_SLOTS];
}

/// The stored binding of `irq` (host tests).
#[cfg(test)]
pub fn __irq_binding_for_tests(irq: u32) -> Option<IrqBinding> {
    IRQ_BINDINGS.lock_irqsave().iter().find(|b| b.active && b.irq == irq).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::objref::PORT;
    use crate::port::{self, PortCapError};
    use azos_sched::rt::IrqScRefusal;

    /// The host's controller: the recording fake every call here is handed.
    const CHIP: azos_irq::fake::FakeChip = azos_irq::fake::FakeChip::NEW;

    const OWNER: u32 = 41;
    const OTHER: u32 = 42;
    const IRQ: u32 = 7;

    /// What the controller (the host build's fake chip) was asked since the
    /// last call, in order: `(op, line)`.
    fn controller() -> Vec<(&'static str, u32)> {
        use azos_irq::fake::{take_log, Op};
        take_log()
            .into_iter()
            .filter_map(|op| match op {
                Op::Release(l) => Some(("release", l)),
                Op::Mask(l) => Some(("mask", l)),
                Op::Unmask(l) => Some(("unmask", l)),
                _ => None,
            })
            .collect()
    }

    /// The crate-wide serial lock (`tests/host/ipc-tests`): the port table
    /// and the scheduler shim's port-wake record are shared with port.rs's
    /// suite.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::harness::serial();
        port::__port_reset_for_tests();
        __irq_bind_reset_for_tests();
        azos_sched::shim_reset_port_wakes();
        azos_sched::shim_rt_reset();
        let _ = controller();
        g
    }

    fn key_of(r: u32) -> Result<(u64, u8, u32), PortCapError> {
        port::port_poll_ref(r).map(|e| (e.key, e.source_type, e.source_id))
    }

    /// Bind as the unbudgeted build does (`IRQ_THREADED` off).
    fn bind_plain(irq: u32, owner: u32, r: u32, key: u64) -> Result<Bound, BindError> {
        bind(irq, owner, r, key, Route::Any(0), false)
    }

    /// Bind as the `IRQ_THREADED` build does.
    fn bind_budgeted(irq: u32, owner: u32, r: u32, key: u64, route: Route) -> Result<Bound, BindError> {
        bind(irq, owner, r, key, route, true)
    }

    /// An IRQ bound to a live port queues its event there and wakes the port's
    /// registered waiter by TID with the reference, and the waiter's second
    /// half returns the event. The stored binding carries the reference.
    ///
    /// **Canary.** Queue by `PORT.idx(port)` instead of the reference in
    /// `irq_dispatch`: the delivery is dropped and the poll reads `Empty`.
    #[test]
    fn an_irq_bound_to_a_live_port_queues_there_and_wakes_it() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(bind_plain(IRQ, OWNER, r, 0xAB), Ok(Bound { cpu: 0, throttled: false, msi: None }));
        let epoch = port::port_live_epoch(r).unwrap();
        let b = __irq_binding_for_tests(IRQ).expect("stored");
        assert_eq!((b.port, b.epoch, b.key, b.owner_task), (r, epoch, 0xAB, OWNER));
        let slot = match port::port_wait_begin(r, OWNER) {
            Ok(port::PortWaitStart::Registered { slot, .. }) => slot,
            _ => panic!("precondition: the owner waits"),
        };
        irq_dispatch(IRQ);
        assert_eq!(azos_sched::shim_port_waiter_wakes(), vec![(OWNER, r)]);
        assert_eq!(
            port::port_wait_end(slot, OWNER, r).map(|e| (e.key, e.source_type, e.source_id)),
            Ok((0xAB, PORT_EVENT_IRQ, IRQ))
        );
        assert_eq!(irq_port_drops(), 0);
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service, "the delivery did not mark the line in service");
    }

    /// The wakes a delivery makes are made under its line (the scheduler logs
    /// them with the line as their source), and the line is announced only for
    /// the delivery: not after it, not for a delivery that was dropped.
    ///
    /// **Canary.** Remove `wake_irq_enter` from `queue`: the waiter is woken
    /// under no line.
    #[test]
    fn the_wakes_of_a_delivery_are_made_under_its_line() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 0xAB).is_ok());
        assert!(matches!(port::port_wait_begin(r, OWNER), Ok(port::PortWaitStart::Registered { .. })));
        assert_eq!(azos_sched::shim_wake_irq_in_flight(), None);
        irq_dispatch(IRQ);
        assert_eq!(azos_sched::shim_irq_wakes(), vec![(OWNER, IRQ)], "the waiter was woken under the line");
        assert_eq!(azos_sched::shim_wake_irq_in_flight(), None, "the delivery is over");

        // A delivery to a port that is gone queues and wakes nothing, and still
        // ends its announcement.
        azos_sched::shim_reset_port_wakes();
        port::port_destroy(PORT.idx(r));
        irq_dispatch(IRQ);
        assert!(azos_sched::shim_irq_wakes().is_empty());
        assert_eq!(azos_sched::shim_wake_irq_in_flight(), None);
    }

    /// The event carries the CPU the line is routed to, for a line routed to
    /// one that is not the first, bound by an unbudgeted bind or by a
    /// reservation (`Route::Any` takes the reservation's CPU).
    ///
    /// **Canary.** Queue the event with `cpu: 0`: the poll reads CPU 0 for a
    /// line routed to CPU 3.
    #[test]
    fn an_irq_event_carries_the_cpu_its_line_is_routed_to() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(bind(IRQ, OWNER, r, 1, Route::Any(2), false), Ok(Bound { cpu: 2, throttled: false, msi: None }));
        irq_dispatch(IRQ);
        assert_eq!(port::port_poll_ref(r).map(|e| (e.source_type, e.source_id, e.cpu)), Ok((PORT_EVENT_IRQ, IRQ, 2)));
        // A budgeted bind routes to the reservation's CPU, and so does the event.
        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert_eq!(bind_budgeted(IRQ + 1, OWNER, r, 2, Route::Any(0)), Ok(Bound { cpu: 3, throttled: false, msi: None }));
        irq_dispatch(IRQ + 1);
        assert_eq!(port::port_poll_ref(r).map(|e| (e.source_id, e.cpu)), Ok((IRQ + 1, 3)));
    }

    /// Delivery to a destroyed-and-recreated port is dropped: nothing is queued
    /// on the port now at that index, nobody is woken, and the drop is counted.
    ///
    /// **Canary.** Queue by `PORT.idx(port)` in `irq_dispatch` (the pre-gap-1
    /// delivery): the new port receives the old binding's event.
    #[test]
    fn delivery_to_a_destroyed_and_recreated_port_is_dropped() {
        let _g = setup();
        let old = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, old, 0x01D).is_ok());
        port::port_destroy(PORT.idx(old));
        let new = port::port_create_ref(OTHER as usize).expect("create");
        assert_eq!(PORT.idx(new), PORT.idx(old), "precondition: the index was reused");
        let slot = match port::port_wait_begin(new, OTHER) {
            Ok(port::PortWaitStart::Registered { slot, .. }) => slot,
            _ => panic!("precondition: the new port's owner waits"),
        };
        azos_sched::shim_reset_port_wakes();

        irq_dispatch(IRQ);
        assert!(!port::port_has_events(PORT.idx(new)), "the new port received the old binding's event");
        assert!(azos_sched::shim_port_waiter_wakes().is_empty(), "the new port's waiter was woken");
        assert_eq!(irq_port_drops(), 1);

        // A binding made to the new port delivers there.
        assert!(bind_plain(IRQ, OWNER, new, 0x2E3).is_ok(), "the same owner replaces its binding");
        irq_dispatch(IRQ);
        assert_eq!(azos_sched::shim_port_waiter_wakes(), vec![(OTHER, new)]);
        assert_eq!(key_of(new), Ok((0x2E3, PORT_EVENT_IRQ, IRQ)));
        assert_eq!(port::port_wait_end(slot, OTHER, new).err(), Some(PortCapError::Empty));
    }

    fn fill_queue(r: u32) {
        for k in 0..port::PORT_MAX_SOURCES as u64 {
            port::port_queue_event_ref(r, PortEvent { key: k, source_type: PORT_EVENT_IRQ, source_id: 0, code: 0, cpu: 0 })
                .expect("room");
        }
    }

    /// A delivery that finds the port's queue full is dropped and counted, and
    /// its line is ACKed at the controller: the owner would never ACK an event it
    /// never received, so the line would stay masked for good. A delivery that
    /// queues keeps the line masked until the owner's ACK, and one to a port that
    /// is gone leaves it as it was.
    ///
    /// **Canary.** Drop the `ack_unmask` after a `Full` post in `irq_dispatch`:
    /// the line stays masked and in service.
    #[test]
    fn full_queue_drop_acks_line() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 0xAB).is_ok());
        irq_dispatch(IRQ);
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert!(controller().is_empty(), "a queued delivery leaves the line masked until the ACK");
        assert_eq!(irq_ack(IRQ, OWNER), Ack::Unmask);
        assert_eq!(key_of(r), Ok((0xAB, PORT_EVENT_IRQ, IRQ)));

        fill_queue(r);
        assert_eq!(port::port_queue_drops(), 0);
        irq_dispatch(IRQ);
        assert_eq!(irq_port_drops(), 1);
        assert_eq!(port::port_queue_drops(), 1);
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service, "the dropped event left the line in service");
        assert_eq!(controller(), vec![("unmask", IRQ)], "the line was not given back to the controller");

        port::port_destroy(PORT.idx(r));
        irq_dispatch(IRQ);
        assert!(controller().is_empty(), "a port that is gone is not a full one");
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
    }

    /// The re-armed line of a full queue honours the owner's budget: a throttled
    /// owner's line stays masked and is held for the replenishment.
    #[test]
    fn throttled_full_queue_line_held() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 0xAB, Route::Any(0)).is_ok());
        irq_sc_throttle(&CHIP, OWNER, true);
        let _ = controller();
        fill_queue(r);
        irq_dispatch(IRQ);
        assert!(controller().is_empty(), "a throttled owner's line was unmasked");
        assert!(__irq_binding_for_tests(IRQ).unwrap().held);
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(controller(), vec![("unmask", IRQ)], "the replenishment gives the line back");
    }

    /// An owner that never drains does not get a line that fires without end: the kernel gives it back
    /// [`FULL_QUEUE_REARMS`] times, then it stays masked and in service until the owner's own ACK.
    ///
    /// **Canary.** Drop the `drops >= limit` check in `lines::rearm_dropped`: the line is unmasked after
    /// every drop and the bound assertion goes red. Reset `drops` in no ACK: the last assertion goes red.
    #[test]
    fn full_queue_rearms_are_bounded() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 0xAB).is_ok());
        fill_queue(r);
        for n in 0..FULL_QUEUE_REARMS {
            irq_dispatch(IRQ);
            assert_eq!(controller(), vec![("unmask", IRQ)], "re-arm {n} was refused");
            assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
        }
        irq_dispatch(IRQ);
        assert!(controller().is_empty(), "the line was given back past the bound");
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service, "a held line is in service");
        irq_dispatch(IRQ);
        assert!(controller().is_empty());
        assert_eq!(irq_ack(IRQ, OWNER), Ack::Unmask, "the owner's ACK re-arms the line");
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
        irq_dispatch(IRQ);
        assert_eq!(controller(), vec![("unmask", IRQ)], "the owner's ACK did not reset the count");
    }

    /// A binding is not reached by the per-slot wrap sweep (`objref` clears
    /// `Cap<Port>` entries, not bindings), so after that slot's own wrap a
    /// later port at the same index can draw the very same packed reference;
    /// the epoch the binding recorded is what refuses it.
    ///
    /// **Canary.** Drop the epoch compare from `port_queue_event_bound`: the
    /// later port receives the event.
    #[test]
    fn a_binding_does_not_reach_a_port_that_drew_its_reference_after_a_wrap() {
        let _g = setup();
        let old = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, old, 0x0DD).is_ok());
        port::port_destroy(PORT.idx(old));

        port::__port_set_next_gen_for_tests(PORT.idx(old) as usize, PORT.gen_max() + 1);
        let later = port::port_create_ref(OTHER as usize).expect("create");
        assert_eq!(later, old, "precondition: the same index and generation, another epoch");

        irq_dispatch(IRQ);
        assert!(!port::port_has_events(PORT.idx(later)));
        assert_eq!(irq_port_drops(), 1);
    }

    /// Binding a port that is not live is refused, and stores nothing.
    #[test]
    fn binding_a_port_that_is_not_live_is_refused() {
        let _g = setup();
        assert_eq!(
            bind_plain(IRQ, OWNER, 3, 1),
            Err(BindError::Port(PortCapError::Cap(crate::cap::CapError::Stale))),
            "a bare index"
        );
        assert!(__irq_binding_for_tests(IRQ).is_none());
    }

    /// A line has one binding: another task's bind is refused, the same
    /// owner's replaces its own (new key, new port), and the table fills at
    /// `MAX_IRQ_BINDINGS`.
    ///
    /// **Canary.** Let `store` take any free slot: the second owner's bind
    /// answers Ok and the line has two bindings.
    #[test]
    fn a_line_has_one_binding() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok());
        assert_eq!(bind_plain(IRQ, OTHER, r, 2), Err(BindError::Busy));
        assert!(bind_plain(IRQ, OWNER, r, 3).is_ok());
        assert_eq!(irq_bindings_of(IRQ), 1);
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().key, 3);
        for irq in 100..100 + (MAX_IRQ_BINDINGS as u32 - 1) {
            assert!(bind_plain(irq, OWNER, r, 1).is_ok(), "binding {irq}");
        }
        assert_eq!(
            bind_plain(500, OWNER, r, 1),
            Err(BindError::Port(PortCapError::Full)),
            "a full table"
        );
        assert!(bind_plain(IRQ, OWNER, r, 4).is_ok(), "a repeat bind takes no new slot");
    }

    /// A ring-3 bind that is refused leaves a `line-grant` record with its cause: no hard reservation (7), another CPU than the reservation's (8),
    /// a line another task binds (9), a full table (10). A bind that succeeds, and the kernel thread's own bind, leave none.
    ///
    /// **Canary.** `line-grant-silent-canary`: no refusal leaves a record.
    #[test]
    fn a_refused_bind_is_recorded() {
        let _g = setup();
        let (tid, other) = (61, 62);
        let r = port::port_create_ref(tid as usize).expect("create");
        let bind = |irq, owner, route, threaded| bind_ring3(irq, owner, r, 1, route, threaded);
        assert!(matches!(bind(IRQ, tid, Route::Any(0), true), Err(BindError::Budget(_))));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 7), 1, "a handler with no hard reservation");
        if azos_limits::IRQ_THREADED {
            assert!(irq_bind_port(IRQ + 2, 64, r, 1, Route::Any(0)).is_err());
            assert_eq!(records(Rule::LineGrant, Verdict::Refuse, 64, 7), 1, "the entry point sys_irq_bind calls");
        }

        azos_sched::shim_rt_set(tid, Ok((3, false)));
        assert_eq!(bind(IRQ, tid, Route::Cpu(1), true), Err(BindError::Route));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 8), 1, "another CPU than the reservation's");
        assert!(bind(IRQ, tid, Route::Cpu(3), true).is_ok());
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 7) + records(Rule::LineGrant, Verdict::Refuse, tid, 8), 2, "a bind that holds leaves no record");

        assert_eq!(bind(IRQ, other, Route::Any(0), false), Err(BindError::Busy));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, other, 9), 1, "a line another task binds");

        for irq in 100..100 + (MAX_IRQ_BINDINGS as u32 - 1) {
            assert!(bind(irq, other, Route::Any(0), false).is_ok(), "binding {irq}");
        }
        assert_eq!(bind(500, other, Route::Any(0), false), Err(BindError::Port(PortCapError::Full)));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, other, 10), 1, "a full table");

        assert!(matches!(bind_budgeted(IRQ + 1, 63, r, 1, Route::Any(0)), Err(BindError::Budget(_))));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, 63, 7), 0, "the kernel thread's bind is not a ring-3 refusal");
    }

    /// Without `IRQ_THREADED` an ACK always unmasks, and clears the delivery's
    /// in-service mark; a line nobody binds answers `NotBound`.
    #[test]
    fn an_ack_unmasks_a_line_with_no_budget() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(irq_ack(IRQ, OWNER), Ack::NotBound);
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok());
        irq_dispatch(IRQ);
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert_eq!(irq_ack(IRQ, OWNER), Ack::Unmask);
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert!(controller().is_empty(), "the controller is the caller's to unmask on Unmask");
    }

    /// `IRQ_THREADED`: the owner must hold a hard reservation, the line is
    /// routed to its CPU, a different CPU asked for is refused, and the SC
    /// counts the line while it is bound.
    #[test]
    fn a_budgeted_bind_needs_a_hard_reservation_and_goes_to_its_cpu() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(
            bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)),
            Err(BindError::Budget(IrqScRefusal::NoReservation))
        );
        assert!(__irq_binding_for_tests(IRQ).is_none());

        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert_eq!(
            bind_budgeted(IRQ, OWNER, r, 1, Route::Cpu(1)),
            Err(BindError::Route),
            "a CPU the reservation does not run on"
        );
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 0, "a refused bind left a count on the SC");
        assert_eq!(
            bind_budgeted(IRQ, OWNER, r, 1, Route::Cpu(3)),
            Ok(Bound { cpu: 3, throttled: false, msi: None })
        );
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 1);
        // `Any` takes the reservation's CPU whatever the fallback.
        assert_eq!(
            bind_budgeted(IRQ + 1, OWNER, r, 1, Route::Any(0)),
            Ok(Bound { cpu: 3, throttled: false, msi: None })
        );
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 2);
        // A repeat bind replaces: still two lines.
        assert!(bind_budgeted(IRQ, OWNER, r, 9, Route::Any(0)).is_ok());
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 2, "a repeat bind counted twice");
        // A refused bind of a line another task has leaves no count.
        azos_sched::shim_rt_set(OTHER, Ok((3, false)));
        assert_eq!(bind_budgeted(IRQ, OTHER, r, 1, Route::Any(0)), Err(BindError::Busy));
        assert_eq!(azos_sched::shim_rt_attached(OTHER), 0);
        // The undo and the exit give the counts back.
        assert!(irq_unbind(&CHIP, IRQ, OWNER));
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 1);
        irq_unbind_all(&CHIP, OWNER);
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 0);
        // The bind reports a reservation that is throttled right now.
        azos_sched::shim_rt_set(OWNER, Ok((3, true)));
        assert_eq!(
            bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)),
            Ok(Bound { cpu: 3, throttled: true, msi: None })
        );
    }

    /// Without `IRQ_THREADED` a bind neither needs a reservation nor counts on
    /// an SC, and routes where it is told.
    #[test]
    fn an_unbudgeted_bind_ignores_the_reservation() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert_eq!(bind(IRQ, OWNER, r, 1, Route::Any(2), false), Ok(Bound { cpu: 2, throttled: false, msi: None }));
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 0);
        irq_unbind_all(&CHIP, OWNER);
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 0);
    }

    /// A reservation that runs out masks its idle line at once, holds it past
    /// the ACK of a line a delivery had masked, and the replenishment unmasks
    /// both — a line whose handler still owes the ACK stays masked for that
    /// ACK. Each overrun leaves one decision record.
    ///
    /// **Canary.** `irq_ack` unmasks while throttled (`canary_storm`):
    /// the in-service line reads `Unmask` where `Held` is expected.
    #[test]
    fn a_spent_budget_holds_the_lines_until_the_replenishment() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        assert!(bind_budgeted(IRQ + 1, OWNER, r, 2, Route::Any(0)).is_ok());
        // IRQ is delivered (the top half masked it); IRQ + 1 is idle.
        irq_dispatch(IRQ);

        irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(controller(), vec![("mask", IRQ + 1)], "only the idle line needs masking");
        assert_eq!(irq_overruns(), 1);
        assert!(__irq_binding_for_tests(IRQ + 1).unwrap().held);
        assert_eq!(irq_ack(IRQ, OWNER), Ack::Held, "the ACK unmasked a line whose budget is spent");
        assert!(controller().is_empty());

        irq_sc_throttle(&CHIP, OWNER, false);
        let mut ops = controller();
        ops.sort();
        assert_eq!(ops, vec![("unmask", IRQ), ("unmask", IRQ + 1)]);
        assert!(__irq_binding_for_tests(IRQ).is_some_and(|b| !b.held && !b.throttled));

        // Replenished while the handler still owes the ACK: the line stays
        // masked, and the ACK finds a budget.
        irq_dispatch(IRQ);
        irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(controller(), vec![("mask", IRQ + 1)], "the delivered line was masked already");
        irq_sc_throttle(&CHIP, OWNER, false);
        let ops = controller();
        assert_eq!(ops, vec![("unmask", IRQ + 1)], "the line with an ACK owed was unmasked under the handler");
        assert_eq!(irq_ack(IRQ, OWNER), Ack::Unmask);
        assert_eq!(irq_overruns(), 2);
    }

    /// The throttle touches the lines of its own task, and only the budgeted
    /// ones.
    #[test]
    fn the_throttle_reaches_only_its_own_budgeted_lines() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        assert!(bind_plain(IRQ + 1, OWNER, r, 2).is_ok());
        assert!(bind_plain(IRQ + 2, OTHER, r, 3).is_ok());
        irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(controller(), vec![("mask", IRQ)]);
        irq_sc_throttle(&CHIP, OTHER, true);
        assert!(controller().is_empty());
    }

    /// A bind that finds the reservation throttled holds its lines without an
    /// overrun on the books: the line is masked, nothing is counted.
    #[test]
    fn a_hold_masks_the_lines_and_records_no_overrun() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, true)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let b = bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).expect("bound");
        assert!(b.throttled);
        irq_hold_lines(&CHIP, OWNER);
        assert_eq!(controller(), vec![("mask", IRQ)]);
        assert_eq!(irq_overruns(), 0, "a hold counted as an overrun");
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(controller(), vec![("unmask", IRQ)]);
    }

    /// A throttle with no budgeted line leaves no record (the scheduler tells
    /// it only for an SC that serves one, but a task may drop its last line
    /// between the edge and the call).
    #[test]
    fn a_throttle_with_no_lines_leaves_no_record() {
        let _g = setup();
        irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(irq_overruns(), 0);
    }

    /// The controller as the calls leave it, and the device behind the line.
    struct Storm {
        masked: bool,
        deliveries: u32,
    }

    impl Storm {
        /// Apply what the controller was asked since the last call.
        fn settle(&mut self) {
            for (op, _) in controller() {
                match op {
                    "mask" => self.masked = true,
                    "unmask" => self.masked = false,
                    _ => {}
                }
            }
        }

        /// One round of a device that asserts the line whenever it can: a
        /// masked line is not delivered; a live one is masked by its top half
        /// and queued, and the handler ACKs at once. Returns whether it was
        /// delivered.
        fn round(&mut self) -> bool {
            if self.masked {
                return false;
            }
            self.masked = true;
            irq_dispatch(IRQ);
            self.deliveries += 1;
            true
        }

        fn ack(&mut self) {
            if irq_ack(IRQ, OWNER) == Ack::Unmask {
                self.masked = false;
            }
            self.settle();
        }
    }

    /// An IRQ storm is contained: a device that asserts the line again the
    /// moment it is unmasked, served by a handler that ACKs at once, gets a
    /// bounded number of deliveries per budget and none while the reservation
    /// is throttled; the replenishment resumes it. The controller is modelled
    /// by the controller (a masked line is not delivered).
    ///
    /// **Canary.** `canary_storm(true)` (ktest's `irq-storm`): the ACK
    /// unmasks a spent budget and the throttled phase sees deliveries.
    #[test]
    fn a_storm_is_contained_by_the_budget() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        let mut dev = Storm { masked: false, deliveries: 0 };

        // The budget lasts for five handler runs; then the scheduler throttles.
        let mut runs = 0u32;
        for _ in 0..1_000 {
            if dev.round() {
                runs += 1;
                if runs == 5 {
                    irq_sc_throttle(&CHIP, OWNER, true);
                    dev.settle();
                }
                dev.ack();
            }
        }
        assert_eq!(dev.deliveries, 5, "the storm ran past the budget");
        assert!(dev.masked, "the line was left live with the budget spent");

        // Replenished: the storm resumes, and is contained again.
        irq_sc_throttle(&CHIP, OWNER, false);
        dev.settle();
        assert!(!dev.masked, "the replenishment did not unmask the line");
        let mut runs = 0u32;
        for _ in 0..1_000 {
            if dev.round() {
                runs += 1;
                if runs == 3 {
                    irq_sc_throttle(&CHIP, OWNER, true);
                    dev.settle();
                }
                dev.ack();
            }
        }
        assert_eq!(dev.deliveries, 5 + 3);
        assert_eq!(irq_overruns(), 2);
    }

    /// A line that is idle when the budget runs out is masked by the throttle
    /// itself (the storm's next assertion finds it masked), not by a delivery.
    #[test]
    fn an_idle_line_is_masked_when_the_budget_runs_out() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        let mut dev = Storm { masked: false, deliveries: 0 };
        irq_sc_throttle(&CHIP, OWNER, true);
        dev.settle();
        assert!(dev.masked);
        for _ in 0..100 {
            assert!(!dev.round());
        }
        irq_sc_throttle(&CHIP, OWNER, false);
        dev.settle();
        assert!(dev.round(), "the replenishment left the line masked");
    }

    // ── Message-signalled slots ─────────────────────────────────────────────

    /// The pool a fake platform hands MSI vectors out of: ids from 40, the
    /// ones given back first.
    static MSI_POOL: std::sync::Mutex<(u32, Vec<u32>)> = std::sync::Mutex::new((40, Vec::new()));
    fn msi_alloc() -> Option<u32> {
        let mut g = MSI_POOL.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(back) = g.1.pop() {
            return Some(back);
        }
        g.0 += 1;
        Some(g.0 - 1)
    }
    fn msi_free(id: u32) {
        MSI_POOL.lock().unwrap_or_else(|e| e.into_inner()).1.push(id);
    }
    fn msi_enable(_id: u32, cpu: u32) -> bool {
        cpu < 4
    }
    fn msi_message(id: u32, cpu: u32, _rid: u32) -> Option<(u64, u32)> {
        Some((0xFEE0_0000 + cpu as u64 * 0x1000, id))
    }
    fn msi_ops_installed() {
        *MSI_POOL.lock().unwrap_or_else(|e| e.into_inner()) = (40, Vec::new());
        set_msi_ops(MsiOps {
            supported: || true,
            alloc: msi_alloc,
            free: msi_free,
            enable: msi_enable,
            message: msi_message,
        });
    }
    fn msi_given_back() -> Vec<u32> {
        MSI_POOL.lock().unwrap_or_else(|e| e.into_inner()).1.clone()
    }
    const SLOT: u32 = MSI_LINE | 3;
    /// The vectors kept for `slot`.
    fn kept_for(slot: u32) -> Vec<u32> {
        MSI_KEPT.lock_irqsave().iter().flatten().filter(|(s, _)| *s == slot).map(|&(_, v)| v).collect()
    }

    /// The bind cannot name the function that will write the message, so it asks for it with no requester id.
    #[test]
    fn msi_message_asked_without_rid() {
        use core::sync::atomic::AtomicU32;
        static RID: AtomicU32 = AtomicU32::new(0);
        let _g = setup();
        msi_ops_installed();
        let ops = lines::msi_ops().expect("installed");
        set_msi_ops(MsiOps {
            message: |id, cpu, rid| {
                RID.store(rid, Ordering::Relaxed);
                msi_message(id, cpu, rid)
            },
            ..ops
        });
        let r = port::port_create_ref(OWNER as usize).expect("create");
        bind(SLOT, OWNER, r, 0x77, Route::Cpu(2), false).expect("bound");
        assert_eq!(RID.load(Ordering::Relaxed), azos_arch_api::MSI_RID_NONE);
    }

    /// An MSI slot takes a vector when it is bound, answers the message that
    /// raises it on the CPU asked for, delivers by vector to the port with the
    /// slot as its source id, and keeps the vector when the binding goes
    /// (exit, undo, or a replacing bind): the device may still hold the
    /// message, so it is not returned to the pool. Two holders of one slot
    /// have a binding each. Without MSI ops the bind is refused, and a CPU the
    /// vector cannot be enabled on is a route error that keeps nothing.
    #[test]
    fn an_msi_slot_takes_a_vector_at_bind_and_keeps_it_when_the_binding_goes() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(bind_plain(SLOT, OWNER, r, 1), Err(BindError::NoMsi), "a platform without MSI");

        msi_ops_installed();
        let b = bind(SLOT, OWNER, r, 0x77, Route::Cpu(2), false).expect("bound");
        assert_eq!(b.cpu, 2);
        assert_eq!(b.msi, Some(Msi { address: 0xFEE0_2000, data: 40, id: 40 }));
        assert!(irq_msi_dispatch(40));
        assert_eq!(key_of(r), Ok((0x77, PORT_EVENT_IRQ, SLOT)), "the slot is the event's source id");
        assert!(!irq_msi_dispatch(99), "a vector nobody holds");

        // A second holder of the slot is its own binding, with its own vector.
        let r2 = port::port_create_ref(OTHER as usize).expect("create");
        let b2 = bind(SLOT, OTHER, r2, 0x88, Route::Cpu(1), false).expect("bound");
        assert_eq!(b2.msi.map(|m| m.id), Some(41));
        assert_eq!(irq_bindings_of(SLOT), 2);
        assert!(irq_msi_dispatch(41));
        assert_eq!(key_of(r2), Ok((0x88, PORT_EVENT_IRQ, SLOT)));
        assert!(!port::port_has_events(PORT.idx(r)), "the other holder's vector reached this port");

        // A repeat bind replaces: a new vector is taken, the old one is kept.
        let b3 = bind(SLOT, OWNER, r, 0x99, Route::Cpu(2), false).expect("bound");
        assert_eq!(b3.msi.map(|m| m.id), Some(42));
        assert_eq!(kept_for(SLOT), vec![40]);

        // A CPU the vector cannot be enabled on keeps nothing new: the kept
        // vector it tried stays kept.
        assert_eq!(bind(SLOT, OWNER, r, 1, Route::Cpu(9), false), Err(BindError::Route));
        assert_eq!(kept_for(SLOT), vec![40]);
        assert_eq!(irq_bindings_of(SLOT), 2);

        // Exit and undo keep the rest.
        irq_unbind_all(&CHIP, OTHER);
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        let mut kept = kept_for(SLOT);
        kept.sort();
        assert_eq!(kept, vec![40, 41, 42]);
        assert_eq!(msi_given_back(), Vec::<u32>::new(), "a vector the device may hold went back to the pool");
        assert!(controller().is_empty(), "an MSI is not a controller line: nothing to release");
    }

    /// **A vector a holder gave back is reissued only to a bind of the slot it
    /// was taken for.** The device the first holder programmed may still raise
    /// it; the slot's next holder is the same row's, any other slot's is not.
    ///
    /// **Canary.** `msi-reissue-canary`: the given-back vector returns to the
    /// pool, where the other slot's bind takes it.
    #[test]
    fn a_given_back_msi_vector_is_reissued_only_to_its_own_slot() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        msi_ops_installed();
        let other_slot = MSI_LINE | 4;
        assert_eq!(bind(SLOT, OWNER, r, 1, Route::Cpu(0), false).unwrap().msi.map(|m| m.id), Some(40));
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        // Another slot's bind never gets it, though a pool that took it back would offer it.
        let b = bind(other_slot, OWNER, r, 2, Route::Cpu(0), false).unwrap();
        assert_ne!(b.msi.map(|m| m.id), Some(40), "another slot received a vector a device of the first may raise");
        assert!(irq_unbind(&CHIP, other_slot, OWNER));
        // The slot's own next bind gets it back first: a restart spends nothing.
        let again = bind(SLOT, OWNER, r, 3, Route::Cpu(1), false).unwrap();
        assert_eq!(again.msi.map(|m| m.id), Some(40));
        assert_eq!(again.msi.map(|m| m.address), Some(0xFEE0_1000), "re-enabled on the CPU asked for");
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert_eq!(msi_given_back(), Vec::<u32>::new());
    }

    /// **A slot holds at most `IRQ_MSI_PER_SLOT` vectors, live and kept, so a
    /// row that forks cannot drain the pool.** A bind past the bound is
    /// refused (`Busy`) and recorded (`msi-vector`, why 1); a kept vector is
    /// taken again before a new one; another slot is not affected.
    ///
    /// **Canary.** `msi-slot-unbounded-canary`: the slot takes the whole pool.
    #[test]
    fn a_slot_cannot_take_more_vectors_than_its_bound() {
        let _g = setup();
        msi_ops_installed();
        let limit = azos_limits::IRQ_MSI_PER_SLOT as u32;
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let tasks: Vec<u32> = (0..limit + 1).map(|i| 50 + i).collect();
        for &t in &tasks[..limit as usize] {
            bind(SLOT, t, r, 1, Route::Cpu(0), false).expect("within the bound");
        }
        let over = tasks[limit as usize];
        assert_eq!(bind(SLOT, over, r, 1, Route::Cpu(0), false), Err(BindError::Busy), "past the bound");
        assert!(bind(MSI_LINE | 4, over, r, 1, Route::Cpu(0), false).is_ok(), "another slot is its own");
        // They exit: the vectors are kept, none returns to the pool, and the slot is still at its bound.
        for &t in &tasks[..limit as usize] {
            irq_unbind_all(&CHIP, t);
        }
        assert_eq!(msi_given_back(), Vec::<u32>::new());
        for &t in &tasks[..limit as usize] {
            bind(SLOT, t, r, 1, Route::Cpu(0), false).expect("a kept vector is taken first");
        }
        assert_eq!(bind(SLOT, over, r, 1, Route::Cpu(0), false), Err(BindError::Busy));
        let mut recorded = 0;
        azos_decision::for_each(|rec| {
            if rec.rule == Rule::MsiVector as u8 && rec.verdict == Verdict::Refuse as u8 && rec.n[2] == 1 {
                recorded += 1;
            }
        });
        assert!(recorded >= 2, "each refusal is a record");
    }

    /// Records of `rule` with `verdict` about `subject` and `why` (the third word).
    fn records(rule: Rule, verdict: Verdict, subject: u32, why: u64) -> usize {
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += usize::from(r.rule == rule as u8 && r.verdict == verdict as u8 && r.subject == subject && r.n[2] == why);
        });
        n
    }

    /// **A slot that holds no vector holds no entry, so binds that failed
    /// cannot fill the table; when the table is full of slots that do hold
    /// vectors, the refusal says so (`msi-vector`, why 2), not that the slot
    /// is at its own bound (why 1).**
    ///
    /// **Canary.** `msi-out-leak-canary`: the entry of a slot whose vector
    /// went back stays, and the loop of failed binds fills the table.
    #[test]
    fn a_slot_without_vectors_takes_no_table_entry_and_a_full_table_says_so() {
        let _g = setup();
        msi_ops_installed();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        // A CPU the vector cannot be enabled on: the fresh vector goes back, and with it the slot's entry.
        for k in 0..(2 * MSI_SLOTS as u32) {
            assert_eq!(bind(MSI_LINE | (100 + k), OWNER, r, 1, Route::Cpu(9), false), Err(BindError::Route));
        }
        assert_eq!(msi_given_back().len(), 1, "the one vector all those binds took went back");
        // Every slot the table has room for holds a vector; one more is refused for the table.
        let tasks: Vec<u32> = (0..MSI_SLOTS as u32 + 1).map(|i| 200 + i).collect();
        for (k, &t) in tasks[..MSI_SLOTS].iter().enumerate() {
            bind(MSI_LINE | k as u32, t, r, 1, Route::Cpu(0), false).expect("a slot with room in the table");
        }
        let over = tasks[MSI_SLOTS];
        assert_eq!(bind(MSI_LINE | 99, over, r, 1, Route::Cpu(0), false), Err(BindError::Busy));
        assert_eq!(records(Rule::MsiVector, Verdict::Refuse, over, 2), 1, "the table is full");
        assert_eq!(records(Rule::MsiVector, Verdict::Refuse, over, 1), 0, "not the slot's own bound");
        // A slot that has an entry still binds, and its own bound is the other reason.
        assert!(bind(MSI_LINE, tasks[0], r, 1, Route::Cpu(0), false).is_ok());
    }

    /// **A kept vector a device still raises, with no binding to take it, is
    /// counted; a vector nobody keeps, and a delivery a binding takes, are
    /// not.**
    ///
    /// **Canary.** `msi-stray-silent-canary`: the delivery is dropped, uncounted.
    #[test]
    fn a_delivery_of_a_kept_vector_with_no_binding_is_counted() {
        let _g = setup();
        msi_ops_installed();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        bind(SLOT, OWNER, r, 1, Route::Cpu(0), false).expect("bound");
        assert!(irq_msi_dispatch(40));
        assert_eq!(irq_msi_stray(), 0, "a bound vector is delivered");
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert!(!irq_msi_dispatch(40), "no binding holds it");
        assert_eq!(irq_msi_stray(), 1, "the device that still raises it is seen");
        assert!(!irq_msi_dispatch(99));
        assert_eq!(irq_msi_stray(), 1, "a vector nobody keeps is not a stray of a slot");
    }

    /// **A device's registers or ports do not arrive in a task that holds an
    /// msi slot, by a move or by a transfer message; they arrive in one that
    /// holds none, and a slot holder keeps the registers it was granted.** The
    /// refusal is recorded (`msi-vector`, why 3).
    ///
    /// **Canary.** `msi-arrival-canary`: the registers arrive beside the slot.
    #[test]
    fn a_device_capability_does_not_arrive_in_a_task_that_holds_an_msi_slot() {
        use crate::cap::{targets, CapPerms};
        use crate::cap_store::{self, CapXfer};
        let _g = setup();
        let (giver, holder, plain) = (61, 62, 63);
        for t in [giver, holder, plain] {
            azos_sched::shim_bind(t, t as usize);
            cap_store::reset(t);
        }
        msi_ops_installed();
        let slot = irq_grant_msi_cap(holder, 5, CapPerms::READ).expect("the slot");
        let _ = slot;
        let give = || cap_store::grant::<targets::Mmio>(giver, CapPerms::RW.union(CapPerms::TRANSFER), 7).expect("registers").raw();
        let h = give();
        assert!(cap_store::move_cap(giver, holder, h, None).is_err(), "a move beside a slot");
        assert_eq!(records(Rule::MsiVector, Verdict::Refuse, holder, 3), 1, "the refusal is a record");
        let mut out = [crate::cap::CapHandle::from_raw(0); 1];
        assert!(cap_store::move_caps(giver, holder, &[CapXfer::new(h, false)], true, &mut out).is_err(), "a transfer message beside a slot");
        assert_eq!(records(Rule::MsiVector, Verdict::Refuse, holder, 3), 2);
        let ports = cap_store::grant::<targets::IoPorts>(giver, CapPerms::RW.union(CapPerms::TRANSFER), 0x300).expect("ports").raw();
        assert!(cap_store::move_cap(giver, holder, ports, None).is_err(), "ports beside a slot");
        assert!(cap_store::move_cap(giver, plain, h, None).is_ok(), "a task with no slot takes registers");
        let own = cap_store::grant::<targets::Mmio>(holder, CapPerms::RW, 8);
        assert!(own.is_some(), "a slot holder keeps the registers it was granted");
    }

    /// **A domain that still drives a message-signalled slot takes no device
    /// registers or ports, though its slot capability is gone; once its
    /// bindings are released for a new row it may.** The binding outlives the
    /// capability (a task drops it, an `execve` drops every capability), and
    /// the device that arrives could be programmed with the slot's message.
    ///
    /// **Canaries.** `msi-bound-canary`: a binding with no capability beside it
    /// is not seen. `exec-keeps-binding-canary`: the release keeps the bindings.
    #[test]
    fn a_domain_that_still_drives_a_slot_takes_no_device_capability() {
        use crate::cap::{targets, CapPerms};
        use crate::cap_store;
        let _g = setup();
        let (giver, holder) = (58, 59);
        for t in [giver, holder] {
            azos_sched::shim_bind(t, t as usize);
            cap_store::reset(t);
        }
        msi_ops_installed();
        let slot = irq_grant_msi_cap(holder, 6, CapPerms::READ).expect("the slot");
        let port = port::port_create_ref(holder as usize).expect("create");
        bind(MSI_LINE | 6, holder, port, 1, Route::Cpu(0), false).expect("bound");
        cap_store::revoke(holder, slot);
        let give = || cap_store::grant::<targets::Mmio>(giver, CapPerms::RW.union(CapPerms::TRANSFER), 7).expect("registers").raw();
        let h = give();
        assert!(cap_store::move_cap(giver, holder, h, None).is_err(), "the capability is gone and the binding is not");
        irq_release_for_new_row(&CHIP, holder);
        assert_eq!(irq_bindings_of(MSI_LINE | 6), 0, "the binding went with the old row");
        assert_eq!(kept_for(MSI_LINE | 6).len(), 1, "its vector is kept for the slot as at exit");
        assert!(cap_store::move_cap(giver, holder, h, None).is_ok(), "the new row takes its devices");
    }

    /// An `msi.<k>` slot is minted as a `Cap<Irq>` on `MSI_LINE | k` only where
    /// the platform has MSI for ring 3, and for a slot that fits 16 bits.
    ///
    /// **Canary.** Drop the `supported` test in `irq_grant_msi_cap`: the
    /// capability is minted on a platform without MSI.
    #[test]
    fn an_msi_slot_is_minted_only_where_the_platform_has_msi() {
        use crate::cap::{targets::Irq, Cap, CapPerms};
        let _g = setup();
        let tid = 12;
        azos_sched::shim_bind(tid, tid as usize);
        crate::cap_store::reset(tid);
        assert!(irq_grant_msi_cap(tid, 4, CapPerms::READ).is_none(), "no MSI ops installed");
        msi_ops_installed();
        let c = irq_grant_msi_cap(tid, 4, CapPerms::READ).expect("minted");
        assert_eq!(crate::cap_store::get(tid, Cap::<Irq>::from_raw(c.raw()), CapPerms::READ), Ok(MSI_LINE | 4));
        assert!(irq_grant_msi_cap(tid, 0x1_0000, CapPerms::READ).is_none(), "a slot past 16 bits");
        set_msi_ops(MsiOps { supported: || false, alloc: msi_alloc, free: msi_free, enable: msi_enable, message: msi_message });
        assert!(irq_grant_msi_cap(tid, 5, CapPerms::READ).is_none(), "a platform without MSI");
        // Each refusal is a record (`line-grant`, why 6), by the real minter.
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 6), 3);
    }

    /// An `irq.<N>` past the controller's lines is refused and recorded
    /// (`line-grant`, why 5) by the real minter.
    ///
    /// **Canary.** `line-grant-silent-canary`: the refusal leaves no record.
    #[test]
    fn a_line_past_the_controller_is_refused_and_recorded() {
        use crate::cap::CapPerms;
        let _g = setup();
        let tid = 13;
        azos_sched::shim_bind(tid, tid as usize);
        crate::cap_store::reset(tid);
        assert!(irq_grant_cap(tid, 0, CapPerms::READ).is_none(), "line 0 means none");
        assert!(irq_grant_cap(tid, 5000, CapPerms::READ).is_none(), "past the lines");
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 5), 2);
        assert!(irq_grant_cap(tid, 7, CapPerms::READ).is_some());
    }

    /// An MSI cannot be masked: while its handler is out of budget the
    /// delivery is dropped at the top half and counted, the throttle touches no
    /// controller line, and the replenishment lets the next one through.
    ///
    /// **Canary.** Queue the event whatever `throttled` says in
    /// `irq_msi_dispatch`: the throttled delivery reaches the port.
    #[test]
    fn an_msi_is_dropped_while_the_handler_is_out_of_budget() {
        let _g = setup();
        msi_ops_installed();
        azos_sched::shim_rt_set(OWNER, Ok((1, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let b = bind_budgeted(SLOT, OWNER, r, 5, Route::Any(0)).expect("bound");
        let id = b.msi.expect("an MSI binding").id;
        assert!(irq_msi_dispatch(id));
        assert_eq!(key_of(r), Ok((5, PORT_EVENT_IRQ, SLOT)));

        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(controller().is_empty(), "the throttle masked an unmaskable line");
        assert!(!irq_msi_dispatch(id), "a delivery past the budget reached the handler");
        assert!(!port::port_has_events(PORT.idx(r)));
        assert_eq!(irq_msi_drops(), 1);
        assert_eq!(irq_ack(SLOT, OWNER), Ack::Unmask, "an MSI ACK has nothing to hold");

        irq_sc_throttle(&CHIP, OWNER, false);
        assert!(irq_msi_dispatch(id));
        assert_eq!(irq_overruns(), 1);
    }

    /// The `msi-drop` records of `tid` so far, by their numbers.
    fn msi_drop_records(tid: u32) -> Vec<[u64; 3]> {
        let mut v = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::MsiDrop as u8 && r.verdict == Verdict::Deny as u8 && r.subject == tid {
                v.push(r.n);
            }
        });
        v
    }

    /// **Every MSI dropped for a handler out of budget is in a record: one per
    /// throttle episode, at the replenishment that ends it, or at the unbind
    /// when the binding goes first. An episode that dropped nothing writes
    /// none.**
    ///
    /// **Canary.** `msi-drop-unrecorded-canary` (`azos_irq::lines::msi_drop`,
    /// its row in irq-tests): the binding keeps no count, so no record.
    #[test]
    fn msi_drops_are_recorded() {
        let _g = setup();
        msi_ops_installed();
        azos_sched::shim_rt_set(OWNER, Ok((1, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let id = bind_budgeted(SLOT, OWNER, r, 5, Route::Any(0)).expect("bound").msi.expect("an MSI").id;
        let before = msi_drop_records(OWNER).len();
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id) && !irq_msi_dispatch(id));
        assert_eq!(msi_drop_records(OWNER).len(), before, "recorded in the top half");
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER)[before..], [[SLOT as u64, 2, 2]]);
        irq_sc_throttle(&CHIP, OWNER, true);
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER).len(), before + 1, "an episode with no drop");
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id));
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert_eq!(msi_drop_records(OWNER)[before + 1..], [[SLOT as u64, 1, 3]], "the unbind lost the episode");
        // The owner exits while throttled.
        let id = bind_budgeted(SLOT, OWNER, r, 5, Route::Any(0)).expect("bound again").msi.expect("an MSI").id;
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id));
        irq_unbind_all(&CHIP, OWNER);
        assert_eq!(msi_drop_records(OWNER)[before + 2..], [[SLOT as u64, 1, 4]], "the exit lost the episode");
        assert_eq!(irq_msi_drops(), 4);
    }

    /// Without `IRQ_THREADED` an MSI binding has no budget: a throttle of its
    /// owner's reservation drops nothing and records nothing.
    #[test]
    fn unbudgeted_msi_is_never_dropped() {
        let _g = setup();
        msi_ops_installed();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let id = bind_plain(SLOT, OWNER, r, 5).expect("bound").msi.expect("an MSI").id;
        let before = msi_drop_records(OWNER).len();
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(irq_msi_dispatch(id), "an unbudgeted MSI was dropped");
        irq_sc_throttle(&CHIP, OWNER, false);
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert_eq!((irq_msi_drops(), msi_drop_records(OWNER).len()), (0, before));
    }

    /// `irq_ack_unmask` unmasks at the controller on `Unmask` and not on `Held`
    /// or `NotBound`; an MSI's ACK never touches the controller.
    #[test]
    fn the_kernels_ack_unmasks_at_the_controller() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert_eq!(irq_ack_unmask(&CHIP, IRQ, OWNER), Ack::NotBound);
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        irq_dispatch(IRQ);
        assert_eq!(irq_ack_unmask(&CHIP, IRQ, OWNER), Ack::Unmask);
        assert_eq!(controller(), vec![("unmask", IRQ)]);
        irq_dispatch(IRQ);
        irq_sc_throttle(&CHIP, OWNER, true);
        let _ = controller();
        assert_eq!(irq_ack_unmask(&CHIP, IRQ, OWNER), Ack::Held);
        assert!(controller().is_empty(), "a held line was unmasked");
        msi_ops_installed();
        let b = bind_budgeted(SLOT, OWNER, r, 2, Route::Any(0)).expect("bound");
        assert!(b.msi.is_some());
        irq_sc_throttle(&CHIP, OWNER, false);
        let _ = controller();
        assert_eq!(irq_ack_unmask(&CHIP, SLOT, OWNER), Ack::Unmask);
        assert!(controller().is_empty(), "an MSI ACK touched the controller");
    }

    /// The test line (ktest `irq_storm_is_contained`): its mask and unmask
    /// set the flag and never reach the controller, and every other line still
    /// reaches it, so a test can drive a line beside the boot's real ones.
    ///
    /// **Canary.** Return `false` from `test_line` for every line: the ACK of
    /// the test line reaches the controller.
    #[test]
    fn the_test_line_stands_for_the_controller_and_no_other_line() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).is_ok());
        assert!(bind_budgeted(IRQ + 1, OWNER, r, 2, Route::Any(0)).is_ok());
        set_test_line(Some(IRQ));
        test_line_set_masked(true);
        irq_dispatch(IRQ);
        irq_dispatch(IRQ + 1);
        let _ = controller();
        assert_eq!(irq_ack_unmask(&CHIP, IRQ, OWNER), Ack::Unmask);
        assert!(controller().is_empty(), "the test line reached the controller");
        assert!(!test_line_masked(), "the ACK did not unmask the test line");
        assert_eq!(irq_ack_unmask(&CHIP, IRQ + 1, OWNER), Ack::Unmask);
        assert_eq!(controller(), vec![("unmask", IRQ + 1)], "another line missed its controller");
        set_test_line(None);
        irq_dispatch(IRQ);
        assert_eq!(irq_ack_unmask(&CHIP, IRQ, OWNER), Ack::Unmask);
        assert_eq!(controller(), vec![("unmask", IRQ)], "a cleared test line still bypassed the controller");
    }

    // ── Task exit hands the line back ───────────────────────────────────────

    /// Every line of an exiting task is released, once, and the task's port is
    /// told with one `PORT_EVENT_SOURCE_GONE` per line.
    ///
    /// **Canary.** Skip `line_released` in `irq_unbind_all`: the controller
    /// list is empty.
    #[test]
    fn an_exit_releases_every_line_of_the_task() {
        let _g = setup();
        let r = port::port_create_ref(OTHER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok());
        assert!(bind_plain(IRQ + 1, OWNER, r, 2).is_ok());
        assert!(bind_plain(IRQ + 2, OTHER, r, 3).is_ok());
        irq_unbind_all(&CHIP, OWNER);
        let mut ops = controller();
        ops.sort();
        assert_eq!(ops, vec![("release", IRQ), ("release", IRQ + 1)], "OTHER's line must stay");
        assert_eq!(irq_bindings_of(IRQ + 2), 1);
        irq_unbind_all(&CHIP, OWNER);
        assert!(controller().is_empty(), "a second exit released again");
    }

    /// `irq_unbind` drops exactly the caller's binding of that line (another
    /// task's binding of another line stays), releases it, and a second undo
    /// finds nothing; an undone bind gives its slot back.
    ///
    /// **Canary.** Match on `b.irq == irq` alone: the other owner's binding
    /// goes with it.
    #[test]
    fn a_refused_bind_drops_only_that_binding() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok());
        assert!(bind_plain(IRQ + 1, OTHER, r, 2).is_ok());
        assert!(!irq_unbind(&CHIP, IRQ, OTHER), "another task's undo took the binding");
        assert!(irq_unbind(&CHIP, IRQ, OWNER));
        assert!(__irq_binding_for_tests(IRQ).is_none());
        assert!(__irq_binding_for_tests(IRQ + 1).is_some());
        assert_eq!(controller(), vec![("release", IRQ)]);
        assert!(!irq_unbind(&CHIP, IRQ, OWNER), "undone twice");
        for irq in 0..(2 * MAX_IRQ_BINDINGS) as u32 {
            assert!(bind_plain(200 + irq, OWNER, r, 1).is_ok(), "binding {irq}");
            assert!(irq_unbind(&CHIP, 200 + irq, OWNER));
        }
    }
}
