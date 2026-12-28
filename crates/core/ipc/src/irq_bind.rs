// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A hardware line bound to an event port stays masked until `DEVICE_IRQ_ACK`.
//! With `IRQ_THREADED` the owner must hold a hard reservation. A line whose handler ran out of budget stays masked until replenishment ([`Ack::Held`]).
//! An MSI slot keeps its vector after unbind ([`MSI_KEPT`]): the device may still write the old message. Out of budget the delivery is dropped. An MSI cannot be masked.
//! The binding stores the port epoch. `objref::sweep_index` resets a slot's generation and does not reach a binding.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::cap::objref::IRQ_LINE_BITS;
use crate::irq_shared;
use crate::port::{
    port_bound_gone, port_live_epoch, port_post_bound, port_post_event_bound, port_rekey_bound, port_release_bound, port_reserve,
    port_reserve_keeping_key, PortCapError, PortEvent, PortPost, PortSourceKind,
};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{PORT_EVENT_IRQ, PORT_EVENT_IRQ_MOVED};
use azos_decision::{numbers, Rule, Verdict};
use azos_irq::desc::DESCS;
use azos_irq::lines::{self, Entry, MsiEntry, Slot, StoreError, IRQ_BINDINGS};
use azos_irq::{IrqChip, CHIP};
use azos_sched::rt::IrqScRefusal;
use azos_sync::SpinLock;

pub use azos_irq::lines::{
    canary_move_skip_arm, irq_binding_cpu, irq_hold_lines, irq_move_cpu, irq_msi_drops, irq_overruns,
    irq_sc_throttle, set_msi_ops, Ack, IrqBinding, Moved, MsiOps, StaleBinding, MAX_IRQ_BINDINGS,
};
#[cfg(any(test, feature = "ktest"))]
pub use azos_irq::lines::{canary_storm, set_test_line, test_line_masked, test_line_set_masked, SPARE_LINE};

/// Legacy internal MSI slot encoding (`MSI_LINE | k`). Topology admission
/// refuses grants of these slots.
pub const MSI_LINE: u32 = azos_abi::cap::retired_resource::IRQ_MSI_LINE;
const _: () = {
    assert!(lines::IRQ_LINE_BITS == IRQ_LINE_BITS);
};

use crate::cap::objref::IRQ_MESSAGE;
const _: () = assert!(lines::MESSAGE_GEN_MAX & IRQ_MESSAGE == 0 && lines::MESSAGE_SWEEP == crate::cap::objref::IRQ_MESSAGE_SWEEP);

/// Wired IRQ capabilities use generation zero for the topology seed. MSI slots retain their own encoding.
pub const fn binding_resource(irq: u32, generation: u32) -> u32 {
    if lines::slot_function(irq).is_some() {
        return IRQ_MESSAGE | generation;
    }
    if irq & MSI_LINE != 0 {
        return irq;
    }
    assert!(irq < 1 << IRQ_LINE_BITS && generation <= lines::IRQ_GEN_MAX);
    generation << IRQ_LINE_BITS | irq
}

/// The generation of a function's message says which binding it is; its line is [`IRQ_MESSAGE`] for all.
pub const fn split_resource(resource: u32) -> (u32, u32) {
    if resource & IRQ_MESSAGE == IRQ_MESSAGE {
        return (IRQ_MESSAGE, resource & !IRQ_MESSAGE);
    }
    if resource & MSI_LINE != 0 {
        (resource, 0)
    } else {
        (resource & ((1 << IRQ_LINE_BITS) - 1), resource >> IRQ_LINE_BITS)
    }
}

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
    /// The line has no descriptor on this board.
    NoLine,
    /// The capabilities of the line's last generations are being revoked: bind again.
    Sweeping,
    /// The CPU of the vector or of the reservation went offline meanwhile: bind again.
    CpuGone,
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
    /// Incarnation installed under the binding lock.
    pub gen: u32,
    /// In-flight operations carry this serial across capability-generation reuse.
    pub serial: u64,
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

fn bind_refused(tid: u32, line: u32, e: &BindError) {
    use numbers::LineWhy;
    let why = match e {
        BindError::Budget(_) => LineWhy::NoReservation,
        BindError::Route => LineWhy::OtherCpu,
        BindError::Busy => LineWhy::LineTaken,
        BindError::Port(PortCapError::Full) => LineWhy::TableFull,
        BindError::NoLine => LineWhy::NoDescriptor,
        BindError::Sweeping => LineWhy::Sweeping,
        BindError::CpuGone => LineWhy::CpuGone,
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
    let sharer = irq_shared::is_slot(irq);
    let shared = if sharer {
        match irq_shared::join(irq, owner_task) {
            Ok(joined) => Some(joined),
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
    let msi = if irq & MSI_LINE != 0 && !sharer {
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
        active: true, irq, owner_task, port: port_ref, epoch, key,
        cpu, home: cpu, budgeted, msi: sharer || msi.is_some(), shared: sharer,
        place: shared.map_or(0, |(_, place, _)| place),
        hw: shared.map_or_else(|| msi.map_or(0, |(m, _)| m.id), |(line, _, _)| line),
        domain: crate::cap_store::domain_key_of(owner_task),
        edge: irq & MSI_LINE == 0 && CHIP.loses_masked_edge(irq),
        ..IrqBinding::empty()
    };
    let (gen, serial) = match store(fresh) {
        // A replaced binding gave up its place on the owner's SC.
        Ok((replaced, gen, serial)) => {
            if replaced.budgeted {
                azos_sched::rt::irq_detach(owner_task);
            }
            if replaced.msi && !replaced.shared {
                msi_kept_note(owner_task, replaced.irq, replaced.hw);
                lines::msi_dropped(owner_task, replaced.irq, replaced.msi_dropped);
            }
            if let Some((_, place, _)) = shared {
                irq_shared::settle(&CHIP, irq, place, true);
            }
            (gen, serial)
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
            if let Some((_, place, _)) = shared {
                irq_shared::settle(&CHIP, irq, place, false);
            }
            return Err(e);
        }
    };
    // The kernel writes the message of a function's vector, for that function alone.
    if msi.is_some() && lines::slot_function(irq).is_none() {
        crate::cap_store::note_msi_bound(owner_task);
    }
    Ok(Bound { gen, serial, cpu, throttled, msi: msi.map(|(m, _)| m) })
}

const IRQ_BINDING_KMEM_BYTES: u64 = {
    let (wired, msi) = (core::mem::size_of::<Entry>(), core::mem::size_of::<MsiEntry>());
    (if wired > msi { wired } else { msi }) as u64
};

/// A binding is kernel memory kept for its owner's Domain. Charged under the table lock, so the atomic form: a refusal stays in the
/// lock-free record ring.
fn charge_binding(domain: u32) -> bool {
    cfg!(feature = "irq-binding-uncharged-canary")
        || crate::cap_store::kmem_charge_atomic(domain, crate::cap_store::KMEM_IRQ_BINDING, IRQ_BINDING_KMEM_BYTES)
}

fn discharge_binding(domain: u32) {
    crate::cap_store::kmem_discharge(domain, crate::cap_store::KMEM_IRQ_BINDING, IRQ_BINDING_KMEM_BYTES);
}

/// Reserve the binding's entry in its port, then [`lines::store_with_wrap`],
/// with its refusals as a bind's. A replaced binding on another port gives
/// that port's entry back; a refused store gives back the entry it took. An
/// entry the binder already held takes the new key only once the store holds,
/// since acknowledge-on-wait books an event only when its key is the stored one.
fn store(fresh: IrqBinding) -> Result<(IrqBinding, u32, u64), BindError> {
    let kind = PortSourceKind::Irq(fresh.irq);
    let taken = if cfg!(feature = "irq-rebind-rekeys-early-canary") {
        port_reserve(fresh.port, fresh.epoch, kind, fresh.key, fresh.owner_task)
    } else {
        port_reserve_keeping_key(fresh.port, fresh.epoch, kind, fresh.key, fresh.owner_task)
    }
    .map_err(BindError::Port)?;
    match lines::store_with_wrap(fresh, crate::cap_store::sweep_irq_line, charge_binding, discharge_binding) {
        Ok((was, gen, serial)) => {
            if was.active && (was.port != fresh.port || was.epoch != fresh.epoch) {
                port_release_bound(was.port, was.epoch, PortSourceKind::Irq(was.irq), was.owner_task);
            }
            if !taken {
                port_rekey_bound(fresh.port, fresh.epoch, kind, fresh.owner_task, fresh.key);
            }
            Ok((was, gen, serial))
        }
        Err(e) => {
            if taken {
                port_release_bound(fresh.port, fresh.epoch, kind, fresh.owner_task);
            }
            Err(match e {
                StoreError::Busy => BindError::Busy,
                StoreError::Sweeping => BindError::Sweeping,
                StoreError::CpuGone => BindError::CpuGone,
                StoreError::Range => BindError::NoLine,
                StoreError::Full | StoreError::Quota => BindError::Port(PortCapError::Full),
            })
        }
    }
}

/// Any holder of a wired line's live binding capability may ACK it. Generation,
/// ownership, pending route and controller write share the hold.
pub fn irq_ack_unmask_cap<C: IrqChip>(chip: &C, irq: u32, gen: u32, enable: bool) -> Result<Ack, StaleBinding> {
    lines::ack_unmask_cap(chip, irq, gen, enable)
}

pub fn irq_ack_message(gen: u32) -> Result<Ack, StaleBinding> {
    lines::ack_message(gen)
}

/// A copied interrupt event of port `r` went to thread `tid` ([`lines::book_delivered`]): its next wait on `r` acknowledges the line. The notice of a moved vector is an event type of its own, and no delivery.
pub fn irq_book_delivered(r: u32, tid: u32, event: &PortEvent) {
    if event.source_type == PORT_EVENT_IRQ {
        if let Ok(irq) = u32::try_from(event.source_id) {
            let _ = lines::book_delivered(irq, r, event.key, tid);
        }
    }
}

/// The start of a wait by `tid` on port `r`: when the port acknowledges on wait, the lines booked to `tid` there are acknowledged, with the same budget rules as `DEVICE_IRQ_ACK`.
pub fn irq_ack_on_wait<C: IrqChip>(chip: &C, r: u32, tid: u32) -> usize {
    if crate::port::port_acks_on_wait(r) { lines::ack_delivered(chip, tid, r) } else { 0 }
}

pub fn irq_ack_msi(irq: u32, tid: u32) -> Ack {
    if irq_shared::is_slot(irq) {
        return irq_shared::ack(irq, tid);
    }
    lines::ack_msi(irq, tid)
}

/// Recheck the bind under the capability table hold immediately before minting its ACK authority.
pub fn irq_generation_live(irq: u32, serial: u64) -> bool {
    lines::generation_live(irq, serial)
}

/// Does `seed`, the capability a bind was asked with, still name the line or slot `irq` in the table of `tid`? Asked after the binding is
/// stored and before its line is opened: when a device leaves or comes, the seeds of its line are revoked before the bindings of the line
/// are ended, so either this finds the seed gone, or the end finds the binding.
pub fn seed_names(tid: u32, seed: azos_abi::cap::CapHandle, irq: u32) -> bool {
    let names = |(kind, _, resource): (azos_abi::cap::CapType, _, u32)| kind == azos_abi::cap::ty::IRQ && resource == irq;
    crate::cap_store::with_table(tid, |t| !t.is_void(seed) && t.peek_raw(seed).is_some_and(names)) == Some(true)
}

/// Route only the binding that requested the controller write. A top half may
/// have delivered on the previous route while this bind acquired its capability.
pub fn irq_route_generation(irq: u32, serial: u64, route: impl FnOnce(u32, u32) -> Option<u32>) -> bool {
    let mut bindings = IRQ_BINDINGS.lock_irqsave();
    let Some(e) = bindings.wired_mut(irq).filter(|e| e.serial == serial) else {
        return false;
    };
    let Some(spec) = DESCS.read(irq) else { return false };
    let st = DESCS.line_state(irq);
    if st.in_service || st.held {
        e.pending_cpu.get_or_insert(spec.cpu);
        return true;
    }
    let Some(cpu) = route(irq, spec.cpu) else { return false };
    DESCS.move_cpu(irq, cpu, || {});
    true
}

/// The ACK of a handler that lives in the kernel (the IRQ thread): on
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
/// removal. The wired bind verifies its serial under the same lock before routing.
///
/// A binding tells its port: after the hold, the port gets one
/// `PORT_EVENT_SOURCE_GONE` (code `PeerDied`, the binding's key, the line)
/// through `port::port_bound_gone`, in the entry the bind reserved, so a task
/// waiting there for the line is not left waiting for a source that no longer
/// exists and no full queue loses the notice.
pub fn irq_unbind_all<C: IrqChip>(chip: &C, owner_task: u32) {
    const CHUNK: usize = 16;
    let code = azos_abi::error::Status::PeerDied as u16;
    let mut at = 0;
    while at < MAX_IRQ_BINDINGS {
        let mut gone = [(0u32, 0u32, 0u64, 0u32); CHUNK];
        let mut kept = [None; CHUNK];
        let mut dropped = [0u32; CHUNK];
        let mut n = 0usize;
        let mut budgeted = 0usize;
        {
            let mut bindings = IRQ_BINDINGS.lock_irqsave();
            while at < MAX_IRQ_BINDINGS && n < CHUNK {
                let i = at;
                at += 1;
                let Some(f) = bindings.facts(i).filter(|f| f.owner == owner_task) else { continue };
                let domain = match bindings.slot_mut(i) {
                    Slot::Wired(e) => {
                        gone[n] = (f.port, f.epoch, f.key, e.irq);
                        lines::release_binding(chip, e);
                        e.domain
                    }
                    Slot::Msi(m) => {
                        gone[n] = (f.port, f.epoch, f.key, m.irq);
                        if m.shared {
                            irq_shared::leave(chip, m.irq, m.place);
                        } else {
                            kept[n] = Some(m.hw);
                            dropped[n] = m.msi_dropped;
                        }
                        m.domain
                    }
                };
                n += 1;
                budgeted += f.budgeted as usize;
                discharge_binding(domain);
                bindings.clear(i);
            }
        }
        // The SC gives back the lines it counted (a task that is exiting has its
        // SC reset with its slot; this is for one that is not).
        for _ in 0..budgeted {
            azos_sched::rt::irq_detach(owner_task);
        }
        for ((&(port, epoch, key, irq), vector), &d) in gone[..n].iter().zip(&kept[..n]).zip(&dropped[..n]) {
            if let Some(hw) = *vector {
                msi_kept_note(owner_task, irq, hw);
                lines::msi_dropped(owner_task, irq, d);
            }
            let _ = port_bound_gone(port, epoch, PortSourceKind::Irq(irq), owner_task, key, u64::from(irq), code);
        }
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
    release_entry(take_binding(chip, irq, owner_task, None), owner_task)
}

/// Roll back the binding that failed to route or to mint its reply. A newer
/// bind by the same task may already have taken over.
pub fn irq_unbind_generation<C: IrqChip>(chip: &C, irq: u32, owner_task: u32, serial: u64) -> bool {
    release_entry(take_binding(chip, irq, owner_task, Some(serial)), owner_task)
}

/// Give back the port entry of a binding [`take_binding`] removed.
fn release_entry(removed: Option<IrqBinding>, owner_task: u32) -> bool {
    let Some(b) = removed else { return false };
    port_release_bound(b.port, b.epoch, PortSourceKind::Irq(b.irq), owner_task);
    true
}

fn take_binding<C: IrqChip>(chip: &C, irq: u32, owner_task: u32, serial: Option<u64>) -> Option<IrqBinding> {
    let removed = {
        let mut bindings = IRQ_BINDINGS.lock_irqsave();
        let i = bindings.position_of(irq, |b| b.owner_task == owner_task && serial.is_none_or(|s| b.serial == s))?;
        match bindings.slot_mut(i) {
            Slot::Wired(e) => lines::release_binding(chip, e),
            Slot::Msi(m) if m.shared => irq_shared::leave(chip, m.irq, m.place),
            Slot::Msi(_) => {},
        }
        bindings.clear(i)
    };
    discharge_binding(removed.domain);
    if removed.msi && !removed.shared {
        msi_kept_note(owner_task, irq, removed.hw);
        lines::msi_dropped(owner_task, irq, removed.msi_dropped);
    }
    if removed.budgeted {
        azos_sched::rt::irq_detach(owner_task);
    }
    Some(removed)
}

/// The holder's own remove of its binding of `irq` (`PORT_BIND_F_REMOVE` of
/// `PORT_SRC_IRQ`): the binding goes as in [`irq_unbind`], and its port gets
/// one `PORT_EVENT_SOURCE_GONE` (code `Revoked`, the binding's key, the
/// line), so another thread waiting there for the line learns it is gone.
/// `false` when there was no such binding.
pub fn irq_remove<C: IrqChip>(chip: &C, irq: u32, owner_task: u32) -> bool {
    end_binding(chip, irq, owner_task, Status::Revoked)
}

/// [`irq_remove`] of the binding with `serial` only: a newer bind of the same task is left alone. Safe from the timer interrupt: the
/// callees take irq-saving locks and atomics, as a delivery does.
pub fn irq_remove_generation<C: IrqChip>(chip: &C, irq: u32, owner_task: u32, serial: u64) -> bool {
    end_generation(chip, irq, owner_task, serial, Status::Revoked)
}

pub(crate) fn end_generation<C: IrqChip>(chip: &C, irq: u32, owner_task: u32, serial: u64, why: Status) -> bool {
    tell_gone(take_binding(chip, irq, owner_task, Some(serial)), irq, owner_task, why)
}

/// The task that binds the wired `line`.
pub fn irq_line_owner(line: u32) -> Option<u32> {
    IRQ_BINDINGS.lock_irqsave().wired(line).map(|e| e.view().owner_task)
}

/// The binding of `line` ends when `ends` says so of its owner, and the owner is told `why`: `NoDevice` when the device that raised it
/// left the bus, `Revoked` when another device raises it now.
pub fn irq_line_gone<C: IrqChip>(chip: &C, line: u32, why: Status, ends: impl Fn(u32) -> bool) {
    if let Some(owner) = irq_line_owner(line).filter(|&o| ends(o)) {
        end_binding(chip, line, owner, why);
    }
}

/// End `owner_task`'s binding of `irq` and tell its port why.
pub(crate) fn end_binding<C: IrqChip>(chip: &C, irq: u32, owner_task: u32, why: Status) -> bool {
    tell_gone(take_binding(chip, irq, owner_task, None), irq, owner_task, why)
}

fn tell_gone(removed: Option<IrqBinding>, irq: u32, owner_task: u32, why: Status) -> bool {
    let Some(b) = removed else { return false };
    let _ = port_bound_gone(b.port, b.epoch, PortSourceKind::Irq(irq), owner_task, b.key, u64::from(irq), why as u16);
    true
}

/// How many bindings of `irq` are stored (0 or 1; an MSI slot, one per
/// holder).
pub fn irq_bindings_of(irq: u32) -> usize {
    IRQ_BINDINGS.lock_irqsave().count_of(irq)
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
    if !crate::msi_bind::retire(slot, vector) { return }
    if reused {
        msi_keep(slot, vector);
    } else if let Some(ops) = lines::msi_ops() {
        (ops.free)(vector);
        msi_out_release(slot);
    }
}

/// Say a vector was kept (outside every lock: the decision log may write), and mask the table entry that raises it.
fn msi_kept_note(owner: u32, slot: u32, vector: u32) {
    crate::msi_bind::silence(slot);
    if crate::msi_bind::retire(slot, vector) {
        msi_keep(slot, vector);
        numbers::record_msi_vector(Verdict::Place, owner, vector, slot, numbers::MsiWhy::Kept);
    }
}

/// A line grant refused: recorded (`Rule::LineGrant`).
pub(crate) fn line_refused(tid: u32, line: u32, why: numbers::LineWhy) {
    if !cfg!(feature = "line-grant-silent-canary") {
        azos_decision::record(Rule::LineGrant, Verdict::Refuse, tid, [u64::from(line), 0, why.code()]);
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
                    OutFull::Slot => numbers::MsiWhy::SlotFull,
                    OutFull::Table => numbers::MsiWhy::TableFull,
                };
                numbers::record_msi_vector(Verdict::Refuse, owner, 0, slot, why);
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
    let rid = match lines::slot_function(slot) {
        Some((rid, _)) if !cfg!(feature = "msi-no-requester-canary") => u32::from(rid),
        _ => azos_arch_api::MSI_RID_NONE,
    };
    match (ops.message)(id, cpu, rid) {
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

/// Mint the bind seed for a grantable wired line while `free` says ring 3 may have it, asked under the table's lock. Only a successful
/// bind issues a nonzero generation.
pub fn irq_grant_cap(
    tid: u32,
    irq: u32,
    perms: crate::cap::CapPerms,
    free: &dyn Fn(u32) -> bool,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    irq_grant_cap_classes(tid, irq, perms, 0, free)
}

/// [`irq_grant_cap`] whose capability names the op classes of `classes` (bit n is class n); 0 names none beyond the global ones.
pub fn irq_grant_cap_classes(
    tid: u32,
    irq: u32,
    perms: crate::cap::CapPerms,
    classes: u64,
    free: &dyn Fn(u32) -> bool,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    if !irq_line_grantable(irq) {
        line_refused(tid, irq, numbers::LineWhy::PastController);
        return None;
    }
    crate::cap_store::grant_classes_live::<crate::cap::targets::Irq>(tid, perms, binding_resource(irq, 0), classes, &|_| free(irq))
}


/// Mint a `Cap<Irq>` naming message-signalled slot `k` (`msi.<k>` in a
/// topology row): resource `MSI_LINE | k`. Refused where the platform has no
/// MSI for ring 3 and for a slot past 16 bits.
pub fn irq_grant_msi_cap(
    tid: u32,
    k: u32,
    perms: crate::cap::CapPerms,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    irq_grant_msi_cap_classes(tid, k, perms, 0)
}

/// [`irq_grant_msi_cap`] with the op classes of `classes`.
pub fn irq_grant_msi_cap_classes(
    tid: u32,
    k: u32,
    perms: crate::cap::CapPerms,
    classes: u64,
) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
    if k > 0xFFFF || !lines::msi_ops().is_some_and(|o| (o.supported)()) {
        line_refused(tid, k, numbers::LineWhy::NoMsi);
        return None;
    }
    crate::cap_store::grant_classes::<crate::cap::targets::Irq>(tid, perms, MSI_LINE | k, classes)
}

/// After the line was masked and completed (completed only, where [`lines::stays_open`]): mark the line in service in its descriptor and post one `PORT_EVENT_IRQ` to the binding's reserved entry in the port, which coalesces what the owner has not taken yet into the event's count. A line already in service posts too, so the count is every delivery. The line stays masked until the owner's ACK. A delivery that raced an unbind is dropped. No table lock is taken: a bind, an ACK or a throttle never holds an interrupt back.
pub fn irq_dispatch(irq: u32) {
    let Some(spec) = lines::deliver(&CHIP, irq) else {
        return;
    };
    queue(spec.port, spec.epoch, irq, spec.cpu, spec.owner);
    azos_sched::scheduler::freezer::irq_delivered(spec.owner);
}

/// A message-signalled interrupt on vector or identity `hw` reached the
/// external-interrupt handler (x86_64: the MSI vector; riscv64 with AIA: the
/// IMSIC identity): queue the event on the port of the binding that holds it.
/// `false` when no ring-3 binding holds `hw`, or its handler is out of budget
/// and the delivery is dropped ([`irq_msi_drops`], and the episode's
/// `Rule::MsiDrop` record); an MSI cannot be masked, so the top half drops
/// instead of the line being held.
pub fn irq_msi_dispatch(hw: u32) -> bool {
    let (irq, spec) = match lines::deliver_vector(hw, cfg!(feature = "msi-dispatch-takes-sharer-canary")) {
        lines::VectorDelivery::Taken(irq, spec) => (irq, spec),
        // A vector cannot be masked: its storm costs its owner the drops too.
        lines::VectorDelivery::Dropped(owner) => {
            azos_sched::scheduler::irq_time::note(owner);
            return false;
        }
        lines::VectorDelivery::Nobody => {
            if msi_is_kept(hw) && !cfg!(feature = "msi-stray-silent-canary") {
                IRQ_MSI_STRAY.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
    };
    let queued = queue(spec.port, spec.epoch, irq, spec.cpu, spec.owner) == PortPost::Queued;
    azos_sched::scheduler::freezer::irq_delivered(spec.owner);
    queued
}

/// Is `vector` one a slot keeps?
fn msi_is_kept(vector: u32) -> bool {
    MSI_KEPT.lock_irqsave().iter().flatten().any(|&(_, v)| v == vector)
}

/// Post a delivery to the entry its binding reserved.
pub(crate) fn queue(port: u32, epoch: u32, irq: u32, cpu: u32, owner: u32) -> PortPost {
    azos_sched::scheduler::irq_time::note(owner);
    // The wakes this delivery makes are the line's: the scheduler logs them
    // with `irq` as their source (`azos_sched::wake_log`).
    azos_sched::wake_irq_enter(irq);
    // The event carries the CPU the line is routed to (`PortEvent::cpu`): where
    // the handler, pinned there under `IRQ_THREADED`, is woken. `Gone` unless
    // the reference, its epoch and the entry still name the live port.
    let posted = port_post_bound(port, epoch, PortSourceKind::Irq(irq), owner, u64::from(irq), cpu as u8);
    azos_sched::wake_irq_leave();
    if posted != PortPost::Queued {
        IRQ_PORT_DROPS.fetch_add(1, Ordering::Relaxed);
    }
    posted
}

/// Queue the one-off notice of a moved vector: not a count, so it takes the queue.
fn queue_moved(port: u32, epoch: u32, key: u64, irq: u32, cpu: u32) -> PortPost {
    let event = PortEvent { key, source_type: PORT_EVENT_IRQ_MOVED, source_id: u64::from(irq), code: 0, cpu: cpu as u8 };
    azos_sched::wake_irq_enter(irq);
    let posted = port_post_event_bound(port, epoch, event);
    azos_sched::wake_irq_leave();
    if posted != PortPost::Queued {
        IRQ_PORT_DROPS.fetch_add(1, Ordering::Relaxed);
    }
    posted
}

/// Tell the owner of every MSI binding [`irq_move_cpu`] moved since the last
/// call: one `PORT_EVENT_IRQ_MOVED` event on its port, naming the new CPU. The
/// hotplug requester calls it once the CPU change returned (the move runs on
/// the stopping CPU, below the ports).
pub fn post_moved() {
    let mut moved = [(0u32, 0u32, 0u64, 0u32, 0u32, 0u64); 16];
    let mut at = 0;
    loop {
        let n = lines::take_moved(&mut moved, &mut at);
        for &(port, epoch, key, irq, cpu, serial) in &moved[..n] {
            if lines::slot_function(irq).is_some() {
                if let Some(owner) = crate::msi_bind::moved(irq, cpu, serial) {
                    queue(port, epoch, irq, cpu, owner);
                }
            } else {
                let _ = queue_moved(port, epoch, key, irq, cpu);
            }
        }
        if at >= MAX_IRQ_BINDINGS {
            break;
        }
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
    irq_shared::__reset_for_tests();
}

/// The stored binding of `irq` (host tests).
#[cfg(test)]
pub fn __irq_binding_for_tests(irq: u32) -> Option<IrqBinding> {
    lines::binding_of(irq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicBool;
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

    fn key_of(r: u32) -> Result<(u64, u8, u64), PortCapError> {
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

    fn route_bound(bound: Bound) -> u32 {
        assert!(irq_route_generation(IRQ, bound.serial, |line, cpu| CHIP.route_user(line, cpu)));
        bound.gen
    }

    fn ack(gen: u32) -> Ack {
        irq_ack_unmask_cap(&CHIP, IRQ, gen, true).expect("live binding")
    }

    /// What `SYS_PORT_WAIT` does for thread `tid` on port `r`, as a poll: the acknowledgement the port asks for, then the event taken.
    fn wait_as(r: u32, tid: u32) -> Option<PortEvent> {
        irq_ack_on_wait(&CHIP, r, tid);
        let mut got = None;
        let _ = port::port_wait_deliver(r, tid, 0, || 1, |_| false, |e| {
            got = Some(*e);
            true
        });
        got
    }

    /// A line bound to port `r`, routed to this CPU, delivered and masked.
    fn delivered_line(irq: u32, owner: u32, r: u32, key: u64) {
        route_line(bind_plain(irq, owner, r, key).expect("bound"), irq);
        CHIP.mask(irq);
        irq_dispatch(irq);
    }

    fn route_line(bound: Bound, irq: u32) {
        assert!(irq_route_generation(irq, bound.serial, |line, cpu| CHIP.route_user(line, cpu)));
    }

    /// The next wait of a thread on a port that acknowledges on wait unmasks the line whose event it took; the wait before it does not.
    ///
    /// **Canary.** `irq-ack-on-wait-skip-canary`: the wait acknowledges nothing, the line stays masked.
    #[test]
    fn wait_acks_what_it_took() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0x51);
        assert_eq!(wait_as(r, OWNER).map(|e| (e.key, e.source_id)), Some((0x51, u64::from(IRQ))));
        assert!(azos_irq::fake::is_masked(IRQ), "taking the event is not the acknowledgement");
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert_eq!(wait_as(r, OWNER), None);
        assert!(!azos_irq::fake::is_masked(IRQ), "the next wait re-armed the line");
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().delivered_to, 0);
    }

    /// A port made without the flag leaves the line to `DEVICE_IRQ_ACK`.
    #[test]
    fn plain_port_keeps_line_masked() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0x52);
        assert!(wait_as(r, OWNER).is_some());
        assert_eq!(wait_as(r, OWNER), None);
        assert!(azos_irq::fake::is_masked(IRQ));
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
    }

    /// The line a suspend of its owner names: delivered, not acknowledged. Mutants `unacked-any-owner`, `unacked-idle-line`.
    #[test]
    fn unacknowledged_names_the_owners_line() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        assert_eq!(lines::unacknowledged(OWNER), None);
        delivered_line(IRQ, OWNER, r, 0x53);
        assert_eq!((lines::unacknowledged(OWNER), lines::unacknowledged(OWNER + 1)), (Some(IRQ), None));
        assert!(wait_as(r, OWNER).is_some());
        assert_eq!(lines::unacknowledged(OWNER), Some(IRQ), "taking the event is not the acknowledgement");
        assert_eq!(wait_as(r, OWNER), None);
        assert_eq!(lines::unacknowledged(OWNER), None, "the line is armed again");
    }

    /// A wait acknowledges only the lines it delivered to the same thread: two threads on one port, two lines.
    ///
    /// **Canary.** `irq-ack-on-wait-stale-binding-canary`: the wait acknowledges every line in service on the port, the other thread's too.
    #[test]
    fn wait_leaves_other_threads_lines() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0x61);
        assert_eq!(wait_as(r, OWNER).map(|e| e.source_id), Some(u64::from(IRQ)));
        delivered_line(IRQ + 1, OWNER, r, 0x62);
        assert_eq!(wait_as(r, OTHER).map(|e| e.source_id), Some(u64::from(IRQ + 1)));
        assert_eq!(wait_as(r, OTHER), None);
        assert!(!azos_irq::fake::is_masked(IRQ + 1), "the thread's own line was re-armed");
        assert!(azos_irq::fake::is_masked(IRQ), "the other thread has not waited again");
        assert_eq!(wait_as(r, OWNER), None);
        assert!(!azos_irq::fake::is_masked(IRQ));
    }

    /// A wait after the line was bound again does not unmask the new binding's line: the delivery it took belonged to the old one.
    ///
    /// **Canary.** `irq-ack-on-wait-stale-binding-canary`: the new binding is acknowledged by the old thread's wait.
    #[test]
    fn old_wait_spares_rebound_line() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0x71);
        assert!(wait_as(r, OTHER).is_some());
        delivered_line(IRQ, OWNER, r, 0x72);
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().delivered_to, 0, "a new binding is booked to nobody");
        assert_eq!(irq_ack_on_wait(&CHIP, r, OTHER), 0);
        assert!(azos_irq::fake::is_masked(IRQ), "the new binding's line stays masked");
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
    }

    fn threaded_handler(_: u32) -> Option<bool> {
        Some(false)
    }

    /// A rebind on the same port that the descriptor refuses (a threadable kernel handler of the line is running) leaves the port entry's
    /// key as it was: the next event carries the old key, it is booked, and the wait after it acknowledges the line. A rebind that holds
    /// gives its key to the next event.
    ///
    /// **Canary.** `irq-rebind-rekeys-early-canary`: the reservation replaces the key before the store, the event after the refusal
    /// carries the refused key and the line stays masked.
    #[test]
    fn refused_rebind_keeps_port_key() {
        use azos_irq::desc::{Handler, THREADABLE};
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        route_line(bind_plain(IRQ, OWNER, r, 0x91).expect("bound"), IRQ);
        let handler = Handler { func: threaded_handler, token: 1, flags: THREADABLE };
        DESCS.register(IRQ, handler, |_| true).expect("a handler beside the binding");
        let mut refused = None;
        DESCS.dispatch_at(IRQ, || {
            if refused.is_none() {
                refused = Some(bind_plain(IRQ, OWNER, r, 0x92).map(|_| ()));
            }
        });
        assert_eq!(refused, Some(Err(BindError::Busy)));
        assert!(DESCS.unregister(IRQ, 0, || true).is_ok());
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().key, 0x91);
        CHIP.mask(IRQ);
        irq_dispatch(IRQ);
        assert_eq!(wait_as(r, OWNER).map(|e| e.key), Some(0x91), "the refused key reached the port");
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().delivered_to, OWNER, "the event was not booked");
        assert_eq!(wait_as(r, OWNER), None);
        assert!(!azos_irq::fake::is_masked(IRQ), "the wait after the event left the line masked");

        route_line(bind_plain(IRQ, OWNER, r, 0x92).expect("rebound once the handler is out"), IRQ);
        CHIP.mask(IRQ);
        irq_dispatch(IRQ);
        assert_eq!(wait_as(r, OWNER).map(|e| e.key), Some(0x92), "a rebind that held kept the old key");
    }

    /// The acknowledgement is the budget's: a line whose handler ran out stays held.
    #[test]
    fn spent_budget_holds_on_wait() {
        let _g = setup();
        azos_sched::shim_rt_set(OWNER, Ok((0, false)));
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        route_line(bind_budgeted(IRQ, OWNER, r, 0x81, Route::Any(0)).expect("bound"), IRQ);
        CHIP.mask(IRQ);
        irq_dispatch(IRQ);
        assert!(wait_as(r, OWNER).is_some());
        irq_sc_throttle(&CHIP, OWNER, true);
        let _ = controller();
        assert_eq!(wait_as(r, OWNER), None);
        assert!(controller().is_empty(), "a held line was unmasked by the wait");
        assert!(__irq_binding_for_tests(IRQ).unwrap().held);
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
    }

    /// The notice of a moved vector is no delivery: the thread that reads it re-arms nothing at its next wait.
    #[test]
    fn moved_notice_books_nothing() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0x91);
        let notice = PortEvent { key: 0x91, source_type: PORT_EVENT_IRQ_MOVED, source_id: u64::from(IRQ), code: 0, cpu: 1 };
        irq_book_delivered(r, OTHER, &notice);
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().delivered_to, 0);
    }

    /// A copy that faults delivers nothing: the thread's next wait does not acknowledge the line whose event is back at the head.
    #[test]
    fn faulted_copy_books_nothing() {
        let _g = setup();
        let r = port::port_create_ref_acking(OWNER as usize).expect("create");
        delivered_line(IRQ, OWNER, r, 0xA1);
        irq_ack_on_wait(&CHIP, r, OWNER);
        assert_eq!(port::port_wait_deliver(r, OWNER, 0, || 1, |_| false, |_| false), Ok(Some(false)));
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().delivered_to, 0);
        assert!(azos_irq::fake::is_masked(IRQ));
    }

    #[test]
    fn irq_resources_round_trip() {
        let line = (1 << IRQ_LINE_BITS) - 1;
        assert_eq!(binding_resource(line, 0), line);
        for gen in [0, 1, lines::IRQ_GEN_MAX] {
            assert_eq!(split_resource(binding_resource(line, gen)), (line, gen));
        }
        let msi = MSI_LINE | 0xffff;
        assert_eq!(split_resource(msi), (msi, 0));
    }

    #[test]
    fn rollback_checks_generation() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).unwrap();
        let first = bind_plain(IRQ, OWNER, r, 1).unwrap();
        let next = bind_plain(IRQ, OWNER, r, 2).unwrap();
        assert_ne!(first.gen, next.gen);
        assert!(!irq_generation_live(IRQ, first.serial));
        assert!(irq_generation_live(IRQ, next.serial));
        assert!(!irq_route_generation(IRQ, first.serial, |_, _| panic!("stale route")));
        assert!(!irq_unbind_generation(&CHIP, IRQ, OWNER, first.serial));
        assert_eq!(__irq_binding_for_tests(IRQ).unwrap().key, 2);
        assert!(irq_unbind_generation(&CHIP, IRQ, OWNER, next.serial));
    }

    /// A bind whose CPU goes offline before it stores: a plain line lands on the CPU that took over, and one on a reservation is refused, off
    /// the reservation's books and off the port's.
    ///
    /// Mutant `bind-gone-cpu-stays-attached`.
    #[test]
    fn bind_on_departed_cpu() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).unwrap();
        assert!(azos_irq::hotplug::leave(&CHIP, 3, 1).is_ok());
        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert_eq!(bind_budgeted(IRQ, OWNER, r, 1, Route::Cpu(3)).err(), Some(BindError::CpuGone));
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 0, "a refused bind left a count on the SC");
        assert_eq!(irq_binding_cpu(IRQ), None);
        let plain = bind(IRQ, OWNER, r, 1, Route::Cpu(3), false).expect("the port has room");
        assert!(irq_route_generation(IRQ, plain.serial, |line, cpu| CHIP.route_user(line, cpu)));
        assert_eq!(irq_binding_cpu(IRQ), Some(1), "the line is routed to a stopped CPU");
    }

    #[test]
    fn late_route_waits_for_ack() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).unwrap();
        let binding = bind_plain(IRQ, OWNER, r, 1).unwrap();
        let gen = route_bound(binding);
        CHIP.mask(IRQ);
        irq_dispatch(IRQ);
        assert!(irq_route_generation(IRQ, binding.serial, |_, _| panic!("line is in service")));
        assert!(azos_irq::fake::is_masked(IRQ));
        assert_eq!(ack(gen), Ack::Unmask);
        assert!(!azos_irq::fake::is_masked(IRQ));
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
        assert!(matches!(bind_plain(IRQ, OWNER, r, 0xAB), Ok(Bound { cpu: 0, throttled: false, msi: None, .. })));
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
            Ok((0xAB, PORT_EVENT_IRQ, u64::from(IRQ)))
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
        assert!(matches!(bind(IRQ, OWNER, r, 1, Route::Any(2), false), Ok(Bound { cpu: 2, throttled: false, msi: None, .. })));
        irq_dispatch(IRQ);
        assert_eq!(port::port_poll_ref(r).map(|e| (e.source_type, e.source_id, e.cpu)), Ok((PORT_EVENT_IRQ, u64::from(IRQ), 2)));
        // A budgeted bind routes to the reservation's CPU, and so does the event.
        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert!(matches!(bind_budgeted(IRQ + 1, OWNER, r, 2, Route::Any(0)), Ok(Bound { cpu: 3, throttled: false, msi: None, .. })));
        irq_dispatch(IRQ + 1);
        assert_eq!(port::port_poll_ref(r).map(|e| (e.source_id, e.cpu)), Ok((u64::from(IRQ + 1), 3)));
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
        assert_eq!(key_of(new), Ok((0x2E3, PORT_EVENT_IRQ, u64::from(IRQ))));
        assert_eq!(port::port_wait_end(slot, OTHER, new).err(), Some(PortCapError::Empty));
    }

    fn fill_queue(r: u32) {
        for k in 0..port::PORT_MAX_SOURCES as u64 {
            port::port_queue_event_ref(r, PortEvent { key: k, source_type: PORT_EVENT_IRQ, source_id: 0, code: 0, cpu: 0 })
                .expect("room");
        }
    }

    /// The owner's queue being full loses no delivery: the binding's own entry
    /// takes it, and the line stays masked until the owner's ACK.
    ///
    /// **Canary.** `port-bound-post-fifo-canary`: a bound post takes the queue
    /// again, finds it full and the event never arrives.
    #[test]
    fn full_queue_keeps_irq() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let gen = route_bound(bind_plain(IRQ, OWNER, r, 0xAB).unwrap());
        fill_queue(r);
        irq_dispatch(IRQ);
        irq_dispatch(IRQ);
        irq_dispatch(IRQ);
        assert_eq!(irq_port_drops(), 0);
        assert_eq!(port::port_queue_drops(), 0);
        assert!(controller().is_empty(), "no re-arm: the line stays masked");
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
        let mut seen = None;
        while let Ok(e) = port::port_poll_ref(r) {
            if e.key == 0xAB {
                seen = Some((e.source_type, e.source_id, e.code));
            }
        }
        assert_eq!(seen, Some((PORT_EVENT_IRQ, u64::from(IRQ), 3)), "one event standing for three deliveries");
        assert_eq!(ack(gen), Ack::Unmask);
    }

    /// A burst the owner never drains is one event whose count saturates, and
    /// takes no more than one entry.
    ///
    /// **Canary.** Wrap the count in `port_post_bound` instead of saturating:
    /// the burst reads a small count.
    #[test]
    fn irq_burst_saturates() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 0xAB).is_ok());
        for _ in 0..70_000 {
            irq_dispatch(IRQ);
        }
        assert_eq!(irq_port_drops(), 0);
        assert_eq!(port::port_poll_ref(r).map(|e| (e.key, e.code)), Ok((0xAB, u16::MAX)));
        assert_eq!(port::port_poll_ref(r), Err(PortCapError::Empty), "one event");
        irq_dispatch(IRQ);
        assert_eq!(port::port_poll_ref(r).map(|e| e.code), Ok(1), "the count starts again once taken");
    }

    /// A port with no room refuses the bind to its binder, who stores nothing
    /// and holds nothing in the port afterwards.
    ///
    /// **Canary.** Skip `port_reserve` in `store`: the bind answers Ok and the
    /// first delivery finds no entry.
    #[test]
    fn bind_refused_when_full() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        for i in 0..port::__table_room_for_tests() as u32 {
            assert!(port::port_bind(PORT.idx(r), PortSourceKind::Irq(1000 + i), 0));
        }
        assert_eq!(bind_plain(IRQ, OWNER, r, 1), Err(BindError::Port(PortCapError::Full)));
        assert!(__irq_binding_for_tests(IRQ).is_none());
        port::port_destroy(PORT.idx(r));
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok(), "a new port starts empty");
    }

    /// A binder that is not the port's owner holds `BINDER_QUOTA` entries at
    /// most, so it cannot take the owner's room; unbinding gives one back, and
    /// the binder's exit gives them all back.
    ///
    /// **Canary.** Drop the quota test in `port_reserve`: the extra bind
    /// answers Ok.
    #[test]
    fn binder_quota_holds() {
        let _g = setup();
        host_needs!(port::BINDER_QUOTA + 50 < lines::WIRED_LINES, "CONFIG_PORT_SOURCES_MAX=64+CONFIG_IRQ_LINES_MAX=256");
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let quota = port::BINDER_QUOTA as u32;
        for k in 0..quota {
            assert!(bind_plain(20 + k, OTHER, r, 1).is_ok(), "within the quota");
        }
        assert_eq!(bind_plain(20 + quota, OTHER, r, 1), Err(BindError::Port(PortCapError::Full)));
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok(), "the owner still binds");
        assert!(irq_unbind(&CHIP, 20, OTHER));
        assert!(bind_plain(20 + quota, OTHER, r, 1).is_ok(), "an unbind gave its entry back");
        port::port_release_all(OTHER);
        irq_dispatch(20 + quota);
        assert_eq!(irq_port_drops(), 1, "the binder's exit freed its entries");
        for k in 0..quota {
            assert!(bind_plain(40 + k, OTHER + 1, r, 1).is_ok(), "the room is there again");
        }
    }

    /// The end of a binding is not lost to a full queue: it takes the entry
    /// the bind reserved.
    ///
    /// **Canary.** Post the notice through `port_post_gone` in `irq_remove`:
    /// the full queue loses it.
    #[test]
    fn gone_survives_full_queue() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(bind_plain(IRQ, OWNER, r, 0xAB).is_ok());
        fill_queue(r);
        for i in 0..port::__table_room_for_tests() as u32 - 1 {
            let _ = port::port_bind(PORT.idx(r), PortSourceKind::Irq(1000 + i), 0);
        }
        assert!(irq_remove(&CHIP, IRQ, OWNER));
        let mut seen = None;
        while let Ok(e) = port::port_poll_ref(r) {
            if e.key == 0xAB {
                seen = Some((e.source_type, e.code));
            }
        }
        assert_eq!(seen, Some((port::PORT_EVENT_SOURCE_GONE, azos_abi::error::Status::Revoked as u16)));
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
    /// owner's replaces its own (new key, new port), and a line past the
    /// descriptors has no binding to give.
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
        let last = lines::WIRED_LINES as u32 - 1;
        assert!(bind_plain(last, OWNER, r, 1).is_ok(), "the last descriptor");
        assert_eq!(
            bind_plain(last + 1, OWNER, r, 1),
            Err(BindError::NoLine),
            "a line with no descriptor"
        );
        assert!(bind_plain(IRQ, OWNER, r, 4).is_ok(), "a repeat bind takes no new slot");
    }

    /// A binding is kernel memory kept for its owner's Domain: charged at bind, refused with nothing charged when the Domain's ledger is
    /// full, and given back by an unbind and by the owner's exit. A repeat bind of the same line takes no second charge.
    ///
    /// **Canary.** `irq-binding-uncharged-canary`: the bind charges nothing and the `used` rows go red.
    #[test]
    fn binding_charges_its_domain() {
        use crate::cap_store::{kmem_fake, KMEM_IRQ_BINDING};
        let _g = setup();
        kmem_fake::install();
        let key = crate::cap_store::domain_key_of(OWNER);
        kmem_fake::forget(key);
        let r = port::port_create_ref(OWNER as usize).expect("create");
        kmem_fake::set_limit(key, kmem_fake::total(key) + 2 * IRQ_BINDING_KMEM_BYTES);
        let used = || kmem_fake::used(key, KMEM_IRQ_BINDING);
        assert!(bind_plain(IRQ, OWNER, r, 1).is_ok());
        assert!(bind_plain(IRQ + 1, OWNER, r, 1).is_ok());
        assert_eq!(used(), 2 * IRQ_BINDING_KMEM_BYTES);
        assert_eq!(bind_plain(IRQ + 2, OWNER, r, 1), Err(BindError::Port(PortCapError::Full)), "past the Domain's ledger");
        assert_eq!(used(), 2 * IRQ_BINDING_KMEM_BYTES, "a refusal charges nothing");
        assert!(bind_plain(IRQ, OWNER, r, 2).is_ok());
        assert_eq!(used(), 2 * IRQ_BINDING_KMEM_BYTES, "a repeat bind of a line takes no second charge");
        assert!(irq_unbind(&CHIP, IRQ, OWNER));
        assert_eq!(used(), IRQ_BINDING_KMEM_BYTES, "an unbind gives its record back");
        irq_unbind_all(&CHIP, OWNER);
        assert_eq!(used(), 0, "the owner's exit gives the rest back");
        assert!(bind_plain(IRQ + 2, OWNER, r, 1).is_ok(), "and the room is there again");
        irq_unbind_all(&CHIP, OWNER);
        kmem_fake::forget(key);
    }

    /// A ring-3 bind that is refused leaves a `line-grant` record with its cause: no hard reservation (7), another CPU than the reservation's (8),
    /// a line another task binds (9), a full table (10), a line with no descriptor (12), a line being swept (13). A bind that succeeds, and the kernel thread's own bind, leave none.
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

        let mine = port::port_create_ref(other as usize).expect("create");
        let beyond = lines::WIRED_LINES as u32;
        assert_eq!(bind_ring3(beyond, other, mine, 1, Route::Any(0), false), Err(BindError::NoLine));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, other, 12), 1, "a line with no descriptor");
        bind_refused(other, IRQ, &BindError::Sweeping);
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, other, 13), 1, "a line whose capabilities are being revoked");

        assert!(matches!(bind_budgeted(IRQ + 1, 63, r, 1, Route::Any(0)), Err(BindError::Budget(_))));
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, 63, 7), 0, "the kernel thread's bind is not a ring-3 refusal");
    }

    /// Without `IRQ_THREADED` an ACK always unmasks, and clears the delivery's
    /// in-service mark. A seed cannot acknowledge a delivery.
    #[test]
    fn an_ack_unmasks_a_line_with_no_budget() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        assert!(irq_ack_unmask_cap(&CHIP, IRQ, 0, true).is_err());
        let gen = route_bound(bind_plain(IRQ, OWNER, r, 1).unwrap());
        irq_dispatch(IRQ);
        assert!(__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert_eq!(ack(gen), Ack::Unmask);
        assert!(!__irq_binding_for_tests(IRQ).unwrap().in_service);
        assert_eq!(controller(), vec![("unmask", IRQ)]);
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
        assert!(matches!(bind_budgeted(IRQ, OWNER, r, 1, Route::Cpu(3)), Ok(Bound { cpu: 3, throttled: false, msi: None, .. })));
        assert_eq!(azos_sched::shim_rt_attached(OWNER), 1);
        // `Any` takes the reservation's CPU whatever the fallback.
        assert!(matches!(bind_budgeted(IRQ + 1, OWNER, r, 1, Route::Any(0)), Ok(Bound { cpu: 3, throttled: false, msi: None, .. })));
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
        assert!(matches!(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)), Ok(Bound { cpu: 3, throttled: true, msi: None, .. })));
    }

    /// Without `IRQ_THREADED` a bind neither needs a reservation nor counts on
    /// an SC, and routes where it is told.
    #[test]
    fn an_unbudgeted_bind_ignores_the_reservation() {
        let _g = setup();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        azos_sched::shim_rt_set(OWNER, Ok((3, false)));
        assert!(matches!(bind(IRQ, OWNER, r, 1, Route::Any(2), false), Ok(Bound { cpu: 2, throttled: false, msi: None, .. })));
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
        let gen = route_bound(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).unwrap());
        assert!(bind_budgeted(IRQ + 1, OWNER, r, 2, Route::Any(0)).is_ok());
        // IRQ is delivered (the top half masked it); IRQ + 1 is idle.
        irq_dispatch(IRQ);

        irq_sc_throttle(&CHIP, OWNER, true);
        assert_eq!(controller(), vec![("mask", IRQ + 1)], "only the idle line needs masking");
        assert_eq!(irq_overruns(), 1);
        assert!(__irq_binding_for_tests(IRQ + 1).unwrap().held);
        assert_eq!(ack(gen), Ack::Held, "the ACK unmasked a line whose budget is spent");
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
        assert_eq!(ack(gen), Ack::Unmask);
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
        gen: u32,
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
            let _ = ack(self.gen);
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
        let gen = route_bound(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).unwrap());
        let mut dev = Storm { gen, masked: false, deliveries: 0 };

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
        let gen = route_bound(bind_budgeted(IRQ, OWNER, r, 1, Route::Any(0)).unwrap());
        let mut dev = Storm { gen, masked: false, deliveries: 0 };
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
            unroute: |_, _| true,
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

    /// What the kernel's side of a function's table was asked: `(vector, message)`, `None` for a mask.
    static ENTRIES: std::sync::Mutex<Vec<(u16, Option<(u64, u32)>)>> = std::sync::Mutex::new(Vec::new());
    static WRITES: AtomicBool = AtomicBool::new(true);
    const RID: u16 = 0x0308;

    fn function_table(allowed: fn() -> bool) {
        WRITES.store(true, Ordering::Relaxed);
        ENTRIES.lock().unwrap_or_else(|e| e.into_inner()).clear();
        crate::msi_bind::set_table_hooks(crate::msi_bind::Hooks {
            allowed,
            vectors: |rid| if rid == RID { (3, 2) } else { (0, 2) },
            program: |_, k, message, live| {
                let ok = live() && WRITES.load(Ordering::Relaxed);
                if ok {
                    ENTRIES.lock().unwrap().push((k, Some(message)));
                }
                ok
            },
            mask: |_, k, gone| {
                if gone() {
                    ENTRIES.lock().unwrap().push((k, None));
                }
            },
        });
    }
    /// Refusals of a vector past the ceiling recorded for `tid`.
    fn numbers_of(tid: u32) -> usize {
        records(Rule::MsiVector, Verdict::Refuse, tid, numbers::MsiWhy::OverCeiling.code())
    }
    fn entries() -> Vec<(u16, Option<(u64, u32)>)> {
        core::mem::take(&mut *ENTRIES.lock().unwrap())
    }

    /// A function's vector: the message is asked for with the function's requester id, the kernel writes it, one task holds it,
    /// and every end of the binding masks the entry before another bind writes it.
    ///
    /// **Canaries.** `msi-no-requester-canary` (interrupt remapping has no message for nobody), `msi-vector-shared-canary` (a
    /// second task takes the vector too).
    #[test]
    fn function_vector_is_written() {
        use crate::msi_bind::{self, MsiError};
        let _g = setup();
        msi_ops_installed();
        let ops = lines::msi_ops().expect("installed");
        set_msi_ops(MsiOps { message: |id, cpu, rid| (rid == u32::from(RID)).then_some((0xFEE0_0000 + cpu as u64 * 0x1000, id)), ..ops });
        let chip = &CHIP;
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let take = |k, tid, cpu: u32| {
            // Read by a build whose handlers run on a reservation.
            azos_sched::shim_rt_set(tid, Ok((cpu as usize, false)));
            msi_bind::bind(chip, || Ok(RID), k, tid, r, 0x77, Route::Cpu(cpu)).map(|(_, bound)| bound)
        };
        function_table(|| false);
        assert_eq!(take(0, OWNER, 1), Err(MsiError::Unsupported), "nothing confines a message");
        function_table(|| true);
        assert_eq!(take(3, OWNER, 1), Err(MsiError::NoVector), "past its table");
        assert_eq!(take(2, OWNER, 1), Err(MsiError::OverCeiling), "past what its row grants");
        assert_eq!(numbers_of(OWNER), 1, "and it is recorded");
        assert_eq!(msi_bind::bind(chip, || Ok(7), 0, OWNER, r, 1, Route::Cpu(1)), Err(MsiError::NoVector), "a function with no table");
        let id = take(1, OWNER, 2).expect("bound").msi.expect("a message").id;
        assert_eq!(entries(), [(1, Some((0xFEE0_2000, id)))]);
        assert_eq!(take(1, OTHER, 1), Err(MsiError::Bind(BindError::Busy)), "another task");
        assert!(entries().is_empty(), "the refused bind touched the entry");
        assert!(irq_msi_dispatch(id));
        assert_eq!(key_of(r).map(|(key, ty, _)| (key, ty)), Ok((0x77, PORT_EVENT_IRQ)));
        assert!(msi_bind::remove(chip, RID, 1, OWNER));
        assert_eq!(entries(), [(1, None)]);
        assert!(!irq_msi_dispatch(id), "a message on its way reaches nobody");
        assert_eq!(take(1, OWNER, 0).expect("again").msi.map(|m| m.id), Some(id), "the function's own vector");
        irq_unbind_all(chip, OWNER);
        assert_eq!(entries(), [(1, Some((0xFEE0_0000, id))), (1, None)]);
        WRITES.store(false, Ordering::Relaxed);
        assert_eq!(take(0, OWNER, 0), Err(MsiError::NotWritten));
        assert_eq!(irq_bindings_of(lines::function_slot(RID, 0).unwrap()), 0, "nothing stays bound");
    }

    /// A function leaves the bus, or is reset for its next driver, while its bind runs. Between the answer and the
    /// store: the store is undone, no entry is written, and the caller, asked again, has no function. Between the store and the write:
    /// the write is refused too. Another function that leaves costs a second look and no more.
    ///
    /// **Canary.** `msi-bind-across-departure-canary` (the count is not looked at): the first order leaves the new device's vector with
    /// the old driver.
    #[test]
    fn bind_across_a_departure() {
        use crate::msi_bind::{self, MsiError};
        use azos_abi::error::Status;
        use core::sync::atomic::AtomicU32;
        static GONE_IN_WRITE: AtomicBool = AtomicBool::new(false);
        let _g = setup();
        msi_ops_installed();
        let ops = lines::msi_ops().expect("installed");
        set_msi_ops(MsiOps { message: |id, cpu, rid| (rid == u32::from(RID)).then_some((0xFEE0_0000 + cpu as u64 * 0x1000, id)), ..ops });
        function_table(|| true);
        let chip = &CHIP;
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let slot = lines::function_slot(RID, 0).unwrap();
        azos_sched::shim_rt_set(OWNER, Ok((1, false)));
        let bind = |source: &dyn Fn() -> Result<u16, Status>| msi_bind::bind(chip, source, 0, OWNER, r, 0x77, Route::Cpu(1)).map(|_| ());
        let asked = AtomicU32::new(0);
        let ends: [fn(&azos_irq::fake::FakeChip, u16); 2] = [msi_bind::function_gone, msi_bind::function_reset];
        for end in ends {
            asked.store(0, Ordering::Relaxed);
            let source = || {
                if asked.fetch_add(1, Ordering::Relaxed) != 0 {
                    return Err(Status::NoDevice);
                }
                end(chip, RID);
                Ok(RID)
            };
            assert_eq!(bind(&source), Err(MsiError::Source(Status::NoDevice)));
            assert_eq!(irq_bindings_of(slot), 0, "the old driver holds the new device's vector");
            assert!(entries().iter().all(|(_, message)| message.is_none()), "and its message was written");
        }

        crate::msi_bind::set_table_hooks(crate::msi_bind::Hooks {
            allowed: || true,
            vectors: |_| (3, 2),
            program: |rid, _, _, live| {
                if GONE_IN_WRITE.swap(false, Ordering::Relaxed) {
                    crate::msi_bind::function_gone(&CHIP, rid);
                }
                live()
            },
            mask: |_, _, _| {},
        });
        GONE_IN_WRITE.store(true, Ordering::Relaxed);
        let source = || if GONE_IN_WRITE.load(Ordering::Relaxed) { Ok(RID) } else { Err(Status::NoDevice) };
        assert_eq!(bind(&source), Err(MsiError::Source(Status::NoDevice)));
        assert_eq!(irq_bindings_of(slot), 0, "a binding stored before the departure stays");

        asked.store(0, Ordering::Relaxed);
        let source = || {
            if asked.fetch_add(1, Ordering::Relaxed) == 0 {
                msi_bind::function_gone(chip, RID + 8);
            }
            Ok(RID)
        };
        assert_eq!(bind(&source), Ok(()), "another function's departure refuses nobody");
        assert_eq!((irq_bindings_of(slot), asked.load(Ordering::Relaxed)), (1, 2));
    }

    include!("irq_bind/translation_tests.rs");

    /// A handle names one binding of a message: a second bind takes the next number, and after the last number every handle is swept
    /// (`message_handle_goes_with_device`) and the first is taken again.
    ///
    /// **Mutation.** Leave the number at 0, or let it run past `MESSAGE_GEN_MAX` into the bits that say it is a message.
    #[test]
    fn message_numbers_come_round() {
        let _g = setup();
        msi_ops_installed();
        function_table(|| true);
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let slot = |k| lines::function_slot(RID, k).unwrap();
        let first = irq_bind_port_plain(slot(0), OWNER, r, 5, Route::Cpu(1)).expect("bound");
        assert_eq!(irq_ack_message(first.gen), Ok(Ack::Unmask));
        assert_eq!(irq_ack_message(0), Err(StaleBinding), "a slot the topology names has no number");
        let older = irq_bind_port_plain(slot(1), OWNER, r, 6, Route::Cpu(1)).unwrap();
        lines::set_messages_taken_for_tests(lines::MESSAGE_GEN_MAX);
        let second = irq_bind_port_plain(slot(0), OWNER, r, 5, Route::Cpu(1)).expect("bound again");
        assert_eq!(second.gen, 1);
        assert!(!crate::msi_bind::binding_live(RID, 1, older.serial));
        assert_eq!(irq_ack_message(older.gen), Err(StaleBinding));
        assert_eq!(irq_ack_message(1), Ok(Ack::Unmask));
        let other = irq_bind_port_plain(slot(1), OWNER, r, 6, Route::Cpu(1)).expect("another vector");
        assert_eq!(other.gen, 2);
        assert_eq!(irq_ack_message(lines::MESSAGE_GEN_MAX), Err(StaleBinding));
    }

    /// The kernel's reset of a function ends its bindings and no other's, and tells the port; a vector that moves to another CPU
    /// has its entry written again and wakes its driver. **Mutation.** Leave `function_reset` out of the stop, or let `moved`
    /// answer `None`.
    #[test]
    fn function_vector_follows_resets() {
        use crate::msi_bind;
        let _g = setup();
        msi_ops_installed();
        function_table(|| true);
        let chip = &CHIP;
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let slot = lines::function_slot(RID, 0).unwrap();
        let id = irq_bind_port_plain(slot, OWNER, r, 5, Route::Cpu(1)).expect("bound").msi.unwrap().id;
        assert_eq!(irq_move_cpu(chip, 1, 3, false).msis, 1);
        post_moved();
        assert_eq!(entries(), [(0, Some((0xFEE0_3000, id)))]);
        assert_eq!(key_of(r).map(|(key, ty, _)| (key, ty)), Ok((5, PORT_EVENT_IRQ)), "a message may have been lost");
        msi_bind::function_reset(chip, RID + 1);
        assert_eq!(irq_bindings_of(slot), 1);
        msi_bind::function_reset(chip, RID);
        assert_eq!(irq_bindings_of(slot), 0);
        assert_eq!(key_of(r).map(|(key, ty, _)| (key, ty)), Ok((5, azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE)));
    }

    /// A device that left the bus ends the bindings of its messages and of its line, and says so: `NoDevice`, where an end the
    /// holder can mend is `Revoked`. **Mutation.** Post one code for both.
    #[test]
    fn departed_device_says_so() {
        use crate::msi_bind;
        use azos_abi::error::Status;
        let _g = setup();
        msi_ops_installed();
        function_table(|| true);
        let r = port::port_create_ref(OWNER as usize).expect("create");
        let vector = lines::function_slot(RID, 1).unwrap();
        let told = || port::port_poll_ref(r).map(|e| (e.key, e.source_type, e.code));
        let gone = |key, why: Status| Ok((key, azos_abi::syscall_nr::PORT_EVENT_SOURCE_GONE, why as u16));
        irq_bind_port_plain(vector, OWNER, r, 5, Route::Cpu(0)).expect("bound");
        bind_plain(IRQ, OWNER, r, 6).expect("bound");
        irq_line_gone(&CHIP, IRQ + 1, Status::NoDevice, |_| true);
        irq_line_gone(&CHIP, IRQ, Status::NoDevice, |t| t != OWNER);
        msi_bind::function_gone(&CHIP, RID);
        assert_eq!(told(), gone(5, Status::NoDevice));
        assert_eq!((irq_bindings_of(vector), irq_bindings_of(IRQ)), (0, 1), "another device's line, and one of another holder's");
        irq_line_gone(&CHIP, IRQ, Status::NoDevice, |t| t == OWNER);
        assert_eq!(told(), gone(6, Status::NoDevice));
        irq_bind_port_plain(vector, OWNER, r, 7, Route::Cpu(0)).expect("bound");
        msi_bind::function_reset(&CHIP, RID);
        assert_eq!(told(), gone(7, Status::Revoked));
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
        assert_eq!(key_of(r), Ok((0x77, PORT_EVENT_IRQ, u64::from(SLOT))), "the slot is the event's source id");
        assert!(!irq_msi_dispatch(99), "a vector nobody holds");

        // A second holder of the slot is its own binding, with its own vector.
        let r2 = port::port_create_ref(OTHER as usize).expect("create");
        let b2 = bind(SLOT, OTHER, r2, 0x88, Route::Cpu(1), false).expect("bound");
        assert_eq!(b2.msi.map(|m| m.id), Some(41));
        assert_eq!(irq_bindings_of(SLOT), 2);
        assert!(irq_msi_dispatch(41));
        assert_eq!(key_of(r2), Ok((0x88, PORT_EVENT_IRQ, u64::from(SLOT))));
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
        let mut out = [azos_abi::cap::CAP_NULL; 1];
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
        set_msi_ops(MsiOps { supported: || false, alloc: msi_alloc, free: msi_free, unroute: |_, _| true, enable: msi_enable, message: msi_message });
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
        assert!(irq_grant_cap(tid, 0, CapPerms::READ, &|_| true).is_none(), "line 0 means none");
        assert!(irq_grant_cap(tid, 5000, CapPerms::READ, &|_| true).is_none(), "past the lines");
        assert_eq!(records(Rule::LineGrant, Verdict::Refuse, tid, 5), 2);
        assert!(irq_grant_cap(tid, 7, CapPerms::READ, &|_| false).is_none(), "a device came between the look and the grant");
        assert!(irq_grant_cap(tid, 7, CapPerms::READ, &|_| true).is_some());
    }

    /// A moved vector is told once, by an event of its own type that names the
    /// new CPU: an interrupt event never says it, whatever its count.
    #[test]
    fn moved_vector_has_own_event() {
        let _g = setup();
        msi_ops_installed();
        let r = port::port_create_ref(OWNER as usize).expect("create");
        bind(SLOT, OWNER, r, 0x77, Route::Cpu(2), false).expect("bound");
        assert_eq!(irq_move_cpu(&CHIP, 2, 1, false).msis, 1);
        post_moved();
        let e = port::port_poll_ref(r).expect("the owner is told");
        assert_eq!((e.key, e.source_type, e.source_id, e.cpu, e.code), (0x77, PORT_EVENT_IRQ_MOVED, u64::from(SLOT), 1, 0));
        post_moved();
        assert!(!port::port_has_events(PORT.idx(r)), "once");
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
        assert_eq!(key_of(r), Ok((5, PORT_EVENT_IRQ, u64::from(SLOT))));

        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(controller().is_empty(), "the throttle masked an unmaskable line");
        assert!(!irq_msi_dispatch(id), "a delivery past the budget reached the handler");
        assert!(!port::port_has_events(PORT.idx(r)));
        assert_eq!(irq_msi_drops(), 1);
        assert_eq!(irq_ack_msi(SLOT, OWNER), Ack::Unmask, "an MSI ACK has nothing to hold");

        irq_sc_throttle(&CHIP, OWNER, false);
        assert!(irq_msi_dispatch(id));
        assert_eq!(irq_overruns(), 1);
    }

    /// The `msi-drop` records of `tid` after record `mark`, by their numbers: the other tests write to the same ring, so a place in it moves.
    fn msi_drop_records(tid: u32, mark: u64) -> Vec<[u64; 3]> {
        let mut v = Vec::new();
        azos_decision::for_each(|r| {
            if r.seq > mark && r.rule == Rule::MsiDrop as u8 && r.verdict == Verdict::Deny as u8 && r.subject == tid {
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
        let mark = azos_decision::total();
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id) && !irq_msi_dispatch(id));
        assert_eq!(msi_drop_records(OWNER, mark).len(), 0, "recorded in the top half");
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER, mark), [[SLOT as u64, 2, 2]]);
        irq_sc_throttle(&CHIP, OWNER, true);
        irq_sc_throttle(&CHIP, OWNER, false);
        assert_eq!(msi_drop_records(OWNER, mark).len(), 1, "an episode with no drop");
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id));
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert_eq!(msi_drop_records(OWNER, mark)[1..], [[SLOT as u64, 1, 3]], "the unbind lost the episode");
        // The owner exits while throttled.
        let id = bind_budgeted(SLOT, OWNER, r, 5, Route::Any(0)).expect("bound again").msi.expect("an MSI").id;
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(!irq_msi_dispatch(id));
        irq_unbind_all(&CHIP, OWNER);
        assert_eq!(msi_drop_records(OWNER, mark)[2..], [[SLOT as u64, 1, 4]], "the exit lost the episode");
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
        let mark = azos_decision::total();
        irq_sc_throttle(&CHIP, OWNER, true);
        assert!(irq_msi_dispatch(id), "an unbudgeted MSI was dropped");
        irq_sc_throttle(&CHIP, OWNER, false);
        assert!(irq_unbind(&CHIP, SLOT, OWNER));
        assert_eq!((irq_msi_drops(), msi_drop_records(OWNER, mark).len()), (0, 0));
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
        for irq in (16..lines::WIRED_LINES as u32).chain(16..lines::WIRED_LINES as u32) {
            assert!(bind_plain(irq, OWNER, r, 1).is_ok(), "binding {irq}");
            assert!(irq_unbind(&CHIP, irq, OWNER));
        }
    }
}
