// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The MSI-X vectors of a PCI function, bound to a port for its ring-3 driver. The driver names the vector of a function it
//! holds; the kernel takes the identity, routes it for that function's requester id and writes the message in the function's
//! table. Ring 3 sees neither the message nor the table.
//! The identity stays with the vector of the function when the binding goes ([`crate::irq_bind`] keeps it), and the entry is
//! masked: a message still on its way raises nothing of another driver's.

use crate::irq_bind::{self, BindError, Bound, Route};
use azos_irq::lines::{self, function_slot, slot_function};
use azos_abi::error::Status;
use azos_decision::{numbers, Verdict};
use azos_irq::IrqChip;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU64, Ordering};

/// What the kernel does to a function's table. Each runs outside every lock of this crate, and asks back (`live`, `gone`) under
/// its own, so a bind and an end of the same vector cannot leave each other's entry.
#[derive(Clone, Copy)]
pub struct Hooks {
    /// May ring 3 be interrupted by message: the platform delivers nothing a function writes but what was routed for it, or the
    /// build takes the driver for kernel-trust (`DMA_RING3_WITHOUT_IOMMU`).
    pub allowed: fn() -> bool,
    /// Entries of the function's table, 0 when the kernel has none it may write, and how many of them its topology row grants.
    pub vectors: fn(rid: u16) -> (u16, u16),
    /// Write `(address, data)` in entry `k` and let it through, while `live()`.
    pub program: fn(rid: u16, k: u16, message: (u64, u32), live: &dyn Fn() -> bool) -> bool,
    /// Mask entry `k`, if `gone()`.
    pub mask: fn(rid: u16, k: u16, gone: &dyn Fn() -> bool),
}

// A move cannot recreate the translation of a generation that already retired.
static ROUTES: SpinLock<()> = SpinLock::new(());

static HOOKS: SpinLock<Option<Hooks>> = SpinLock::new(None);

/// Functions that were reset or left the bus, counted before their bindings are ended. A bind reads it before it asks who its function
/// is and again once its binding is stored: a change means the function may be gone and its requester id another device's or driver's.
static ENDED: AtomicU64 = AtomicU64::new(0);

fn none_ended(seen: u64) -> bool {
    ENDED.load(Ordering::SeqCst) == seen || cfg!(feature = "msi-bind-across-departure-canary")
}

/// Install the kernel's answers. Boot, before the first ring-3 task.
pub fn set_table_hooks(h: Hooks) {
    *HOOKS.lock() = Some(h);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiError {
    /// No message a function writes is confined here, or the kernel has no PCI.
    Unsupported,
    /// The function has no such vector.
    NoVector,
    /// Past what its row grants.
    OverCeiling,
    Bind(BindError),
    /// The binding or the table went away meanwhile. Nothing stays bound.
    NotWritten,
    /// The caller has no function to bind a vector of.
    Source(Status),
}

/// Is the binding `serial` of vector `k` of `rid` there still? Asked under the table hold that mints its handle.
pub fn binding_live(rid: u16, k: u16, serial: u64) -> bool {
    function_slot(rid, k).is_some_and(|slot| lines::message_generation_live(slot, serial))
}

/// Undo a bind whose handle could not be minted.
pub fn unbind_generation<C: IrqChip>(chip: &C, rid: u16, k: u16, tid: u32, serial: u64) {
    if let Some(slot) = function_slot(rid, k) {
        irq_bind::irq_unbind_generation(chip, slot, tid, serial);
    }
}

/// The resource of the handle that acknowledges `bound`.
pub fn handle_resource(rid: u16, k: u16, bound: &Bound) -> Option<u32> {
    function_slot(rid, k).map(|slot| irq_bind::binding_resource(slot, bound.gen))
}

/// Bind vector `k` of the function `source` names to a port, as [`irq_bind::irq_bind_port`] binds a line; the function's requester id
/// is answered too. A vector another task binds is `Busy`. `source` is asked again when a function ended meanwhile, so what stays
/// bound is of a function the caller held after the last one ended.
pub fn bind<C: IrqChip>(
    chip: &C, source: impl Fn() -> Result<u16, Status>, k: u16, tid: u32, port_ref: u32, key: u64, route: Route,
) -> Result<(u16, Bound), MsiError> {
    let hooks = (*HOOKS.lock()).filter(|h| (h.allowed)()).ok_or(MsiError::Unsupported)?;
    loop {
        let seen = ENDED.load(Ordering::SeqCst);
        let rid = source().map_err(MsiError::Source)?;
        let (table, ceiling) = (hooks.vectors)(rid);
        let slot = function_slot(rid, k).filter(|_| k < table).ok_or(MsiError::NoVector)?;
        if k >= ceiling && !cfg!(feature = "msi-no-ceiling-canary") {
            numbers::record_msi_vector(Verdict::Refuse, tid, 0, slot, numbers::MsiWhy::OverCeiling);
            return Err(MsiError::OverCeiling);
        }
        let bound = irq_bind::irq_bind_port(slot, tid, port_ref, key, route).map_err(MsiError::Bind)?;
        // A reset snapshots the last binding serial under the same lock as the store.
        let current = || none_ended(seen) && lines::message_where(|b| b.irq == slot && b.serial == bound.serial && b.cpu == bound.cpu).is_some();
        if current() && bound.msi.is_some_and(|m| (hooks.program)(rid, k, (m.address, m.data), &current)) {
            return Ok((rid, bound));
        }
        irq_bind::irq_unbind_generation(chip, slot, tid, bound.serial);
        if none_ended(seen) {
            return Err(MsiError::NotWritten);
        }
    }
}

/// Remove `tid`'s binding of vector `k`, as [`irq_bind::irq_remove`] a line's.
pub fn remove<C: IrqChip>(chip: &C, rid: u16, k: u16, tid: u32) -> bool {
    function_slot(rid, k).is_some_and(|slot| irq_bind::irq_remove(chip, slot, tid))
}

/// The function was reset, and its table with it: every binding of its vectors goes, and each port is told (`Revoked`). A driver
/// that lives binds again when it brings the device up.
pub fn function_reset<C: IrqChip>(chip: &C, rid: u16) {
    end_all(chip, rid, Status::Revoked)
}

/// The function left the bus: as [`function_reset`], and the ports are told there is nothing to bring up (`NoDevice`).
pub fn function_gone<C: IrqChip>(chip: &C, rid: u16) {
    end_all(chip, rid, Status::NoDevice)
}

fn end_all<C: IrqChip>(chip: &C, rid: u16, why: Status) {
    let last = {
        let bindings = lines::IRQ_BINDINGS.lock_irqsave();
        ENDED.fetch_add(1, Ordering::SeqCst);
        bindings.last_serial()
    };
    end_through(chip, rid, why, last);
}

/// End only generations present when the reset took the table lock.
pub(crate) fn end_through<C: IrqChip>(chip: &C, rid: u16, why: Status, last: u64) {
    while let Some(b) = lines::message_where(|b| {
        last.wrapping_sub(b.serial) <= i64::MAX as u64 && slot_function(b.irq).is_some_and(|(r, _)| r == rid)
    }) {
        irq_bind::end_generation(chip, b.irq, b.owner_task, b.serial, why);
    }
}

/// The binding of `slot` went: its entry is masked, unless a new binding took the vector.
pub(crate) fn silence(slot: u32) {
    let Some((rid, k)) = slot_function(slot) else { return };
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks {
        (hooks.mask)(rid, k, &|| irq_bind::irq_bindings_of(slot) == 0);
    }
}

/// Remove bindings whose last ACK handle went, after dropping the capability table lock.
pub fn retire_unheld() {
    while let Some(b) = lines::retiring_message() {
        irq_bind::end_generation(&azos_irq::CHIP, b.irq, b.owner_task, b.serial, Status::Revoked);
    }
}

/// Retire the requester's translation before its identity may be reused. Anonymous MSI slots use direct messages.
pub(crate) fn retire(slot: u32, vector: u32) -> bool {
    let Some((rid, _)) = slot_function(slot) else { return true };
    let _hold = ROUTES.lock_irqsave();
    lines::msi_ops().is_some_and(|o| (o.unroute)(u32::from(rid), vector))
}

/// Reprogram only the binding whose identity moved. A later move or rebind supersedes this notice.
pub(crate) fn moved(slot: u32, cpu: u32, serial: u64) -> Option<u32> {
    let (rid, k) = slot_function(slot)?;
    let binding = || lines::message_where(|b| b.irq == slot && b.serial == serial && b.cpu == cpu);
    let (owner, message) = {
        let _hold = ROUTES.lock_irqsave();
        let b = binding()?;
        (b.owner_task, (lines::msi_ops()?.message)(b.hw, cpu, u32::from(rid)))
    };
    let hooks = *HOOKS.lock();
    if let (Some(hooks), Some(message)) = (hooks, message) {
        (hooks.program)(rid, k, message, &|| binding().is_some());
    }
    Some(owner)
}
