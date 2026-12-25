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

static HOOKS: SpinLock<Option<Hooks>> = SpinLock::new(None);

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
}

/// Is the binding `serial` of vector `k` of `rid` there still? Asked under the table hold that mints its handle.
pub fn binding_live(rid: u16, k: u16, serial: u64) -> bool {
    function_slot(rid, k).is_some_and(|slot| stands(slot, serial))
}

/// Undo a bind whose handle could not be minted.
pub fn unbind_generation<C: IrqChip>(chip: &C, rid: u16, k: u16, tid: u32, serial: u64) {
    if let Some(slot) = function_slot(rid, k) {
        irq_bind::irq_unbind_generation(chip, slot, tid, serial);
    }
}

fn stands(slot: u32, serial: u64) -> bool {
    lines::message_where(|b| b.irq == slot && b.serial == serial).is_some()
}

/// The resource of the handle that acknowledges `bound`.
pub fn handle_resource(rid: u16, k: u16, bound: &Bound) -> Option<u32> {
    function_slot(rid, k).map(|slot| irq_bind::binding_resource(slot, bound.gen))
}

/// Bind vector `k` of the function `rid` to a port, as [`irq_bind::irq_bind_port`] binds a line. A vector another task binds is
/// `Busy`. The caller holds the function.
pub fn bind<C: IrqChip>(
    chip: &C, rid: u16, k: u16, tid: u32, port_ref: u32, key: u64, route: Route,
) -> Result<Bound, MsiError> {
    let hooks = (*HOOKS.lock()).filter(|h| (h.allowed)()).ok_or(MsiError::Unsupported)?;
    let (table, ceiling) = (hooks.vectors)(rid);
    let slot = function_slot(rid, k).filter(|_| k < table).ok_or(MsiError::NoVector)?;
    if k >= ceiling && !cfg!(feature = "msi-no-ceiling-canary") {
        numbers::record_msi_vector(Verdict::Refuse, tid, 0, slot, numbers::MsiWhy::OverCeiling);
        return Err(MsiError::OverCeiling);
    }
    let bound = irq_bind::irq_bind_port(slot, tid, port_ref, key, route).map_err(MsiError::Bind)?;
    let written = bound.msi.is_some_and(|m| {
        (hooks.program)(rid, k, (m.address, m.data), &|| stands(slot, bound.serial))
    });
    if !written {
        irq_bind::irq_unbind_generation(chip, slot, tid, bound.serial);
        return Err(MsiError::NotWritten);
    }
    Ok(bound)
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
    while let Some((slot, tid)) = lines::message_where(|b| slot_function(b.irq).is_some_and(|(r, _)| r == rid)).map(|b| (b.irq, b.owner_task)) {
        if !irq_bind::end_binding(chip, slot, tid, why) {
            return;
        }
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

/// The identity of `slot` moved to `cpu`: a function's entry is written again. `None` for a slot whose device is its driver's to
/// program, else the task to wake, since a message sent to the CPU that stopped is lost.
pub(crate) fn moved(slot: u32, cpu: u32) -> Option<u32> {
    let (rid, k) = slot_function(slot)?;
    let b = lines::message_where(|b| b.irq == slot)?;
    let message = lines::msi_ops().and_then(|o| (o.message)(b.hw, cpu, u32::from(rid)));
    let hooks = *HOOKS.lock();
    if let (Some(hooks), Some(message)) = (hooks, message) {
        (hooks.program)(rid, k, message, &|| stands(slot, b.serial));
    }
    Some(b.owner_task)
}
