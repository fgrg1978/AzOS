// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Device>` names a hardware-bus device, never an address. [`mmio_claim`] books the window before the map, and no kernel driver binds after that.

use crate::cap::{targets, Cap, CapPerms};
use azos_abi::error::Status;
use azos_decision::numbers;
use azos_drv_bus::hwbus;

/// The access word of `DEVICE_MMIO_MAP`, `CapPerms` bits. Any other value is refused so the word can grow without reinterpreting a value already in use.
const ACCESS_READ: u64 = CapPerms::READ.bits() as u64;
const ACCESS_RW: u64 = CapPerms::RW.bits() as u64;

/// A user mapping is always readable (a RISC-V leaf with W and without R is reserved) and never executable.
const fn grant_fits(perms: CapPerms) -> bool {
    let bits = perms.bits();
    bits & !CapPerms::RW.bits() == 0 && bits & CapPerms::READ.bits() != 0
}

// The bus names a device by slot and generation, as a capability's resource does: the one of a device that left names no other.
const _: () = assert!(crate::cap::objref::MMIO.idx_bits() == hwbus::Handle::INDEX_BITS);

/// Unset means no: a bus master stays read-only unless the kernel installs a policy.
static WRITABLE_MASTER: azos_sync::SpinLock<Option<fn(u32) -> bool>> = azos_sync::SpinLock::new(None);

pub fn set_writable_master_policy(f: fn(u32) -> bool) {
    *WRITABLE_MASTER.lock() = Some(f);
}

/// What a device needs before ring 3 touches its registers: a PCI function decodes memory from the first map, not from the boot.
/// `false`: it is not there any more.
static OPENER: azos_sync::SpinLock<Option<fn(u32) -> bool>> = azos_sync::SpinLock::new(None);

pub fn set_device_opener(f: fn(u32) -> bool) {
    *OPENER.lock() = Some(f);
}

/// Do `ring3_device` and the installed policy agree? Unset policy is no.
pub(crate) fn master_admitted(handle: u32, ring3_device: bool) -> bool {
    let policy = *WRITABLE_MASTER.lock();
    ring3_device && policy.is_some_and(|f| f(handle))
}

/// `false` (and recorded) unless [`master_admitted`].
pub(crate) fn master_window_ok(handle: u32, ring3_device: bool, tid: u32, range: u64, why: numbers::DmaWhy) -> bool {
    if master_admitted(handle, ring3_device) {
        return true;
    }
    numbers::record_ring3_dma(azos_decision::Verdict::Refuse, handle, tid, range, why);
    false
}

/// `WRITE` on a bus master points the device at any memory. Allowed only where the kernel's policy says so.
fn writable_ok(handle: u32, tid: u32, perms: CapPerms) -> bool {
    if !perms.contains(CapPerms::WRITE) || hwbus::may_master_bus(handle) != Some(true) || cfg!(feature = "writable-master-canary") {
        return true;
    }
    master_window_ok(handle, true, tid, 0, numbers::DmaWhy::Window)
}

/// `None` when the selector misses, ring 3 may not map the device, `perms` cannot be a mapping, the master policy refuses `WRITE`, or the table is full.
pub fn mmio_grant_cap(
    tid: u32,
    selector: &str,
    perms: CapPerms,
) -> Option<Cap<targets::Mmio>> {
    mmio_grant_cap_classes(tid, selector, perms, 0)
}

/// [`mmio_grant_cap`] whose capability names the op classes of `classes` (bit n is class n).
pub fn mmio_grant_cap_classes(
    tid: u32,
    selector: &str,
    perms: CapPerms,
    classes: u64,
) -> Option<Cap<targets::Mmio>> {
    if !grant_fits(perms) {
        return None;
    }
    let handle = hwbus::resolve(selector)?;
    if hwbus::user_window(handle).is_none() {
        if let Some(shows) = hwbus::window_refusal(handle) {
            numbers::record_ring3_dma(azos_decision::Verdict::Refuse, handle, tid, shows as u64, numbers::DmaWhy::WindowShows);
        }
        return None;
    }
    if perms.contains(CapPerms::WRITE) && hwbus::read_only(handle) {
        return None;
    }
    if !writable_ok(handle, tid, perms) {
        return None;
    }
    crate::cap_store::grant_classes::<targets::Mmio>(tid, perms, handle, classes)
}

/// The line the bus found for `selector`, so a row names the device rather than the wired number. `None` if ring 3 may not have it, including a shared line.
pub fn mmio_device_line(tid: u32, selector: &str) -> Option<u32> {
    use crate::irq_bind::line_refused;
    use numbers::LineWhy;
    let Some(h) = hwbus::resolve(selector) else {
        line_refused(tid, 0, LineWhy::NoSuchDevice);
        return None;
    };
    if !hwbus::offered(h) {
        line_refused(tid, 0, LineWhy::DeviceNotOffered);
        return None;
    }
    let Some(line) = hwbus::line_of(h) else {
        line_refused(tid, 0, LineWhy::NoLineKnown);
        return None;
    };
    if !mmio_line_free(line) && !cfg!(feature = "irq-selector-shared-canary") {
        line_refused(tid, line, LineWhy::SharedLine);
        return None;
    }
    Some(line)
}

/// A row may ask for `line` by its number: no kernel-owned device raises it, and it is not one the kernel made up for the ACPI firmware's events, whose number
/// only the boot knows.
pub fn mmio_line_numbered(line: u32) -> bool {
    mmio_line_free(line) && !hwbus::firmware_line(line)
}

/// The line and the PCI function of the device `selector` names, for a ring-3 driver that shares the line with others the mediator
/// tells apart. `None` if the line is not ring 3's ([`mmio_device_line`]) or the device is no PCI function.
pub fn mmio_device_function(tid: u32, selector: &str) -> Option<(u32, u32)> {
    let line = mmio_device_line(tid, selector)?;
    let function = hwbus::resolve(selector).and_then(hwbus::pci_function_of);
    if function.is_none() {
        crate::irq_bind::line_refused(tid, line, numbers::LineWhy::SharingRefused);
    }
    Some((line, function?))
}

/// The capability of the slot a PCI function that shares its line stands in (`irqs.<selector>`). Recorded and refused where sharing is
/// off, the device is no PCI function, or the slots are used up.
pub fn irq_shared_grant(tid: u32, selector: &str, perms: CapPerms) -> Option<Cap<targets::Irq>> {
    use crate::irq_bind::line_refused;
    if !azos_limits::IRQ_INTX_SHARE {
        line_refused(tid, 0, numbers::LineWhy::SharingRefused);
        return None;
    }
    let device = hwbus::resolve(selector);
    let (line, function) = mmio_device_function(tid, selector)?;
    let Some(slot) = crate::irq_shared::slot_for(line, function) else {
        line_refused(tid, line, numbers::LineWhy::SharerSlotsFull);
        return None;
    };
    // The device may leave between the look and the grant, and its slot with it.
    crate::cap_store::grant_classes_live::<targets::Irq>(tid, perms, slot, 0, &|_| {
        crate::irq_shared::stands_for(slot, function) && hwbus::resolve(selector) == device
    })
}

/// No kernel-owned device raises `line`.
pub fn mmio_line_free(line: u32) -> bool {
    hwbus::line_free_for_user(line)
}

/// Is the mapping an access word asks for writable? `None` for a word that is neither `READ` nor `READ | WRITE`.
pub const fn mmio_access(word: u64) -> Option<bool> {
    match word {
        ACCESS_READ => Some(false),
        ACCESS_RW => Some(true),
        _ => None,
    }
}

/// After the capability check: `(physical base, bytes)` of the registers `part` names. `NoDevice` if they are not, or no longer,
/// ring 3's, `Invalid` for a part the window does not have. [`mmio_unclaim`] if the map is not made.
pub fn mmio_claim(handle: u32, part: hwbus::Part) -> Result<(u64, u64), Status> {
    let registers = hwbus::claim_user_window_by(handle, azos_sched::current_proc_tid(), part).map_err(|e| match e {
        hwbus::PartRefusal::NotRing3 => Status::NoDevice,
        hwbus::PartRefusal::BadPart => Status::Invalid,
        hwbus::PartRefusal::Crowded => Status::TableFull,
    })?;
    // Copied out: the opener runs without the lock.
    let opener = *OPENER.lock();
    if opener.is_some_and(|open| !open(handle)) {
        mmio_unclaim(handle);
        return Err(Status::NoDevice);
    }
    Ok(registers)
}

/// Does `window` name the configuration space of `handle` (`DEVICE_WINDOW_CONFIG`)? Only on a PCI function.
pub fn mmio_names_config(handle: u32, window: u64) -> bool {
    window == azos_abi::invoke::DEVICE_WINDOW_CONFIG && hwbus::is_pci(handle)
}

/// [`mmio_claim`] of the page that shows the configuration space of `handle`.
pub fn mmio_claim_config(handle: u32) -> Result<u64, Status> {
    hwbus::claim_user_config(handle, azos_sched::current_proc_tid()).ok_or(Status::NoDevice)
}

/// The requester id of the PCI function `handle`, whose messages are the caller's process's to bind: it mapped the registers, so
/// no kernel driver can have the function. `NoDevice` otherwise.
pub fn mmio_message_source(handle: u32) -> Result<u16, Status> {
    hwbus::message_source(handle, azos_sched::current_proc_tid()).ok_or(Status::NoDevice)
}

pub fn mmio_unclaim(handle: u32) {
    hwbus::unclaim_user_window(handle, azos_sched::current_proc_tid())
}

/// Take back every capability for the I/O ports of `dev`, and with `line` for its interrupt line, whoever holds it and however its
/// row named it. The device leaves, or it has just come and is not settled: a grant asks the bus under the lock of its table, so none
/// is made again until the bus says ring 3 may have it.
pub fn take_back(dev: &hwbus::Device, line: bool) -> usize {
    let ports: usize = dev.io_bars.iter().flatten().map(|&(first, last)| crate::cap_store::revoke_ports(first, last)).sum();
    ports + if line && dev.irq != 0 { crate::cap_store::revoke_line(dev.irq) } else { 0 }
}
