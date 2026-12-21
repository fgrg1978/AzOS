// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Device>` names a hardware-bus device, never an address. [`mmio_claim`] books the window before the map, and no kernel driver binds after that.

use crate::cap::{targets, Cap, CapPerms};
use azos_abi::error::Status;
use azos_drv_bus::hwbus;

/// `DOMAIN_MMIO_MAP` argument refusal, before the capability check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MmioMapError {
    /// Above `u32::MAX`, no live device, or one ring 3 may not map.
    BadIndex,
    /// Neither `READ` nor `READ | WRITE`.
    BadAccess,
}

impl MmioMapError {
    pub const fn status(self) -> Status {
        Status::Invalid
    }
}

/// `a1` is `CapPerms` bits. Any other value is refused so the word can grow without reinterpreting a value already in use.
const ACCESS_READ: u64 = CapPerms::READ.bits() as u64;
const ACCESS_RW: u64 = CapPerms::RW.bits() as u64;

/// A user mapping is always readable (a RISC-V leaf with W and without R is reserved) and never executable.
const fn grant_fits(perms: CapPerms) -> bool {
    let bits = perms.bits();
    bits & !CapPerms::RW.bits() == 0 && bits & CapPerms::READ.bits() != 0
}

/// Unset means no: a bus master stays read-only unless the kernel installs a policy.
static WRITABLE_MASTER: azos_sync::SpinLock<Option<fn(u32) -> bool>> = azos_sync::SpinLock::new(None);

pub fn set_writable_master_policy(f: fn(u32) -> bool) {
    *WRITABLE_MASTER.lock() = Some(f);
}

/// Third word of a `Rule::Ring3Dma` refusal.
pub(crate) const WHY_WINDOW: u64 = 4;

/// `false` (and recorded) unless `ring3_device` and the installed policy agree. Unset policy is no.
pub(crate) fn master_window_ok(handle: u32, ring3_device: bool, tid: u32, range: u64, why: u64) -> bool {
    let policy = *WRITABLE_MASTER.lock();
    if ring3_device && policy.is_some_and(|f| f(handle)) {
        return true;
    }
    azos_decision::record(azos_decision::Rule::Ring3Dma, azos_decision::Verdict::Refuse, handle, [u64::from(tid), range, why]);
    false
}

/// `WRITE` on a bus master points the device at any memory. Allowed only where the kernel's policy says so.
fn writable_ok(handle: u32, tid: u32, perms: CapPerms) -> bool {
    if !perms.contains(CapPerms::WRITE) || hwbus::may_master_bus(handle) != Some(true) || cfg!(feature = "writable-master-canary") {
        return true;
    }
    master_window_ok(handle, true, tid, 0, WHY_WINDOW)
}

/// `None` when the selector misses, ring 3 may not map the device, `perms` cannot be a mapping, the master policy refuses `WRITE`, or the table is full.
pub fn mmio_grant_cap(
    tid: u32,
    selector: &str,
    perms: CapPerms,
) -> Option<Cap<targets::Mmio>> {
    if !grant_fits(perms) {
        return None;
    }
    let handle = hwbus::resolve(selector)?;
    hwbus::user_window(handle)?;
    if !writable_ok(handle, tid, perms) {
        return None;
    }
    crate::cap_store::grant::<targets::Mmio>(tid, perms, handle)
}

/// The line the bus found for `selector`, so a row names the device rather than the wired number. `None` if ring 3 may not have it, including a shared line.
pub fn mmio_device_line(tid: u32, selector: &str) -> Option<u32> {
    use crate::irq_bind::line_refused;
    let Some(h) = hwbus::resolve(selector) else {
        line_refused(tid, 0, 3);
        return None;
    };
    if hwbus::user_window(h).is_none() {
        line_refused(tid, 0, 1);
        return None;
    }
    let Some(line) = hwbus::line_of(h) else {
        line_refused(tid, 0, 4);
        return None;
    };
    if !mmio_line_free(line) && !cfg!(feature = "irq-selector-shared-canary") {
        line_refused(tid, line, 2);
        return None;
    }
    Some(line)
}

/// No kernel-owned device raises `line`.
pub fn mmio_line_free(line: u32) -> bool {
    hwbus::line_free_for_user(line)
}

/// Handle, window `(base, size)`, writable. The handle is checked as the whole register: narrowing first would make `1 << 32` name device 0.
pub fn mmio_resolve(handle: u64, access: u64) -> Result<(u32, (u64, u64), bool), MmioMapError> {
    let writable = match access {
        ACCESS_READ => false,
        ACCESS_RW => true,
        _ => return Err(MmioMapError::BadAccess),
    };
    if handle > u32::MAX as u64 {
        return Err(MmioMapError::BadIndex);
    }
    let handle = handle as u32;
    let window = hwbus::user_window(handle).ok_or(MmioMapError::BadIndex)?;
    Ok((handle, window, writable))
}

/// After the capability check. `None` if ring 3 may no longer map it. [`mmio_unclaim`] if the map is not made.
pub fn mmio_claim(handle: u32) -> Option<(u64, u64)> {
    hwbus::claim_user_window_by(handle, azos_sched::current_proc_tid())
}

pub fn mmio_unclaim(handle: u32) {
    hwbus::unclaim_user_window(handle)
}
