// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Opens the capability's whole port range to the calling thread. Any other port is `#GP` (`Faulted(Access)`). `PORTS == 0` (riscv64, aarch64) answers `NoDevice` before the handle is read.
//! The ports close when the capability leaves the table. The open takes the same table lock as revocation, so a thread cannot open a range that is already gone.

use azos_abi::cap::{ioport_bounds, ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{CLASS_CTL, DEVICE_IOPORT_ENABLE};
use azos_caps::cap::{targets, Cap, CapError};
use azos_caps::cap_store::CapEvent;

use crate::invoke::{class_op, errno_cap, Call};

pub(crate) fn ioport_op(c: &mut Call) -> i64 {
    if c.op != DEVICE_IOPORT_ENABLE {
        return crate::invoke::UNKNOWN_OP;
    }
    if azos_arch_api::ioport::PORTS == 0 {
        return Status::NoDevice.to_syscall_ret();
    }
    open_ports(c)
}

pub(crate) fn open_ports(c: &mut Call) -> i64 {
    if c.w[..azos_abi::invoke::INVOKE_REG_WORDS].iter().any(|&w| w != 0) {
        return Status::Invalid.to_syscall_ret();
    }
    let cap: Cap<targets::IoPorts> = Cap::from_raw(CapHandle::from_word(c.handle).unwrap_or(azos_abi::cap::CAP_NULL));
    let Some(table) = azos_caps::cap_store::table_slot(c.tid) else { return errno_cap(CapError::Stale) };
    // A port write reaches the machine: a contained program is refused. The check and the open hold the table lock, as a revocation does.
    let r = azos_caps::cap_store::with_table(c.tid, |t| {
        let range = t.get_op(cap, CapPerms::RW, c.op)?;
        // A bus master whose I/O BAR holds one of the ports is booked like `DEVICE_MMIO_MAP`. An owner already bound refuses the open.
        Ok(ioport_bounds(range).map(|(first, last)| {
            let process = azos_sched::group::proc_tid(c.tid);
            if let Err(dev) = azos_drv_bus::hwbus::claim_user_ports(first, last, process) {
                if !cfg!(feature = "ioport-open-unrecorded-canary") {
                    azos_ipc::ioport_cap::record_open_refusal(c.tid, dev, first, last);
                }
                return Err(None);
            }
            azos_sched::ioport::enable(first, last, table as u32).map_err(|e| {
                azos_drv_bus::hwbus::unclaim_user_ports(first, last, process);
                Some(e)
            })
        }))
    });
    match r.unwrap_or(Err(CapError::Stale)) {
        Ok(Some(Ok(()))) => 0,
        Ok(Some(Err(None))) => Status::NoDevice.to_syscall_ret(),
        Ok(Some(Err(Some(azos_sched::ioport::EnableError::Full)))) => Status::TableFull.to_syscall_ret(),
        Ok(Some(Err(Some(azos_sched::ioport::EnableError::NoPorts)))) => Status::NoDevice.to_syscall_ret(),
        Ok(None) => Status::Invalid.to_syscall_ret(),
        Err(e) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::IOPORT, e);
            errno_cap(e)
        }
    }
}

/// Revoke, so the ports the holder's threads opened close. 0, or `CapStale`.
pub(crate) fn ioport_close(raw: CapHandle) -> i64 {
    let tid = azos_sched::current_task_tid();
    let cap: Cap<targets::IoPorts> = Cap::from_raw(raw);
    let op = class_op(ty::IOPORT, CLASS_CTL);
    match azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, CapPerms::NONE, op)).unwrap_or(Err(CapError::Stale)) {
        Ok(_) => {
            azos_caps::cap_store::revoke(tid, cap);
            0
        }
        Err(e) => {
            crate::handlers::note_typed_denial(ty::IOPORT, e);
            errno_cap(e)
        }
    }
}

/// Runs under the table lock. Closes the range in that table's threads. Takes no other lock but each thread's set. A wiped table has no thread left.
pub fn ioport_cap_event(e: CapEvent) {
    let (table, resource) = match e {
        CapEvent::Revoked { slot, kind, resource, .. } if kind == ty::IOPORT => (slot, resource),
        CapEvent::Moved { from, kind, resource, .. } if kind == ty::IOPORT => (from, resource),
        _ => return,
    };
    if let Some((first, last)) = ioport_bounds(resource) {
        azos_sched::ioport::revoke(table as u32, first, last);
    }
}
