// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Thread>`: the handle `SYS_THREAD_CREATE` gives its caller for the
//! thread it made (`ty::THREAD`), and the call that takes one,
//! `SYS_IPC_REPLY_DELEGATE`.
//!
//! The resource is the thread's task id, which ring 3 never sees. A handle
//! resolves only while that task lives, is not ending, and belongs to the
//! holder's process: a thread that ended answers `CapStale` before anyone
//! closes the slot. Task ids repeat only after the 32-bit counter wraps
//! (`azos_sched::scheduler::NEXT_TID`), and the process check bounds what a
//! handle kept across a wrap could name to a thread of the holder's own
//! process, which shares its table and address space anyway.

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::CLASS_CTL;
use azos_caps::cap::{targets, Cap, CapError};
use azos_ipc::fastcall::{self, Delegated};

use crate::invoke::{class_op, errno_cap};

/// Give `me`'s table a handle to its new thread `thread`: `WRITE`, no `DUP`
/// and no `TRANSFER`, so it neither multiplies nor leaves the process. `None`
/// when the table is full.
pub(crate) fn mint(me: u32, thread: u32) -> Option<CapHandle> {
    // Canary `thread-cap-read-only-canary`: the handle carries no right to
    // delegate; `thread-cap-transferable-canary`: it may be copied and moved.
    let perms = if cfg!(feature = "thread-cap-read-only-canary") {
        CapPerms::READ
    } else if cfg!(feature = "thread-cap-transferable-canary") {
        CapPerms::WRITE.union(CapPerms::DELEGATE)
    } else {
        CapPerms::WRITE
    };
    azos_caps::cap_store::grant::<targets::Thread>(me, perms, thread).map(|c| c.raw())
}

/// `thread` is a live thread of `me`'s process that is not ending.
fn of_my_process(me: u32, thread: u32) -> bool {
    if cfg!(feature = "thread-cap-ended-canary") {
        return true;
    }
    thread != 0
        && azos_sched::idx_for_tid(thread).is_some()
        && !azos_sched::tid_is_exiting(thread)
        && azos_sched::group::proc_tid(thread) == azos_sched::group::proc_tid(me)
}

/// The thread the handle word `raw` names in `tid`'s table, with `WRITE`.
/// The refusal is the status, recorded as a typed denial.
pub(crate) fn resolve(tid: u32, raw: u64) -> Result<u32, i64> {
    // Canary `delegate-by-tid-canary`: a word naming a thread of the process
    // by its task id is taken as that thread, the authority a number used to give.
    if cfg!(feature = "delegate-by-tid-canary") {
        if let Ok(t) = u32::try_from(raw) {
            if of_my_process(tid, t) {
                return Ok(t);
            }
        }
    }
    let Ok(raw) = u32::try_from(raw) else {
        crate::handlers::note_typed_denial_for(tid, ty::THREAD, CapError::Stale);
        return Err(Status::CapStale.to_syscall_ret());
    };
    let cap: Cap<targets::Thread> = Cap::from_raw(CapHandle::from_raw(raw));
    let r = azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, CapPerms::WRITE, class_op(ty::THREAD, CLASS_CTL)))
        .unwrap_or(Err(CapError::Stale));
    let e = match r {
        Ok(thread) if of_my_process(tid, thread) => return Ok(thread),
        Ok(_) => CapError::Stale,
        Err(e) => e,
    };
    crate::handlers::note_typed_denial_for(tid, ty::THREAD, e);
    Err(errno_cap(e))
}

/// `SYS_CAP_CLOSE` of a Thread handle: the slot is let go; the thread runs on.
pub(crate) fn close(raw: CapHandle) -> i64 {
    // Canary `thread-cap-close-keeps-canary`: the close answers 0 and the slot stays.
    if cfg!(feature = "thread-cap-close-keeps-canary") {
        return 0;
    }
    let tid = azos_sched::current_task_tid();
    if azos_caps::cap_store::close(tid, raw, ty::THREAD).is_some() {
        return 0;
    }
    crate::handlers::note_typed_denial_for(tid, ty::THREAD, CapError::Stale);
    Status::CapStale.to_syscall_ret()
}

/// Take back a handle [`mint`] made for a thread that was then not started.
pub(crate) fn unmint(me: u32, raw: CapHandle) {
    let _ = azos_caps::cap_store::close(me, raw, ty::THREAD);
}

/// `SYS_IPC_REPLY_DELEGATE` — `a0` = call handle, `a1` = a Thread handle of
/// the caller's table. See the number's doc.
///
/// The warrant stays in the caller's process: a Thread handle names one of
/// its threads and cannot leave it. Handing a warrant to another process is a
/// capability transfer of a reply right, which is the warrant foundation's
/// (plan L4), not this call's.
pub fn sys_ipc_reply_delegate(handle: u64, thread: u64) -> i64 {
    let tid = azos_sched::current_task_tid();
    let to = match resolve(tid, thread) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match fastcall::delegate(handle, tid, to) {
        Delegated::Moved => {
            // The thread that now holds the warrant works under it.
            if let (Some((from_idx, _)), Some(to_idx)) = (azos_sched::current_task_slot(), azos_sched::idx_for_tid(to)) {
                fastcall::move_hold(from_idx, to_idx, to, handle);
            }
            0
        }
        Delegated::Stale => Status::Over.to_syscall_ret(),
        Delegated::Refused => Status::NotOwner.to_syscall_ret(),
        Delegated::Gone => Status::PeerDied.to_syscall_ret(),
    }
}
