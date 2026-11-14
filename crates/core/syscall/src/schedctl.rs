// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_SCHEDCTL` (N6b): a task's dispatch class and parameters.
//!
//! Fair is free: a task may move itself to any fair priority. RT (a band
//! priority) and DL (an EDF + CBS reservation, admitted by `rt::reserve`)
//! need a time warrant, a `time` endpoint capability with `WRITE`, checked FIRST and
//! recorded when refused: a task cannot promote itself above the fair
//! class without one. The target is the caller (`a0` 0) or a handle: a
//! thread of the caller's process (`Cap<Thread>`) or a child's Domain
//! (`Cap<Domain>`), each with `WRITE`. Only the caller may be the target for
//! now; a handle that names another task is refused with `Refused`, so the
//! word is a handle from the first ABI that freezes it and never a task id.
//! Leaving the band or a reservation through this
//! call is refused (`Busy`): a reservation is dropped when its task
//! exits, and a band task's priority came from its topology row.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_abi::error::Status;
use azos_abi::syscall_nr::{SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_FAIR, SCHEDCTL_CLASS_RT, SCHEDCTL_HINT_QOS};
use azos_caps::cap::CapError;
use azos_sched::sc::Class;
use azos_sched::{IDLE_PRIORITY, RT_PRIORITY_THRESHOLD};

/// Runtime canary `schedctl-no-warrant`: RT and DL skip the warrant check
/// (ktest `schedctl_self_promotion_refused` goes red).
static CANARY_NO_WARRANT: AtomicBool = AtomicBool::new(false);

/// Arm runtime canary `schedctl-no-warrant` (boot only).
pub fn canary_no_warrant() {
    CANARY_NO_WARRANT.store(true, Ordering::Relaxed);
}

fn errno_for(e: CapError) -> i64 {
    match e {
        CapError::Stale | CapError::Revoked => Status::CapStale.to_syscall_ret(),
        CapError::WrongKind => Status::CapKind.to_syscall_ret(),
        CapError::MissingPerms => Status::CapPerms.to_syscall_ret(),
        CapError::Contained => crate::handlers::E_CONTAINED,
        CapError::NoSpace => Status::TableFull.to_syscall_ret(),
    }
}

/// The caller's time warrant: `Ok` when `warrant` names a live
/// capability to the `time` endpoint with `WRITE` in the caller's table (a refusal is
/// recorded by `handlers::time_warrant_recording`).
fn check_warrant(tid: u32, warrant: u64) -> Result<(), i64> {
    if CANARY_NO_WARRANT.load(Ordering::Relaxed) {
        return Ok(());
    }
    crate::handlers::time_warrant_recording(tid, warrant as u32).map_err(errno_for)
}

/// `SYS_SCHEDCTL`'s target `a0`: `Ok` when it is the caller, 0 or a Thread
/// handle to the caller itself. A Thread or Domain handle the table refuses is
/// its capability error; another type is `CapKind`; a handle that names
/// another task is `Refused`. Canary `schedctl-any-target-canary`: a handle
/// the table accepts is taken as the caller.
fn target_is_caller(tid: u32, a0: u64) -> Result<(), i64> {
    use azos_abi::cap::{ty, CapHandle, CapPerms};
    use azos_abi::invoke::CLASS_CTL;
    if a0 == 0 {
        return Ok(());
    }
    let kind = u32::try_from(a0).map_or(0, |raw| CapHandle::from_raw(raw).kind());
    let other = if kind == ty::THREAD.raw() {
        crate::thread_cap::resolve(tid, a0)? != tid
    } else if kind == ty::DOMAIN.raw() {
        let raw = u32::try_from(a0).unwrap_or(0);
        crate::domain_cap::resolve(tid, raw, CapPerms::WRITE, crate::invoke::class_op(ty::DOMAIN, CLASS_CTL))?;
        true
    } else {
        return Err(Status::CapKind.to_syscall_ret());
    };
    if other && !cfg!(feature = "schedctl-any-target-canary") {
        return Err(Status::Refused.to_syscall_ret());
    }
    Ok(())
}

/// `SYS_SCHEDCTL` — see the number's doc in `azos_abi::syscall_nr`.
pub fn sys_schedctl(target: u64, class: u64, prio: u64, runtime_us: u64, period_us: u64, warrant: u64) -> i64 {
    let tid = azos_sched::current_task_tid();
    if let Err(e) = target_is_caller(tid, target) {
        return e;
    }
    // RT and DL: the warrant FIRST, before anything else is looked at.
    if class == SCHEDCTL_CLASS_RT || class == SCHEDCTL_CLASS_DL {
        if let Err(e) = check_warrant(tid, warrant) {
            return e;
        }
    }
    let Some(idx) = azos_sched::idx_for_tid(tid) else {
        return Status::Refused.to_syscall_ret();
    };
    let cur = azos_sched::classes::class_of(idx);
    match class {
        // A hint, not a class: the caller's own QoS level, no warrant.
        SCHEDCTL_HINT_QOS => match azos_sched::classes::sc_of(idx) {
            Some(sc) if u32::try_from(prio).is_ok_and(|q| sc.set_qos(q)) => 0,
            _ => Status::Invalid.to_syscall_ret(),
        },
        SCHEDCTL_CLASS_FAIR => {
            if prio < RT_PRIORITY_THRESHOLD as u64 || prio >= IDLE_PRIORITY as u64 {
                return Status::Invalid.to_syscall_ret();
            }
            if matches!(cur, Some(Class::Rt | Class::Dl | Class::Stop)) {
                return Status::Busy.to_syscall_ret();
            }
            azos_sched::rt::set_base_priority(idx, prio as u32);
            0
        }
        SCHEDCTL_CLASS_RT | SCHEDCTL_CLASS_DL => {
            if prio >= RT_PRIORITY_THRESHOLD as u64 {
                return Status::Invalid.to_syscall_ret();
            }
            if class == SCHEDCTL_CLASS_RT {
                if !azos_limits::SCHED_CLASS_RT {
                    return Status::Unsupported.to_syscall_ret();
                }
                if cur == Some(Class::Dl) {
                    return Status::Busy.to_syscall_ret();
                }
            } else {
                if !azos_limits::SCHED_CLASS_DL {
                    return Status::Unsupported.to_syscall_ret();
                }
                if cur == Some(Class::Dl) {
                    return Status::Busy.to_syscall_ret();
                }
                if runtime_us == 0 || period_us == 0 || runtime_us > period_us {
                    return Status::Invalid.to_syscall_ret();
                }
            }
            // Canary `swap-class-change-order-canary`: the pages come back before
            // the class lands, so a storm between the two takes one again.
            if cfg!(feature = "swap-class-change-order-canary") {
                if let Err(e) = crate::ipc_handlers::restore_before_pinning(tid) {
                    return e;
                }
            }
            let base = azos_sched::current_sched_params().0;
            if class == SCHEDCTL_CLASS_RT {
                azos_sched::rt::set_base_priority(idx, prio as u32);
            } else {
                let r = azos_sched::rt::Reservation {
                    runtime_us,
                    period_us,
                    deadline_us: 0,
                    hard: true,
                    cpu_mask: 0,
                    band: true,
                    level: prio as u32,
                };
                match azos_sched::rt::reserve(idx, r) {
                    Ok(_) => azos_sched::rt::set_base_priority(idx, prio as u32),
                    // Admission's own status (`Refusal::status`), as spawn reports it.
                    Err(e) => return e.status().to_syscall_ret(),
                }
            }
            // The class is in force, so a storm finds the process pinned and takes
            // nothing more; what it took before is brought back now. If that fails
            // the change is undone.
            if !cfg!(feature = "swap-class-change-order-canary") {
                if let Err(e) = crate::ipc_handlers::restore_before_pinning(tid) {
                    azos_sched::rt::withdraw(idx, base);
                    return e;
                }
            }
            0
        }
        _ => Status::Invalid.to_syscall_ret(),
    }
}
