// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `time_warrant_recording` resolves the handle against the caller's own table. The warrant is `WRITE` on the `time` endpoint. A fair caller is not asked. A stale handle, another interface, a missing `WRITE`, and containment are four different refusals.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::CapPerms;
use azos_devif::key;
use azos_caps::cap::CapError;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// Cap-store pool slot for this file; no other file in this crate binds 61.
const SLOT: usize = 61;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e61_0001);

fn scene() -> u32 {
    azos_ipc::endpoint::__endpoint_reset_for_tests();
    let tid = NEXT_TID.fetch_add(1, SeqCst);
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_task_tid(tid);
    tid
}

fn grant(tid: u32, key: u16, perms: CapPerms) -> azos_abi::cap::CapHandle {
    azos_ipc::endpoint::kernel_endpoint_cap(tid, perms, key, 0)
        .expect("cap table full")
        .raw()
}

/// **The warrant is a `time` endpoint with `WRITE`.**
///
/// **Canary.** Accept any endpoint in `time_warrant_recording` (drop the
/// `host_key_of_ref` comparison): the sensor-endpoint line reads `Ok`.
#[test]
fn the_warrant_is_a_time_endpoint_with_write() {
    let _g = serial();
    let tid = scene();
    let warrant = grant(tid, key::TIME, CapPerms::WRITE);
    let other = grant(tid, key::SENSOR, CapPerms::RW);

    assert_eq!(crate::handlers::time_warrant_recording(tid, warrant.to_word()), Ok(()));
    assert_eq!(
        crate::handlers::time_warrant_recording(tid, other.to_word()),
        Err(CapError::WrongKind),
        "an endpoint of another interface is no warrant"
    );
    assert_eq!(
        crate::handlers::time_warrant_recording(tid, 0),
        Err(CapError::Stale),
        "the null handle names nothing"
    );
    assert_eq!(
        crate::handlers::time_warrant_recording(tid, 0x7FFF_FFF1),
        Err(CapError::Stale),
        "a forged handle names nothing"
    );
}

/// **A time endpoint without `WRITE` is `MissingPerms`, and containment
/// refuses a holder.**
#[test]
fn a_warrant_without_write_or_while_contained_is_refused() {
    let _g = serial();
    let tid = scene();
    let read_only = grant(tid, key::TIME, CapPerms::READ);
    assert_eq!(
        crate::handlers::time_warrant_recording(tid, read_only.to_word()),
        Err(CapError::MissingPerms)
    );

    let warrant = grant(tid, key::TIME, CapPerms::RW);
    azos_caps::cap::degraded_set(true);
    let r = crate::handlers::time_warrant_recording(tid, warrant.to_word());
    azos_caps::cap::degraded_set(false);
    assert_eq!(r, Err(CapError::Contained));
}

/// **A warrant derived from a revoked one is refused before the sweep frees
/// it.** `time_warrant_recording` resolves the warrant with `get`.
///
/// **Canary.** Resolve it with `peek_raw` alone: the descendant line reads `Ok`.
#[test]
fn a_warrant_derived_from_a_revoked_one_is_refused_before_the_sweep() {
    use azos_caps::cap_store::{self, CapXfer};
    let _g = serial();
    let parent = scene();
    let child = NEXT_TID.fetch_add(1, SeqCst);
    ipc_task_pool::shim_bind(child, SLOT + 1);
    cap_store::reset(child);

    let root = grant(parent, key::TIME, CapPerms::RW_DELEGATE);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    let x = CapXfer { rights: Some(CapPerms::WRITE), ..CapXfer::new(root, true) };
    cap_store::move_caps(parent, child, &[x], true, &mut out).expect("the copy is made");
    let derived = out[0].to_word();
    assert_eq!(crate::handlers::time_warrant_recording(child, derived), Ok(()), "live before the revoke");

    // Revoke the root and keep the sweep from running: the copy still holds
    // its slot.
    cap_store::with_table(parent, |t| {
        assert!(t.revoke_raw(root));
        assert!(azos_caps::cap::sweep_take());
    })
    .unwrap();
    assert_eq!(cap_store::occupied(child), 1, "nothing swept yet");
    assert_eq!(
        crate::handlers::time_warrant_recording(child, derived),
        Err(CapError::Revoked),
        "a descendant of a revoked warrant is no warrant"
    );

    azos_caps::cap::sweep_owed();
    cap_store::sweep();
    assert_eq!(crate::handlers::time_warrant_recording(child, derived), Err(CapError::Stale));
}

/// **Each grant is a use of the warrant**: a one-use `QUOTA` lets one call
/// through, and an `OP_MASK` warrant grants nothing (the call names no op).
///
/// **Canary.** Resolve the warrant with the presence probe (`is_void`) again:
/// the spent-quota and the masked lines read `Ok`.
#[test]
fn each_grant_uses_the_warrant() {
    use azos_caps::cap::{caveat, quota};
    let _g = serial();
    let tid = scene();
    let plain = grant(tid, key::TIME, CapPerms::WRITE);
    let once = super::harness::caveated(tid, plain.user_word(tid), caveat::QUOTA, quota::count(1).unwrap());
    assert_eq!(crate::handlers::time_warrant_recording(tid, table_handle(tid, once).to_word()), Ok(()));
    assert_eq!(crate::handlers::time_warrant_recording(tid, table_handle(tid, once).to_word()), Err(CapError::Revoked), "the one use is spent");
    let masked = super::harness::op_masked(tid, plain.user_word(tid), u64::MAX);
    assert_eq!(crate::handlers::time_warrant_recording(tid, table_handle(tid, masked).to_word()), Err(CapError::MissingPerms));
    assert_eq!(crate::handlers::time_warrant_recording(tid, plain.to_word()), Ok(()), "positive control");
}

/// A real-time budget is nanoseconds, and one finer than the scheduler's microsecond is refused, not rounded.
/// Canary `schedctl-time-us-canary`: it is read as microseconds and taken.
#[test]
fn class_times_are_nanoseconds() {
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::{SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_RT};
    let _g = serial();
    let tid = scene();
    azos_sched::shim_bind_domain(tid, 1);
    let w = grant(tid, key::TIME, CapPerms::WRITE).user_word(tid);
    for class in [SCHEDCTL_CLASS_RT, SCHEDCTL_CLASS_DL] {
        for (runtime, period) in [(1_500, 10_000_000), (1_000_000, 10_000_001)] {
            let r = crate::schedctl::sys_schedctl(0, class, 5, runtime, period, w);
            assert_eq!(r, Status::Invalid.to_syscall_ret(), "class {class}: {runtime} every {period}");
        }
    }
    azos_sched::shim_unbind_domains();
    azos_sched::shim_pin_task_memory(tid, false);
}

/// **A fair priority more favoured than the caller's needs the warrant**; a
/// less favoured one is free, and a warrant word with a stray bit names nothing.
///
/// **Canary.** Drop the warrant step of the fair arm in `sys_schedctl`: the
/// unwarranted raise reads 0. Truncate the word again (`as u32`): the wide
/// word reads 0.
#[test]
fn fair_raise_needs_the_warrant() {
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::{SCHEDCTL_CLASS_FAIR, SCHEDCTL_CLASS_RT};
    let _g = serial();
    let tid = scene();
    azos_sched::shim_bind_domain(tid, 1);
    azos_sched::rt::set_base_priority(tid as usize, 20);
    let sc = |class, prio, w| crate::schedctl::sys_schedctl(0, class, prio, 0, 0, w);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 12, 0), Status::CapStale.to_syscall_ret(), "no warrant, no raise");
    assert_eq!(azos_sched::shim_base_priority(tid), 20);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 25, 0), 0, "a less favoured priority is free");
    let w = grant(tid, key::TIME, CapPerms::WRITE).user_word(tid);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 12, w ^ 1 << 45), Status::Invalid.to_syscall_ret(), "a word with a stray bit");
    assert_eq!(sc(SCHEDCTL_CLASS_RT, 5, w ^ 1 << 45), Status::Invalid.to_syscall_ret());
    assert_eq!(azos_sched::shim_base_priority(tid), 25);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 12, w), 0, "the warrant raises");
    assert_eq!(azos_sched::shim_base_priority(tid), 12);
    azos_sched::shim_unbind_domains();
    azos_sched::shim_pin_task_memory(tid, false);
}

/// **Fair gives up the row's real-time class**, so the memory it pinned is reclaimable again; the program's QoS hint stays. A row of
/// another class keeps it, and a refused change gives nothing up.
///
/// Mutant `fair-keeps-row-class`.
#[test]
fn fair_leaves_the_row_class() {
    use azos_abi::syscall_nr::{QOS_BACKGROUND, SCHEDCTL_CLASS_FAIR, SCHEDCTL_HINT_QOS};
    const SOFT_RT: u8 = 2;
    const BEST_EFFORT: u8 = 3;
    const INTERACTIVE: u8 = 5;
    let _g = serial();
    let tid = scene();
    azos_sched::shim_bind_domain(tid, 1);
    azos_sched::rt::set_base_priority(tid as usize, 20);
    let sc = |class, prio| crate::schedctl::sys_schedctl(0, class, prio, 0, 0, 0);
    let raw = || azos_sched::current_sched_params().1;
    azos_sched::shim_set_sched_class(SOFT_RT);
    assert_eq!(sc(SCHEDCTL_HINT_QOS, u64::from(QOS_BACKGROUND)), 0);
    assert!(!crate::handlers::request_may_grow());
    assert!(sc(SCHEDCTL_CLASS_FAIR, 12) < 0, "a raise with no warrant");
    assert_eq!(raw(), SOFT_RT, "a refused change took the class");
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 20), 0);
    assert_eq!((raw(), azos_sched::shim_base_priority(tid)), (BEST_EFFORT, 20), "the row's class is still in force");
    assert!(crate::handlers::request_may_grow());
    let hint = azos_sched::classes::sc_of(tid as usize).map(|c| c.qos());
    assert_eq!(hint, Some(QOS_BACKGROUND), "the program's hint went with the class");
    azos_sched::shim_set_sched_class(INTERACTIVE);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 25), 0);
    assert_eq!((raw(), azos_sched::shim_base_priority(tid)), (INTERACTIVE, 25));
    azos_sched::shim_set_sched_class(BEST_EFFORT);
    azos_sched::shim_unbind_domains();
    azos_sched::shim_pin_task_memory(tid, false);
}
