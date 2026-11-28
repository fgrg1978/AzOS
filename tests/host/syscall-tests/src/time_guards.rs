// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `time_warrant_recording` resolves the handle against the caller's own table. The warrant is `WRITE` on the `time` endpoint. A fair caller is not asked. A stale handle, another interface, a missing `WRITE`, and containment are four different refusals.

use super::harness::serial;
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

fn grant(tid: u32, key: u16, perms: CapPerms) -> u32 {
    azos_ipc::endpoint::kernel_endpoint_cap(tid, perms, key, 0)
        .expect("cap table full")
        .raw()
        .as_raw()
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

    assert_eq!(crate::handlers::time_warrant_recording(tid, warrant), Ok(()));
    assert_eq!(
        crate::handlers::time_warrant_recording(tid, other),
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
        crate::handlers::time_warrant_recording(tid, read_only),
        Err(CapError::MissingPerms)
    );

    let warrant = grant(tid, key::TIME, CapPerms::RW);
    azos_caps::cap::degraded_set(true);
    let r = crate::handlers::time_warrant_recording(tid, warrant);
    azos_caps::cap::degraded_set(false);
    assert_eq!(r, Err(CapError::Contained));
}

/// **A warrant derived from a revoked one is refused before the sweep frees
/// it.** `time_warrant_recording` resolves the warrant with `get`.
///
/// **Canary.** Resolve it with `peek_raw` alone: the descendant line reads `Ok`.
#[test]
fn a_warrant_derived_from_a_revoked_one_is_refused_before_the_sweep() {
    use azos_abi::cap::CapHandle;
    use azos_caps::cap_store::{self, CapXfer};
    let _g = serial();
    let parent = scene();
    let child = NEXT_TID.fetch_add(1, SeqCst);
    ipc_task_pool::shim_bind(child, SLOT + 1);
    cap_store::reset(child);

    let root = grant(parent, key::TIME, CapPerms::RW_DELEGATE);
    let mut out = [CapHandle(0); 1];
    let x = CapXfer { rights: Some(CapPerms::WRITE), ..CapXfer::new(CapHandle::from_raw(root), true) };
    cap_store::move_caps(parent, child, &[x], true, &mut out).expect("the copy is made");
    let derived = out[0].as_raw();
    assert_eq!(crate::handlers::time_warrant_recording(child, derived), Ok(()), "live before the revoke");

    // Revoke the root and keep the sweep from running: the copy still holds
    // its slot.
    cap_store::with_table(parent, |t| {
        assert!(t.revoke_raw(CapHandle::from_raw(root)));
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
    let once = super::harness::caveated(tid, plain as u64, caveat::QUOTA, quota::count(1).unwrap()) as u32;
    assert_eq!(crate::handlers::time_warrant_recording(tid, once), Ok(()));
    assert_eq!(crate::handlers::time_warrant_recording(tid, once), Err(CapError::Revoked), "the one use is spent");
    let masked = super::harness::op_masked(tid, plain as u64, u64::MAX) as u32;
    assert_eq!(crate::handlers::time_warrant_recording(tid, masked), Err(CapError::MissingPerms));
    assert_eq!(crate::handlers::time_warrant_recording(tid, plain), Ok(()), "positive control");
}

/// **A fair priority more favoured than the caller's needs the warrant**; a
/// less favoured one is free, and a warrant word past 32 bits names nothing.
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
    let w = u64::from(grant(tid, key::TIME, CapPerms::WRITE));
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 12, 1 << 32 | w), Status::Invalid.to_syscall_ret(), "a word past 32 bits");
    assert_eq!(sc(SCHEDCTL_CLASS_RT, 5, 1 << 32 | w), Status::Invalid.to_syscall_ret());
    assert_eq!(azos_sched::shim_base_priority(tid), 25);
    assert_eq!(sc(SCHEDCTL_CLASS_FAIR, 12, w), 0, "the warrant raises");
    assert_eq!(azos_sched::shim_base_priority(tid), 12);
    azos_sched::shim_unbind_domains();
    azos_sched::shim_pin_task_memory(tid, false);
}
