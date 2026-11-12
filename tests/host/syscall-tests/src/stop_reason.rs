// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_STOP` (`crates/core/syscall/src/domain_cap.rs::sys_stop`): the reason
// word, checked against the native table before anything else, and handed to
// the scheduler's stop, which records it in every target's stop word (the
// word itself round trips in `sched-wake-tests`). The scheduler is the shim's:
// it records each stop it is asked for.
//
// **Canary.** `stop-reason-unrecorded-canary` records every stop as
// `OPERATOR`: `stop_reason_goes_into_the_record` goes red.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST, KILL_SUBTREE};
use azos_ipc::cap::{targets::Domain as DomainTarget, Cap};
use azos_sched::domain;
use azos_sched::filter::SyscallFilter;
use azos_sched::scheduler::{shim_take_stops, ShimStop};

const SLOT: usize = 54;

fn caller_with_handle() -> (u32, u64, domain::Key, domain::Key) {
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = 0x7b50_0001;
    ipc_task_pool::shim_bind(me, SLOT);
    azos_ipc::cap_store::reset(me);
    azos_sched::set_current_task_tid(me);
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    azos_sched::shim_bind_domain(me, pd);
    let h: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::RW, cd).unwrap();
    (me, u64::from(h.raw().as_raw()), pd, cd)
}

fn done(me: u32, pd: domain::Key, cd: domain::Key) {
    azos_sched::set_current_task_tid(0);
    azos_sched::shim_unbind_domains();
    azos_ipc::cap_store::reset(me);
    domain::leave(cd);
    domain::leave(pd);
    let _ = shim_take_stops();
}

fn einval() -> i64 {
    Status::Invalid.to_syscall_ret()
}

/// **The reason the caller names is the one the stop records,** its tag
/// included, for a request and for a force, with the subtree flag carried.
#[test]
fn stop_reason_goes_into_the_record() {
    let _g = serial();
    let (me, h, pd, cd) = caller_with_handle();
    if !azos_limits::DOMAIN_CAP {
        assert_eq!(crate::domain_cap::sys_stop(h, KILL_REQUEST, 1, 0), Status::Unsupported.to_syscall_ret());
        done(me, pd, cd);
        return;
    }
    let _ = shim_take_stops();
    let tagged = StopReason::SUPERVISOR.with_tag(9);
    assert_eq!(crate::domain_cap::sys_stop(h, KILL_FORCE, u64::from(tagged.word()), KILL_SUBTREE), 1);
    assert_eq!(crate::domain_cap::sys_stop(h, KILL_REQUEST, u64::from(StopReason::TEST.word()), 0), 1);
    assert_eq!(
        shim_take_stops(),
        vec![
            ShimStop { key: cd, subtree: true, force: true, reason: tagged },
            ShimStop { key: cd, subtree: false, force: false, reason: StopReason::TEST },
        ]
    );
    done(me, pd, cd);
}

/// **A reason outside the native table is `-EINVAL` and stops nothing,**
/// before the handle is looked at: 0, one past the last reason, a bit above
/// the tag. An unknown `how` or flag is `-EINVAL` too.
#[test]
fn a_reason_above_the_table_is_einval() {
    let _g = serial();
    let (me, h, pd, cd) = caller_with_handle();
    let _ = shim_take_stops();
    for bad in [0, u64::from(StopReason::LAST) + 1, 0xffff, 1 << 24 | 1] {
        assert_eq!(crate::domain_cap::sys_stop(h, KILL_FORCE, bad, 0), einval(), "reason {bad:#x}");
        assert_eq!(crate::domain_cap::sys_stop(1, KILL_FORCE, bad, 0), einval(), "reason {bad:#x}, no handle");
    }
    let ok = u64::from(StopReason::OPERATOR.word());
    assert_eq!(crate::domain_cap::sys_stop(h, 3, ok, 0), einval(), "how");
    assert_eq!(crate::domain_cap::sys_stop(h, KILL_REQUEST, ok, 2), einval(), "flags");
    assert!(shim_take_stops().is_empty(), "nothing was stopped");
    done(me, pd, cd);
}

/// **A Domain with no task to stop is `-ESRCH`.**
#[test]
fn a_domain_with_no_task_is_esrch() {
    let _g = serial();
    let (me, h, pd, cd) = caller_with_handle();
    if azos_limits::DOMAIN_CAP {
        azos_sched::scheduler::shim_set_stop_told(0);
        let r = crate::domain_cap::sys_stop(h, KILL_FORCE, u64::from(StopReason::OPERATOR.word()), 0);
        azos_sched::scheduler::shim_set_stop_told(1);
        assert_eq!(r, Status::NoTask.to_syscall_ret());
    }
    done(me, pd, cd);
}
