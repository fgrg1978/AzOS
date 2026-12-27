// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The reason is checked against the native table before anything else.
// Canary `stop-reason-unrecorded-canary`: every stop is recorded as `OPERATOR`.

use super::harness::{serial, UserHandle};
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST, KILL_SUBTREE, STOP_WITHDRAW};
use azos_caps::cap::{targets::Domain as DomainTarget, Cap};
use azos_sched::domain;
use azos_sched::filter::SyscallFilter;
use azos_sched::scheduler::{shim_take_stops, ShimStop};

const SLOT: usize = 54;

fn caller_with_handle() -> (u32, u64, domain::Key, domain::Key) {
    let (pd, cd) = (domain::create().unwrap(), domain::create().unwrap());
    let me = 0x7b50_0001;
    ipc_task_pool::shim_bind(me, SLOT);
    // Before the task is in its Domain, whose table a reset closes.
    azos_caps::cap_store::reset(me);
    azos_sched::shim_bind_domain(me, pd);
    azos_sched::set_current_task_tid(me);
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    let h: Cap<DomainTarget> = azos_caps::cap_store::grant(me, CapPerms::RW, cd).unwrap();
    (me, h.raw().user_word(me), pd, cd)
}

fn done(me: u32, pd: domain::Key, cd: domain::Key) {
    azos_sched::set_current_task_tid(0);
    azos_sched::shim_unbind_domains();
    azos_caps::cap_store::reset(me);
    domain::leave(cd);
    domain::leave(pd);
    let _ = shim_take_stops();
}

fn stop(words: [u64; 5]) -> i64 {
    crate::domain_cap::sys_stop(words, &mut crate::dispatch::SyscallOut::new())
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
    let _ = shim_take_stops();
    let tagged = StopReason::SUPERVISOR.with_tag(9);
    assert_eq!(stop([h, KILL_FORCE, u64::from(tagged.word()), KILL_SUBTREE, 0]), 1);
    assert_eq!(stop([h, KILL_REQUEST, u64::from(StopReason::TEST.word()), 0, 0]), 1);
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
        assert_eq!(stop([h, KILL_FORCE, bad, 0, 0]), einval(), "reason {bad:#x}");
        assert_eq!(stop([1, KILL_FORCE, bad, 0, 0]), einval(), "reason {bad:#x}, no handle");
    }
    let ok = u64::from(StopReason::OPERATOR.word());
    assert_eq!(stop([h, 3, ok, 0, 0]), einval(), "how");
    assert_eq!(stop([h, KILL_REQUEST, ok, 4, 0]), einval(), "flags");
    assert_eq!(stop([h, KILL_REQUEST, ok, 0, 1]), einval(), "a fifth word: the reserved grace deadline");
    assert!(shim_take_stops().is_empty(), "nothing was stopped");
    done(me, pd, cd);
}

/// **A Domain with no task to stop is `-ESRCH`.**
#[test]
fn a_domain_with_no_task_is_esrch() {
    let _g = serial();
    let (me, h, pd, cd) = caller_with_handle();
    azos_sched::scheduler::shim_set_stop_told(0);
    let r = stop([h, KILL_FORCE, u64::from(StopReason::OPERATOR.word()), 0, 0]);
    azos_sched::scheduler::shim_set_stop_told(1);
    assert_eq!(r, Status::NoTask.to_syscall_ret());
    done(me, pd, cd);
}

/// **The handle of a top that ended still stops what it started**, with `KILL_SUBTREE`: those hang under other parents by then. A stop
/// of the top alone is refused, the handle being of a Domain that ended.
///
/// **Canary (mutant `subtree-stop-needs-live-top`).** The subtree stop is refused and the orphans run on.
#[test]
fn subtree_stop_outlives_its_top() {
    let _g = serial();
    let (me, h, pd, cd) = caller_with_handle();
    let _ = shim_take_stops();
    assert!(domain::leave(cd));
    let why = u64::from(StopReason::OPERATOR.word());
    assert_eq!(stop([h, KILL_FORCE, why, 0, 0]), Status::CapStale.to_syscall_ret());
    assert!(shim_take_stops().is_empty(), "nothing was asked");
    assert_eq!(stop([h, KILL_FORCE, why, KILL_SUBTREE, 0]), 1);
    assert_eq!(shim_take_stops(), vec![ShimStop { key: cd, subtree: true, force: true, reason: StopReason::OPERATOR }]);
    done(me, pd, cd);
}

/// **A stop that withdraws says when all is over.** While a task is there to be told, what the Domain lent has not ended; once it ended
/// the answer is 0 and nothing owed.
///
/// **Canaries (mutants `stop-withdraw-says-done`, `stop-withdraw-deaf-at-end`).** The first call says that all ended, with the program
/// still running; the last one is refused, the handle being of a Domain that ended.
#[test]
fn stop_answers_as_a_revoke() {
    use azos_abi::cap::CapPerms;
    use azos_abi::syscall_nr::CAP_REVOKE_PENDING;
    use azos_caps::{cap::targets::Port, cap_store};
    const CHILD: u32 = 0x7A00_0401;
    let _g = serial();
    azos_sched::shim_caps_see_domains();
    let (me, h, pd, cd) = caller_with_handle();
    ipc_task_pool::shim_bind(CHILD, 46);
    cap_store::reset(CHILD);
    azos_sched::shim_bind_domain(CHILD, cd);
    let ask = |flags: u64| {
        let mut out = crate::dispatch::SyscallOut::new();
        let words = [h, KILL_FORCE, u64::from(StopReason::OPERATOR.word()), flags, 0];
        (crate::domain_cap::sys_stop(words, &mut out), out.regs[0])
    };
    azos_sched::scheduler::shim_set_stop_told(0);
    assert_eq!(ask(STOP_WITHDRAW), (0, CAP_REVOKE_PENDING), "nobody left to tell, and it has not ended");
    azos_sched::scheduler::shim_set_stop_told(1);
    let _ = cap_store::grant::<Port>(CHILD, CapPerms::RW_DELEGATE, 3).expect("a capability");
    assert_eq!(ask(0), (1, 0));
    assert_eq!(ask(STOP_WITHDRAW), (1, CAP_REVOKE_PENDING));
    cap_store::reset(CHILD);
    azos_sched::domain::leave(cd);
    azos_sched::scheduler::shim_set_stop_told(0);
    assert_eq!(ask(STOP_WITHDRAW), (0, 0));
    azos_sched::scheduler::shim_set_stop_told(1);
    let _ = shim_take_stops();
    done(me, pd, cd);
}
