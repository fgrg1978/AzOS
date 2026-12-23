// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The refusals of the syscall entry in the order they are asked: the call site, then the pledge mask, then the call. A refused call is answered, stepped over and still takes the return-time work. These tests pin that order and that tail so the entry can be made cheaper without a check moving.

use crate::domain;
use crate::fakes::*;
use crate::trap::syscall;
use azos_abi::error::Status;
use azos_abi::invoke::{pledge_case, PLEDGE_ALWAYS};
use azos_abi::syscall_nr::*;
use azos_arch_api::Frame;
use azos_decision::Rule;

const BLOCK_WAKE: u32 = pledge_case(CASE_BLOCK_WAKE);

fn enter<F: Frame, const FAST: bool>(f: &mut F) -> u64 {
    syscall::enter::<Fake, F, FAST>(f)
}

fn denied() -> i64 {
    Status::Denied.to_syscall_ret()
}

/// A running Domain whose mask refuses every authority call.
fn narrowed() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x7e57_1001);
    let k = domain::create().unwrap();
    with(|s| {
        s.domain = k;
        s.tid = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    k
}

fn pledge_records() -> usize {
    let subject = with(|s| s.tid);
    let mut n = 0;
    azos_decision::for_each(|r| {
        if r.rule == Rule::Pledge as u8 && r.subject == subject {
            n += 1;
        }
    });
    n
}

#[test]
fn raw_trap_precedes_the_mask() {
    let _d = domains();
    reset();
    let k = narrowed();
    with(|s| s.vdso_only = true);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    f.sepc = 0x1000;
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[10] as i64, denied());
    assert!(saw("call_site_refused"), "{:?}", logged());
    assert_eq!(pledge_records(), 0, "the mask judged a trap the call site had refused");
    assert_eq!(domain::entries(k), [0; domain::ENTRY_SLOTS], "a refused raw trap was counted as an entry");
    domain::leave(k);
}

#[test]
fn entry_trap_meets_the_mask() {
    let _d = domains();
    reset();
    let k = narrowed();
    with(|s| s.vdso_only = true);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    f.sepc = azos_abi::vdso::syscall_entry(SYS_CAP_INFO) as u64 + trap_pc::<crate::fakes::RvFrame>();
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[10] as i64, denied());
    assert!(!saw("call_site_refused"), "{:?}", logged());
    assert_eq!(pledge_records(), 1, "the mask did not judge a call from its own entry");
    assert!(with(|s| s.dispatches.is_empty()));
    domain::leave(k);
}

#[test]
fn refused_call_takes_return_work() {
    let _d = domains();
    reset();
    let k = narrowed();
    freezing(true);
    publish_exec(0x42);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    let word = enter::<_, false>(&mut f);
    assert_eq!(f.regs[10] as i64, denied());
    assert_eq!(f.sepc, 0x1004, "a refused call is stepped over");
    assert_eq!(word, 0x42, "the image the task built is entered even when the call was refused");
    assert!(with(|s| s.dispatches.is_empty()));
    domain::leave(k);
}

#[test]
fn refused_call_still_freezes() {
    let _d = domains();
    reset();
    let k = narrowed();
    freezing(true);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert!(saw("freeze_point"), "a refused call returned past the freezer: {:?}", logged());
    domain::leave(k);
}
