// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One-way narrowing. A mask only loses bits.
//! **Canaries** (each turns the named tests red, run by hand when written):
//! make `pledge_narrow` store `req` without the `req & !cur` check (the
//! widening and inheritance tests); drop the `PLEDGE_ALWAYS` exemption in
//! `pledge_bit` (the exit test); make `enter` ignore the mask (the refusal,
//! class and Linux tests); make `create_child` store `PLEDGE_ALL` (the
//! inheritance test).

use crate::domain::{self, Door, PledgeError};
use crate::fakes::*;
use azos_arch_api::Frame;
use azos_syscall_api::services::EntryKind;
use crate::trap::syscall;
use azos_abi::error::Status;
use azos_abi::invoke::*;
use azos_abi::syscall_nr::*;
use azos_decision::{Rule, Verdict};

fn enter<F: Frame, const FAST: bool>(f: &mut F) -> u64 {
    syscall::enter::<Fake, F, FAST>(f)
}

fn eacces() -> u64 {
    Status::Denied.to_syscall_ret() as u64
}

/// The decision ring outlives a test, so each task is one no other test's receipts name.
fn fresh_tid() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x7e57_0001);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn running() -> u32 {
    let k = domain::create().unwrap();
    with(|s| {
        s.domain = k;
        s.tid = fresh_tid();
    });
    k
}

fn refusals() -> Vec<azos_decision::Record> {
    let subject = with(|s| s.tid);
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::Pledge as u8 && r.subject == subject {
            v.push(*r);
        }
    });
    v
}

fn invoke_of(class: u8) -> u64 {
    op(azos_abi::cap::CapKind::Domain, class, 1) as u64
}

const BLOCK_WAKE: u32 = pledge_case(CASE_BLOCK_WAKE);
const AUTHORITY: u32 = pledge_case(CASE_AUTHORITY);

#[test]
fn a_mask_only_narrows() {
    let _d = domains();
    reset();
    let k = domain::create().unwrap();
    assert_eq!(domain::pledge_narrow(k, PLEDGE_ALL), Ok(PLEDGE_ALL));
    let steady = BLOCK_WAKE | pledge_class(CLASS_NET);
    assert_eq!(domain::pledge_narrow(k, steady), Ok(steady | PLEDGE_ALWAYS), "exit stays in whatever is asked");
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    // A request that mixes a kept bit and a lost one changes nothing.
    assert_eq!(domain::pledge_narrow(k, steady), Err(PledgeError::Widen));
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE | AUTHORITY), Err(PledgeError::Widen));
    assert_eq!(domain::pledge_narrow(k, PLEDGE_ALL), Err(PledgeError::Widen));
    assert_eq!(domain::pledge_narrow(k, 0), Ok(PLEDGE_ALWAYS), "the refusals changed nothing: narrowing to nothing is still allowed");
    assert_eq!(domain::pledge_narrow(k, 1 << 30), Err(PledgeError::Unknown));
    assert_eq!(domain::pledge_narrow(k, 1 << 5), Err(PledgeError::Unknown));
    assert_eq!(domain::pledge_narrow(k, 1 << (CASES + 1)), Err(PledgeError::Unknown));
    domain::leave(k);
    assert_eq!(domain::pledge_narrow(k, 0), Err(PledgeError::NoDomain), "a dead key names nothing");
}

/// The first refusal of a bit is a `Refuse`. The next ones are a `Deny`, and only in the ring.
#[test]
fn a_call_outside_the_mask_is_refused_with_a_record() {
    let _d = domains();
    reset();
    let k = running();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));

    let mut rv = rv_call(SYS_CAP_INFO, [7, 8]);
    assert_eq!(enter::<_, false>(&mut rv), 0);
    assert_eq!(rv.regs[10], eacces(), "riscv64: a0");
    assert_eq!(rv.sepc, 0x1004, "the trap instruction is stepped over all the same");
    let mut arm = arm_call(SYS_CAP_INFO, [7, 8]);
    enter::<_, false>(&mut arm);
    assert_eq!(arm.regs[0], eacces(), "aarch64: x0");
    let mut x86 = x86_call(SYS_CAP_INFO, [7, 8]);
    enter::<_, false>(&mut x86);
    assert_eq!(x86.rax, eacces(), "x86_64: rax");
    assert!(with(|s| s.dispatches.is_empty()), "nothing ran: {:?}", logged());
    assert!(!saw("dispatch") && !saw("shortcut"), "the call is not even asked for its answer: {:?}", logged());

    let mut g = rv_call(SYS_GETPID, [0, 0]);
    enter::<_, false>(&mut g);
    assert_eq!(g.regs[10], eacces(), "getpid is authority, and its answer comes from the number: still refused");
    let mut ipc = x86_call(SYS_IPC_CALL, [0, 0]);
    enter::<_, true>(&mut ipc);
    assert_eq!(ipc.rax, 1000, "block/wake is inside the mask");
    let mut y = rv_call(SYS_YIELD, [0, 0]);
    enter::<_, false>(&mut y);
    assert_eq!(y.regs[10], 1000);

    if azos_limits::DOMAIN_ENTRY_COUNTERS {
        assert_eq!(domain::entries(k), [0, 4, 2], "[no case, authority, block/wake]");
    }

    let rs = refusals();
    assert_eq!(rs.len(), 4, "{rs:?}");
    assert_eq!(rs[0].verdict, Verdict::Refuse as u8);
    assert!(rs[1..].iter().all(|r| r.verdict == Verdict::Deny as u8), "{rs:?}");
    let first = rs[0];
    assert_eq!(first.n[0], u64::from(BLOCK_WAKE | PLEDGE_ALWAYS), "the mask in force");
    assert_eq!(first.n[1], Door::Trap.refused(), "a trapped call, not a ring entry");
    assert_eq!(first.n[2], SYS_CAP_INFO, "the number");
    assert_eq!(rs[3].n[2], SYS_GETPID);
    assert!(rs.iter().all(|r| r.n[1] == Door::Trap.refused() && r.n[0] == first.n[0]), "{rs:?}");
    domain::leave(k);
}

#[test]
fn an_allowed_call_leaves_no_record() {
    let _d = domains();
    reset();
    let k = running();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    for nr in [SYS_YIELD, SYS_SLEEP_UNTIL, SYS_FUTEX_WAIT, SYS_PORT_WAIT, SYS_RING_ENTER] {
        let mut f = rv_call(nr, [0, 0]);
        enter::<_, false>(&mut f);
        assert_eq!(f.regs[10], 1000, "syscall {nr}");
    }
    assert!(refusals().is_empty(), "{:?}", refusals());
    domain::leave(k);
}

/// A Linux number equal to a native exit is not exempt. Bit 0 judges it.
#[test]
fn exit_and_thread_exit_are_always_allowed() {
    let _d = domains();
    reset();
    let k = running();
    assert_eq!(domain::pledge_narrow(k, 0), Ok(PLEDGE_ALWAYS));
    for nr in [SYS_EXIT, SYS_THREAD_EXIT] {
        let mut rv = rv_call(nr, [0, 0]);
        enter::<_, false>(&mut rv);
        assert_eq!(rv.regs[10], 1000, "riscv64 {nr}");
        let mut arm = arm_call(nr, [0, 0]);
        enter::<_, false>(&mut arm);
        assert_eq!(arm.regs[0], 1000, "aarch64 {nr}");
        let mut x86 = x86_call(nr, [0, 0]);
        enter::<_, false>(&mut x86);
        assert_eq!(x86.rax, 1000, "x86_64 {nr}");
    }
    let ran: Vec<u64> = with(|s| s.dispatches.iter().map(|d| d.0).collect());
    assert_eq!(ran, vec![SYS_EXIT, SYS_EXIT, SYS_EXIT, SYS_THREAD_EXIT, SYS_THREAD_EXIT, SYS_THREAD_EXIT]);
    let before = ran.len();
    for nr in 1..SYS_NR_RESERVED_UPPER {
        if nr == SYS_EXIT || nr == SYS_THREAD_EXIT {
            continue;
        }
        let mut f = rv_call(nr, [0, 0]);
        enter::<_, false>(&mut f);
        assert_eq!(f.regs[10], eacces(), "syscall {nr}");
    }
    assert_eq!(with(|s| s.dispatches.len()), before, "none of them ran");

    with(|s| s.kind = EntryKind::Personality);
    let mut f = arm_call(SYS_EXIT, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], PERSONALITY_DENIED as u64, "bit 0 is gone, and a Linux number is judged by it alone");
    domain::leave(k);
}

#[test]
fn a_linux_task_is_judged_by_bit_zero() {
    let _d = domains();
    reset();
    let k = running();
    with(|s| s.kind = EntryKind::Personality);
    assert_eq!(domain::pledge_narrow(k, pledge_case(0) | BLOCK_WAKE), Ok(pledge_case(0) | BLOCK_WAKE | PLEDGE_ALWAYS));
    let mut f = arm_call(29, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], 1000, "bit 0 is in the mask");
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    let mut f = arm_call(29, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], PERSONALITY_DENIED as u64, "29 is a block/wake number natively; for a Linux task it has no case");
    domain::leave(k);
}

/// A Linux task gets `-EACCES`, not the native word read as an errno.
#[test]
fn a_refused_personality_call_answers_in_its_words() {
    let _d = domains();
    reset();
    let k = running();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    let mut f = arm_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], eacces(), "native: the native word");
    with(|s| s.kind = EntryKind::Personality);
    let mut f = arm_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[0], PERSONALITY_DENIED as u64, "a personality's task: its personality's word");
    domain::leave(k);
}

/// The class of the op decides. The case bit of authority does not.
#[test]
fn an_invoke_is_judged_by_the_class_of_its_op() {
    let _d = domains();
    reset();
    let k = running();
    let steady = BLOCK_WAKE | pledge_class(CLASS_NET) | pledge_class(CLASS_WRITE);
    assert_eq!(domain::pledge_narrow(k, steady), Ok(steady | PLEDGE_ALWAYS));
    for (class, ok) in [(CLASS_NET, true), (CLASS_WRITE, true), (CLASS_FS_OPEN, false), (CLASS_ADMIN, false), (CLASS_CTL, false), (CLASS_READ, false)] {
        let mut f = rv_call(SYS_INVOKE, [0, invoke_of(class)]);
        enter::<_, false>(&mut f);
        assert_eq!(f.regs[10], if ok { 1000 } else { eacces() }, "class {class}");
    }
    let k2 = domain::create().unwrap();
    with(|s| {
        s.domain = k2;
        s.tid = fresh_tid();
    });
    let m = AUTHORITY | BLOCK_WAKE;
    assert_eq!(domain::pledge_narrow(k2, m), Ok(m | PLEDGE_ALWAYS));
    let mut f = x86_call(SYS_INVOKE, [0, invoke_of(CLASS_NET)]);
    enter::<_, false>(&mut f);
    assert_eq!(f.rax, eacces(), "authority admits cap_derive, not every op of invoke");
    let mut f = x86_call(SYS_CAP_DERIVE, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.rax, 1000);
    let rs = refusals();
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].n[0], u64::from(m | PLEDGE_ALWAYS));
    assert_eq!(rs[0].n[2], SYS_INVOKE);
    domain::leave(k2);
    domain::leave(k);
}

/// A program that pledges to open files and make directories cannot remove or rename one.
#[test]
fn dir_maker_removes_none() {
    let _d = domains();
    reset();
    let k = running();
    let steady = BLOCK_WAKE | pledge_class(CLASS_FS_OPEN);
    assert_eq!(domain::pledge_narrow(k, steady), Ok(steady | PLEDGE_ALWAYS));
    for (o, ok) in [(NODE_OPENAT, true), (NODE_MKDIRAT, true), (NODE_UNLINKAT, false), (NODE_RENAMEAT, false), (NODE_TRUNCATEAT, false)] {
        let mut f = rv_call(SYS_INVOKE, [0, o as u64]);
        enter::<_, false>(&mut f);
        assert_eq!(f.regs[10], if ok { 1000 } else { eacces() }, "op {o:#06x}");
    }
    domain::leave(k);
}

#[test]
fn a_child_domain_inherits_the_mask() {
    let _d = domains();
    reset();
    let sibling = domain::create().unwrap();
    let parent = domain::create().unwrap();
    let steady = BLOCK_WAKE | pledge_class(CLASS_NET);
    assert_eq!(domain::pledge_narrow(parent, steady), Ok(steady | PLEDGE_ALWAYS));

    let child = domain::create_child(parent).unwrap();
    with(|s| s.domain = child);
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.regs[10], eacces(), "the child begins as narrow as its creator");
    assert_eq!(domain::pledge_narrow(child, steady | AUTHORITY), Err(PledgeError::Widen), "and cannot widen");
    assert_eq!(domain::pledge_narrow(child, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS), "but narrows further");
    let grandchild = domain::create_child(child).unwrap();
    assert_eq!(domain::pledge_narrow(grandchild, steady), Err(PledgeError::Widen), "the grandchild has the child's mask");
    let again = domain::create_child(parent).unwrap();
    assert_eq!(domain::pledge_narrow(again, steady), Ok(steady | PLEDGE_ALWAYS), "the parent's is as it was");
    assert_eq!(domain::pledge_narrow(sibling, PLEDGE_ALL), Ok(PLEDGE_ALL));
    let root = domain::create_child(domain::NONE).unwrap();
    assert_eq!(domain::pledge_narrow(root, PLEDGE_ALL), Ok(PLEDGE_ALL));
    for d in [root, again, grandchild, child, parent, sibling] {
        domain::leave(d);
    }
}

#[test]
fn a_reused_slot_starts_with_everything() {
    let _d = domains();
    reset();
    let k = domain::create().unwrap();
    assert_eq!(domain::pledge_narrow(k, 0), Ok(PLEDGE_ALWAYS));
    domain::leave(k);
    let mut held = Vec::new();
    let again = (0..=domain::DOMAINS_MAX)
        .find_map(|_| {
            let n = domain::create().unwrap();
            if domain::index(n) == domain::index(k) {
                return Some(n);
            }
            held.push(n);
            None
        })
        .expect("the freed slot comes back within one table's worth of creates");
    assert_eq!(domain::pledge_narrow(again, PLEDGE_ALL), Ok(PLEDGE_ALL));
    held.push(again);
    for n in held {
        domain::leave(n);
    }
}

#[test]
fn a_kernel_task_is_refused_nothing() {
    let _d = domains();
    reset();
    with(|s| s.domain = domain::NONE);
    let mut f = x86_call(SYS_CAP_INFO, [0, 0]);
    enter::<_, false>(&mut f);
    assert_eq!(f.rax, 1000);
}

#[test]
fn the_entries_are_readable_by_slot() {
    let _d = domains();
    reset();
    let k = running();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    for nr in [SYS_CAP_INFO, SYS_YIELD, SYS_YIELD] {
        let mut f = rv_call(nr, [0, 0]);
        enter::<_, false>(&mut f);
    }
    let (key, e) = domain::slot_entries(domain::index(k)).expect("the Domain is alive");
    assert_eq!(key, k);
    let want = if azos_limits::DOMAIN_ENTRY_COUNTERS { [0, 1, 2] } else { [0; 3] };
    assert_eq!(e, want);
    domain::leave(k);
    assert_eq!(domain::slot_entries(domain::index(k)), None, "an ended Domain is not listed");
}

static DURABLE_PLEDGES: std::sync::Mutex<Vec<(u8, u32)>> = std::sync::Mutex::new(Vec::new());

fn pledge_sink(p: &azos_decision::ProvenanceRecord) {
    if p.rule == Rule::Pledge as u8 {
        DURABLE_PLEDGES.lock().unwrap().push((p.verdict, p.subject));
    }
}

/// The sink is process-wide and the tests run in parallel, so it stays installed and each test reads only its own tids.
fn record_durable_pledges() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| azos_decision::set_durable_sink(pledge_sink));
}

/// **Canary** `pledge-per-tid-canary`: the bucket is the task, so each tid gets its own burst.
#[test]
fn threads_of_one_domain_share_the_pledge_refusal_burst() {
    let _d = domains();
    reset();
    record_durable_pledges();
    let k = domain::create().unwrap();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    let tids: Vec<u32> = (0..4).map(|_| fresh_tid()).collect();
    let bit = CASE_AUTHORITY;
    for _ in 0..azos_decision::DENY_DURABLE_BURST * 3 {
        for &t in &tids {
            assert!(!domain::admit(k, t, 0, bit));
        }
    }
    let denies = DURABLE_PLEDGES.lock().unwrap().iter().filter(|r| r.0 == Verdict::Deny as u8 && tids.contains(&r.1)).count() as u64;
    assert!(denies <= azos_decision::DENY_DURABLE_BURST, "{denies} durable denials for one Domain: the bucket was per task");
    domain::leave(k);
}

/// **Canary** `pledge-refuse-paced-canary`: the `Refuse` passes the bucket and is dropped.
#[test]
fn the_first_refusal_of_a_new_bit_is_durable_after_a_flood() {
    let _d = domains();
    reset();
    record_durable_pledges();
    let k = domain::create().unwrap();
    assert_eq!(domain::pledge_narrow(k, BLOCK_WAKE), Ok(BLOCK_WAKE | PLEDGE_ALWAYS));
    let t = fresh_tid();
    for _ in 0..azos_decision::DENY_DURABLE_BURST * 3 {
        assert!(!domain::admit(k, t, 0, CASE_AUTHORITY));
    }
    let other = pledge_class(CLASS_NET).trailing_zeros() as u8;
    assert!(!domain::admit(k, t, 0, other));
    let refuses = DURABLE_PLEDGES.lock().unwrap().iter().filter(|r| r.0 == Verdict::Refuse as u8 && r.1 == t).count();
    assert_eq!(refuses, 2, "the first refusal of each of two bits is durable");
    domain::leave(k);
}
