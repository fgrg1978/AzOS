// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "../../../../crates/core/sched/src/scheduler/table.rs"]
mod table;

/// Slot 1 is the writer test's, 2 and 3 are the exec's; 0 stays empty.
const MAX_TASKS: usize = 4;
const MAX_CPUS: usize = 2;
#[expect(dead_code, unexpected_cfgs, reason = "the module is the real source file; the table test drives part of it")]
#[path = "../../../../crates/core/sched/src/filter.rs"]
mod filter;
use filter::{FilterVerdict, SlotFilter, SyscallFilter};
struct Task { syscall_filter: SlotFilter }
struct PerCpuSched { current_idx: AtomicUsize, current_filter: AtomicUsize }

static PER_CPU: [PerCpuSched; MAX_CPUS] = [const {
    PerCpuSched { current_idx: AtomicUsize::new(0), current_filter: AtomicUsize::new(0) }
}; MAX_CPUS];
static TASK_VALID: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static LOCKED: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
mod donation {
    pub trait DonationCell {
        fn lock(&self);
        fn unlock(&self);
    }
}
struct TaskDonation(usize);
impl TaskDonation {
    fn new(idx: usize, tid: u32) -> Self {
        assert!(idx < MAX_TASKS);
        assert_eq!(tid, 0);
        Self(idx)
    }
}
impl donation::DonationCell for TaskDonation {
    fn lock(&self) { assert!(!LOCKED[self.0].swap(true, Ordering::Acquire)); }
    fn unlock(&self) { assert!(LOCKED[self.0].swap(false, Ordering::Release)); }
}
fn task_source() -> *mut Task { Box::into_raw(Box::new(Task { syscall_filter: SlotFilter::disabled() })) }
fn on_this_hart<R>(read: impl FnOnce(usize) -> R) -> R { read(1) }

#[test]
fn filter_writes_require_live_slots() {
    use table::TASKS;
    for idx in [0, MAX_TASKS, usize::MAX] {
        assert!(TASKS.get(idx, Ordering::Acquire).is_none());
        TASKS.with_filter(idx, |_| panic!("invalid slot reached the writer"));
        assert_eq!(TASKS.addr(idx), None);
    }
    let slot = TASKS.ensure(1).unwrap();
    let live = &TASK_VALID[1];
    live.store(true, Ordering::Release);
    assert_eq!(TASKS.get(1, Ordering::Acquire).map(std::ptr::from_ref), Some(slot.cast_const()));
    TASKS.with_filter(1, |f| {
        assert!(LOCKED[1].load(Ordering::Relaxed));
        f.force_stop();
    });
    assert!(TASKS[1].syscall_filter.enabled());
    live.store(false, Ordering::Release);
    TASKS.with_filter(1, |_| panic!("reaped slot reached the writer"));
    assert!(TASKS.get(1, Ordering::Relaxed).is_none());
    assert_eq!(TASKS.addr(1), Some(slot as usize));
    assert_eq!(TASKS.get_mut(1), slot);
    assert!(!LOCKED[1].load(Ordering::Relaxed));
}

#[test]
fn empty_read_keeps_slot_vacant() {
    assert!(!table::TASKS[0].syscall_filter.enabled());
    assert_eq!(table::TASKS.addr(0), None);
}

#[test]
fn current_filter_follows_hart() {
    static FILTER: SlotFilter = SlotFilter::disabled();
    let hart = &table::CPU_SCHED[1];
    hart.current_idx.store(1, Ordering::Relaxed);
    assert_eq!(table::CPU_SCHED[0].current_idx.load(Ordering::Relaxed), 0);
    assert!(table::with_current_filter(|f| f.is_none()));
    hart.current_filter.store(std::ptr::from_ref(&FILTER) as usize, Ordering::Relaxed);
    assert!(table::with_current_filter(|f| f.is_some_and(|f| std::ptr::eq(f, &FILTER))));
}

/// A program in foreign mode is switched out and in again: its next trap is still reflected and never judged by the filter of
/// its runtime. Mutant `switch-drops-foreign-mode`.
#[test]
fn a_switch_keeps_foreign_mode() {
    let filter = core::ptr::addr_of!(table::TASKS[0].syscall_filter) as usize;
    let word = AtomicUsize::new(filter);
    assert_eq!(table::switched_filter(0, &word), filter, "a native slot");
    word.store(0, Ordering::Relaxed);
    let hosts = azos_limits::PERSONALITY_LINUX || azos_limits::PERSONALITY_FOREIGN;
    assert_eq!(table::switched_filter(0, &word), if hosts { 0 } else { filter }, "a slot in foreign mode");
}

/// The leader runs the image a thread gave it, so it ends with the thread's filter, whole, and nothing of its own wider one.
/// Mutants `exec-filter-not-carried`, `exec-filter-from-leader`.
#[test]
fn exec_carries_the_threads_filter() {
    use table::TASKS;
    const THREAD: usize = 2;
    const LEADER: usize = 3;
    let filter = |numbers: &[u16], iface: u16, op: u16| {
        let mut f = SyscallFilter::disabled();
        f.enabled = true;
        numbers.iter().for_each(|&n| f.allow(n));
        f.allow_iface(iface);
        f.allow_op(op);
        f
    };
    let (narrow, wide) = (filter(&[2, 600], 3, 0x2101), filter(&[1, 2, 40, 600], 31, 0xf700));
    for (idx, f) in [(THREAD, &narrow), (LEADER, &wide)] {
        TASKS.ensure(idx).unwrap();
        TASK_VALID[idx].store(true, Ordering::Release);
        TASKS.with_filter(idx, |slot| slot.store(f)).unwrap();
    }

    TASKS.carry_filter(THREAD, LEADER);
    let held = |idx| TASKS.with_filter(idx, SlotFilter::snapshot).unwrap();
    assert_eq!(held(LEADER), narrow, "the leader holds the thread's filter, whole");
    assert_eq!(held(THREAD), narrow, "the thread's own filter is read, not moved");
    assert_eq!(TASKS[LEADER].syscall_filter.verdict_for(40), FilterVerdict::Deny, "a call only the leader had");
    assert_eq!(TASKS[LEADER].syscall_filter.verdict_for(600), FilterVerdict::Allow);

    TASKS.with_filter(LEADER, SlotFilter::force_stop).unwrap();
    let stopped = held(LEADER);
    TASK_VALID[THREAD].store(false, Ordering::Release);
    TASKS.carry_filter(THREAD, LEADER);
    assert_eq!(held(LEADER), stopped, "with no thread to read, the leader's stop holds");
    assert!(LOCKED.iter().skip(2).all(|l| !l.load(Ordering::Relaxed)));
}
