// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "../../../../crates/core/sched/src/scheduler/table.rs"]
mod table;

const MAX_TASKS: usize = 2;
const MAX_CPUS: usize = 2;
#[expect(dead_code, unexpected_cfgs, reason = "the module is the real source file; the table test drives part of it")]
#[path = "../../../../crates/core/sched/src/filter.rs"]
mod filter;
use filter::SlotFilter;
struct Task { syscall_filter: SlotFilter }
struct PerCpuSched { current_idx: AtomicUsize, current_filter: AtomicUsize }

static mut PER_CPU: [PerCpuSched; MAX_CPUS] = [const {
    PerCpuSched { current_idx: AtomicUsize::new(0), current_filter: AtomicUsize::new(0) }
}; MAX_CPUS];
static mut TASK_VALID: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static LOCKED: AtomicBool = AtomicBool::new(false);
mod donation {
    pub trait DonationCell {
        fn lock(&self);
        fn unlock(&self);
    }
}
struct TaskDonation;
impl TaskDonation {
    fn new(idx: usize, tid: u32) -> Self {
        assert!(idx < MAX_TASKS);
        assert_eq!(tid, 0);
        Self
    }
}
impl donation::DonationCell for TaskDonation {
    fn lock(&self) { assert!(!LOCKED.swap(true, Ordering::Acquire)); }
    fn unlock(&self) { assert!(LOCKED.swap(false, Ordering::Release)); }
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
    // SAFETY: the fixture only changes validity through this atomic.
    let live = unsafe { &TASK_VALID[1] };
    live.store(true, Ordering::Release);
    assert_eq!(TASKS.get(1, Ordering::Acquire).map(std::ptr::from_ref), Some(slot.cast_const()));
    TASKS.with_filter(1, |f| {
        assert!(LOCKED.load(Ordering::Relaxed));
        f.force_stop();
    });
    assert!(TASKS[1].syscall_filter.enabled());
    live.store(false, Ordering::Release);
    TASKS.with_filter(1, |_| panic!("reaped slot reached the writer"));
    assert!(TASKS.get(1, Ordering::Relaxed).is_none());
    assert_eq!(TASKS.addr(1), Some(slot as usize));
    assert_eq!(TASKS.get_mut(1), slot);
    assert!(!LOCKED.load(Ordering::Relaxed));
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
