// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One `azos_linux_rt::Runtime` per Linux process, over in-kernel [`KNative`]
//! calls. A task's `linux::State` names its process's instance, the same
//! index as its entry in `linux.rs`. A family handled here is a direct call,
//! with no trap and no reflect.
//!
//! This body answers identity calls (the ids, `uname`, `umask`) and
//! `getppid`. [`KNative`] implements only `NativeMem` and `NativeIds`, so the
//! rest of the runtime is not instantiated here.

use azos_linux_rt::{NativeIds, NativeMem, Runtime};

/// Checked copies of the current task's user memory, and the scheduler's yield.
pub(crate) struct KNative;

impl NativeMem for KNative {
    #[inline]
    fn copy_out(&self, ptr: u64, bytes: &[u8]) -> bool {
        azos_sched::UserSlice::<u8>::new(ptr, bytes.len()).write_from(bytes).is_ok()
    }
    #[inline]
    fn copy_in(&self, ptr: u64, bytes: &mut [u8]) -> bool {
        azos_sched::UserSlice::<u8>::new(ptr, bytes.len()).read_into(bytes).is_ok()
    }
    #[inline]
    fn yield_now(&self) {
        azos_sched::task_yield();
    }
}

impl NativeIds for KNative {
    #[inline]
    fn parent_id(&self) -> u32 {
        azos_sched::scheduler::current_task_parent_tid()
    }
}

/// One runtime per `linux.rs` entry, all-zero until [`start`] so the pool stays in `.bss`.
static RUNTIMES: [Runtime<KNative>; crate::linux::PROCS] = [const { Runtime::empty(KNative) }; crate::linux::PROCS];

/// Reset entry `i` for a spawned or forked child `pid`, before it runs, with the console on 0..=2 and `/`.
pub(crate) fn start(i: usize, pid: u32, exe: &[u8]) {
    if let Some(rt) = RUNTIMES.get(i) {
        rt.reset(i64::from(pid), exe);
    }
}

/// Copy entry `parent`'s process state into entry `child`, as a fork's address-space copy does for the hosted runtime.
pub(crate) fn fork(child: usize, parent: usize) {
    if let (Some(c), Some(p)) = (RUNTIMES.get(child), RUNTIMES.get(parent)) {
        c.fork_from(p);
    }
}

/// The runtime at entry `i` when it still serves the current process. A reused entry does not.
fn mine(i: usize) -> Option<&'static Runtime<KNative>> {
    let me = i64::from(azos_sched::current_proc_tid());
    RUNTIMES.get(i).filter(|rt| me != 0 && rt.pid() == me)
}

/// Answer a call this body handles for the process at entry `i`, or `None` when `num` is not one of them.
#[inline]
pub(crate) fn call(i: usize, num: u64, a0: u64) -> Option<i64> {
    let rt = mine(i)?;
    rt.identity(num, a0).or_else(|| rt.process_ids(num))
}
