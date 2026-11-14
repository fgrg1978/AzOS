// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux personality's one body in the kernel: `azos_linux_rt::Runtime`,
//! the code the hosted runtime runs in ring 3, instantiated here over the
//! in-kernel native calls ([`KNative`]), one instance per Linux process. A
//! task's `linux::State` names its process's instance (the same index as its
//! entry in `linux.rs`'s table), and a call of a family moved to the one
//! body is answered by it with direct calls: no trap, no reflect.
//!
//! Moved: the identity calls (`Runtime::identity`: the ids, `uname`,
//! `umask`) and `getppid` (`Runtime::process_ids`). Every other Linux call is
//! still `linux.rs`'s; each family moves when the in-kernel native calls it
//! needs exist ([`KNative`] implements only `NativeMem` and `NativeIds`, so
//! the runtime's other code is never instantiated here).

use azos_linux_rt::{NativeIds, NativeMem, Runtime};

/// The in-kernel native calls: the current task's user memory through the
/// checked user copies, and the scheduler's yield.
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

/// One instance per entry of `linux.rs`'s table, all-zero until [`start`]
/// resets one (so the pool is `.bss`, not image).
static RUNTIMES: [Runtime<KNative>; crate::linux::PROCS] = [const { Runtime::empty(KNative) }; crate::linux::PROCS];

/// Entry `i`'s instance, for process `pid` starting with the console on
/// 0..=2 and `/`: a spawned or forked child's, before it runs.
pub(crate) fn start(i: usize, pid: u32, exe: &[u8]) {
    if let Some(rt) = RUNTIMES.get(i) {
        rt.reset(i64::from(pid), exe);
    }
}

/// Entry `child`'s instance takes entry `parent`'s process state, as a
/// fork's copy of the address space gives it to the hosted runtime.
pub(crate) fn fork(child: usize, parent: usize) {
    if let (Some(c), Some(p)) = (RUNTIMES.get(child), RUNTIMES.get(parent)) {
        c.fork_from(p);
    }
}

/// The current process's instance: the one its state names, if it serves
/// this process (an entry reused by another process does not).
fn mine(i: usize) -> Option<&'static Runtime<KNative>> {
    let me = i64::from(azos_sched::current_proc_tid());
    RUNTIMES.get(i).filter(|rt| me != 0 && rt.pid() == me)
}

/// A call of a family moved to the one body, for the current process whose
/// entry is `i`: its answer, or `None` when `num` is no such call.
#[inline]
pub(crate) fn call(i: usize, num: u64, a0: u64) -> Option<i64> {
    let rt = mine(i)?;
    rt.identity(num, a0).or_else(|| rt.process_ids(num))
}
