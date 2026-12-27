// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel's trap policy asks of the rest of the kernel, over a frame type the caller names.

use core::fmt;

use azos_abi::exit_note::{ExitNote, FaultKind};
use azos_arch_api::ras::HwError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Native,
    /// No id on the value. Holding one across the prologue cost the native entry a callee-saved register.
    Personality,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cow {
    Resolved,
    /// The task did nothing wrong. The allocator was empty.
    OutOfMemory,
    No,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Demand {
    /// Also when another install already mapped the page. The access retries.
    Resolved,
    /// The task did nothing wrong. The allocator was empty.
    OutOfMemory,
    /// The page did not stay in the cache long enough to be mapped. No frame is missing.
    Busy,
    /// The Domain's own limit refused the page table the access needs.
    OverLimit,
    No,
}

/// Why an access that was good has no page yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPage {
    /// The allocator was empty.
    Dry,
    /// The page did not stay.
    Moving,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Resume,
    Default,
    Fatal,
    Kill(ExitNote),
}

#[derive(Clone, Copy, Debug)]
pub struct KernelFault {
    pub write: bool,
    pub va: u64,
    pub cpu: usize,
    pub null_guard: bool,
    pub resolved: (u64, u64),
}

pub trait SyscallServices<F> {
    type Entry;
    type Exec;

    fn interrupts_on();
    fn census_enter();
    fn census_exit();
    fn trace_on() -> bool;
    fn trace_enter(num: u64, a0: u64, a1: u64);
    fn trace_exit(num: u64, ret: i64);
    /// A denied call never returns.
    fn verdict(num: u64) -> Self::Entry;
    fn refused() -> i64;
    /// `SYSCALL_VDSO_ONLY`: `false` only when the option is on and `pc` is not `num`'s vDSO entry.
    fn call_site_ok(num: u64, pc: u64) -> bool;
    fn call_site_refused(num: u64, pc: u64) -> i64;
    fn shortcut(num: u64) -> Option<i64>;
    fn kind(entry: &Self::Entry) -> EntryKind;
    /// `false` when the pledge mask refuses the call. A kernel task has no Domain and refuses nothing.
    fn domain_entry(num: u64, case: u8, bit: u8) -> bool;
    fn fast_or_dispatch(frame: &mut F, num: u64, entry: Self::Entry) -> i64;
    fn dispatch(frame: &mut F, num: u64, entry: Self::Entry) -> i64;
    fn take_exec() -> Option<Self::Exec>;
    fn exec_enter(frame: &mut F, ctx: Self::Exec) -> u64;
    /// The work word: one load on the return. Zero means no source has work, and the return takes none of the hooks below.
    fn work_word() -> u32;
    /// The freezer's safe point.
    fn freeze_point();
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work_pending() -> bool;
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work(frame: &mut F);
}

pub trait FaultServices<F> {
    fn trace_fault(addr: u64, cause: u32);
    type Space: Copy;
    fn user_space() -> Option<Self::Space>;
    fn cow(space: Self::Space, va: u64) -> Cow;
    fn demand(space: Self::Space, va: u64, access: azos_abi::fault::Access) -> Demand;
    /// After COW and demand declined. `false` when the CPU keeps A in hardware or `va` has no such leaf.
    fn accessed(space: Self::Space, va: u64) -> bool;
    /// A write fault after COW and demand declined, before [`Self::accessed`]: set the dirty state of the leaf where the CPU keeps none (`Mmu::resolve_dirty_fault`). `false` when no leaf here reads clean, or the CPU keeps the state itself.
    fn dirty(space: Self::Space, va: u64) -> bool;
    /// The access to `va` was good and has no page, after the wait for reclaim inside the fault. `true`: the task slept one poll and
    /// the access retries. It does not return if this task's Domain is the one ended. `false`: the task ends. It waited as long as a
    /// program may, it was the one chosen, or nobody reclaims in this build.
    fn wait_for_memory(va: u64, why: NoPage) -> bool;
    fn cow_oom(va: u64);
    fn demand_oom(va: u64);
    /// The task ends because its own Domain's limit refused the access to `va` ([`Demand::OverLimit`]).
    fn over_limit(va: u64);
    /// A hardware integrity check ends the task: what a supervisor must not restart blindly. `cause` is the frame's `fault_cause`.
    fn integrity_fault(kind: FaultKind, pc: u64, cause: u32);
    fn in_null_guard(va: u64) -> bool;
    /// A fault here that nothing resolved outgrew the image's request. There is no growth.
    fn in_stack_area(va: u64) -> bool;
    fn user_fault_report() -> bool;
    fn warn(args: fmt::Arguments<'_>);
    fn print(frame: &F, what: &str);
    fn print_kernel_fault(frame: &F, f: &KernelFault);
    fn error(args: fmt::Arguments<'_>);
    fn cpu() -> usize;
    fn tid() -> u32;
    fn task_name() -> &'static str;
    fn end_task(status: i32) -> !;
    /// While the page table and capability table still exist. Never blocks and does no I/O.
    fn crashdump(frame: &F, status: i32);
    fn resolved() -> (u64, u64);
    fn entries() -> [u64; 3];
    fn halt_begin();
    fn halt_report();
    fn trace_dump();
    /// Before the console. A runaway does not wait for the report.
    fn stop_actuators();
    /// Other CPUs' timer interrupts then park without feeding the watchdog.
    fn fatal_halt() -> !;
    /// A hardware error the kernel goes on from: record it and see to the frame it names, before the task ends if it does.
    fn hw_error(cause: u32, e: &HwError);
    /// Where the kernel's copy out of a user's frame goes on from an error its load at `pc` met. `None`: `pc` is not one of its loads, or the build does not give copies up.
    fn user_copy_recovery(pc: u64) -> Option<u64>;
    fn arch_page_fault(frame: &mut F) -> bool;
    fn arch_exception(frame: &mut F) -> Disposition;
}

pub trait IrqServices<F> {
    type ArmGuard;
    fn arm_guard(user: bool) -> Self::ArmGuard;
    type ExitGuard;
    fn exit_guard(user: bool) -> Self::ExitGuard;
    fn cpu() -> usize;
    /// The word at the bottom of this CPU's interrupt stack. Below it lies the CPU's boot stack or a static, not a guard page.
    fn irq_stack_intact(cpu: usize) -> bool;
    fn isr_enter(cpu: usize);
    fn isr_exit(cpu: usize);
    fn watchdog_tick() -> u64;
    fn hung_tick(now: u64);
    fn vdso_tick(ticks: u64, uptime_ms: Option<u64>, now: u64);
    fn wake_expired(now: u64);
    fn reap_stamped();
    /// On the task's own stack. Parking from the interrupt stack would resume on frames the next interrupt overwrote.
    fn user_return_work(frame: &mut F);
    fn schedule();
}
