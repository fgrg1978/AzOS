// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One frame type and one services type per build, so the policy stays generic and the host tests use a fake.

use core::fmt;

pub use azos_arch_api::SyscallFrame;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapClass {
    Interrupt,
    Syscall,
    PageFault,
    OtherException,
}

#[derive(Clone, Copy, Debug)]
pub struct KernelFault {
    #[cfg_attr(target_arch = "riscv64", allow(dead_code))]
    pub write: bool,
    #[cfg_attr(target_arch = "riscv64", allow(dead_code))]
    pub va: u64,
    #[cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]
    pub cpu: usize,
    #[cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]
    pub null_guard: bool,
    #[cfg_attr(not(target_arch = "riscv64"), allow(dead_code))]
    pub resolved: (u64, u64),
}

pub trait Frame: SyscallFrame {
    const ISA: &'static str;

    fn class(&self) -> TrapClass;

    fn came_from_user(&self) -> bool;

    fn fault_cause(&self) -> u32;

    fn fault_addr(&self) -> u64;

    fn fault_is_write(&self) -> bool;

    fn fault_is_fetch(&self) -> bool;


    /// `None` is fatal even from user mode (#DF, #MC, SError, FIQ).
    fn user_kill_status(&self) -> Option<i32>;

    fn print(&self, what: &str);

    fn print_kernel_fault(&self, f: &KernelFault);
}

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
    /// The Domain is at its limit. The task did nothing wrong with a pointer.
    QuotaRefused,
    No,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Resume,
    Default,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    Fatal,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Kill(i32),
}

pub trait SyscallServices<F: Frame> {
    type Entry;
    type Exec;

    /// The `irq-in-syscall-probe` build's reserved number.
    fn probe(num: u64) -> Option<u64>;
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
    /// The freezer's safe point: one load when no system suspend is freezing.
    fn freeze_point();
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work_pending() -> bool;
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work(frame: &mut F);
}

pub trait FaultServices<F: Frame> {
    fn trace_fault(addr: u64, cause: u32);
    type Space: Copy;
    /// `None` when the running task has no address space.
    fn user_space() -> Option<Self::Space>;
    fn cow(space: Self::Space, va: u64) -> Cow;
    fn demand(space: Self::Space, va: u64, access: azos_abi::fault::Access) -> Demand;
    /// After COW and demand declined. `false` when the CPU keeps A in hardware or `va` has no such leaf.
    fn accessed(space: Self::Space, va: u64) -> bool;
    fn cow_oom(va: u64);
    fn mm_quota(va: u64);
    fn in_null_guard(va: u64) -> bool;
    /// A fault here that nothing resolved outgrew the image's request. There is no growth.
    fn in_stack_area(va: u64) -> bool;
    fn user_fault_report() -> bool;
    fn warn(args: fmt::Arguments<'_>);
    fn error(args: fmt::Arguments<'_>);
    fn cpu() -> usize;
    fn tid() -> u32;
    fn task_name() -> &'static str;
    /// Never returns.
    fn kill(status: i32) -> !;
    /// While the page table and capability table still exist. Never blocks and does no I/O.
    fn crashdump(_frame: &F, _status: i32) {}
    fn resolved() -> (u64, u64);
    fn entries() -> [u64; 3];
    fn halt_begin();
    fn halt_report();
    fn trace_dump();
    /// Before the console. A runaway does not wait for the report.
    fn stop_actuators();
    /// Other CPUs' timer interrupts then park without feeding the watchdog.
    fn fatal_halt() -> !;
    fn arch_page_fault(frame: &mut F) -> bool;
    fn arch_exception(frame: &mut F) -> Disposition;
}

pub trait IrqServices<F: Frame> {
    type ArmGuard;
    fn arm_guard(user: bool) -> Self::ArmGuard;
    type ExitGuard;
    fn exit_guard(user: bool) -> Self::ExitGuard;
    fn cpu() -> usize;
    /// A .bss stack has no guard page. `true` on an ISA that keeps none.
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
