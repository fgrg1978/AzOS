// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A user fault kills that task. A kernel fault is fatal. A page fault tries copy-on-write, then demand paging.
//! Each ISA keeps its own special cases: NMI, split-lock, first FP use, transactional rollback. An EL1 alignment fault arrives as a data abort.

use azos_abi::fault::Access;
use core::fmt;

use azos_abi::exit_note::{fault_class, ExitNote, FaultClass, FaultKind, LimitKind};

use super::Frame;
use azos_arch_api::ras::{Action, HwError};
use azos_syscall_api::services::{Cow, Demand, Disposition, FaultServices, KernelFault, NoPage, SyscallServices};

/// Armed, the first kernel fault in the `SPAN` bytes before `resume` steps there. Anywhere else stays fatal.
#[cfg(feature = "ktest")]
pub mod expected {
    use super::Frame;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    static RESUME: AtomicUsize = AtomicUsize::new(0);
    static CAUSE: AtomicU64 = AtomicU64::new(0);
    /// How far before the resume address the faulting instruction may start.
    const SPAN: usize = 16;

    /// The next fault from the kernel in the `SPAN` bytes before `resume` resumes there.
    pub fn arm(resume: usize) {
        CAUSE.store(0, Ordering::Relaxed);
        RESUME.store(resume, Ordering::Release);
    }

    /// An asm block stores its own label here.
    pub fn resume_slot() -> *mut usize {
        RESUME.as_ptr()
    }


    pub fn disarm() -> Option<u32> {
        RESUME.store(0, Ordering::Release);
        CAUSE.swap(0, Ordering::AcqRel).checked_sub(1).map(|c| c as u32)
    }

    pub(super) fn take<F: Frame>(frame: &mut F) -> bool {
        if frame.came_from_user() {
            return false;
        }
        let at = RESUME.load(Ordering::Acquire);
        if at == 0 || !(at.saturating_sub(SPAN)..at).contains(&(frame.pc() as usize)) {
            return false;
        }
        if RESUME.compare_exchange(at, 0, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return false;
        }
        CAUSE.store(frame.fault_cause() as u64 + 1, Ordering::Release);
        frame.set_pc(at as u64);
        true
    }
}

/// Exactly two lines carry `PAGE FAULT`. The gate counts them. The kill is not rate limited. The report is.
#[inline(never)]
fn report_user_fault<S: FaultServices<F>, F: Frame>(frame: &F, va: u64, write: bool) {
    if !S::user_fault_report() {
        return;
    }
    S::warn(format_args!(""));
    S::warn(format_args!(
        "[PAGE FAULT] CPU {} - {} at {:#x} (pc={:#x}, tid={}, task={})",
        S::cpu(), if write { "write" } else { "read/exec" }, va, frame.pc(), S::tid(), S::task_name()));
    if S::in_null_guard(va) {
        S::warn(format_args!("  null guard: this VA is never mapped (null pointer dereference)"));
    }
    if S::in_stack_area(va) {
        S::warn(format_args!("  stack: below the stack this image asked for (it has no room to grow; \
                              its PT_GNU_STACK header sizes it, -z stack-size)"));
    }
    let (cow, demand) = S::resolved();
    S::warn(format_args!("  resolved so far: {} COW, {} demand", cow, demand));
    let e = S::entries();
    S::warn(format_args!("  kernel entries so far: {} authority, {} block/wake, {} other",
        e[1], e[2], e[0]));
    S::warn(format_args!("[PAGE FAULT] Killing user task"));
}

fn kill_user<S: FaultServices<F>, F: Frame>(frame: &F, note: ExitNote) -> ! {
    // A split lock in a syscall arrives on the kernel's frame. Dump only what ring 3 did.
    if frame.came_from_user() {
        if let ExitNote::Faulted(kind) = note {
            if fault_class(kind as u8) == FaultClass::Integrity {
                S::integrity_fault(kind, frame.pc(), frame.fault_cause());
            }
        }
        S::crashdump(frame, note.code());
    }
    S::end_task(note.code())
}

/// `set_panicked` first: every other CPU's timer then parks without feeding the watchdog.
#[cold]
#[inline(never)]
fn fatal<S: FaultServices<F>, F: Frame>(frame: &F, what: &str, fault: Option<KernelFault>) -> ! {
    S::stop_actuators();
    S::halt_begin();
    match fault {

        Some(f) => S::print_kernel_fault(frame, &f),
        None => {
            S::print(frame, what);
            S::error(format_args!("[FATAL] {}: {} on cpu {} - shutdown", F::ISA, what, S::cpu()));
        }
    }
    S::halt_report();

    S::trace_dump();
    S::fatal_halt()
}

/// The tail of a fault that is not a trap's own, such as an interrupt stack that overflowed its slot: it stops the actuators, reports and halts, and does not dump the trace.
#[cold]
#[inline(never)]
pub fn fatal_note<S: FaultServices<F>, F: Frame>(args: fmt::Arguments<'_>) -> ! {
    S::stop_actuators();
    S::halt_begin();
    S::error(args);
    S::halt_report();
    S::fatal_halt()
}

/// Out of line. Inlined, it grew the trap entry every syscall runs through.
#[inline(never)]
pub fn page_fault<S: FaultServices<F> + SyscallServices<F>, F: Frame>(frame: &mut F) {
    let va = frame.fault_addr();
    let write = frame.fault_is_write();
    // The fault class's tracepoint, on EVERY fault, resolved or not.
    S::trace_fault(va, frame.fault_cause());
    if S::arch_page_fault(frame) {
        return;
    }
    if frame.came_from_user() {
        S::interrupts_on();
        // Nearly every fault is a COW break after `fork`. A banner for each of those reads like a crash, so report only what did not resolve.
        if let Some(space) = S::user_space() {
            if write {
                match S::cow(space, va) {
                    Cow::Resolved => return,
                    // Its own page after its own fork, and an empty allocator. The access retries: a program inside its promise does not pay for the shortage.
                    Cow::OutOfMemory if S::wait_for_memory(va, NoPage::Dry) => return,
                    // The wait is over. A trap has nothing to hand back to ring 3. The log does not blame a pointer.
                    Cow::OutOfMemory => {
                        S::cow_oom(va);
                        kill_user::<S, F>(frame, ExitNote::Limit(LimitKind::Pages));
                    }
                    Cow::No => {}
                }
            }
            let access = if write {
                Access::Write
            } else if frame.fault_is_fetch() {
                Access::Fetch
            } else {
                Access::Read
            };
            match S::demand(space, va, access) {
                Demand::Resolved => return,
                Demand::OutOfMemory if S::wait_for_memory(va, NoPage::Dry) => return,
                Demand::Busy if S::wait_for_memory(va, NoPage::Moving) => return,
                // Not a shortage: nobody waits, and nobody else pays.
                Demand::OverLimit => {
                    S::over_limit(va);
                    kill_user::<S, F>(frame, ExitNote::Limit(LimitKind::Pages));
                }
                // Canary `demand-oom-as-segv-canary`: a `Faulted(Access)` death, as if the pointer were bad.
                Demand::OutOfMemory | Demand::Busy if !cfg!(feature = "demand-oom-as-segv-canary") => {
                    S::demand_oom(va);
                    kill_user::<S, F>(frame, ExitNote::Limit(LimitKind::Pages));
                }
                Demand::OutOfMemory | Demand::Busy | Demand::No => {}
            }
            // A write to a leaf the write-back cleaned, where the CPU keeps no dirty state: set it and retry.
            if write && S::dirty(space, va) {
                return;
            }
            // Svade, or an aarch64 core without HAFDBS, does not set A. The leaf is valid, so COW and demand paging declined it. Set A and retry.
            if S::accessed(space, va) {
                return;
            }
        }
        report_user_fault::<S, F>(frame, va, write);
        kill_user::<S, F>(frame, ExitNote::Faulted(FaultKind::Access));
    }
    #[cfg(feature = "ktest")]
    if expected::take(frame) {
        return;
    }
    let fault = KernelFault {
        write,
        va,
        cpu: S::cpu(),
        null_guard: S::in_null_guard(va),
        resolved: S::resolved(),
    };
    fatal::<S, F>(frame, "kernel page fault", Some(fault))
}

/// Any other synchronous exception (`TrapClass::OtherException`). Out of line, as `page_fault`.
#[inline(never)]
pub fn exception<S: FaultServices<F>, F: Frame>(frame: &mut F) {
    #[cfg(feature = "ktest")]
    if expected::take(frame) {
        return;
    }
    if let Some(e) = frame.hw_error() {
        let e = give_up_copy::<S, F>(frame, e);
        return hw_error::<S, F>(frame, e);
    }
    match S::arch_exception(frame) {
        Disposition::Resume => return,
        Disposition::Kill(note) => kill_user::<S, F>(frame, note),
        Disposition::Fatal => fatal::<S, F>(frame, "unhandled trap", None),
        Disposition::Default => {}
    }
    if frame.came_from_user() {
        if let Some(kind) = frame.user_kill_status() {
            end_task::<S, F>(frame, kind);
        }
    }
    fatal::<S, F>(frame, "unhandled trap", None)
}

/// Kill that task only. No motor stop. The control loop is still running and did not ask for one.
fn end_task<S: FaultServices<F>, F: Frame>(frame: &F, kind: FaultKind) -> ! {
    if S::user_fault_report() {
        S::print(frame, "user fault");
        S::warn(format_args!("[TRAP] Killing user task '{}' (tid {}): {:?}", S::task_name(), S::tid(), kind));
    }
    kill_user::<S, F>(frame, ExitNote::Faulted(kind))
}

/// An error met by the kernel's read of a task's memory is the task's loss, not the kernel's: the copy answers that it failed.
#[cold]
fn give_up_copy<S: FaultServices<F>, F: Frame>(frame: &mut F, e: HwError) -> HwError {
    let Some(given_up) = e.give_up_copy() else { return e };
    let Some(at) = S::user_copy_recovery(frame.pc()) else { return e };
    frame.set_pc(at);
    given_up
}

/// What every ISA does about one report ([`HwError::action`]). Returns when the interrupted code may go on. The frame is retired
/// before the task ends: its memory goes back to the allocator then, and must not be handed out again.
///
/// Public for an ISA whose report has an entry of its own (x86_64's #MC). A report that ends the task must come on that task's
/// kernel stack, with the machine-check state already cleared: this does not return, and schedules.
#[cold]
#[inline(never)]
pub fn hw_error<S: FaultServices<F>, F: Frame>(frame: &F, e: HwError) {
    let action = e.action();
    if action == Action::Halt {
        fatal::<S, F>(frame, "hardware error", None);
    }
    S::hw_error(frame.fault_cause(), &e);
    if action == Action::EndTask {
        end_task::<S, F>(frame, FaultKind::HardwareError);
    }
}
