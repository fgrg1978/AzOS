// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Register-frame and `scause` decode. The policy lives in `crate::trap`.

use azos_arch::Cpu as _;
use crate::trap::{ArchFrame, Frame, Kernel, TrapClass};
use crate::trap::frame::{Disposition, KernelFault, SyscallFrame};
use crate::*;
use azos_arch::trap;

// Past the shipped syscall table, so the probe arm cannot collide with one. The spin is long enough for the local timer.
#[cfg(all(target_arch = "riscv64", feature = "irq-in-syscall-probe"))]
pub(crate) const PROBE_IRQ_IN_SYSCALL_NR: usize = 4_000_000;

#[cfg(all(target_arch = "riscv64", feature = "irq-in-syscall-probe"))]
pub(crate) fn probe_irq_in_syscall() -> usize {
    use azos_arch::Interrupts;
    azos_arch::ARCH.enable_all();
    let tick_before = azos_actuation::watchdog::ticks();
    let hz = azos_time::TIMER_FREQ;
    let deadline = azos_arch::ARCH.now_ticks() + hz / 20; // ~50 ms
    while azos_arch::ARCH.now_ticks() < deadline {}
    let tick_after = azos_actuation::watchdog::ticks();
    kprintln!("[IRQ-PROBE] tick_before={} tick_after={} advanced={}",
        tick_before, tick_after, tick_after > tick_before);
    0
}


/// `a0..a5` in, `a1..a6` out.
#[cfg(target_arch = "riscv64")]
pub(crate) struct EcallRegs<'a>(&'a mut TrapFrame);

#[cfg(target_arch = "riscv64")]
impl azos_syscall::fastpath::IpcRegs for EcallRegs<'_> {
    #[inline(always)]
    fn arg(&self, n: usize) -> u64 {
        self.0.regs[10 + n] as u64
    }
    #[inline(always)]
    fn set_out(&mut self, n: usize, v: u64) {
        self.0.regs[11 + n] = v as _;
    }
    /// U-mode only, and not while `lat-trace` owns the trap exit. An S-mode `ecall` returns into its caller.
    #[inline(always)]
    fn resume_point(&self) -> azos_syscall::fastpath::FastResume {
        let pc = Self::resume_pc();
        if cfg!(feature = "lat-trace") || pc == 0 || !self.0.came_from_user() {
            return azos_syscall::fastpath::FastResume::NONE;
        }
        azos_syscall::fastpath::FastResume { sp: &*self.0 as *const TrapFrame as usize, pc }
    }
    #[inline(always)]
    fn resume_pc() -> usize {
        azos_syscall::fastpath::resume_stub()
    }
    /// Extra return registers, `a0`, and `sepc` past the `ecall`.
    #[inline(always)]
    unsafe fn finish_at(at: usize, a0: i64, out: Option<&[u64; 6]>) {
        // SAFETY: `at` is the trap frame of a claimed task, parked in its syscall, that no CPU runs.
        let frame = unsafe { &mut *(at as *mut TrapFrame) };
        if let Some(out) = out {
            for (k, &v) in out.iter().enumerate() {
                frame.regs[11 + k] = v as _;
            }
        }
        frame.set_syscall_return(a0);
        frame.skip_syscall();
    }
}



fn kill_status_of(cause: usize) -> i32 {
    use azos_abi::exit_note::code as es;
    match cause {
        0 | 4 | 6 => es::FAULT_ALIGN,    // misaligned fetch/load/store
        1 | 5 | 7 => es::FAULT_SEGV,   // access faults (PMP)
        3 => es::FAULT_TRAP,           // ebreak
        _ => es::FAULT_ILL,            // 2 = illegal instruction, rest
    }
}

impl Frame for TrapFrame {
    const ISA: &'static str = "riscv64";

    #[inline]
    fn class(&self) -> TrapClass {
        let cause = self.scause as usize;
        if cause & trap::INTERRUPT_BIT != 0 {
            TrapClass::Interrupt
        } else {
            match cause {
                trap::TRAP_ECALL_FROM_U | trap::TRAP_ECALL_FROM_S => TrapClass::Syscall,
                trap::TRAP_INSTR_PAGE_FAULT | trap::TRAP_LOAD_PAGE_FAULT | trap::TRAP_STORE_PAGE_FAULT => {
                    TrapClass::PageFault
                }
                _ => TrapClass::OtherException,
            }
        }
    }

    #[inline]
    fn came_from_user(&self) -> bool {
        // SPP bit: 0 = came from U-mode, 1 = came from S-mode.
        (self.sstatus as usize) & cpu::SSTATUS_SPP == 0
    }

    #[inline]
    fn fault_cause(&self) -> u32 {
        self.scause as u32
    }

    #[inline]
    fn fault_addr(&self) -> u64 {
        self.stval as u64
    }

    #[inline]
    fn fault_is_write(&self) -> bool {
        self.scause as usize == trap::TRAP_STORE_PAGE_FAULT
    }

    #[inline]
    fn fault_is_fetch(&self) -> bool {
        self.scause as usize == trap::TRAP_INSTR_PAGE_FAULT
    }

    fn user_kill_status(&self) -> Option<i32> {
        Some(kill_status_of(self.scause as usize))
    }

    fn print(&self, what: &str) {
        azos_records::kwarn!();
        azos_records::kwarn!("[EXCEPTION] CPU {} - {}: {}", azos_arch::ARCH.hart_id(), what,
            trap::cause_str(self.scause as usize));
        azos_records::kwarn!("  sepc:   {:#x}", self.sepc);
        azos_records::kwarn!("  stval:  {:#x}", self.stval);
        azos_records::kwarn!("  scause: {:#x}", self.scause);
        azos_records::kwarn!("  regs[1] (ra):  {:#x}", self.regs[1]);
        azos_records::kwarn!("  regs[2] (sp):  {:#x}", self.regs[2]);
    }

    fn print_kernel_fault(&self, f: &KernelFault) {
        azos_records::kerr!();
        azos_records::kerr!("[PAGE FAULT] CPU {} \u{2014} {} at {:#x}", f.cpu, trap::cause_str(self.scause as usize), self.stval);
        azos_records::kerr!("  sepc: {:#x}  task: {}", self.sepc, azos_sched::current_task_name());
        // A fault inside the null guard is refused. The note would otherwise look like an ordinary unmapped page.
        if f.null_guard {
            azos_records::kerr!("  null guard: VA < {:#x} is never mapped (null pointer dereference)",
                azos_mm::vmm::USER_GUARD_LIMIT);
        }
        azos_records::kerr!("  resolved so far: {} COW, {} demand", f.resolved.0, f.resolved.1);
        azos_records::kerr!("[FATAL] Kernel page fault on CPU {} \u{2014} initiating shutdown", f.cpu);
        azos_records::kerr!("  regs[1] (ra):  {:#x}", self.regs[1]);
        azos_records::kerr!("  regs[2] (sp):  {:#x}", self.regs[2]);
        azos_records::kerr!("  regs[8] (s0):  {:#x}", self.regs[8]);
    }
}

impl ArchFrame for TrapFrame {
    type Ipc<'a> = EcallRegs<'a>;

    #[inline(always)]
    fn ipc(&mut self) -> EcallRegs<'_> {
        EcallRegs(self)
    }

    /// Shared borrow: a forked child copies the file as it stood at the `ecall`, before the result registers are written.
    const SNAPSHOT_REGS: bool = false;

    #[inline(always)]
    fn syscall_args(&self) -> [u64; 6] {
        [
            self.regs[10] as u64, self.regs[11] as u64, self.regs[12] as u64,
            self.regs[13] as u64, self.regs[14] as u64, self.regs[15] as u64,
        ]
    }

    #[inline(always)]
    fn user_sp(&self) -> u64 {
        self.regs[2] as u64
    }

    #[inline(always)]
    fn with_user_regs<R>(&self, _wanted: bool, f: impl FnOnce(&azos_sched::UserRegs) -> R) -> R {
        f(&self.regs)
    }

    /// `a1` caller TID, `a2..a5` request words, `a6` the moved-capability handle. `a7` is never written back.
    #[inline(always)]
    fn write_out(&mut self, regs: &[u64; 6]) {
        for (k, &v) in regs.iter().enumerate() {
            self.regs[11 + k] = v as _;
        }
    }

    /// `regs[0]` is the frame tag, not `x0`. `tp` is re-derived from `stvec` on every trap from U-mode.
    /// Gate canary `exec-regs-canary`: the old file is
    /// kept and abitest's `exec: the new image starts with every register zero`
    /// goes red.
    fn exec_enter(&mut self, ctx: &azos_sched::ExecHandoff) -> u64 {
        if !cfg!(feature = "exec-regs-canary") {
            self.regs[1..].fill(0);
        }
        self.sepc = ctx.entry as _;
        self.sstatus = ctx.sstatus as _; // SPP=0, SPIE=1
        self.regs[2] = ctx.user_sp as _;
        ctx.satp
    }

    #[cfg(feature = "personality-linux")]
    #[inline(never)]
    fn deliver_work(&mut self, from_syscall: bool) {
        signal_return(self, from_syscall);
    }

    #[inline]
    fn irq_stack_intact(cpu: usize) -> bool {
        super::irq::irq_stack_intact(cpu)
    }

    #[cfg(feature = "irq-in-syscall-probe")]
    fn probe(num: u64) -> Option<u64> {
        (num == PROBE_IRQ_IN_SYSCALL_NR as u64).then(|| probe_irq_in_syscall() as u64)
    }

    /// Cause 2 from U-mode with FS Off is the first touch of the F/D file: give it the file and retry.
    fn arch_exception(&mut self) -> Disposition {
        let cause = self.scause as usize;
        // A misaligned load or store, AMO included, taken in S-mode.
        #[cfg(feature = "use-robot")]
        if let Some((sp, pc)) = azos_safety_core::txn::txn_try_rollback(
            !self.came_from_user() && matches!(cause, trap::TRAP_LOAD_MISALIGNED | trap::TRAP_STORE_MISALIGNED),
        ) {
            self.regs[2] = sp as _;
            self.sepc = pc as _;
            return Disposition::Resume;
        }
        if cause == 2 && self.came_from_user() && azos_sched::fp::first_use(self as *mut Self as usize, self.sstatus as u64) {
            return Disposition::Resume;
        }
        Disposition::Default
    }
}

/// Straight from `riscv64_trap_handler`. 0 keeps the current page table.
#[inline(never)]
pub(crate) fn handle_ecall(frame: &mut TrapFrame) -> usize {
    handle_ecall_as::<false>(frame)
}

/// `FAST` is only `SYS_IPC_CALL` and `SYS_IPC_REPLY_ACCEPT`.
#[inline(always)]
pub(crate) fn handle_ecall_as<const FAST: bool>(frame: &mut TrapFrame) -> usize {
    crate::trap::syscall::enter::<Kernel, TrapFrame, FAST>(frame) as usize
}

/// Never inlined into `riscv64_trap_handler`: that frame is also the U-mode `ecall` path, and the extra registers cost every syscall.
#[inline(never)]
pub(crate) fn handle_exception(frame: &mut TrapFrame) -> usize {
    match frame.class() {
        // An `ecall` from S-mode (the U-mode one took `handle_ecall` already).
        TrapClass::Syscall => return handle_ecall(frame),
        TrapClass::PageFault => crate::trap::fault::page_fault::<Kernel, TrapFrame>(frame),
        _ => crate::trap::fault::exception::<Kernel, TrapFrame>(frame),
    }
    0
}

/// Out of line, and not `#[cold]`: a cold callee reshapes the hot caller.
/// Only `x1..x31` and `sepc` come back. `sstatus` never comes from a user frame.
#[cfg(all(target_arch = "riscv64", feature = "personality-linux"))]
#[inline(never)]
pub(crate) fn signal_return(frame: &mut trap::TrapFrame, from_syscall: bool) {
    use azos_linux_abi::signal as sig;
    let mut ctx = sig::Context {
        gpr: core::array::from_fn(|i| frame.regs[i] as u64),
        pc: frame.sepc as u64,
        pstate: 0,
    };
    let changed = azos_syscall::linux::on_return_to_user(
        &mut ctx,
        from_syscall,
        // f0..f31 and fcsr. Zero when the task has not used the file.
        &mut |w| match azos_sched::fp::frame_save() {
            Some(a) => {
                w[..33].copy_from_slice(&a);
                true
            }
            None => false,
        },
        &mut |w| {
            let mut a = [0u64; 33];
            a.copy_from_slice(&w[..33]);
            a[32] &= 0xffff_ffff;
            azos_sched::fp::frame_load(&a);
        },
    );
    if changed {
        for i in 1..32 {
            frame.regs[i] = ctx.gpr[i] as _;
        }
        frame.sepc = ctx.pc as _;
    }
}

/// `gpr[n]` is `xn`. `sstatus` never comes from a user frame.
#[cfg(feature = "personality-foreign")]
impl crate::trap::foreign::ForeignRegs for trap::TrapFrame {
    #[inline(always)]
    fn save(&self, f: &mut azos_abi::foreign::ForeignFrame) {
        for i in 1..32 {
            f.gpr[i] = self.regs[i] as u64;
        }
        // The trap path has already stepped over the `ecall`.
        f.pc = self.sepc as u64;
    }

    #[inline(always)]
    fn load(&mut self, f: &azos_abi::foreign::ForeignFrame) {
        for i in 1..32 {
            self.regs[i] = f.gpr[i] as _;
        }
        self.sepc = f.pc as _;
    }

    #[inline(always)]
    fn enter_runtime(&mut self, entry: u64, base: u64) {
        self.sepc = entry as _;
        self.regs[2] = base as _;
        self.regs[10] = base as _;
    }
}
