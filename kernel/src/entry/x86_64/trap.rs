// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 trap handling: the register-frame decode (`impl Frame`, `impl
//! ArchFrame` for the trap frame), the vector decode, the dispatcher
//! `x86_64/asm/trap_entry.S` calls (the same routing as `riscv64_trap_handler` /
//! `aarch64_trap_entry`), the syscall entries, the ISA's own exception cases
//! (NMI, `int3`, split locks) and the first entry into ring 3. The policy
//! (syscall flow and prologue, page faults, the fatal tail) is `crate::trap`;
//! the interrupt side is in `irq.rs`. The `TrapFrame` they take is in `mod.rs`.

use super::*;
use super::irq::irq_arm;
use azos_arch_api::{Frame, SyscallFrame, TrapClass};
use azos_syscall_api::services::{Disposition, KernelFault};
use crate::trap::{ArchFrame, Kernel};

/// NMIs taken (each one returns; nothing else is done with them yet).
pub static NMIS: AtomicU64 = AtomicU64::new(0);
/// Of those, the ones that interrupted ring 3, and the ones that interrupted the code mapped beside it (`isolate_entry.S`).
#[cfg(feature = "ktest")]
pub static NMIS_FROM_RING3: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ktest")]
pub static NMIS_IN_ENTRY: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ktest")]
pub(crate) fn send_nmi(cpu: usize) -> bool {
    use azos_arch::irq::{apic, encode};
    let dest = azos_arch::firmware::platform::platform().apic_id(cpu);
    dest.is_some_and(|d| apic::send_raw(d, encode::ICR_DM_NMI | encode::ICR_ASSERT))
}
#[cfg(feature = "ktest")]
pub(crate) fn ring3_isolated() -> bool {
    azos_arch::mmu::isolate::on()
}
/// `int3` taken in ring 0 (the boot self-test's); each one returns.
pub static KERNEL_BREAKPOINTS: AtomicU64 = AtomicU64::new(0);

/// #DB taken in ring 0; each one returns. And every breakpoint slot that caused one, or'ed.
pub static KERNEL_DEBUG_TRAPS: AtomicU64 = AtomicU64::new(0);
pub static KERNEL_DEBUG_SLOTS: AtomicU64 = AtomicU64::new(0);

/// #PF error code bit 1: the access was a write.
const PF_WRITE: u64 = 1 << 1;
/// #PF error code bit 4: the access was an instruction fetch.
const PF_FETCH: u64 = 1 << 4;
/// #PF error code bit 6: a shadow-stack access.
const PF_SHADOW_STACK: u64 = 1 << 6;

impl Frame for TrapFrame {
    const ISA: &'static str = "x86_64";

    /// `syscall_entry` -> Syscall, #PF -> PageFault, 0..31 -> exception,
    /// 32..255 -> Interrupt.
    #[inline]
    fn class(&self) -> TrapClass {
        let v = self.vector;
        if v == idt::SYSCALL_VECTOR {
            TrapClass::Syscall
        } else if v == idt::PF as u64 {
            TrapClass::PageFault
        } else if v >= idt::FIRST_INTERRUPT as u64 {
            TrapClass::Interrupt
        } else {
            TrapClass::OtherException
        }
    }

    /// CS.RPL == 3.
    #[inline]
    fn came_from_user(&self) -> bool {
        self.cs & 3 == 3
    }

    #[inline]
    fn fault_cause(&self) -> u32 {
        self.error_code as u32
    }

    /// CR2, which the dispatcher copies into the frame before anything can
    /// enable interrupts.
    #[inline]
    fn fault_addr(&self) -> u64 {
        self.cr2
    }

    #[inline]
    fn fault_is_write(&self) -> bool {
        self.error_code & PF_WRITE != 0
    }

    #[inline]
    fn fault_is_fetch(&self) -> bool {
        self.error_code & PF_FETCH != 0
    }

    /// #MC has its own handler (`machine_check`), which calls `fault::hw_error` for each bank.
    fn hw_error(&self) -> Option<azos_arch_api::ras::HwError> {
        None
    }

    /// A ring-3 fault is the task's, whichever vector, except #DF and #MC:
    /// those are the machine's.
    fn user_kill_status(&self) -> Option<azos_abi::exit_note::FaultKind> {
        idt::fault_kind(self.vector as usize, self.error_code)
    }
}

impl SyscallFrame for TrapFrame {
    #[inline]
    fn pc(&self) -> u64 {
        self.rip
    }

    #[inline]
    fn set_pc(&mut self, pc: u64) {
        self.rip = pc;
    }

    /// `rax`.
    #[inline]
    fn syscall_number(&self) -> u64 {
        self.regs[gpr::RAX]
    }

    /// `rdi rsi rdx r10 r8 r9`.
    #[inline]
    fn syscall_arg(&self, n: usize) -> u64 {
        self.regs[SYSCALL_ARGS[n]]
    }

    /// `rax`.
    #[inline]
    fn set_syscall_return(&mut self, v: i64) {
        self.regs[gpr::RAX] = v as u64;
    }

    /// `syscall` already left RIP past itself (RCX): no adjustment.
    #[inline]
    fn skip_syscall(&mut self) {}
}

impl ArchFrame for TrapFrame {
    type Ipc<'a> = SyscallRegs<'a>;

    #[inline(always)]
    fn ipc(&mut self) -> SyscallRegs<'_> {
        SyscallRegs(self)
    }

    const SNAPSHOT_REGS: bool = true;

    #[inline(always)]
    fn syscall_args(&self) -> [u64; 6] {
        SYSCALL_ARGS.map(|r| self.regs[r])
    }

    #[inline(always)]
    fn user_sp(&self) -> u64 {
        self.rsp
    }

    /// SYSFLOOR (aarch64's shape): the snapshot, an XSAVE image included, is
    /// built only for the calls that read it; every other call passes a static
    /// zero set and pays neither the copy nor the FP save.
    fn with_user_regs<R>(&self, wanted: bool, f: impl FnOnce(&azos_sched::UserRegs) -> R) -> R {
        // SAFETY: all-zero is a valid `ForkRegs` (plain integers and bytes).
        static NO_REGS: azos_sched::UserRegs = unsafe { core::mem::zeroed() };
        if !wanted {
            return f(&NO_REGS);
        }
        let mut r = azos_sched::UserRegs::default();
        r.gpr = self.regs;
        if self.vector == idt::SYSCALL_VECTOR {
            // A lean syscall frame never stores rcx and r11: they are the return RIP and RFLAGS.
            r.gpr[gpr::RCX] = self.rip;
            r.gpr[gpr::R11] = self.rflags;
        }
        r.rsp = self.rsp;
        r.rflags = self.rflags;
        r.fs_base = azos_arch::cpu::rdmsr(cpu::IA32_FS_BASE);
        // In the kernel the user's GS base sits in KERNEL_GS_BASE (swapgs).
        r.gs_base = azos_arch::cpu::rdmsr(cpu::IA32_KERNEL_GS_BASE);
        fp::snapshot_current(&mut r.fp);
        f(&r)
    }

    #[inline(always)]
    fn write_out(&mut self, regs: &[u64; 6]) {
        for (k, &r) in SYSCALL_OUT.iter().enumerate() {
            self.regs[r] = regs[k];
        }
    }

    /// A fresh image: zero registers, initial FP state, the new entry. Every GPR
    /// but rsp, as Linux's `elf_common_init`: none of the old image's reaches the
    /// new one, rcx and r11 included (the frame is `REBUILT_VECTOR`'s, so it
    /// returns by `iretq`, not `sysretq`). Gate canary `exec-regs-canary`: the
    /// old image's registers are put back.
    fn exec_enter(&mut self, ctx: &azos_sched::ExecHandoff) -> u64 {
        fp::start_image(ctx.satp, ctx.entry);
        #[cfg(feature = "exec-regs-canary")]
        let old = self.regs;
        *self = TrapFrame::user(ctx.entry, ctx.user_sp);
        #[cfg(feature = "exec-regs-canary")]
        {
            self.regs = old;
        }
        self.regs[gpr::RDX] = ctx.seed_word;
        0
    }

    /// Nothing yet: Linux signal delivery is not here (the
    /// `signal::Context` is aarch64-shaped).
    #[cfg(feature = "personality-linux")]
    #[inline(never)]
    fn deliver_work(&mut self, _from_syscall: bool) {}

    /// The TLB probe's one load (`smokes/tlb_probe.rs`) faulted in the kernel, or a call of ring 3 needs a page of its shadow stack.
    fn arch_page_fault(&mut self) -> bool {
        #[cfg(all(feature = "qemu", any(feature = "tlb-smoke", feature = "ktest")))]
        if !self.came_from_user() && tlb_probe_fixup(self) {
            return true;
        }
        azos_limits::X86_CET_USER_SHSTK && self.came_from_user() && self.error_code & PF_SHADOW_STACK != 0
            && super::ext::shstk::grow(self.cr2)
    }

    /// Vectors 0..31 other than #PF and NMI (counted in `x86_64_trap_entry`
    /// before any decode): the livepatch's `int3` sequence resumes; a split
    /// lock is the task's kill; everything else is the generic policy's.
    /// I-13's rollback (`azos_safety_core::txn`) has no fault to take here:
    /// its whitelist is the misaligned load/store, which ring 0 never faults
    /// on (#AC is checked at CPL 3 only), and a kernel split lock already
    /// resumes with detection off on this CPU.
    fn arch_exception(&mut self) -> Disposition {
        let v = self.vector as usize;
        if v == idt::BP && !self.came_from_user() {
            // The livepatch's `int3` sequence (text_poke::write_bp5): continue as
            // if the instruction it is writing were already in place.
            if let Some(rip) = azos_mm::text_poke::bp_resume(self.rip as usize) {
                self.rip = rip as u64;
                return Disposition::Resume;
            }
            // A trap: RIP is already past the `int3`.
            KERNEL_BREAKPOINTS.fetch_add(1, Ordering::Relaxed);
            return Disposition::Resume;
        }
        // Split-lock detection (Kconfig X86_SPLIT_LOCK): an #AC that is a split
        // lock, not the ordinary alignment check.
        if v == idt::AC && azos_arch::ext::splitlock::wanted() {
            let on = azos_arch::ext::splitlock::active_this_cpu();
            let cr0 = azos_arch::mmu::cpu::read_cr0();
            if azos_arch::cpu::features::classify_ac(on, cr0, self.rflags) == azos_arch::cpu::features::AcKind::SplitLock {
                return split_lock_fault(self);
            }
        }
        Disposition::Default
    }

    fn print(&self, what: &str) {
        print_trap(self, what);
    }

    fn print_kernel_fault(&self, f: &KernelFault) {
        azos_records::kerr!("[FATAL] x86_64 kernel page fault: {} at {} (rip={}, error={:#x})",
            if f.write { "write" } else { "read/exec" }, crate::trap::shown(f.va as u64), crate::trap::shown(self.rip),
            self.error_code);
    }
}

/// Closes a non-interrupt trap's masked window on every return path of
/// [`x86_64_trap_entry`], when the interrupted context (`RFLAGS` at entry)
/// runs with interrupts enabled. Masked-window tracer only.
#[cfg(feature = "lat-trace")]
struct LatTrapExit(u64, &'static core::panic::Location<'static>);

#[cfg(feature = "lat-trace")]
impl Drop for LatTrapExit {
    fn drop(&mut self) {
        azos_arch::lat_hook::trap_exit(self.0, self.1);
    }
}

// ── The dispatcher ──────────────────────────────────────────────────────────

/// What `trap_entry.S` calls with the saved frame (interrupts masked: every
/// gate is an interrupt gate, and `syscall` clears IF through FMASK).
/// Returns the CR3 word to install before the return, or 0.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_trap_entry(frame: &mut TrapFrame) -> u64 {
    // An NMI is counted and returns before any guard, decode or policy (K1
    // L17): `ist_common` has no nested-NMI copy, so the handler must take no
    // exception (one would `iretq`, unmask NMIs, and a second NMI would
    // overwrite this frame on the same IST slice). One atomic add takes none.
    if frame.vector as usize == idt::NMI {
        #[cfg(feature = "ktest")]
        if frame.came_from_user() {
            NMIS_FROM_RING3.fetch_add(1, Ordering::Relaxed);
            if canary!("x86-nmi-spoils-rbx") {
                frame.regs[gpr::RBX] ^= 1;
            }
        } else if super::ext::cpu_init::in_entry_text(frame.rip as usize) {
            NMIS_IN_ENTRY.fetch_add(1, Ordering::Relaxed);
        }
        count_nmi();
        return 0;
    }
    if frame.vector as usize == idt::MC {
        machine_check(frame);
        return 0;
    }
    if frame.vector as usize == idt::DF {
        double_fault(frame);
    }
    if frame.vector as usize == idt::DB {
        if !frame.came_from_user() {
            kernel_debug(frame);
            return 0;
        }
        // The cause would otherwise still be there at the next one.
        cpu::debug::take_cause();
    }
    // Masked-window tracer (`lat-trace`): a trap from a context with `IF`
    // set opens a window. The interrupt path closes it in
    // `x86_64_trap_resched`; every other class on return, through
    // `LatTrapExit` (a syscall usually closed it earlier, at `enable_all`).
    #[cfg(feature = "lat-trace")]
    let _lat_exit = {
        let flags = frame.rflags;
        azos_arch::lat_hook::trap_enter(flags, core::panic::Location::caller());
        if matches!(frame.class(), TrapClass::Interrupt) {
            None
        } else {
            Some(LatTrapExit(flags, core::panic::Location::caller()))
        }
    };
    // Lockdep (N1): no lock held when this returns to ring 3.
    // QSBR (Kconfig RCU_QSBR, N4): a syscall or exception does nothing
    // unless this is an RT CPU (RCU_NOCBS_CPUS); the interrupt arm has its
    // own boundary, out of line (`azos_syscall::trap::irq::arm`).
    let _rcu = azos_sync::qsbr::TrapBoundary::exception(|| frame.came_from_user());
    let _ld = azos_sync::lockdep::UserReturn::arm(|| frame.came_from_user());
    match frame.class() {
        TrapClass::Syscall => azos_syscall::trap::syscall::enter::<Kernel, TrapFrame, false>(frame),
        TrapClass::Interrupt => {
            irq_arm(frame);
            0
        }
        TrapClass::PageFault => {
            frame.cr2 = cpu::read_cr2();
            if azos_arch::mmu::isolate::on() && frame.came_from_user() {
                let root = azos_arch::mmu::cr3_root(cpu::read_cr3());
                if crate::boot_hooks::follow_root(root, frame.cr2 as usize) {
                    return 0;
                }
            }
            azos_syscall::trap::fault::page_fault::<Kernel, TrapFrame>(frame);
            0
        }
        TrapClass::OtherException => {
            azos_syscall::trap::fault::exception::<Kernel, TrapFrame>(frame);
            0
        }
    }
}

/// #DF, on its own IST stack: an exception the CPU could not deliver. A #PF in a task stack's guard that could not push its
/// frame there is that stack's overflow, said in one line before the report of the fatal trap that follows, which may not fit
/// this stack. CR2 decides, as the SDM leaves the saved RIP of a #DF undefined; RSP one below a full stack decides too.
#[cold]
#[inline(never)]
fn double_fault(frame: &TrapFrame) {
    use azos_arch::{Cpu, ARCH};
    let (pc, sp, addr) = (frame.rip as usize, frame.rsp as usize, cpu::read_cr2() as usize);
    if let Some(slot) = azos_mm::kstack::guard_of(addr).or_else(|| azos_mm::kstack::guard_of(sp.wrapping_sub(1))) {
        crate::entry::say_stack_overflow(slot, pc, sp);
        azos_recovery::panicmsg::OVERFLOW.note(ARCH.hart_id(), pc, sp, slot, addr);
    }
}

/// #DB in ring 0, on its own IST stack: ring 3's breakpoint, held back by `mov ss` or on a user page the kernel copies. Like an NMI it can sit
/// before `syscall_entry`'s `swapgs` or inside any lock, so it is counted and nothing else. Disarmed first: a second one would overwrite this frame.
#[inline(always)]
fn kernel_debug(frame: &mut TrapFrame) {
    let armed = cpu::debug::quiet();
    #[cfg(feature = "pt-protection")]
    let window = pool_window_shut();
    let cause = cpu::debug::take_cause();
    KERNEL_DEBUG_SLOTS.fetch_or(cause & cpu::debug::DR6_SLOTS, Ordering::Relaxed);
    KERNEL_DEBUG_TRAPS.fetch_add(1, Ordering::Release);
    frame.rflags = cpu::debug::resume_flags(frame.rflags);
    #[cfg(feature = "pt-protection")]
    if let Some(token) = window {
        azos_arch::ArchPlatform::pt_window_close(&azos_arch::ARCH, token);
    }
    cpu::debug::resume(armed);
}

/// Execution breakpoints on this CPU at the two places a #DB finds ring 3's state under ring 0's CS: `syscall_entry` before its `swapgs`
/// (ring 3's RSP too), and the `int3` stub. Slots 0 and 1; `false` clears them.
#[cfg(feature = "ktest")]
pub(crate) fn watch_entries(on: bool) {
    if on {
        cpu::debug::load(&cpu::debug::Plan::kernel_execute(cpu::rdmsr(cpu::IA32_LSTAR), super::ext::cpu_init::vector_stub(idt::BP)));
    } else {
        cpu::debug::reset_this_cpu();
    }
}

/// The NMI's whole work: one atomic add, with ring 3's breakpoints off (a #DB here would `iretq` and unmask NMIs). With PT_PROTECTION the pool is locked
/// around it, so an NMI that lands inside a page-table write window does not run
/// with the window open; that is two MSR accesses on a CPU that has the MSR
/// (`engaged`), which take no exception.
#[inline(always)]
fn count_nmi() {
    let armed = cpu::debug::quiet();
    #[cfg(feature = "pt-protection")]
    let window = pool_window_shut();
    NMIS.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "pt-protection")]
    if let Some(token) = window {
        azos_arch::ArchPlatform::pt_window_close(&azos_arch::ARCH, token);
    }
    cpu::debug::resume(armed);
}

/// PT_PROTECTION: deny writes to the pool on this CPU for an exception that
/// can arrive inside a write window; `None` when the pool is not locked.
#[cfg(feature = "pt-protection")]
#[inline(always)]
fn pool_window_shut() -> Option<u64> {
    azos_mm::ptprot::keyed().then(|| azos_arch::ArchPlatform::pt_window_shut(&azos_arch::ARCH))
}

/// #MC. From ring 0 it is on its own IST stack through `ist_common` and, like an NMI, possibly inside code that holds any lock
/// or sits before `syscall_entry`'s `swapgs`: no guard, no lock. From ring 3 it is on the task's stack (`off_ist_entry`).
/// `ext::mca::check` reads the banks; what it returns to resume or to end a task is dealt with here, and anything else halts.
#[cold]
#[inline(never)]
fn machine_check(frame: &mut TrapFrame) {
    let armed = cpu::debug::quiet();
    #[cfg(feature = "pt-protection")]
    let window = pool_window_shut();
    use azos_syscall_api::services::FaultServices;
    use super::ext::mca::{check, finished, started, Then};
    let cpu = <Kernel as FaultServices<TrapFrame>>::cpu();
    let status = azos_arch::ext::mce::mcg_status();
    let (on, then) = match started(frame, cpu) {
        Ok(on) => (on, check(frame, cpu, status)),
        Err(then) => (None, then),
    };
    match then {
        Then::Halt(why, bank, bank_status) => halt_on_check(frame, cpu as u64, status, why, bank, bank_status),
        Then::Resume => {
            finished(cpu, on);
            #[cfg(feature = "pt-protection")]
            if let Some(token) = window {
                azos_arch::ArchPlatform::pt_window_close(&azos_arch::ARCH, token);
            }
            cpu::debug::resume(armed);
        }
        Then::EndTask(e) => {
            // A task's end takes locks, turns interrupts on and schedules: never on the check stack, which it would keep for good.
            if on.is_some() {
                halt_on_check(frame, cpu as u64, status, "a task would end on the check stack", 0, 0);
            }
            #[cfg(feature = "pt-protection")]
            if let Some(token) = window {
                azos_arch::ArchPlatform::pt_window_close(&azos_arch::ARCH, token);
            }
            cpu::debug::resume(armed);
            // The guards of any other ring-3 exception: the task's end takes locks and schedules.
            let _rcu = azos_sync::qsbr::TrapBoundary::exception(|| true);
            let _ld = azos_sync::lockdep::UserReturn::arm(|| true);
            azos_syscall::trap::fault::hw_error::<Kernel, TrapFrame>(frame, e);
        }
    }
}

/// The actuators are stopped (the panicked flag, then the providers' lock-free stops), the check is recorded in
/// `azos_arch::ext::mce::RECORD` (atomics), and the fatal tail runs, which claims the console instead of waiting for it. Gate canary
/// `mce-record-canary`: the record is not written; `mce-stop-canary`: the stop comes only with the fatal tail, after the record.
fn halt_on_check(frame: &TrapFrame, cpu: u64, status: u64, why: &str, bank: u32, bank_status: u64) -> ! {
    use azos_syscall_api::services::FaultServices;
    if !cfg!(feature = "mce-stop-canary") {
        <Kernel as FaultServices<TrapFrame>>::stop_actuators();
    }
    #[cfg(feature = "use-robot")]
    let stop = azos_robot::motor_cmd_is_valid();
    #[cfg(not(feature = "use-robot"))]
    let stop = false;
    let n = if cfg!(feature = "mce-record-canary") {
        0
    } else {
        azos_arch::ext::mce::RECORD.note(cpu, frame.rip, frame.cs, frame.rflags, status)
    };
    azos_syscall::trap::fault::fatal_note::<Kernel, TrapFrame>(format_args!(
        "[MCE] machine check on cpu {}: {}: rip={:#x} cs={:#x} rflags={:#x} mcg_status={:#x} bank={} status={:#x} count={} motor_stop={}; halting",
        cpu, why, frame.rip, frame.cs, frame.rflags, status, bank, bank_status, n, stop))
}

/// The lean `syscall` entry's ordinary target (trap_entry.S, `syscall_entry`,
/// Chain E cut 7): every syscall but the two IPC fast calls.
/// [`x86_64_trap_entry`]'s syscall arm without its decode: only a `syscall`
/// reaches `syscall_entry`, so the class is known. The same guards (the QSBR
/// exception boundary, lockdep's `UserReturn`), then the generic flow.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_native_syscall(frame: &mut TrapFrame) -> u64 {
    native_syscall::<false>(frame)
}

/// The lean `syscall` entry's IPC branch (trap_entry.S, Chain E cut 7): `rax`
/// is `SYS_IPC_CALL` or `SYS_IPC_REPLY_ACCEPT`. As
/// [`x86_64_native_syscall`], but the filter verdict alone and the fast path in
/// this frame. A miss (a Linux task's number among them: the verdict says so)
/// takes the ordinary dispatch from here.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_fast_ipc_syscall(frame: &mut TrapFrame) -> u64 {
    native_syscall::<true>(frame)
}

#[inline(always)]
fn native_syscall<const FAST: bool>(frame: &mut TrapFrame) -> u64 {
    // As `x86_64_trap_entry`, in its order.
    #[cfg(feature = "lat-trace")]
    let _lat_exit = {
        let flags = frame.rflags;
        azos_arch::lat_hook::trap_enter(flags, core::panic::Location::caller());
        LatTrapExit(flags, core::panic::Location::caller())
    };
    let _rcu = azos_sync::qsbr::TrapBoundary::exception(|| frame.came_from_user());
    let _ld = azos_sync::lockdep::UserReturn::arm(|| frame.came_from_user());
    azos_syscall::trap::syscall::enter::<Kernel, TrapFrame, FAST>(frame)
}

/// `azos_abi::foreign::ForeignFrame::gpr` index of each of the trap frame's
/// registers (`gpr` order, rax..r15 without rsp), in the hardware's
/// encoding order the ABI documents.
#[cfg(feature = "personality-foreign")]
const FOREIGN_GPR: [(usize, usize); gpr::COUNT] = [
    (gpr::RAX, 0), (gpr::RCX, 1), (gpr::RDX, 2), (gpr::RBX, 3), (gpr::RBP, 5), (gpr::RSI, 6),
    (gpr::RDI, 7), (gpr::R8, 8), (gpr::R9, 9), (gpr::R10, 10), (gpr::R11, 11), (gpr::R12, 12),
    (gpr::R13, 13), (gpr::R14, 14), (gpr::R15, 15),
];
/// The foreign frame's index of rsp.
#[cfg(feature = "personality-foreign")]
const FOREIGN_RSP: usize = 4;

/// The foreign-ABI frame of an x86_64 `syscall` (`crate::trap::foreign`).
/// Only the arithmetic flags and the direction flag move (`FLAGS_USER_MASK`):
/// IF, TF, IOPL and the rest stay the kernel's.
#[cfg(feature = "personality-foreign")]
impl crate::trap::foreign::ForeignRegs for TrapFrame {
    #[inline(always)]
    fn save(&self, f: &mut azos_abi::foreign::ForeignFrame) {
        for (k, i) in FOREIGN_GPR {
            f.gpr[i] = self.regs[k];
        }
        f.gpr[FOREIGN_RSP] = self.rsp;
        // `syscall` overwrote rcx and r11 with the return RIP and RFLAGS,
        // and the lean entry does not save them (its frame slots are an
        // earlier trap's): report what the hardware left, as a full save.
        f.gpr[1] = self.rip;
        f.gpr[11] = self.rflags;
        // `syscall` left RIP past itself.
        f.pc = self.rip;
        f.flags = self.rflags & azos_abi::foreign::FLAGS_USER_MASK;
    }

    #[inline(always)]
    fn load(&mut self, f: &azos_abi::foreign::ForeignFrame) {
        use azos_abi::foreign::FLAGS_USER_MASK;
        for (k, i) in FOREIGN_GPR {
            self.regs[k] = f.gpr[i];
        }
        self.rsp = f.gpr[FOREIGN_RSP];
        self.rip = f.pc;
        self.rflags = (self.rflags & !FLAGS_USER_MASK) | f.flags;
        // rcx and r11 are the runtime's: the full return.
        self.vector = super::REBUILT_VECTOR;
    }

    #[inline(always)]
    fn enter_runtime(&mut self, entry: u64, base: u64) {
        self.rip = entry;
        self.rsp = base;
        self.regs[gpr::RDI] = base;
    }
}

/// The IPC fast path's view of a `syscall` frame: [`SYSCALL_ARGS`] in,
/// [`SYSCALL_OUT`] out (the registers `ArchFrame::write_out` writes).
pub(crate) struct SyscallRegs<'a>(&'a mut TrapFrame);

unsafe extern "C" {
    /// The IPC fast path's resume stub (trap_entry.S).
    fn x86_64_ipc_resume_stub();
}

/// The IPC fast path's resume stub, for `azos_syscall::fastpath::set_resume_stub`.
pub(crate) fn ipc_resume_stub() -> usize {
    x86_64_ipc_resume_stub as *const () as usize
}

impl azos_syscall::fastpath::IpcRegs for SyscallRegs<'_> {
    #[inline(always)]
    fn arg(&self, n: usize) -> u64 {
        self.0.regs[SYSCALL_ARGS[n]]
    }
    #[inline(always)]
    fn set_out(&mut self, n: usize, v: u64) {
        self.0.regs[SYSCALL_OUT[n]] = v;
    }
    /// Kconfig IPC_FASTPATH_RESUME: this frame (a `syscall`'s, the only one
    /// the fast path sees) and the stub that returns through it, without
    /// `lat-trace` (its trap-exit hook).
    #[inline(always)]
    fn resume_point(&self) -> azos_syscall::fastpath::FastResume {
        let pc = Self::resume_pc();
        if cfg!(feature = "lat-trace") || pc == 0 {
            return azos_syscall::fastpath::FastResume::NONE;
        }
        azos_syscall::fastpath::FastResume { sp: &*self.0 as *const TrapFrame as usize, pc }
    }
    /// `x86_64_ipc_resume_stub`, once the boot gave it ([`ipc_resume_stub`]).
    #[inline(always)]
    fn resume_pc() -> usize {
        azos_syscall::fastpath::resume_stub()
    }
    /// What `syscall_dispatch`'s copy-back and `syscall`'s tail write: the
    /// extra return registers and `rax` (`syscall` left RIP past itself).
    #[inline(always)]
    unsafe fn finish_at(at: usize, a0: i64, out: Option<&[u64; 6]>) {
        // SAFETY: the caller's contract: `at` is the trap frame of a claimed
        // task, parked in its syscall, that no CPU runs.
        let frame = unsafe { &mut *(at as *mut TrapFrame) };
        if let Some(out) = out {
            for (k, &v) in out.iter().enumerate() {
                frame.regs[SYSCALL_OUT[k]] = v;
            }
        }
        frame.regs[gpr::RAX] = a0 as u64;
    }
}

/// The TLB probe's one load (`smokes/tlb_probe.rs`) faulted: resume after
/// it with RAX = 0 and RDX = `14 << 32 | error code`, as its riscv64 and
/// aarch64 versions resume from their private trap vectors.
#[cfg(all(feature = "qemu", any(feature = "tlb-smoke", feature = "ktest")))]
fn tlb_probe_fixup(frame: &mut TrapFrame) -> bool {
    unsafe extern "C" {
        static azos_tlb_probe_load_insn: u8;
        static azos_tlb_probe_resume: u8;
    }
    if frame.rip != (&raw const azos_tlb_probe_load_insn) as u64 {
        return false;
    }
    frame.regs[gpr::RAX] = 0;
    frame.regs[gpr::RDX] = (idt::PF as u64) << 32 | frame.error_code;
    frame.rip = (&raw const azos_tlb_probe_resume) as u64;
    true
}

/// A split-locked atomic raised #AC. Ring 3: the task is killed (a bus lock
/// held across a cache-line split is unbounded jitter for every real-time
/// task on another core) and the kill is a `split-lock` decision record, a
/// durable one (Verdict::Refuse reaches the flight recorder). Ring 0: a
/// kernel bug; it panics when Kconfig `X86_SPLIT_LOCK_KERNEL_PANIC` says so
/// (development kernels), else warns and clears the detection bit on this CPU
/// so the faulting access retries.
fn split_lock_fault(frame: &mut TrapFrame) -> Disposition {
    use azos_abi::exit_note::{ExitNote, FaultKind};
    let cpu = azos_sched::smp::current_cpu_id() as u64;
    if frame.came_from_user() {
        let tid = azos_sched::current_task_tid();
        azos_decision::record(azos_decision::Rule::SplitLock, azos_decision::Verdict::Refuse, tid,
                              [frame.rip, cpu, 0]);
        if crate::trap::kernel::user_fault_report() {
            azos_records::kwarn!("[SPLIT-LOCK] task '{}' (tid {}) split-locked an atomic at rip {} on cpu {}: killed",
                azos_sched::current_task_name(), tid, crate::trap::shown(frame.rip), cpu);
        }
        return Disposition::Kill(ExitNote::Faulted(FaultKind::Alignment));
    }
    if azos_limits::X86_SPLIT_LOCK_KERNEL_PANIC {
        panic!("[SPLIT-LOCK] the kernel split-locked an atomic at rip {} on cpu {}", crate::trap::shown(frame.rip), cpu);
    }
    if crate::trap::kernel::user_fault_report() {
        azos_records::kwarn!("[SPLIT-LOCK] the kernel split-locked an atomic at rip {} on cpu {}: \
                              detection off on this CPU", crate::trap::shown(frame.rip), cpu);
    }
    azos_arch::ext::splitlock::disable_this_cpu();
    Disposition::Resume
}

fn print_trap(frame: &TrapFrame, what: &str) {
    azos_records::kwarn!("[X86-TRAP] {}: vector {} ({}), error code {:#x}", what, frame.vector,
        idt::vector_name(frame.vector as usize), frame.error_code);
    azos_records::kwarn!("[X86-TRAP]   rip {} cs {:#x} rflags {:#x} rsp {} ss {:#x}",
        crate::trap::shown(frame.rip), frame.cs, frame.rflags, crate::trap::shown(frame.rsp), frame.ss);
}


// ── First entry into ring 3: the same tail as every trap return ─────────────
//
// `crates/core/sched/src/process.rs`'s `sret_to_user`/`sret_to_user_forked`
// call these. Each builds an ordinary `TrapFrame` and hands it to
// `trap_entry.S`'s `trap_return` through `x86_64_ret_to_user`, so there is
// one ring-3 return sequence in the kernel (aarch64's shape).

unsafe extern "C" {
    fn x86_64_ret_to_user(frame: *const TrapFrame, cr3: u64) -> !;
}

/// Fresh image entry with its stack and seed word, IF set and the initial FP state. `cr3` = the new root word,
/// or 0 to keep the one installed.
///
/// # Safety
/// Same contract as `process::sret_to_user`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn x86_64_enter_user(entry: u64, user_sp: u64, cr3: u64, seed_word: u64) -> ! {
    fp::start_image(if cr3 == 0 { azos_arch::cpu::read_cr3() } else { cr3 }, entry);
    let mut frame = TrapFrame::user(entry, user_sp);
    frame.regs[gpr::RDX] = seed_word;
    {
        use azos_arch::Interrupts;
        azos_arch::ARCH.disable_all();
    }
    // A fresh image starts with zero FS and GS bases, not the last ring-3
    // task's on this CPU (the user GS base waits in KERNEL_GS_BASE).
    azos_sched::fp::set_thread_pointer(0);
    azos_arch::cpu::set_user_gs_base(0);
    // SAFETY: per the caller; the frame lives on this (abandoned) stack
    // until `trap_return` has loaded it.
    unsafe { x86_64_ret_to_user(&frame, cr3) }
}

/// A forked child's first entry: the parent's ring-3 registers from `regs`
/// with rax = 0, resuming at `entry`; the parent's FP image becomes the
/// child's; FS and GS bases restored.
///
/// # Safety
/// Same contract as `process::sret_to_user_forked`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn x86_64_enter_user_forked(entry: u64, cr3: u64, regs: *const azos_sched::UserRegs) -> ! {
    // SAFETY: per the caller, a published child context.
    let regs = unsafe { &*regs };
    fp::adopt(&regs.fp);
    fp::start_child(if cr3 == 0 { azos_arch::cpu::read_cr3() } else { cr3 }, entry, &regs.fp);
    let mut frame = TrapFrame::user(entry, regs.rsp);
    frame.regs = regs.gpr;
    frame.regs[gpr::RAX] = 0; // fork() returns 0 in the child
    // The parent's arithmetic flags, never its IOPL/NT/RF/TF; always IF.
    frame.rflags = (regs.rflags & !(cpu::RFLAGS_IOPL | cpu::RFLAGS_NT | cpu::RFLAGS_RF | cpu::RFLAGS_TF))
        | cpu::USER_RFLAGS_INIT;
    {
        use azos_arch::Interrupts;
        azos_arch::ARCH.disable_all();
    }
    azos_sched::fp::set_thread_pointer(regs.fs_base);
    // The user GS base waits in KERNEL_GS_BASE for trap_return's swapgs.
    azos_arch::cpu::set_user_gs_base(regs.gs_base);
    // SAFETY: per the caller.
    unsafe { x86_64_ret_to_user(&frame, cr3) }
}
