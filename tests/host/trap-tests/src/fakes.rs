// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thread-local. The policy is generic over a type, so each test starts from [`reset`].

use std::cell::RefCell;

use azos_arch_api::ras::{BadAddr, Context, HwError, Severity};
use azos_arch_api::{FaultKind, Frame, SyscallFrame, TrapClass};
use azos_syscall_api::services::{Cow, Demand, Disposition, EntryKind, FaultServices, IrqServices, KernelFault, NoPage, SyscallServices};
use azos_abi::error::Status;

/// What the fake personality of a word-0 task answers a refused call with:
/// not the native word, so a flow that ignored the personality shows.
pub const PERSONALITY_DENIED: i64 = -13;


pub struct St {
    pub log: Vec<String>,
    // syscalls
    pub domain: u32,
    /// The running task: the subject of a pledge receipt.
    pub tid: u32,
    /// The slot of the running task, whose line counts its entries.
    pub slot: usize,
    pub kind: EntryKind,
    pub shortcut: Option<i64>,
    pub dispatch_ret: i64,
    pub dispatches: Vec<(u64, bool)>,
    pub exec: Option<u64>,
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    pub work: bool,
    pub trace: bool,
    /// Kconfig SYSCALL_VDSO_ONLY, per test.
    pub vdso_only: bool,
    /// A system suspend is freezing: the freeze point logs.
    pub freezing: bool,
    pub word: crate::work_word::WorkWord,
    /// Returns that took the slow hooks.
    pub slow: u32,
    // faults
    pub user_pt: usize,
    pub cow: Vec<Cow>,
    pub demand_ok: bool,
    pub demand_oom: bool,
    /// The page moves on before it is mapped.
    pub demand_busy: bool,
    /// The task's own limit refuses the page table.
    pub demand_limit: bool,
    /// Somebody reclaims: a task with no frame waits.
    pub reclaims: bool,
    pub accessed_ok: bool,
    pub dirty_ok: bool,
    pub report: bool,
    pub arch_pf: bool,
    pub arch_exc: Disposition,
    // interrupts
    pub stack_ok: bool,
    pub schedules: u32,
    /// The CPU the interrupt exit runs on (3); `schedule()` may move it.
    pub cpu: usize,
    /// What happens while the task is switched out, once per `schedule()`.
    pub on_schedule: Option<fn()>,
}

impl St {
    fn new() -> Self {
        St {
            log: Vec::new(),
            domain: 0,
            tid: 0,
            slot: 0,
            kind: EntryKind::Native,
            shortcut: None,
            dispatch_ret: 1000,
            dispatches: Vec::new(),
            exec: None,
            #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
            work: false,
            trace: false,
            vdso_only: false,
            freezing: false,
            word: crate::work_word::WorkWord::new(),
            slow: 0,
            user_pt: 0x8000,
            cow: Vec::new(),
            demand_ok: false,
            demand_oom: false,
            demand_busy: false,
            demand_limit: false,
            reclaims: false,
            accessed_ok: false,
            dirty_ok: false,
            report: true,
            arch_pf: false,
            arch_exc: Disposition::Default,
            stack_ok: true,
            schedules: 0,
            cpu: 3,
            on_schedule: None,
        }
    }
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::new());
}

/// Run `f` on this thread's fake kernel.
pub fn with<R>(f: impl FnOnce(&mut St) -> R) -> R {
    ST.with(|s| f(&mut s.borrow_mut()))
}

/// Start a test from a fresh kernel.
pub fn reset() {
    ST.with(|s| *s.borrow_mut() = St::new());
}

pub fn log(s: impl Into<String>) {
    let s = s.into();
    with(|st| st.log.push(s));
}

pub fn logged() -> Vec<String> {
    with(|st| st.log.clone())
}

/// Did the policy log a line that contains `needle`?
static DOMAIN_TABLE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The domain table is one global: a test that creates or counts Domains holds this for its whole body.
pub fn domains() -> std::sync::MutexGuard<'static, ()> {
    DOMAIN_TABLE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn saw(needle: &str) -> bool {
    with(|st| st.log.iter().any(|l| l.contains(needle)))
}

/// Index of the first logged line containing `needle`.
pub fn at(needle: &str) -> Option<usize> {
    with(|st| st.log.iter().position(|l| l.contains(needle)))
}

/// The load of the kernel's copy out of a user's frame, and where the copy goes on when it is given up.
pub const USER_COPY_LOAD: u64 = 0x8000_1000;
pub const USER_COPY_LOST: u64 = 0x8000_1040;

/// What `end_task` and `fatal_halt` (`-> !`) unwind with, so a test can catch them.
#[derive(Debug, PartialEq, Eq)]
pub struct Killed(pub i32);
#[derive(Debug, PartialEq, Eq)]
pub struct Halted;

/// Run `f`; the outcome of a path that never returns.
pub enum Ended {
    Returned,
    Killed(i32),
    Halted,
}

pub fn ends(f: impl FnOnce()) -> Ended {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(()) => Ended::Returned,
        Err(p) => {
            if let Some(k) = p.downcast_ref::<Killed>() {
                Ended::Killed(k.0)
            } else if p.downcast_ref::<Halted>().is_some() {
                Ended::Halted
            } else {
                std::panic::resume_unwind(p)
            }
        }
    }
}

pub struct Fake;

/// The sources, each counted as the kernel's is where it changes its own state.
pub fn freezing(on: bool) {
    with(|s| {
        s.freezing = on;
        s.word.freeze(on);
    });
}

pub fn publish_exec(ctx: u64) {
    with(|s| {
        s.exec = Some(ctx);
        s.word.up(crate::work_word::EXEC);
    });
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn add_work() {
    with(|s| {
        s.work = true;
        s.word.up(crate::work_word::RETURN_WORK);
    });
}

/// Each ISA's trap PC past its vDSO entry (`VdsoSyscallEntry::trap_pc`):
/// `sepc` at the `ecall`, `ELR_EL1` past `svc #0`, `RCX` past `syscall`.
pub fn trap_pc<F: Frame>() -> u64 {
    match F::ISA {
        "riscv64" => 0,
        "aarch64" => 4,
        _ => 2,
    }
}

impl<F: Frame> SyscallServices<F> for Fake {
    type Entry = EntryKind;
    type Exec = u64;

    fn interrupts_on() {
        log("interrupts_on");
    }
    fn census_enter() {
        log("census_enter");
    }
    fn census_exit() {
        log("census_exit");
    }
    fn trace_on() -> bool {
        with(|s| s.trace)
    }
    fn trace_enter(num: u64, a0: u64, a1: u64) {
        log(format!("trace_enter {num} {a0} {a1}"));
    }
    fn trace_exit(num: u64, ret: i64) {
        log(format!("trace_exit {num} {ret}"));
    }
    fn verdict(_num: u64) -> EntryKind {
        log("verdict");
        with(|s| s.kind)
    }
    fn refused() -> i64 {
        match with(|s| s.kind) {
            EntryKind::Native => Status::Denied.to_syscall_ret(),
            EntryKind::Personality => PERSONALITY_DENIED,
        }
    }

    /// The kernel's predicate (`azos_syscall::handlers::native_call_site_ok`)
    /// with the option and the ISA's trap PC taken from the test, for a process at the fixed vDSO base.
    fn call_site_ok(num: u64, pc: u64) -> bool {
        let trap_pc = trap_pc::<F>();
        !with(|s| s.vdso_only)
            || azos_abi::vdso::is_syscall_entry_trap(azos_abi::vdso::VDSO_USER_BASE as u64, pc, num, trap_pc)
    }
    fn call_site_refused(num: u64, pc: u64) -> i64 {
        log(format!("call_site_refused {num} {pc:#x}"));
        Status::Denied.to_syscall_ret()
    }

    fn shortcut(num: u64) -> Option<i64> {
        log(format!("shortcut {num}"));
        with(|s| s.shortcut)
    }
    fn kind(entry: &EntryKind) -> EntryKind {
        *entry
    }
    fn domain_entry(num: u64, case: u8, bit: u8) -> bool {
        crate::domain::enter(with(|s| s.slot), with(|s| s.domain), with(|s| s.tid), num, case, bit)
    }
    fn fast_or_dispatch(_frame: &mut F, num: u64, _entry: EntryKind) -> i64 {
        log(format!("fast_or_dispatch {num}"));
        with(|s| {
            s.dispatches.push((num, true));
            s.dispatch_ret
        })
    }
    fn dispatch(_frame: &mut F, num: u64, _entry: EntryKind) -> i64 {
        log(format!("dispatch {num}"));
        with(|s| {
            s.dispatches.push((num, false));
            s.dispatch_ret
        })
    }
    fn work_word() -> u32 {
        with(|s| s.word.load())
    }
    fn freeze_point() {
        if with(|s| s.freezing) {
            log("freeze_point");
        }
    }
    fn take_exec() -> Option<u64> {
        with(|s| {
            s.slow += 1;
            s.exec.take().inspect(|_| s.word.down(crate::work_word::EXEC))
        })
    }
    fn exec_enter(_frame: &mut F, ctx: u64) -> u64 {
        log(format!("exec_enter {ctx:#x}"));
        ctx
    }
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work_pending() -> bool {
        with(|s| s.work)
    }
    #[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
    fn return_work(_frame: &mut F) {
        log("return_work");
        with(|s| {
            s.work = false;
            s.word.down(crate::work_word::RETURN_WORK);
        });
    }
}

impl<F: Frame> FaultServices<F> for Fake {
    fn trace_fault(addr: u64, cause: u32) {
        log(format!("trace_fault {addr:#x} {cause}"));
    }
    type Space = usize;
    fn user_space() -> Option<usize> {
        Some(with(|s| s.user_pt)).filter(|&pt| pt != 0)
    }
    fn cow(pt: usize, va: u64) -> Cow {
        log(format!("cow {pt:#x} {va:#x}"));
        with(|s| if s.cow.is_empty() { Cow::No } else { s.cow.remove(0) })
    }
    fn demand(pt: usize, va: u64, _access: azos_mm::access::Access) -> Demand {
        log(format!("demand {pt:#x} {va:#x}"));
        with(|s| match () {
            () if s.demand_oom => Demand::OutOfMemory,
            () if s.demand_busy => Demand::Busy,
            () if s.demand_limit => Demand::OverLimit,
            () if s.demand_ok => Demand::Resolved,
            () => Demand::No,
        })
    }
    fn accessed(pt: usize, va: u64) -> bool {
        log(format!("accessed {pt:#x} {va:#x}"));
        with(|s| s.accessed_ok)
    }
    fn dirty(pt: usize, va: u64) -> bool {
        log(format!("dirty {pt:#x} {va:#x}"));
        with(|s| s.dirty_ok)
    }
    fn wait_for_memory(va: u64, why: NoPage) -> bool {
        log(format!("wait_for_memory {va:#x} {why:?}"));
        with(|s| s.reclaims)
    }
    fn cow_oom(va: u64) {
        log(format!("cow_oom {va:#x}"));
    }
    fn integrity_fault(kind: FaultKind, pc: u64, cause: u32) {
        log(format!("integrity_fault {kind:?} pc={pc:#x} cause={cause:#x}"));
    }
    fn demand_oom(va: u64) {
        log(format!("demand_oom {va:#x}"));
    }
    fn over_limit(va: u64) {
        log(format!("over_limit {va:#x}"));
    }
    fn in_null_guard(va: u64) -> bool {
        va < 0x1000
    }
    fn in_stack_area(va: u64) -> bool {
        (0x7ffc_0000..0x8000_0000).contains(&va)
    }
    fn user_fault_report() -> bool {
        with(|s| s.report)
    }
    fn warn(args: core::fmt::Arguments<'_>) {
        log(format!("warn: {args}"));
    }
    fn error(args: core::fmt::Arguments<'_>) {
        log(format!("error: {args}"));
    }
    fn print(_frame: &F, what: &str) {
        log(format!("print {} {what}", F::ISA));
    }
    fn print_kernel_fault(_frame: &F, f: &KernelFault) {
        log(format!("print_kernel_fault {} {} at {:#x} cpu={} null={} resolved={:?}",
            F::ISA, if f.write { "write" } else { "read/exec" }, f.va, f.cpu, f.null_guard, f.resolved));
    }
    fn cpu() -> usize {
        3
    }
    fn tid() -> u32 {
        42
    }
    fn task_name() -> &'static str {
        "tester"
    }
    fn crashdump(_frame: &F, status: i32) {
        log(format!("crashdump {status}"));
    }
    fn end_task(status: i32) -> ! {
        log(format!("kill {status}"));
        std::panic::resume_unwind(Box::new(Killed(status)))
    }
    fn resolved() -> (u64, u64) {
        (7, 9)
    }
    fn entries() -> [u64; 3] {
        [5, 1, 2]
    }
    fn stop_actuators() {
        log("stop_actuators");
    }
    fn halt_begin() {
        log("halt_begin");
    }
    fn halt_report() {
        log("halt_report");
    }
    fn trace_dump() {
        log("trace_dump");
    }
    fn fatal_halt() -> ! {
        log("fatal_halt");
        std::panic::resume_unwind(Box::new(Halted))
    }
    fn arch_page_fault(_frame: &mut F) -> bool {
        log("arch_page_fault");
        with(|s| s.arch_pf)
    }
    fn hw_error(cause: u32, e: &HwError) {
        log(format!("hw_error cause={cause} addr={:x?} {:?}", e.addr, e.action()));
    }
    fn user_copy_recovery(pc: u64) -> Option<u64> {
        (pc == USER_COPY_LOAD).then_some(USER_COPY_LOST)
    }
    fn arch_exception(_frame: &mut F) -> Disposition {
        log("arch_exception");
        with(|s| s.arch_exc)
    }
}

pub struct Guard(&'static str);
impl Drop for Guard {
    fn drop(&mut self) {
        log(format!("drop {}", self.0));
    }
}

impl<F: Frame> IrqServices<F> for Fake {
    type ArmGuard = Guard;
    fn arm_guard(user: bool) -> Guard {
        log(format!("arm_guard user={user}"));
        Guard("arm_guard")
    }
    type ExitGuard = Guard;
    fn exit_guard(user: bool) -> Guard {
        log(format!("exit_guard user={user}"));
        Guard("exit_guard")
    }
    fn cpu() -> usize {
        with(|s| s.cpu)
    }
    fn irq_stack_intact(_cpu: usize) -> bool {
        with(|s| s.stack_ok)
    }
    fn isr_enter(cpu: usize) {
        log(format!("isr_enter {cpu}"));
    }
    fn isr_exit(cpu: usize) {
        log(format!("isr_exit {cpu}"));
    }
    fn watchdog_tick() -> u64 {
        log("watchdog_tick");
        100
    }
    fn hung_tick(now: u64) {
        log(format!("hung_tick {now}"));
    }
    fn vdso_tick(ticks: u64, uptime_ms: Option<u64>, now: u64) {
        log(format!("vdso_tick {ticks} {uptime_ms:?} {now}"));
    }
    fn wake_expired(now: u64) {
        log(format!("wake_expired {now}"));
    }
    fn reap_stamped() {
        log("reap_stamped");
    }
    fn user_return_work(_frame: &mut F) {
        log("user_return_work");
    }
    fn schedule() {
        log("schedule");
        let hook = with(|s| {
            s.schedules += 1;
            s.on_schedule
        });
        if let Some(f) = hook {
            f();
        }
    }
}


/// riscv64: number in a7 (x17), arguments a0..a5 (x10..), result a0, `ecall`
/// leaves `sepc` AT the instruction, privilege in `sstatus.SPP`, a store page
/// fault is cause 15.
#[derive(Clone, Debug, Default)]
pub struct RvFrame {
    pub regs: [u64; 32],
    pub sepc: u64,
    pub scause: u64,
    pub stval: u64,
    pub s_mode: bool,
}

impl Frame for RvFrame {
    const ISA: &'static str = "riscv64";
    fn class(&self) -> TrapClass {
        match self.scause {
            8 | 9 => TrapClass::Syscall,
            12 | 13 | 15 => TrapClass::PageFault,
            c if c >> 63 != 0 => TrapClass::Interrupt,
            _ => TrapClass::OtherException,
        }
    }
    fn came_from_user(&self) -> bool {
        !self.s_mode
    }
    fn fault_cause(&self) -> u32 {
        self.scause as u32
    }
    fn fault_addr(&self) -> u64 {
        self.stval
    }
    fn fault_is_write(&self) -> bool {
        self.scause == 15
    }
    fn fault_is_fetch(&self) -> bool {
        self.scause == 12
    }
    fn hw_error(&self) -> Option<HwError> {
        (self.scause == 19).then(|| HwError {
            severity: Severity::Recoverable,
            context: if self.s_mode { Context::Kernel } else { Context::User },
            addr: match self.stval {
                0 => BadAddr::Unknown,
                va if self.s_mode => BadAddr::Kernel(va),
                va => BadAddr::User(va),
            },
            syndrome: 19,
        })
    }
    fn user_kill_status(&self) -> Option<FaultKind> {
        Some(match self.scause {
            0 | 4 | 6 => FaultKind::Alignment,
            1 | 5 | 7 => FaultKind::Access,
            3 => FaultKind::Debug,
            _ => FaultKind::Instruction,
        })
    }
}

impl SyscallFrame for RvFrame {
    fn pc(&self) -> u64 {
        self.sepc
    }

    fn set_pc(&mut self, pc: u64) {
        self.sepc = pc;
    }

    fn syscall_number(&self) -> u64 {
        self.regs[17]
    }

    fn syscall_arg(&self, n: usize) -> u64 {
        self.regs[10 + n]
    }

    fn set_syscall_return(&mut self, v: i64) {
        self.regs[10] = v as u64;
    }

    fn skip_syscall(&mut self) {
        self.sepc = self.sepc.wrapping_add(4);
    }
}

/// aarch64: number in x8, arguments x0..x5, result x0, `svc` leaves `ELR`
/// past the instruction, privilege in `SPSR.M`, a data abort's write is ESR
/// ISS bit 6; an exception from EL0 is a task's fault only on the lower-EL
/// synchronous vector.
#[derive(Clone, Debug, Default)]
pub struct ArmFrame {
    pub regs: [u64; 31],
    pub elr: u64,
    pub esr: u64,
    pub far: u64,
    pub el1: bool,
    pub lower_el_sync: bool,
    pub irq: bool,
}

impl Frame for ArmFrame {
    const ISA: &'static str = "aarch64";
    fn class(&self) -> TrapClass {
        if self.irq {
            return TrapClass::Interrupt;
        }
        match self.esr >> 26 {
            0x15 => TrapClass::Syscall,
            0x20 | 0x21 | 0x24 | 0x25 => TrapClass::PageFault,
            _ => TrapClass::OtherException,
        }
    }
    fn came_from_user(&self) -> bool {
        !self.el1
    }
    fn fault_cause(&self) -> u32 {
        (self.esr >> 26) as u32
    }
    fn fault_addr(&self) -> u64 {
        self.far
    }
    fn fault_is_write(&self) -> bool {
        self.esr & (1 << 6) != 0
    }
    fn fault_is_fetch(&self) -> bool {
        matches!(self.esr >> 26, 0x20 | 0x21)
    }
    /// SErrors only: the severity is in `esr`'s low bits here.
    fn hw_error(&self) -> Option<HwError> {
        (self.esr >> 26 == 0x2F).then(|| HwError {
            severity: [Severity::Corrected, Severity::Deferred, Severity::Recoverable, Severity::Fatal][(self.esr & 3) as usize],
            context: if self.lower_el_sync { Context::User } else { Context::Kernel },
            addr: BadAddr::Unknown,
            syndrome: self.esr,
        })
    }
    fn user_kill_status(&self) -> Option<FaultKind> {
        self.lower_el_sync.then(|| match (self.esr >> 26) & 0x3F {
            0x22 | 0x26 => FaultKind::Alignment,
            0x3C => FaultKind::Debug,
            _ => FaultKind::Instruction,
        })
    }
}

impl SyscallFrame for ArmFrame {
    fn pc(&self) -> u64 {
        self.elr
    }

    fn set_pc(&mut self, pc: u64) {
        self.elr = pc;
    }

    fn syscall_number(&self) -> u64 {
        self.regs[8]
    }

    fn syscall_arg(&self, n: usize) -> u64 {
        self.regs[n]
    }

    fn set_syscall_return(&mut self, v: i64) {
        self.regs[0] = v as u64;
    }

    fn skip_syscall(&mut self) {}
}

/// x86_64: number in rax, arguments rdi rsi rdx r10 r8 r9, result rax,
/// `syscall` leaves RIP past itself, privilege in CS.RPL, a write fault is
/// error-code bit 1; #DF and #MC are the machine's, never the task's.
#[derive(Clone, Debug, Default)]
pub struct X86Frame {
    /// rax rcx rdx rbx rbp rsi rdi r8..r15, in the kernel's `gpr` order.
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
    pub rip: u64,
    pub cs: u64,
    pub vector: u64,
    pub error_code: u64,
    pub cr2: u64,
}

impl X86Frame {
    pub const SYSCALL: u64 = 0x80;
    pub const PF: u64 = 14;
    pub const GP: u64 = 13;
    pub const DF: u64 = 8;
    pub const UD: u64 = 6;
}

impl Frame for X86Frame {
    const ISA: &'static str = "x86_64";
    fn class(&self) -> TrapClass {
        match self.vector {
            Self::SYSCALL => TrapClass::Syscall,
            Self::PF => TrapClass::PageFault,
            v if v >= 32 => TrapClass::Interrupt,
            _ => TrapClass::OtherException,
        }
    }
    fn came_from_user(&self) -> bool {
        self.cs & 3 == 3
    }
    fn fault_cause(&self) -> u32 {
        self.error_code as u32
    }
    fn fault_addr(&self) -> u64 {
        self.cr2
    }
    fn fault_is_write(&self) -> bool {
        self.error_code & 2 != 0
    }
    fn fault_is_fetch(&self) -> bool {
        self.error_code & (1 << 4) != 0
    }
    fn hw_error(&self) -> Option<HwError> {
        None
    }
    fn user_kill_status(&self) -> Option<FaultKind> {
        match self.vector {
            Self::DF | 18 => None,
            3 | 1 => Some(FaultKind::Debug),
            17 => Some(FaultKind::Alignment),
            Self::GP | 12 | 11 => Some(FaultKind::Access),
            _ => Some(FaultKind::Instruction),
        }
    }
}

impl SyscallFrame for X86Frame {
    fn pc(&self) -> u64 {
        self.rip
    }

    fn set_pc(&mut self, pc: u64) {
        self.rip = pc;
    }

    fn syscall_number(&self) -> u64 {
        self.rax
    }

    fn syscall_arg(&self, n: usize) -> u64 {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9][n]
    }

    fn set_syscall_return(&mut self, v: i64) {
        self.rax = v as u64;
    }

    fn skip_syscall(&mut self) {}
}

/// A user-mode `ecall` / `svc` / `syscall` of number `num` with arguments
/// `args`, on each ISA's frame.
pub fn rv_call(num: u64, args: [u64; 2]) -> RvFrame {
    let mut f = RvFrame { scause: 8, sepc: 0x1000, ..Default::default() };
    f.regs[17] = num;
    f.regs[10] = args[0];
    f.regs[11] = args[1];
    f
}

pub fn arm_call(num: u64, args: [u64; 2]) -> ArmFrame {
    let mut f = ArmFrame { esr: 0x15 << 26, elr: 0x2000, lower_el_sync: true, ..Default::default() };
    f.regs[8] = num;
    f.regs[0] = args[0];
    f.regs[1] = args[1];
    f
}

pub fn x86_call(num: u64, args: [u64; 2]) -> X86Frame {
    X86Frame { vector: X86Frame::SYSCALL, rax: num, rdi: args[0], rsi: args[1], rip: 0x3000, cs: 3, ..Default::default() }
}
