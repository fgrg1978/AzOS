// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Machine-check banks (Kconfig `X86_MCA`): what the #MC handler makes of them, and the corrected errors no check announces,
//! which an interrupt (CMCI) or the tick's sweep finds. What happens then is `HwError::action`'s and `crate::trap::ras`'s.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use azos_arch::ext::mce::{self, Bank, Caps, CheckStacks, Grade, Met, Rendezvous};
use azos_arch::irq::{apic, encode};
use azos_arch::timer::TICK_HZ;
use azos_arch_api::ras::{BadAddr, Context, HwError, Severity};
use azos_arch_api::Frame;

use crate::entry::x86_64::ext::cpu_init;
use crate::entry::x86_64::TrapFrame;
use crate::trap::Kernel;

/// What a machine check leaves to do.
pub(crate) enum Then {
    /// Nothing the interrupted code had was lost.
    Resume,
    /// The ring-3 code that was running lost what it was about to use.
    EndTask(HwError),
    /// Why, the bank and its status.
    Halt(&'static str, u32, u64),
}

static STACKS: [CheckStacks; crate::MAX_HARTS] = [const { CheckStacks::new() }; crate::MAX_HARTS];

/// Before anything of a check: the next one must not start where this one's frame is. [`finished`] gives the stack back.
///
/// Canary `canary=mca-stack-not-switched`: a nested check lands on this frame.
pub(crate) fn started(frame: &TrapFrame, cpu: usize) -> Result<Option<usize>, Then> {
    if canary!("mca-stack-not-switched") {
        return Ok(None);
    }
    let Some(on) = cpu_init::check_stack_of(cpu, &raw const *frame as usize) else { return Ok(None) };
    let Some(next) = STACKS[cpu].enter(on) else { return Err(halt("over the frame of another", (0, 0))) };
    cpu_init::next_check_stack(cpu, next);
    Ok(Some(on))
}

pub(crate) fn finished(cpu: usize, on: Option<usize>) {
    if let Some(on) = on {
        STACKS[cpu].leave(on);
    }
}

static MEETING: Rendezvous = Rendezvous::new();
/// A CPU found an error the machine does not survive. The others stop waiting for it.
static HALTING: AtomicBool = AtomicBool::new(false);

/// One CPU at a time: two that share a bank would count its error twice.
static SWEEPING: AtomicBool = AtomicBool::new(false);

struct Cpu {
    /// Ticks of the next sweep. `MAX`: none.
    next: AtomicU64,
    /// Corrected-error interrupts this second (`mce::storm`).
    rate: AtomicU64,
    /// The interrupt is off until a sweep finds nothing.
    stormy: AtomicBool,
}
static CPUS: [Cpu; crate::MAX_HARTS] = [const {
    Cpu { next: AtomicU64::new(u64::MAX), rate: AtomicU64::new(0), stormy: AtomicBool::new(false) }
}; crate::MAX_HARTS];

fn error(caps: &Caps, bank: &Bank, severity: Severity, context: Context) -> HwError {
    let addr = caps.page(bank).map_or(BadAddr::Unknown, BadAddr::Phys);
    HwError { severity, context, addr, syndrome: bank.status }
}

/// `mcg_status` is what the check left. No lock, no allocation: whatever it interrupted may hold either.
///
/// Canary `canary=mca-consumed-ignored`: the task goes on with what it consumed.
pub(crate) fn check(frame: &TrapFrame, cpu: usize, mcg_status: u64) -> Then {
    let user = frame.came_from_user();
    let caps = if azos_limits::X86_MCA { mce::caps() } else { None };
    let Some(caps) = caps else { return Then::Halt("banks not read", 0, 0) };
    if !mce::can_leave(mcg_status, user) {
        return halt("nowhere to resume", (0, 0));
    }
    let online = azos_percpu::online();
    // A CPU that is coming or going runs no task and shares every bank that matters with one that is online.
    if !online.is_empty() && !online.test(cpu) {
        mce::done();
        return Then::Resume;
    }
    let grade = |b: &Bank| caps.grade(b.status, mcg_status);
    let recovers = user && azos_limits::X86_MCA_RECOVERY;
    // Before the CPUs meet and before a bank is cleared: the actuators stop at once.
    for bank in 0..caps.banks {
        let b = mce::read(bank);
        match grade(&b) {
            Grade::Fatal => return halt("processor context lost", (bank, b.status)),
            Grade::Consumed if !recovers => return halt("consumed by the kernel", (bank, b.status)),
            _ => {}
        }
    }
    let mut consumed: Option<HwError> = None;
    let mut late: Option<(u32, u64)> = None;
    let context = if user { Context::User } else { Context::Kernel };
    // Told after the CPUs part: the console is slower than X86_MCA_MEET_US allows. A bank past these waits for the sweep.
    let mut told: [Option<HwError>; 8] = [None; 8];
    let mut look = || {
        let mut said = false;
        for bank in 0..caps.banks {
            let b = mce::read(bank);
            let severity = match grade(&b) {
                Grade::Empty => continue,
                Grade::Elsewhere => {
                    said = true;
                    continue;
                }
                Grade::Corrected => Severity::Corrected,
                Grade::Deferred => Severity::Deferred,
                Grade::Consumed if recovers => Severity::Recoverable,
                Grade::Consumed | Grade::Fatal => {
                    late = Some((bank, b.status));
                    return true;
                }
            };
            said = true;
            let e = error(&caps, &b, severity, context);
            if severity == Severity::Recoverable {
                if consumed.is_none_or(|c| c.addr == BadAddr::Unknown) {
                    consumed = Some(e);
                }
            } else if let Some(slot) = told.iter_mut().find(|t| t.is_none()) {
                *slot = Some(e);
            } else {
                continue;
            }
            mce::clear(bank);
        }
        said
    };
    let cpus = online.weight() as u32;
    let met = if caps.broadcast && cpus > 1 && mcg_status & mce::mcg::LMCES == 0 {
        let until = now().wrapping_add(ticks(azos_limits::X86_MCA_MEET_US as u64, 1_000_000));
        MEETING.meet(cpus, || HALTING.load(Ordering::Acquire) || now() >= until, look)
    } else if look() {
        Met::Explained
    } else {
        Met::Unexplained
    };
    if let Some(at) = late {
        return halt("came during the check", at);
    }
    match met {
        Met::Unexplained => return halt("no bank says why", (0, 0)),
        Met::Alone => return halt("a CPU did not answer", (0, 0)),
        Met::Explained => {}
    }
    mce::done();
    for e in told.into_iter().flatten() {
        azos_syscall::trap::fault::hw_error::<Kernel, TrapFrame>(frame, e);
    }
    match consumed {
        Some(_) if canary!("mca-consumed-ignored") => Then::Resume,
        Some(e) => Then::EndTask(e),
        None if mcg_status & mce::mcg::RIPV == 0 => Then::EndTask(HwError {
            severity: Severity::Recoverable,
            context,
            addr: BadAddr::Unknown,
            syndrome: mcg_status,
        }),
        None => Then::Resume,
    }
}

/// The first CPU to ask halts the machine; one that comes after it waits for that here.
fn halt(why: &'static str, (bank, status): (u32, u64)) -> Then {
    if HALTING.swap(true, Ordering::AcqRel) {
        azos_arch::cpu::halt_forever();
    }
    Then::Halt(why, bank, status)
}

fn now() -> u64 {
    azos_arch::Cpu::now_ticks(&azos_arch::ARCH)
}

/// `n` of `per_s` in ticks.
const fn ticks(n: u64, per_s: u64) -> u64 {
    n.saturating_mul(TICK_HZ / per_s)
}

/// This CPU, its local APIC on: ask for the interrupt, or for a sweep. Again after an offline CPU came back.
pub(crate) fn start_this_cpu(cpu: usize) {
    if !azos_limits::X86_MCA {
        return;
    }
    let Some(caps) = mce::caps() else { return };
    let mine = interrupts_on(cpu, &caps);
    CPUS[cpu].stormy.store(false, Ordering::Relaxed);
    set_next(cpu, false);
    if cpu == 0 {
        azos_records::kprintln!("[MCE] {} banks, {} announce corrected errors, sweep every {} ms",
            caps.banks, mine.count_ones(), azos_limits::X86_MCA_POLL_MS);
    }
    if let Some((status, n)) = mce::take_left_over() {
        azos_records::kwarn!("[MCE] cpu {}: {} error(s) from before this boot, the last {:#x}", cpu, n, status);
    }
}

fn interrupts_on(cpu: usize, caps: &Caps) -> u32 {
    if !caps.interrupts(azos_limits::X86_MCA_CMCI) {
        return 0;
    }
    apic::write(encode::LAPIC_LVT_CMCI, encode::CMCI_VECTOR as u32);
    mce::claim(cpu, caps)
}

fn set_next(cpu: usize, stormy: bool) {
    let ms = if stormy { 1000 } else { azos_limits::X86_MCA_POLL_MS as u64 };
    let next = if ms == 0 { u64::MAX } else { now().saturating_add(ticks(ms, 1000)) };
    CPUS[cpu].next.store(next, Ordering::Relaxed);
}

/// Every bank of `mask` that holds an error nobody was told of. An error a check announces is left for the check.
/// `None`: another CPU sweeps now.
fn sweep(caps: &Caps, mask: u32) -> Option<u32> {
    if SWEEPING.swap(true, Ordering::Acquire) {
        return None;
    }
    let mut found = 0;
    for bank in (0..caps.banks).filter(|b| mask >> b & 1 != 0) {
        let b = mce::read(bank);
        let severity = match caps.grade(b.status, 0) {
            Grade::Corrected => Severity::Corrected,
            // STATUS.S: a check announces it.
            Grade::Deferred if !caps.ser || b.status & mce::st::S == 0 => Severity::Deferred,
            _ => continue,
        };
        mce::clear(bank);
        found += 1;
        crate::trap::ras::note(azos_arch::trap::idt::MC as u32, &error(caps, &b, severity, Context::Kernel));
    }
    SWEEPING.store(false, Ordering::Release);
    Some(found)
}

/// The corrected-error interrupt. Too many in a second, and this CPU sweeps instead until it finds nothing.
pub(crate) fn corrected(cpu: usize) {
    let Some(caps) = mce::caps() else { return };
    if mce::storm(&CPUS[cpu].rate, now() / (TICK_HZ / 1000), azos_limits::X86_MCA_CMCI_PER_S as u32) {
        mce::release(cpu);
        CPUS[cpu].stormy.store(true, Ordering::Relaxed);
        set_next(cpu, true);
        return;
    }
    // Busy: the sweep's own turn finds it.
    if sweep(&caps, mce::mine(cpu)).is_none() {
        CPUS[cpu].next.store(now(), Ordering::Relaxed);
    }
}

/// From the tick. One load and a compare until the time comes.
#[inline]
pub(crate) fn tick(cpu: usize, now: u64) {
    if now >= CPUS[cpu].next.load(Ordering::Relaxed) {
        sweep_due(cpu);
    }
}

#[cold]
#[inline(never)]
fn sweep_due(cpu: usize) {
    let Some(caps) = mce::caps() else { return };
    let stormy = CPUS[cpu].stormy.load(Ordering::Relaxed);
    let Some(found) = sweep(&caps, caps.all()) else { return };
    let still = stormy && found != 0;
    if !still {
        // Again too: a CPU that stopped may have given up a bank this one shares.
        interrupts_on(cpu, &caps);
        CPUS[cpu].stormy.store(false, Ordering::Relaxed);
    }
    set_next(cpu, still);
}

/// `int $18`: no emulator raises the vector for a bank the kernel fills itself.
#[cfg(any(feature = "ktest", feature = "mce-smoke"))]
pub(crate) fn raise() {
    // SAFETY: #MC is a gate on its own IST stack, and a handler that returns restores every register.
    unsafe { core::arch::asm!("int 18", options(nostack)) };
}

/// QEMU's TCG takes any value in a bank's registers; a processor raises #GP.
#[cfg(feature = "ktest")]
mod ktests {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use azos_arch::cpu::{cli, sti, wrmsr_listed};
    use azos_arch::ext::mce::{self, mcg, st, Bank};

    use azos_arch::fork_regs::gpr;
    use azos_arch::trap::{gdt, idt};

    use crate::entry::x86_64::TrapFrame;

    fn banks_can_be_written() -> bool {
        let (_, b, c, d) = azos_arch::firmware::platform::cpuid(0x4000_0000, 0);
        (b, c, d) == (0x5447_4354, 0x4354_4743, 0x4743_5447) && mce::caps().is_some_and(|c| c.ser && c.banks > 0)
    }

    /// An uncorrected error in the page at `pa`, with the class bits `class` and the error code `code`.
    fn fill(bank: u32, pa: usize, class: u64, code: u64) {
        let at = mce::status_msr(bank);
        let words = [
            (at + 1, pa as u64),
            (at + 2, 2 << 6 | 12),
            (at, st::VAL | st::UC | st::EN | st::MISCV | st::ADDRV | class | code),
            (mce::MSR_MCG_STATUS, mcg::RIPV | mcg::EIPV | mcg::MCIP),
        ];
        assert!(words.into_iter().all(|(msr, v)| wrmsr_listed(msr, v)), "a bank word is off the list of writable MSRs");
    }

    static WENT_ON: AtomicBool = AtomicBool::new(false);
    /// The consuming task's TID, from the task itself: `task_create` answers a pool index, which names no task.
    static CONSUMER: AtomicU32 = AtomicU32::new(0);

    /// A machine check in ring 3, as `off_ist_entry` hands it over: the frame is on this task's stack.
    fn consume(pa: usize) {
        CONSUMER.store(azos_sched::current_task_tid(), Ordering::Release);
        let mut frame = TrapFrame {
            cr2: 0, gs_saved: 0, regs: [0; gpr::COUNT], vector: idt::MC as u64, error_code: 0,
            rip: 0x1000, cs: gdt::USER_CS as u64, rflags: 0x202, rsp: 0x1000, ss: gdt::USER_DS as u64,
        };
        cli();
        fill(0, pa, st::S | st::AR, 0x134);
        crate::entry::x86_64::trap::x86_64_trap_entry(&mut frame);
        WENT_ON.store(true, Ordering::Release);
        sti();
    }

    azos_ktest::ktest_late! {
        // Canary `canary=mca-consumed-ignored`: the task goes on.
        // covers: CONFIG_X86_MCA_RECOVERY test
        fn mca_consumed_error_ends_its_task() {
            if !banks_can_be_written() {
                return azos_ktest::skip!("needs machine-check banks the kernel can fill (QEMU TCG)");
            }
            if !(azos_limits::X86_MCA && azos_limits::X86_MCA_RECOVERY) {
                return azos_ktest::skip!("X86_MCA_RECOVERY is off");
            }
            let pa = azos_mm::pmm::alloc_page().map_err(|_| "no page")?;
            WENT_ON.store(false, Ordering::Release);
            CONSUMER.store(0, Ordering::Release);
            azos_sched::task_create("mca-consume", consume, pa.0, azos_sched::DEFAULT_PRIORITY);
            crate::ktest::wait("the task neither ended nor went on", || {
                let tid = CONSUMER.load(Ordering::Acquire);
                WENT_ON.load(Ordering::Acquire) || (tid != 0 && azos_sched::idx_for_tid(tid).is_none())
            })?;
            if WENT_ON.load(Ordering::Acquire) {
                return Err("the task went on after it consumed an error");
            }
            if !azos_mm::pmm::is_retired(pa.0) {
                return Err("the frame stayed in service");
            }
            if mce::read(0) != Bank::default() || mce::mcg_status() != 0 {
                return Err("the check was not cleared before the task ended: the next one shuts the machine down");
            }
            Ok(())
        }
    }

    // A second check while the handler of the first is on its way out: this frame stands for the first, on the stack the next one
    // would have started on. Its return address is the one word looked at.
    // Canary `canary=mca-stack-not-switched`: the second is written over it.
    azos_ktest::ktest_late! {
        // covers: CONFIG_X86_MCA test
        fn mca_nested_check_spares_the_first() {
            if !banks_can_be_written() || !azos_limits::X86_MCA {
                return azos_ktest::skip!("needs machine-check banks the kernel can fill (QEMU TCG)");
            }
            let pa = azos_mm::pmm::alloc_page().map_err(|_| "no page")?;
            cli();
            let cpu = azos_arch::cpu::percpu_id();
            let first = super::cpu_init::check_frame(cpu);
            // SAFETY: the stack is this CPU's, interrupts are off and no check is running: the frame's bytes are free.
            let spared = unsafe {
                let kept = first.read();
                (&raw mut (*first).rip).write(0x5AFE);
                if let Ok(on) = super::started(&*first, cpu) {
                    fill(1, pa.0, st::S, 0xC0);
                    super::raise();
                    super::finished(cpu, on);
                }
                let spared = (&raw const (*first).rip).read() == 0x5AFE;
                first.write(kept);
                spared
            };
            sti();
            if spared { Ok(()) } else { Err("the second check was written over the frame of the first") }
        }
    }

    azos_ktest::ktest_late! {
        fn mca_deferred_error_resumes() {
            if !banks_can_be_written() || !azos_limits::X86_MCA {
                return azos_ktest::skip!("needs machine-check banks the kernel can fill (QEMU TCG)");
            }
            let pa = azos_mm::pmm::alloc_page().map_err(|_| "no page")?;
            cli();
            fill(1, pa.0, st::S, 0xC0);
            super::raise();
            let after = (mce::read(1).status, mce::mcg_status());
            sti();
            if after != (0, 0) {
                return Err("the check returned with its bank or MCG_STATUS set");
            }
            #[cfg(feature = "mm-reclaim")]
            {
                crate::trap::ras::take_deferred();
                crate::ktest::wait("the frame stayed in service", || azos_mm::pmm::is_retired(pa.0))?;
            }
            Ok(())
        }
    }
}
