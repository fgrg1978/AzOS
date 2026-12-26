// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Suspend to idle with every CPU online: the whole sequence of the kernel's platform, ended by another task as a woken row ends it,
//! and undone when a program does not stop.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_drv_power::pm::suspend::{Reason, STATE_ENTER, STATE_RESUME};
use azos_sched::scheduler::freezer;

const DOWN_MS: u64 = 500;
/// Lines tried for the caller's wake source: some are the kernel's.
const LINES: core::ops::Range<u32> = 40..64;

static ENDED: AtomicU32 = AtomicU32::new(0);

fn ms(n: u64) -> u64 {
    n * azos_time::TIMER_FREQ / 1000
}

fn nap(n: u64) {
    azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + ms(n)));
}

/// This task, with a wake source of its own.
fn caller() -> Result<u32, &'static str> {
    let me = azos_sync::waitqueue::caller_tid();
    let grant = |l| azos_ipc::irq_bind::irq_grant_cap(me, l, azos_caps::cap::CapPerms::READ, &azos_ipc::mmio_cap::mmio_line_free);
    if !LINES.clone().any(|l| grant(l).is_some()) {
        return Err("no interrupt capability for the caller's wake source");
    }
    Ok(me)
}

/// Rings the full wake once the machine has been down for [`DOWN_MS`].
fn end_sleep(_: usize) {
    let give_up = azos_time::now() + ms(20 * DOWN_MS);
    while !freezer::pending() && azos_time::now() < give_up {
        nap(5);
    }
    nap(DOWN_MS);
    ENDED.store(1 + freezer::request_full() as u32, Ordering::Release);
}

fn waits(cpu: usize) -> u32 {
    azos_sched::energy::idle_stats(cpu).picks.iter().sum()
}

azos_ktest::ktest_late! {
    fn suspend_to_idle_keeps_cpus_online() {
        if !azos_limits::SUSPEND_TO_IDLE {
            crate::kprintln!("[KTEST] suspend: not to idle in this build (SUSPEND_TO_IDLE)");
            return Ok(());
        }
        let me = caller()?;
        let cpus = azos_percpu::online();
        let before: [u32; crate::MAX_HARTS] = core::array::from_fn(waits);
        ENDED.store(0, Ordering::Release);
        if azos_sched::task_create("s2idle-end", end_sleep, 0, azos_sched::task::DEFAULT_PRIORITY) >= azos_limits::MAX_TASKS {
            return Err("no task slot for the waker");
        }
        let code = azos_drv_power::pm::pm_suspend(me, 0);
        let record = azos_decision::lookup(azos_decision::total()).map(|p| p.n[0]);
        crate::ktest::wait("the waker did not end", || ENDED.load(Ordering::Acquire) != 0)?;
        if code != 0 {
            crate::kprintln!("[KTEST] suspend: refused, reason {}", code);
            return Err("suspend to idle was refused");
        }
        if ENDED.load(Ordering::Acquire) != 2 {
            return Err("the machine came up before its wake");
        }
        if azos_percpu::online() != cpus {
            return Err("a CPU went offline");
        }
        let slept = record.filter(|s| s & 0xff == STATE_RESUME).map(|s| s >> 8);
        if !slept.is_some_and(|s| s >= DOWN_MS / 2) {
            return Err("the resume record does not say how long it slept");
        }
        // A CPU whose tick went on waits once a tick. The boot CPU also wakes for the watchdog.
        let ticks = DOWN_MS * azos_time::sched_hz_get() / 1000;
        for cpu in cpus.iter().skip(1) {
            let n = waits(cpu).wrapping_sub(before[cpu]);
            crate::kprintln!("[KTEST] suspend: CPU {} waited {} time(s) in {} ms, {} ticks", cpu, n, DOWN_MS, ticks);
            if u64::from(n) > ticks / 2 {
                return Err("a CPU kept waking while the machine was down");
            }
        }
        crate::kprintln!("[KTEST] suspend: {} CPU(s) online through {} ms", cpus.weight(), slept.unwrap_or(0));
        Ok(())
    }
}

/// [`program`]'s argument: inside a call that does not end, or back at its return to user mode every round.
const HELD: usize = 0;
const STOPS: usize = 1;

static ROUNDS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static SAW_PARKED: AtomicBool = AtomicBool::new(false);
static LET_GO: AtomicBool = AtomicBool::new(false);
static LEFT: AtomicU32 = AtomicU32::new(0);

/// Runs `f` on the root of an address space of its own, as a program's thread: it is by its root that a freeze knows one.
fn on_user_root(f: impl FnOnce()) -> Result<(), &'static str> {
    let pt = azos_mm::vmm::create_pagetable().map_err(|_| "no page table for a program")?;
    azos_mm::vmm::copy_kernel_entries_to_user(pt);
    let Some(space) = azos_mm::aspace::create(pt) else {
        azos_mm::vmm::destroy_user_pagetable(pt);
        return Err("no address space for a program");
    };
    azos_sched::set_current_user_info(azos_sched::asid::new_root_word(pt) as u64, Some(space), 0);
    f();
    azos_sched::set_current_user_info(azos_sched::kernel_task_satp(), None, 0);
    // Switched out, so the CPU leaves the root before it goes.
    nap(5);
    azos_sched::process::destroy_user_address_space(space, azos_mm::pmm::Books::Kernel);
    Ok(())
}

fn program(kind: usize) {
    let ran = on_user_root(|| {
        while !LET_GO.load(Ordering::Acquire) {
            if kind == STOPS {
                freezer::freeze_point();
            } else if freezer::pending() && freezer::parked() != 0 {
                SAW_PARKED.store(true, Ordering::Release);
            }
            ROUNDS[kind].fetch_add(1, Ordering::AcqRel);
            azos_sched::task_yield();
        }
    });
    if let Err(why) = ran {
        crate::kprintln!("[KTEST] suspend: {}", why);
    }
    LEFT.fetch_add(1, Ordering::AcqRel);
}

fn rounds() -> [u32; 2] {
    [HELD, STOPS].map(|k| ROUNDS[k].load(Ordering::Acquire))
}

fn both_ran_since(then: [u32; 2]) -> bool {
    rounds().iter().zip(then).all(|(now, then)| now.wrapping_sub(then) > 2)
}

fn refused_and_undone(me: u32) -> Result<(), &'static str> {
    crate::ktest::wait("the programs never ran", || both_ran_since([0; 2]))?;
    let from = azos_time::now();
    let code = azos_drv_power::pm::pm_suspend(me, 0);
    let waited = azos_time::now() - from;
    let record = azos_decision::lookup(azos_decision::total()).map(|p| (p.n[0], p.n[2]));
    if code != Reason::FreezeFailed.code() {
        crate::kprintln!("[KTEST] suspend: answered {}", code);
        return Err("a program that does not stop did not refuse the suspend");
    }
    if waited < ms(azos_limits::SUSPEND_FREEZE_MS as u64) {
        return Err("the program was not waited for");
    }
    if record != Some((STATE_ENTER, code as u64)) {
        return Err("the refusal is not on record");
    }
    if !SAW_PARKED.load(Ordering::Acquire) {
        return Err("the program that stops was not parked meanwhile");
    }
    if freezer::pending() || freezer::parked() != 0 {
        return Err("the refused suspend left a program frozen");
    }
    let (then, awake) = (rounds(), azos_time::awake_now());
    crate::ktest::wait("a program did not run on after the refusal", || both_ran_since(then))?;
    nap(1);
    if azos_time::awake_now() <= awake {
        return Err("the awake clock still stands after the refusal");
    }
    if !azos_sched::smp::hold_cpus() {
        return Err("the refused suspend still holds the CPUs");
    }
    azos_sched::smp::release_cpus();
    crate::kprintln!("[KTEST] suspend: undone after {} ms, a program did not stop", waited * 1000 / azos_time::TIMER_FREQ);
    Ok(())
}

// Runs, by its name, before the suspend that succeeds: that one then finds the machine as this one left it.
azos_ktest::ktest_late! {
    fn suspend_refused_by_a_running_program() {
        if !azos_limits::SUSPEND_TO_IDLE {
            crate::kprintln!("[KTEST] suspend: not to idle in this build (SUSPEND_TO_IDLE)");
            return Ok(());
        }
        let me = caller()?;
        LET_GO.store(false, Ordering::Release);
        let start = |kind, name| azos_sched::task_create(name, program, kind, azos_sched::task::DEFAULT_PRIORITY) < azos_limits::MAX_TASKS;
        let started = [start(HELD, "s2idle-held"), start(STOPS, "s2idle-stops")];
        let r = if started == [true; 2] { refused_and_undone(me) } else { Err("no task slot for a program") };
        LET_GO.store(true, Ordering::Release);
        let n = started.iter().filter(|s| **s).count() as u32;
        r.and(crate::ktest::wait("a program did not end", || LEFT.load(Ordering::Acquire) >= n))
    }
}
