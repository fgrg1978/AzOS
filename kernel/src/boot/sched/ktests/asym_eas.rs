// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Energy-aware placement on the installed model of a machine with two kinds of CPU: an asymmetric DTB's (two clusters, an OPP
// table each; the gate rows `asym eas ...`), CPUID's or a topology's (`asym y ... (x86)`). Each row names the source its boot
// must print. Elsewhere these skip. Logic only: QEMU's CPUs do not differ in speed or power.
// Canary `eas-place-ignores-model`: the placement keeps the CPU the task last ran on.

use azos_ktest::skip;
use azos_records::kprintln;
use azos_sched::{energy, topo};
use azos_energy::SCALE;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const FAIR_PRIO: u32 = 18;
const NO_CPU: usize = usize::MAX;
/// One burst in each period: a tenth of a CPU.
const PERIODS: u32 = 12;
const BURST_US: u64 = 1_000;
const PAUSE_MS: u64 = 9;
/// The task's own utilisation must read as light, not idle and not busy.
const LIGHT_MIN: u32 = SCALE / 50;
const LIGHT_MAX: u32 = SCALE / 2;
const FULL: u32 = SCALE * 9 / 10;

fn differing() -> Result<(), &'static str> {
    if topo::ASYM && topo::differs() {
        Ok(())
    } else {
        skip!("needs SCHED_ASYM_CPUS and CPUs that differ")
    }
}

/// Both kinds of CPU in the installed model: a machine without a model fails, it does not skip.
fn model_installed() -> Result<(), &'static str> {
    let m = energy::model();
    if !m.is_present() {
        return Err("no energy model was installed");
    }
    if m.domains().len() != 2 || !m.is_asymmetric() {
        return Err("the installed model does not describe two groups of CPUs of different capacity");
    }
    Ok(())
}

fn all_cpus() -> u64 {
    (1u64 << azos_percpu::nr_cpu_ids()) - 1
}

/// The last CPU of the biggest class: the first ones take the boot CPU's daemons.
fn big_cpu() -> Option<usize> {
    (0..azos_percpu::nr_cpu_ids()).rfind(|&c| topo::class(c) == 0)
}

fn burn(us: u64) {
    let span = azos_time::TIMER_FREQ * us / 1_000_000;
    let t0 = azos_time::now();
    while azos_time::now().wrapping_sub(t0) < span {
        core::hint::spin_loop();
    }
}

static LIGHT_DONE: AtomicBool = AtomicBool::new(false);
static LIGHT_UTIL: AtomicU32 = AtomicU32::new(0);
/// The CPU the placement named, plus one; 0 for none.
static LIGHT_PLACED: AtomicUsize = AtomicUsize::new(0);

/// A tenth of a CPU, then asks where it should wake.
fn light(_: usize) {
    let me = azos_sched::idx_for_tid(azos_sched::current_task_tid()).expect("the running task has a slot");
    for _ in 0..PERIODS {
        burn(BURST_US);
        azos_syscall::sleep::sleep_ms(PAUSE_MS);
    }
    burn(BURST_US);
    let cpu = azos_sched::smp::current_cpu_id();
    LIGHT_UTIL.store(energy::task_util(me), Ordering::Release);
    LIGHT_PLACED.store(energy::eas_place(me, cpu, all_cpus()).map_or(0, |c| c + 1), Ordering::Release);
    LIGHT_DONE.store(true, Ordering::Release);
    azos_sched::task_exit();
}

azos_ktest::ktest_late! {
    fn asym_eas_light_task_on_little() {
        differing()?;
        model_installed()?;
        let big = big_cpu().ok_or("no big CPU")?;
        LIGHT_DONE.store(false, Ordering::Release);
        azos_sched::task_create_affinity("eas-light", light, 0, FAIR_PRIO, big as i8);
        crate::ktest::wait("the light task never asked", || LIGHT_DONE.load(Ordering::Acquire))?;
        let util = LIGHT_UTIL.load(Ordering::Acquire);
        let placed = LIGHT_PLACED.load(Ordering::Acquire);
        kprintln!("# asym_eas_light_task_on_little: ran on CPU {}, util {}/{}, placed {:?}", big, util, SCALE, placed.checked_sub(1));
        if !(LIGHT_MIN..=LIGHT_MAX).contains(&util) {
            return Err("the periodic task did not read as a light load");
        }
        let Some(cpu) = placed.checked_sub(1) else {
            return Err("a light task on a big CPU with every CPU idle was not placed by the model");
        };
        if topo::class(cpu) == 0 {
            return Err("a light task was kept on a big CPU where the little cluster is cheaper");
        }
        Ok(())
    }
}

static HOG_STOP: AtomicBool = AtomicBool::new(false);
static HOG_DONE: AtomicBool = AtomicBool::new(false);
static HOG_IDX: AtomicUsize = AtomicUsize::new(NO_CPU);

fn hog(_: usize) {
    HOG_IDX.store(
        azos_sched::idx_for_tid(azos_sched::current_task_tid()).expect("the running task has a slot"),
        Ordering::Release,
    );
    while !HOG_STOP.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    HOG_DONE.store(true, Ordering::Release);
    azos_sched::task_exit();
}

azos_ktest::ktest_late! {
    fn asym_eas_overutilised_falls_back() {
        differing()?;
        model_installed()?;
        let big = big_cpu().ok_or("no big CPU")?;
        HOG_STOP.store(false, Ordering::Release);
        HOG_DONE.store(false, Ordering::Release);
        HOG_IDX.store(NO_CPU, Ordering::Release);
        azos_sched::task_create_affinity("eas-hog", hog, 0, FAIR_PRIO, big as i8);
        let full = crate::ktest::wait("the busy CPU never read as full", || energy::cpu_util(big) >= FULL);
        let placed = energy::eas_place(HOG_IDX.load(Ordering::Acquire), big, all_cpus());
        HOG_STOP.store(true, Ordering::Release);
        let ended = crate::ktest::wait("the busy task never ended", || HOG_DONE.load(Ordering::Acquire));
        full?;
        ended?;
        if placed.is_some() {
            return Err("a machine with a full CPU was still placed by the energy model");
        }
        Ok(())
    }
}
