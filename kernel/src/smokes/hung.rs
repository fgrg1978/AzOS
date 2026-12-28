// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hung-task and stuck-CPU detectors (Kconfig HUNG_DETECT). Each test drives `hung_pass` and reads the decision journal.
//! Feature `hung-task-canary`: the scan reads no task, `not ok`.
//! Canary `canary=hung-cpu-blind`: the scan reads no CPU, `not ok`.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_actuation::sys_wdt::{hung_pass, HungAction};
use azos_arch::Cpu as _;
use azos_decision::{Rule, Verdict};
use azos_sched::hung::{Hung, Kind};
use azos_sync::kmutex::Mutex;

/// Timeout in ms. The test drives the pass itself.
const TIMEOUT_MS: u64 = 60;
const REPORT_WAIT_MS: u64 = 4000;

static OWNED: Mutex<u32> = Mutex::new(0);
static OWNER_HOLDS: AtomicBool = AtomicBool::new(false);
static OWNER_RELEASE: AtomicBool = AtomicBool::new(false);
static OWNER_DONE: AtomicBool = AtomicBool::new(false);
static WAITER_TID: AtomicU32 = AtomicU32::new(0);
static WAITER_DONE: AtomicBool = AtomicBool::new(false);
static OWNER_TID: AtomicU32 = AtomicU32::new(0);
static OWNER_Q: azos_sync::WaitQueue = azos_sync::WaitQueue::new();
static MUTEX_HUNG: Hung = Hung::new();

fn owner(_: usize) {
    OWNER_TID.store(azos_sched::current_task_tid(), Ordering::SeqCst);
    let g = OWNED.lock();
    OWNER_HOLDS.store(true, Ordering::SeqCst);
    // Asleep on a wait queue: no owner to name, however long it lasts.
    OWNER_Q.wait_if(|| !OWNER_RELEASE.load(Ordering::SeqCst));
    drop(g);
    OWNER_DONE.store(true, Ordering::SeqCst);
}

fn waiter(_: usize) {
    WAITER_TID.store(azos_sched::current_task_tid(), Ordering::SeqCst);
    drop(OWNED.lock());
    WAITER_DONE.store(true, Ordering::SeqCst);
}

#[path = "hung_records.rs"]
mod hung_records;
use hung_records::Findings;

fn observe(findings: &mut Findings, mut own: impl FnMut(u32, u8, [u64; 3]) -> Option<bool>) {
    findings.read(azos_decision::total(), |seq| {
        let r = azos_decision::get(seq).filter(|r| r.rule == Rule::Hang as u8)?;
        own(r.subject, r.verdict, r.n)
    });
}

fn now() -> u64 {
    azos_time::awake_now()
}

azos_ktest::ktest_late! {
    fn hung_task_detector_reports_a_blocked_owner_wait() {
        if !azos_sched::hung::ON {
            return Err("HUNG_DETECT is off in this ktest kernel");
        }
        if canary!("hung-task-blind") {
            azos_sched::hung::canary_blind_tasks();
        }
        for s in [&OWNER_HOLDS, &OWNER_RELEASE, &OWNER_DONE, &WAITER_DONE] {
            s.store(false, Ordering::SeqCst);
        }
        azos_sched::task_create_affinity("hung-owner", owner, 0, 2, -1);
        crate::ktest::wait("the owner never took the mutex", || OWNER_HOLDS.load(Ordering::SeqCst))?;
        azos_sched::task_create_affinity("hung-waiter", waiter, 0, 2, -1);
        let mut findings = Findings::after(azos_decision::total());
        let check = |findings: &mut Findings| {
            let waiter = WAITER_TID.load(Ordering::SeqCst);
            let owner = OWNER_TID.load(Ordering::SeqCst);
            observe(findings, |subject, verdict, n| (waiter != 0 && subject == waiter).then_some(
                verdict == Verdict::Admit as u8 && n[1] >> 32 == Kind::Owner as u64
                    && n[1] as u32 == owner && n[2] >> 32 == HungAction::None as u64
            ));
        };
        let pass = || hung_pass(&MUTEX_HUNG, now(), TIMEOUT_MS, TIMEOUT_MS, HungAction::None);
        let seen = crate::ktest::until_for(REPORT_WAIT_MS, || {
            pass();
            check(&mut findings);
            findings.count != 0
        });
        crate::ktest::until_for(3 * TIMEOUT_MS, || { check(&mut findings); false });
        pass();
        check(&mut findings);
        OWNER_RELEASE.store(true, Ordering::SeqCst);
        OWNER_Q.wake_all();
        crate::ktest::wait("the owner never finished", || OWNER_DONE.load(Ordering::SeqCst))?;
        crate::ktest::wait("the waiter never finished", || WAITER_DONE.load(Ordering::SeqCst))?;
        if !seen {
            return Err("a task blocked on a mutex past the timeout was not reported");
        }
        if findings.count != 1 {
            return Err("one hang was reported more than once, or something else was reported");
        }
        if !findings.valid {
            return Err("the record does not name the waiter, its owner and the kind");
        }
        pass();
        check(&mut findings);
        if findings.count != 1 {
            return Err("a task that ran again was reported");
        }
        // The watchdog task's own pass makes this scan too (it runs every 500 ms).
        let scans = azos_actuation::sys_wdt::hung_scans();
        crate::ktest::wait("the sys-wdt pass never ran the detectors", || azos_actuation::sys_wdt::hung_scans() != scans)?;
        Ok(())
    }
}

static HOLD_CPU: AtomicU32 = AtomicU32::new(0);
static HOLD_STARTED: AtomicBool = AtomicBool::new(false);
static HOLD_RELEASE: AtomicBool = AtomicBool::new(false);
static HOLD_DONE: AtomicBool = AtomicBool::new(false);
static CPU_HUNG: Hung = Hung::new();
static SPIN_STARTED: AtomicBool = AtomicBool::new(false);

/// Not stuck: a preemptible kernel loop. No switch moves its word, but a tick can.
fn spinner(_: usize) {
    SPIN_STARTED.store(true, Ordering::SeqCst);
    while !HOLD_RELEASE.load(Ordering::SeqCst) {
        core::hint::spin_loop();
    }
    SPIN_DONE.store(true, Ordering::SeqCst);
}
static SPIN_DONE: AtomicBool = AtomicBool::new(false);

/// Preemption off, so this CPU cannot schedule until released.
fn holder(_: usize) {
    HOLD_CPU.store(azos_arch::ARCH.hart_id() as u32, Ordering::SeqCst);
    {
        let _p = azos_sync::critical_section();
        HOLD_STARTED.store(true, Ordering::SeqCst);
        while !HOLD_RELEASE.load(Ordering::SeqCst) {
            core::hint::spin_loop();
        }
    }
    HOLD_DONE.store(true, Ordering::SeqCst);
}

azos_ktest::ktest_late! {
    fn stuck_cpu_detector_names_the_cpu() {
        if !azos_sched::hung::ON || !azos_sync::qsbr::ON {
            return Err("HUNG_DETECT or RCU_QSBR is off in this ktest kernel");
        }
        let me = azos_arch::ARCH.hart_id();
        let n = azos_percpu::nr_cpu_ids();
        let Some(cpu) = (1..n).map(|d| (me + d) % n).find(|&c| azos_percpu::cpu_online(c)) else {
            return azos_ktest::skip!("needs a second CPU");
        };
        if canary!("hung-cpu-blind") {
            azos_sched::hung::canary_blind_cpus();
        }
        for s in [&HOLD_STARTED, &HOLD_RELEASE, &HOLD_DONE, &SPIN_STARTED, &SPIN_DONE] {
            s.store(false, Ordering::SeqCst);
        }
        azos_sched::task_create_affinity("hung-hold", holder, 0, 2, cpu as i8);
        crate::ktest::wait("the holder task never ran", || HOLD_STARTED.load(Ordering::SeqCst))?;
        // With a third CPU, a preemptible spinner on it must not be reported.
        let third = (1..n).map(|d| (cpu + d) % n).find(|&c| c != me && c != cpu && azos_percpu::cpu_online(c));
        if let Some(third) = third {
            azos_sched::task_create_affinity("hung-spin", spinner, 0, 2, third as i8);
            crate::ktest::wait("the spinner task never ran", || SPIN_STARTED.load(Ordering::SeqCst))?;
        }
        let mut findings = Findings::after(azos_decision::total());
        let check = |findings: &mut Findings| {
            let held_on = HOLD_CPU.load(Ordering::SeqCst);
            observe(findings, |subject, verdict, n| (n[1] >> 32 == Kind::Cpu as u64)
                .then_some(subject == held_on && verdict == Verdict::Admit as u8));
        };
        let seen = crate::ktest::until_for(REPORT_WAIT_MS, || {
            hung_pass(&CPU_HUNG, now(), TIMEOUT_MS, TIMEOUT_MS, HungAction::None);
            check(&mut findings);
            findings.count != 0
        });
        crate::ktest::until_for(3 * TIMEOUT_MS, || { check(&mut findings); false });
        hung_pass(&CPU_HUNG, now(), TIMEOUT_MS, TIMEOUT_MS, HungAction::None);
        check(&mut findings);
        HOLD_RELEASE.store(true, Ordering::SeqCst);
        crate::ktest::wait("the holder task never finished", || HOLD_DONE.load(Ordering::SeqCst))?;
        if third.is_some() {
            crate::ktest::wait("the spinner task never finished", || SPIN_DONE.load(Ordering::SeqCst))?;
        }
        if !seen {
            return Err("a CPU held in the kernel past the timeout was not reported");
        }
        if findings.count != 1 {
            return Err("one stuck CPU was reported more than once, or another CPU was reported");
        }
        if !findings.valid {
            return Err("the record does not name the held CPU and the kind");
        }
        Ok(())
    }
}
