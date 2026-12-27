// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The CPU ceiling of a Domain. Four hogs of one Domain under a ceiling of a quarter get a quarter beside a hog of another.
// And a task held back while it owns a lock runs when a task of another Domain comes to wait for it, at the same priority.
// Canary `domain-cap-off`: the ceiling is not applied. Canary `domain-cap-holds-owner`: the owner waits for the budget.
// Canary `kmutex-late-wake`: the owner is held back again as its unlock ends the boost, before it has woken the waiter.

use azos_ktest::skip;
use azos_sched::domain;
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const WINDOW_MS: u64 = 1000;
const HOGS: usize = 5;

static STOP: AtomicBool = AtomicBool::new(false);
static UP: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
/// Timer counts each hog saw pass while it ran.
static RAN: [AtomicU64; HOGS] = [const { AtomicU64::new(0) }; HOGS];

fn hog(k: usize) {
    UP.fetch_add(1, Ordering::AcqRel);
    count_ran(&RAN[k], &STOP);
    GONE.fetch_add(1, Ordering::AcqRel);
}

/// Adds to `ran` the timer counts that pass while the caller runs, until `stop`.
pub(super) fn count_ran(ran: &AtomicU64, stop: &AtomicBool) {
    // A gap longer than this is time another task ran.
    let gap = azos_time::freq() / 5_000;
    let mut last = azos_time::now();
    while !stop.load(Ordering::Acquire) {
        let t = azos_time::now();
        let d = t.wrapping_sub(last);
        if d < gap {
            ran.fetch_add(d, Ordering::Relaxed);
        }
        last = t;
    }
}

/// A fair kernel task in `dom` on `cpu`.
pub(super) fn start(name: &'static str, f: fn(usize), arg: usize, dom: domain::Key, cpu: i8) -> bool {
    let init = azos_sched::TaskInit { domain: Some(dom), ..Default::default() };
    azos_sched::try_task_create_init(name, f, arg, azos_sched::DEFAULT_PRIORITY, cpu, init).is_some()
}

/// Runs `body` with a Domain under a ceiling of `max_us` in `period_us` and one with none.
fn with_domains<R>(max_us: u32, period_us: u32, body: impl FnOnce(domain::Key, domain::Key) -> Result<R, &'static str>) -> Result<R, &'static str> {
    let held = domain::create().ok_or("no Domain slot")?;
    let r = match domain::create() {
        None => Err("no Domain slot"),
        Some(free) => {
            let r = if domain::set_cpu_weight(held, 100) && domain::set_cpu_max(held, max_us, period_us) {
                body(held, free)
            } else {
                Err("no CPU share was free")
            };
            domain::leave(free);
            r
        }
    };
    domain::leave(held);
    r
}

fn measure(held: domain::Key, free: domain::Key) -> Result<[u64; 2], &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    let started = (0..HOGS).filter(|&k| start("dc-hog", hog, k, if k == 0 { free } else { held }, cpu)).count() as u32;
    let read = || RAN.each_ref().map(|r| r.load(Ordering::Acquire));
    let up = crate::ktest::wait("the hogs never started", || started as usize == HOGS && UP.load(Ordering::Acquire) == started);
    let before = read();
    if up.is_ok() {
        let _ = crate::ktest::until_for(WINDOW_MS, || false);
    }
    let after = read();
    STOP.store(true, Ordering::Release);
    let gone = crate::ktest::wait("the hogs never ended", || GONE.load(Ordering::Acquire) == started);
    up.and(gone)?;
    let ran = |k: usize| after[k] - before[k];
    Ok([ran(0), (1..HOGS).map(ran).sum()])
}

azos_ktest::ktest_late! {
    fn capped_domain_keeps_to_its_ceiling() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        STOP.store(false, Ordering::Release);
        UP.store(0, Ordering::Release);
        GONE.store(0, Ordering::Release);
        for r in &RAN {
            r.store(0, Ordering::Release);
        }
        let [free, held] = with_domains(25_000, 100_000, measure)?;
        azos_records::kprintln!("# capped_domain_keeps_to_its_ceiling: free {} counts, under the ceiling {} counts", free, held);
        if held == 0 {
            return Err("the Domain under a ceiling never ran");
        }
        // A quarter, so a third of what the other gets; without the ceiling the two get the same.
        if held * 2 > free {
            return Err("a Domain ran past its CPU ceiling");
        }
        if held * 6 < free {
            return Err("a Domain got far less than its CPU ceiling");
        }
        Ok(())
    }
}

static SETS: AtomicU64 = AtomicU64::new(0);

/// Writes the ceiling of the Domain it runs in, over and over: each write takes the budget of the running task, which the tick then draws.
fn reset_own(key: usize) {
    while !STOP.load(Ordering::Acquire) {
        for max_us in [50_000, 60_000] {
            if domain::set_cpu_max(key as domain::Key, max_us, 100_000) {
                SETS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    GONE.fetch_add(1, Ordering::AcqRel);
}

azos_ktest::ktest_late! {
    // With interrupts on in the write, the tick waits for the pool's lock on the CPU that holds it, and nothing ends the boot but its timeout.
    fn own_ceiling_set_under_the_tick() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        STOP.store(false, Ordering::Release);
        GONE.store(0, Ordering::Release);
        SETS.store(0, Ordering::Release);
        with_domains(50_000, 100_000, |held, _| {
            let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
            if !start("dc-reset", reset_own, held as usize, held, cpu) {
                return Err("no task slot");
            }
            let _ = crate::ktest::until_for(WINDOW_MS, || false);
            STOP.store(true, Ordering::Release);
            crate::ktest::wait("the task that writes its own ceiling never ended", || GONE.load(Ordering::Acquire) == 1)
        })?;
        match SETS.load(Ordering::Acquire) {
            0 => Err("no ceiling was written"),
            n => {
                azos_records::kprintln!("# own_ceiling_set_under_the_tick: {} writes", n);
                Ok(())
            }
        }
    }
}

/// Long enough that waiting for the next budget is not waiting for a turn.
const PERIOD_US: u32 = 1_000_000;
const MAX_US: u32 = 20_000;

static LOCK: Mutex<()> = Mutex::new(());
static OWNS: AtomicBool = AtomicBool::new(false);
static ASKS: AtomicBool = AtomicBool::new(false);
static GOT_AFTER: AtomicU64 = AtomicU64::new(0);
static OWNER_OUT: AtomicBool = AtomicBool::new(false);

/// Takes the lock, uses up its Domain's budget and goes on: the ceiling stops it with the lock held. Gives it back once somebody asks.
fn owner(_: usize) {
    {
        let _g = LOCK.lock();
        OWNS.store(true, Ordering::Release);
        while !ASKS.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    OWNER_OUT.store(true, Ordering::Release);
}

fn waiter(_: usize) {
    let from = azos_time::now();
    ASKS.store(true, Ordering::Release);
    drop(LOCK.lock());
    GOT_AFTER.store(azos_time::now().wrapping_sub(from).max(1), Ordering::Release);
}

fn hand_over(held: domain::Key, free: domain::Key) -> Result<u64, &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    if !start("dc-owner", owner, 0, held, cpu) {
        return Err("no task slot");
    }
    let r = crate::ktest::wait("the owner never took the lock", || OWNS.load(Ordering::Acquire)).and_then(|()| {
        // Several times its budget, a tenth of the period: it is held back by now.
        let _ = crate::ktest::until_for(100, || false);
        if !start("dc-waiter", waiter, 0, free, 0) {
            return Err("no task slot");
        }
        crate::ktest::wait("the waiter never got the lock", || GOT_AFTER.load(Ordering::Acquire) != 0)
    });
    ASKS.store(true, Ordering::Release);
    let out = crate::ktest::wait("the owner never ended", || OWNER_OUT.load(Ordering::Acquire));
    r.and(out)?;
    Ok(GOT_AFTER.load(Ordering::Acquire))
}

azos_ktest::ktest_late! {
    fn held_back_owner_runs_for_its_waiter() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        if azos_percpu::nr_cpu_ids() < 2 {
            return skip!("needs two CPUs");
        }
        for f in [&OWNS, &ASKS, &OWNER_OUT] {
            f.store(false, Ordering::Release);
        }
        GOT_AFTER.store(0, Ordering::Release);
        let took = with_domains(MAX_US, PERIOD_US, hand_over)?;
        let us = took * 1_000_000 / azos_time::freq().max(1);
        azos_records::kprintln!("# held_back_owner_runs_for_its_waiter: the lock came after {} us", us);
        // The budget returns some 900 ms after the owner used it up.
        if us > 400_000 {
            return Err("a lock owner waited for its Domain's budget with a waiter of another Domain behind it");
        }
        Ok(())
    }
}

const REPLY_EP: &[u8] = b"dc.reply";
static SERVING: AtomicBool = AtomicBool::new(false);
static SERVER_OUT: AtomicBool = AtomicBool::new(false);
static ANSWERED_AFTER: AtomicU64 = AtomicU64::new(0);

fn ipc(num: u64, a: [u64; 3]) -> i64 {
    let regs = azos_sched::UserRegs::default();
    let mut out = azos_syscall::SyscallOut::new();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], 0, 0, 0, 0, 0, &regs, &mut out)
}

/// Polls for a call until its Domain's budget is gone, so only the caller's boost runs it then, and answers at once.
fn reply_server(_: usize) {
    use azos_caps::cap::CapPerms;
    let served = azos_sched::current_task_slot()
        .filter(|&(_, me)| azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, REPLY_EP).is_some());
    if let Some((idx, me)) = served {
        SERVING.store(true, Ordering::Release);
        let until = azos_time::now() + azos_time::freq() * 5;
        while azos_time::now() < until {
            if let Some(req) = azos_ipc::fastcall::accept(idx, me) {
                let _ = ipc(azos_abi::syscall_nr::SYS_IPC_REPLY, [req.0, 0, 1]);
                break;
            }
        }
    }
    SERVER_OUT.store(true, Ordering::Release);
}

fn reply_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let Some(cap) = azos_ipc::endpoint::endpoint_named_cap(me, azos_caps::cap::CapPerms::WRITE, REPLY_EP) else {
        ANSWERED_AFTER.store(u64::MAX, Ordering::Release);
        return;
    };
    let from = azos_time::now();
    let _ = ipc(azos_abi::syscall_nr::SYS_IPC_CALL, [azos_syscall::caps::seal_handle(me, cap.raw()), 0, 0x11]);
    ANSWERED_AFTER.store(azos_time::now().wrapping_sub(from).max(1), Ordering::Release);
}

fn answer_over(held: domain::Key, free: domain::Key) -> Result<u64, &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    if !start("dc-rsrv", reply_server, 0, held, cpu) {
        return Err("no task slot");
    }
    let r = crate::ktest::wait("the server never claimed its endpoint", || SERVING.load(Ordering::Acquire)).and_then(|()| {
        let _ = crate::ktest::until_for(100, || false);
        if !start("dc-rcli", reply_client, 0, free, 0) {
            return Err("no task slot");
        }
        crate::ktest::wait("the caller was never answered", || ANSWERED_AFTER.load(Ordering::Acquire) != 0)
    });
    let out = crate::ktest::wait("the server never ended", || SERVER_OUT.load(Ordering::Acquire));
    r.and(out)?;
    match ANSWERED_AFTER.load(Ordering::Acquire) {
        u64::MAX => Err("the caller found no endpoint"),
        t => Ok(t),
    }
}

azos_ktest::ktest_late! {
    // The answer ends the caller's boost; the wake comes before the server can lose the CPU. Canary
    // `ipc-reply-late-wake-canary` (a kernel of its own): the server yields between the two and the caller waits for the budget.
    fn held_back_server_wakes_its_caller() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        if azos_percpu::nr_cpu_ids() < 2 {
            return skip!("needs two CPUs");
        }
        for f in [&SERVING, &SERVER_OUT] {
            f.store(false, Ordering::Release);
        }
        ANSWERED_AFTER.store(0, Ordering::Release);
        let took = with_domains(MAX_US, PERIOD_US, answer_over)?;
        let us = took * 1_000_000 / azos_time::freq().max(1);
        azos_records::kprintln!("# held_back_server_wakes_its_caller: the answer came after {} us", us);
        if us > 400_000 {
            return Err("an answered caller waited for its server's Domain budget");
        }
        Ok(())
    }
}
