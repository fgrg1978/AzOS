// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The classes through the paths a task reaches them by: SYS_SCHEDCTL moves the caller out of fair, and a class that is compiled
// out refuses and behaves as the contract says. The fair class shares by weight.
// Cargo-feature canary `eevdf-weight-canary` (every entity pays the same): `fair_share_follows_the_weights` is `not ok`.
// Cargo-feature canary `rt-self-declare-unowned-canary` (a task that declares itself is not booked as the one running):
// `a_self_declared_spinner_is_demoted_and_cannot_declare_again` is `not ok`.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::syscall_nr::{SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_FAIR, SCHEDCTL_CLASS_RT};
use azos_arch::Interrupts;
use azos_sched::sc::Class;
use azos_syscall::schedctl::sys_schedctl;

use super::steady::{Overtime, Share, Shares, Stalls, Wake};

const LEVEL: u64 = 5;
/// Nanoseconds, the unit of `SYS_SCHEDCTL`, in a microsecond.
const NS: u64 = 1_000;
const Q_US: u64 = 500;
const T_US: u64 = 10_000;
/// The probe's declared budget has to outlast the console line of its refused repeat and the admission behind it, which a TCG guest runs in more than `Q_US`.
const PROBE_Q_US: u64 = 10_000;
const PROBE_T_US: u64 = 200_000;
const WAKES: u32 = 20;
const SLEEP_US: u64 = 2_000;
/// A fair wake behind a running better-weighted hog waits for the hog to give way, a tick or more; a class that preempts is far under this.
const LATE_BOUND_US: u64 = 5_000;
/// A reservation whose budget a stop of the hart used up sleeps out its period: one late wake a period, with the class right.
const LATE_ALLOWED: u32 = WAKES / 4;
const NOT_RUN: i64 = i64::MIN;

static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
static CLASS_AFTER: AtomicU8 = AtomicU8::new(u8::MAX);
static HOG_GONE: AtomicBool = AtomicBool::new(false);
static OVERTIME: Overtime = Overtime::new();
/// The probe's wakes: on time, late, neither.
static WOKE: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// Declarations demoted while the probe ran.
static DEMOTED: AtomicU32 = AtomicU32::new(0);
static GRANTED: AtomicBool = AtomicBool::new(false);
static R: [AtomicI64; 6] = [const { AtomicI64::new(NOT_RUN) }; 6];

fn us(us: u64) -> u64 {
    azos_time::TIMER_FREQ.saturating_mul(us) / 1_000_000
}

fn hog(_: usize) {
    let mut x = 0x9E37_79B9u32;
    while !STOP.load(Ordering::Acquire) {
        let irq = azos_arch::ARCH.disable_all();
        let now = azos_time::now();
        let owed = azos_time::timer_overdue(azos_sched::smp::current_cpu_id(), now) != 0;
        OVERTIME.look(now, us(STOPPED_US), owed);
        azos_arch::ARCH.restore(irq);
        for _ in 0..1_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
        }
        core::hint::black_box(x);
    }
    HOG_GONE.store(true, Ordering::Release);
}

/// `kind` is the class asked for. Records what each call returned and the class the caller ends in, then what its wakes beside a hog say.
fn probe(kind: usize) {
    let tid = azos_sched::current_task_tid();
    let Some(cap) = azos_ipc::endpoint::kernel_endpoint_cap(tid, CapPerms::WRITE, azos_devif::key::TIME, 0) else {
        DONE.store(true, Ordering::Release);
        return;
    };
    GRANTED.store(true, Ordering::Release);
    let w = azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), cap.raw());
    let class = u64::from(kind as u32);
    let before = azos_sched::rt::stats().0;
    R[0].store(sys_schedctl(0, class, LEVEL, 0, PROBE_T_US * NS, w), Ordering::Relaxed);
    R[1].store(sys_schedctl(0, class, 12, PROBE_Q_US * NS, PROBE_T_US * NS, w), Ordering::Relaxed);
    R[2].store(sys_schedctl(0, class, LEVEL, (PROBE_T_US + 1) * NS, PROBE_T_US * NS, w), Ordering::Relaxed);
    R[3].store(sys_schedctl(0, class, LEVEL, PROBE_Q_US * NS, PROBE_T_US * NS, w), Ordering::Relaxed);
    R[4].store(sys_schedctl(0, class, LEVEL, PROBE_Q_US * NS, PROBE_T_US * NS, w), Ordering::Relaxed);
    R[5].store(sys_schedctl(0, SCHEDCTL_CLASS_FAIR, 16, 0, 0, w), Ordering::Relaxed);
    let idx = azos_sched::idx_for_tid(tid).unwrap_or(usize::MAX);
    CLASS_AFTER.store(azos_sched::classes::class_of(idx).map_or(u8::MAX, |c| c.rank()), Ordering::Relaxed);
    for _ in 0..WAKES {
        let due = azos_time::now() + us(SLEEP_US);
        OVERTIME.due(due);
        while azos_time::now() < due {
            azos_sched::task_block(azos_sched::WaitReason::Timer(due));
        }
        let says = match OVERTIME.wake(azos_time::now() - due, us(LATE_BOUND_US)) {
            Wake::OnTime => 0,
            Wake::Late => 1,
            Wake::Unknown => 2,
        };
        WOKE[says].fetch_add(1, Ordering::Relaxed);
    }
    DEMOTED.store(azos_sched::rt::stats().0.wrapping_sub(before), Ordering::Relaxed);
    DONE.store(true, Ordering::Release);
}

fn reset() {
    STOP.store(false, Ordering::Release);
    DONE.store(false, Ordering::Release);
    GRANTED.store(false, Ordering::Release);
    CLASS_AFTER.store(u8::MAX, Ordering::Relaxed);
    HOG_GONE.store(false, Ordering::Release);
    DEMOTED.store(0, Ordering::Relaxed);
    for w in &WOKE {
        w.store(0, Ordering::Relaxed);
    }
    for r in &R {
        r.store(NOT_RUN, Ordering::Relaxed);
    }
}

fn is(r: usize, s: Status) -> bool {
    R[r].load(Ordering::Relaxed) == s.to_syscall_ret()
}

/// One class: a fair task at the least favoured fair priority, beside a fair hog at the most favoured, asks for `class` through the
/// syscall. Its call lands (and its first repeat is `Busy`) when the class is built in and is `Unsupported` when it is not.
/// A try whose hart was stopped too often to judge the wakes is made again.
fn move_through_syscall(class: u64, on: bool, want: Class) -> Result<(), &'static str> {
    for n in 1..=TRIES {
        if move_once(class, on, want)? {
            return Ok(());
        }
        let [on_time, late, unknown] = [0, 1, 2].map(|i: usize| WOKE[i].load(Ordering::Relaxed));
        azos_records::kprintln!("# class {}: try {} of {} says nothing, its CPU was stopped: {} wakes on time, {} late, {} neither; {} demoted",
            class, n, TRIES, on_time, late, unknown, DEMOTED.load(Ordering::Relaxed));
    }
    Err("the caller's CPU was stopped in every try")
}

/// `Ok(false)`: the CPU was stopped where the try can say nothing.
fn move_once(class: u64, on: bool, want: Class) -> Result<bool, &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    reset();
    azos_sched::task_create_affinity("cls-hog", hog, 0, azos_sched::RT_PRIORITY_THRESHOLD, cpu);
    azos_sched::task_create_affinity("cls-probe", probe, class as usize, azos_sched::IDLE_PRIORITY - 1, cpu);
    let finished = crate::ktest::until(|| DONE.load(Ordering::Acquire));
    STOP.store(true, Ordering::Release);
    if !finished {
        return Err("the probe never finished");
    }
    crate::ktest::wait("the hog never stopped", || HOG_GONE.load(Ordering::Acquire))?;
    if !GRANTED.load(Ordering::Acquire) {
        return Err("the probe got no time warrant");
    }
    if !is(1, Status::Invalid) {
        return Err("a level outside the band was not Invalid");
    }
    if on {
        if !is(0, Status::Invalid) || !is(2, Status::Invalid) {
            return Err("a zero or a malformed time was not Invalid");
        }
        // A stop of the hart is charged to a declared task that was running, and an overrun makes it fair again.
        if DEMOTED.load(Ordering::Relaxed) != 0 {
            return Ok(false);
        }
        if R[3].load(Ordering::Relaxed) != 0 {
            return Err("SYS_SCHEDCTL refused a class that is built in");
        }
        if !is(4, Status::Busy) {
            return Err("a second request for the class was not Busy");
        }
        if !is(5, Status::Busy) {
            return Err("fair from the class was not Busy");
        }
        if CLASS_AFTER.load(Ordering::Relaxed) != want.rank() {
            return Err("the caller is not in the class its call returned 0 for");
        }
        if WOKE[1].load(Ordering::Relaxed) > LATE_ALLOWED {
            return Err("the caller, beside a running fair hog, woke later than a class that preempts allows");
        }
        return Ok(WOKE[0].load(Ordering::Relaxed) >= WAKES - LATE_ALLOWED);
    } else {
        if !is(0, Status::Unsupported) || !is(2, Status::Unsupported) || !is(3, Status::Unsupported) {
            return Err("SYS_SCHEDCTL took a class that is compiled out");
        }
        if CLASS_AFTER.load(Ordering::Relaxed) != Class::Fair.rank() {
            return Err("a refused call moved the caller out of fair");
        }
    }
    Ok(true)
}

// The success path of the syscall to RT, observed by the class the SC holds, by the book the kernel keeps for the declaration,
// and by a wake that preempts a running fair task.
azos_ktest::ktest_late! {
    fn schedctl_moves_a_fair_caller_into_rt() {
        move_through_syscall(SCHEDCTL_CLASS_RT, azos_limits::SCHED_CLASS_RT, Class::Rt)
    }
}

azos_ktest::ktest_late! {
    fn schedctl_moves_a_fair_caller_into_dl() {
        move_through_syscall(SCHEDCTL_CLASS_DL, azos_limits::SCHED_CLASS_DL, Class::Dl)
    }
}

// `SCHED_CLASS_DL=n`: a reservation is refused with `ClassOff`, so no hart ever holds one. `SCHED_CLASS_RT=n`: a declaration is
// refused likewise and a task at a band level is a fair task. With the class on, the same two calls are the ones that land.
azos_ktest::ktest_late! {
    fn a_class_compiled_out_refuses_and_runs_as_fair() {
        use azos_sched::rt::{self, Reservation};
        let me = azos_sched::classes::current().ok_or("the late runner is not a task")?;
        let r = Reservation { runtime_us: Q_US, period_us: T_US, deadline_us: 0, cpu_mask: 0, band: true, level: LEVEL as u32 };
        if !azos_limits::SCHED_CLASS_DL {
            if rt::reserve(me, r) != Err(azos_sched::rt_core::Refusal::ClassOff) {
                return Err("a reservation was not refused with class-off while SCHED_CLASS_DL is off");
            }
            if rt::task_reservation(me).is_some() {
                return Err("a refused reservation left a booking");
            }
        }
        if !azos_limits::SCHED_CLASS_RT {
            if rt::declare(me, LEVEL as u32, Q_US, T_US) != Err(azos_sched::rt_core::Refusal::ClassOff) {
                return Err("a declaration was not refused with class-off while SCHED_CLASS_RT is off");
            }
            static SEEN: AtomicU32 = AtomicU32::new(u32::MAX);
            SEEN.store(u32::MAX, Ordering::Release);
            fn band_task(_: usize) {
                let idx = azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX);
                SEEN.store(azos_sched::classes::class_of(idx).map_or(u32::MAX - 1, |c| u32::from(c.rank())), Ordering::Release);
            }
            azos_sched::task_create_affinity("cls-band", band_task, 0, LEVEL as u32, (azos_percpu::nr_cpu_ids() - 1) as i8);
            if !crate::ktest::until(|| SEEN.load(Ordering::Acquire) != u32::MAX) {
                return Err("the band-level task never ran");
            }
            if SEEN.load(Ordering::Acquire) != u32::from(Class::Fair.rank()) {
                return Err("a task at a band level is not a fair task while SCHED_CLASS_RT is off");
            }
        }
        Ok(())
    }
}

// A fair-priority task that holds a deadline reservation pins its memory like a band task; it stops when the reservation ends.
// Canary `pin-reserved-canary`: a reservation does not pin.
azos_ktest::ktest_late! {
    fn a_reservation_pins_memory_at_a_fair_priority() {
        use azos_sched::rt::{self, Reservation};
        if !azos_limits::SCHED_CLASS_DL {
            return Ok(());
        }
        let me = azos_sched::classes::current().ok_or("the late runner is not a task")?;
        let tid = azos_sched::current_task_tid();
        if azos_sched::thread_pins_memory(tid) {
            return Err("the runner pins memory before it holds a reservation: the case proves nothing");
        }
        if azos_sched::thread_has_guarantee(tid) {
            return Err("the runner holds a guarantee before it holds a reservation");
        }
        let r = Reservation { runtime_us: Q_US, period_us: T_US, deadline_us: 0, cpu_mask: 0, band: false, level: azos_sched::task::DEFAULT_PRIORITY };
        rt::reserve(me, r).map_err(|_| "the reservation was refused")?;
        let pinned = azos_sched::thread_pins_memory(tid);
        let guaranteed = azos_sched::thread_has_guarantee(tid);
        rt::ktest_release(me);
        if !guaranteed {
            return Err("a task with a deadline reservation holds no guarantee");
        }
        if !pinned {
            return Err("a task with a deadline reservation does not pin its memory");
        }
        if azos_sched::thread_pins_memory(tid) {
            return Err("the pin outlived the reservation");
        }
        if azos_sched::thread_has_guarantee(tid) {
            return Err("the guarantee outlived the reservation");
        }
        Ok(())
    }
}

/// Timer time the two tasks are charged for together in one try.
const SHARE_WINDOW_US: u64 = 2_000_000;
/// How long to wait for it.
const SHARE_LIMIT_MS: u64 = 10_000;
/// Points of the whole a share may be off by.
const SHARE_POINTS: u64 = 8;
/// A read farther than this from the last is not time the task is known to have run.
const SHARE_READ_US: u64 = 200;
static SHARES: Shares = Shares::new();
static SHARE_SLOT: [AtomicUsize; 2] = [const { AtomicUsize::new(usize::MAX) }; 2];
static SHARE_UP: AtomicU32 = AtomicU32::new(0);
static SHARE_GONE: AtomicU32 = AtomicU32::new(0);

fn sharer(k: usize) {
    SHARE_SLOT[k].store(azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX), Ordering::Relaxed);
    SHARE_UP.fetch_add(1, Ordering::AcqRel);
    let gap = us(SHARE_READ_US);
    while !STOP.load(Ordering::Acquire) {
        let irq = azos_arch::ARCH.disable_all();
        SHARES.look(k, azos_time::now(), gap);
        azos_arch::ARCH.restore(irq);
        core::hint::spin_loop();
    }
    SHARE_GONE.fetch_add(1, Ordering::AcqRel);
}

fn share_once(prio: [u32; 2], weights: [u64; 2]) -> Result<Share, &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    STOP.store(false, Ordering::Release);
    SHARE_UP.store(0, Ordering::Release);
    SHARE_GONE.store(0, Ordering::Release);
    azos_sched::task_create_affinity("fair-hi", sharer, 0, prio[0], cpu);
    azos_sched::task_create_affinity("fair-lo", sharer, 1, prio[1], cpu);
    let up = crate::ktest::wait("a fair task never ran", || SHARE_UP.load(Ordering::Acquire) == 2);
    let read = || SHARE_SLOT.each_ref().map(|i| azos_sched::scheduler::fairq::ktest_charged(i.load(Ordering::Relaxed)));
    SHARES.open();
    let from = read();
    let charged = || {
        let now = read();
        [0, 1].map(|k: usize| now[k].saturating_sub(from[k]))
    };
    let full = up.is_ok() && crate::ktest::until_for(SHARE_LIMIT_MS, || charged().iter().sum::<u64>() >= us(SHARE_WINDOW_US));
    let got = charged();
    STOP.store(true, Ordering::Release);
    up?;
    crate::ktest::wait("the fair tasks never ended", || SHARE_GONE.load(Ordering::Acquire) == 2)?;
    if !full {
        return Err("the two fair tasks were not charged for the window");
    }
    let says = SHARES.says(got, weights, SHARE_POINTS);
    let whole = got[0] + got[1];
    azos_records::kprintln!("# fair share: favoured task got {}% of {} us, weights say {}%; longest stop {} us: {:?}",
        got[0] * 100 / whole, whole / us(1).max(1), weights[0] * 100 / (weights[0] + weights[1]), SHARES.longest() / us(1).max(1), says);
    Ok(says)
}

// Two fair tasks on one CPU, the favoured one four levels above the other: the time each is charged for stands as the weights do, within 8
// points of the share. A host that stops the CPU takes work from the task it stops, not time.
azos_ktest::ktest_late! {
    fn fair_share_follows_the_weights() {
        const PRIO: [u32; 2] = [12, 16];
        let weights = PRIO.map(|p| u64::from(azos_sched::eevdf_core::weight_of_prio(p, azos_sched::task::DEFAULT_PRIORITY)));
        for _ in 0..TRIES {
            match share_once(PRIO, weights)? {
                Share::Right => return Ok(()),
                Share::Wrong => return Err("the favoured fair task's share is not the weights' share"),
                Share::Uncharged => return Err("a fair task ran for longer than it was charged"),
                Share::Unknown => {}
            }
        }
        Err("the CPU was stopped for too long in every try")
    }
}

const SPIN_LIMIT_US: u64 = 100_000;
/// The spinner and the hog read the counter every few microseconds: reads farther apart than this mean their CPU was stopped.
const STOPPED_US: u64 = 1_000;
/// How long the spinner asks again while threads that are gone still hold the room.
const DEBT_US: u64 = 500_000;
/// Tries, each by new tasks.
const TRIES: u32 = 5;
static SPIN: [AtomicI64; 6] = [const { AtomicI64::new(NOT_RUN) }; 6];

/// Declares itself through the syscall, as a ring-3 task does, and runs without stopping until it is a fair task again. The time its CPU was
/// stopped for is not counted as run.
fn self_declarer(_: usize) {
    let tid = azos_sched::current_task_tid();
    let Some(cap) = azos_ipc::endpoint::kernel_endpoint_cap(tid, CapPerms::WRITE, azos_devif::key::TIME, 0) else {
        DONE.store(true, Ordering::Release);
        return;
    };
    GRANTED.store(true, Ordering::Release);
    let w = azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), cap.raw());
    let idx = azos_sched::idx_for_tid(tid).unwrap_or(usize::MAX);
    let before = azos_sched::rt::stats().0;
    let mut asked = azos_time::now();
    let last = asked + us(DEBT_US);
    // Time threads of an earlier test that ran ahead of their rate hold room until their period is over: `Busy`, and nobody was demoted.
    let first = loop {
        let r = sys_schedctl(0, SCHEDCTL_CLASS_RT, LEVEL, Q_US * NS, T_US * NS, w);
        if r != Status::Busy.to_syscall_ret() || azos_sched::rt::stats().0 != before || asked > last {
            break r;
        }
        azos_syscall::sleep::sleep_ms(T_US / 1_000);
        asked = azos_time::now();
    };
    SPIN[0].store(first, Ordering::Relaxed);
    let t0 = azos_time::now();
    let mut stalls = Stalls::new(t0, us(STOPPED_US));
    let mut x = 0x9E37_79B9u32;
    loop {
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
        }
        core::hint::black_box(x);
        let now = azos_time::now();
        let rt = azos_sched::classes::class_of(idx).is_some_and(|c| c.rank() == Class::Rt.rank());
        let ran = (now - t0).saturating_sub(stalls.look(now));
        if !rt || ran > us(SPIN_LIMIT_US) {
            SPIN[1].store(ran as i64, Ordering::Relaxed);
            break;
        }
    }
    SPIN[2].store(i64::from(azos_sched::rt::stats().0.wrapping_sub(before)), Ordering::Relaxed);
    SPIN[3].store(sys_schedctl(0, SCHEDCTL_CLASS_RT, LEVEL, Q_US * NS, T_US * NS, w), Ordering::Relaxed);
    SPIN[5].store((azos_time::now() - asked) as i64, Ordering::Relaxed);
    SPIN[4].store(azos_sched::classes::class_of(idx).map_or(-1, |c| i64::from(c.rank())), Ordering::Relaxed);
    DONE.store(true, Ordering::Release);
}

// A task declares itself and never stops: it is the task running when it declares, so its budget is charged from that call. It is
// demoted to fair within the budget and a tick, once; asking again at once is refused (the latch holds it out for a few periods).
// A host that stops the CPU inside the declaration uses the budget up there, and one that stops it for longer than the latch lets the
// task back in: both are tried again.
azos_ktest::ktest_late! {
    fn a_self_declared_spinner_is_demoted_and_cannot_declare_again() {
        if !azos_limits::SCHED_CLASS_RT {
            return Ok(());
        }
        for n in 1..=TRIES {
            if spin_once()? {
                return Ok(());
            }
            azos_records::kprintln!("# self-declared spinner: try {} of {} says nothing, its CPU was stopped", n, TRIES);
        }
        Err("the spinner's CPU was stopped in every try")
    }
}

/// `Ok(false)`: the CPU was stopped where the try can say nothing.
fn spin_once() -> Result<bool, &'static str> {
    reset();
    for r in &SPIN {
        r.store(NOT_RUN, Ordering::Relaxed);
    }
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    azos_sched::task_create_affinity("cls-spin", self_declarer, 0, azos_sched::IDLE_PRIORITY - 1, cpu);
    if !crate::ktest::until(|| DONE.load(Ordering::Acquire)) {
        return Err("the spinner never finished");
    }
    if !GRANTED.load(Ordering::Acquire) {
        return Err("the spinner got no time warrant");
    }
    let [declared, ran, demoted, again, class, whole] = [0, 1, 2, 3, 4, 5].map(|i: usize| SPIN[i].load(Ordering::Relaxed));
    let busy = Status::Busy.to_syscall_ret();
    // Refused with one demotion: it was granted, and its budget ran out before the call returned.
    let ran_out_inside = declared == busy && demoted == 1;
    if declared != 0 && !ran_out_inside {
        return Err("the declaration was refused");
    }
    let tick_us = 1_000_000 / azos_limits::SCHED_HZ as u64;
    if ran as u64 > us(Q_US + 2 * tick_us + 1_000) {
        return Err("a declared task that never stops ran past its budget and a tick as a band task");
    }
    if demoted != 1 {
        return Err("the overrun was not demoted exactly once");
    }
    if class != Class::Fair.rank() as i64 && again != 0 {
        return Err("the demoted task is not a fair task");
    }
    if again != busy {
        if whole as u64 > us(azos_sched::rt_core::RELATCH_PERIODS * T_US) {
            return Ok(false);
        }
        return Err("a demoted task could declare again at once");
    }
    Ok(!ran_out_inside)
}
