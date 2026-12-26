// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The pick of a running CPU takes the classes in their order. One task of each class sleeps to one instant on one CPU, and a fair task holds
// that CPU with interrupts off until it has passed, so one interrupt wakes them all. The order they run in is the walk's: the levels
// they are queued at say the opposite, the stop loop at the band's last and the real-time task at its second.
// A try is judged only when the holder masked before the instant; a late holder doubles the lead of the next try. The DL task's own
// overrun count must not move between its last sleep and its run: it is charged for nothing it did not run.
// Canary `canary=sched-class-invert`: that CPU's pick walks fair, RT, DL, stop.

use azos_arch::Interrupts;
use azos_ktest::skip;
use azos_sched::rt::{self, Reservation};
use azos_sched::sc::Class;
use azos_sched::task::RT_PRIORITY_THRESHOLD;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const WANT: [Class; 4] = [Class::Stop, Class::Dl, Class::Rt, Class::Fair];
const TRIES: u32 = 5;
const LEAD_MS: u64 = 50;
const MASK_SHARE: u64 = 4;
const NONE: u32 = u32::MAX;

/// The instant all four sleep to, 0 until it is set.
static DUE: AtomicU64 = AtomicU64::new(0);
static UP: AtomicU32 = AtomicU32::new(0);
static ARMED: AtomicU32 = AtomicU32::new(0);
static RAN: AtomicU32 = AtomicU32::new(0);
static ORDER: [AtomicU32; 4] = [const { AtomicU32::new(NONE) }; 4];
static REFUSED: AtomicU32 = AtomicU32::new(0);
static LEAD: AtomicU64 = AtomicU64::new(LEAD_MS);
/// 1: the DL task's overruns moved while it slept to the instant, or its reservation was gone.
static CHARGED: AtomicU32 = AtomicU32::new(0);
/// What the holder saw: 1 it held the CPU across the instant, 2 it came late.
static HELD: AtomicU32 = AtomicU32::new(0);

fn ms(n: u64) -> u64 {
    azos_time::TIMER_FREQ * n / 1_000
}

fn sleep_until(at: u64) {
    while azos_time::now() < at {
        azos_sched::task_block(azos_sched::WaitReason::Timer(at));
    }
}

fn contender(rank: usize) {
    let me = azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX);
    if rank == Class::Stop.rank() as usize {
        rt::exempt_from_band_cap(me);
    } else if rank == Class::Dl.rank() as usize {
        let r = Reservation {
            runtime_us: 20_000, period_us: 200_000, deadline_us: 0, cpu_mask: 0, band: true, level: RT_PRIORITY_THRESHOLD - 1,
        };
        if rt::reserve(me, r).is_err() {
            REFUSED.fetch_add(1, Ordering::AcqRel);
        }
    }
    if azos_sched::classes::class_of(me).map(|c| usize::from(c.rank())) != Some(rank) {
        REFUSED.fetch_add(1, Ordering::AcqRel);
    }
    UP.fetch_add(1, Ordering::AcqRel);
    while DUE.load(Ordering::Acquire) == 0 {
        sleep_until(azos_time::now() + ms(1));
    }
    let dl = rank == Class::Dl.rank() as usize;
    let overruns = || rt::task_reservation(me).map(|r| r.0);
    let before = if dl { overruns() } else { None };
    ARMED.fetch_add(1, Ordering::AcqRel);
    sleep_until(DUE.load(Ordering::Acquire));
    if dl && (before.is_none() || overruns() != before) {
        CHARGED.store(1, Ordering::Release);
    }
    let n = RAN.fetch_add(1, Ordering::AcqRel) as usize;
    if let Some(o) = ORDER.get(n) {
        o.store(rank as u32, Ordering::Release);
    }
    azos_sched::task_exit();
}

/// Fair, so the three classes above it are asleep whenever it runs.
fn holder(_: usize) {
    let lead = ms(LEAD.load(Ordering::Acquire));
    let due = azos_time::now() + lead;
    DUE.store(due, Ordering::Release);
    while ARMED.load(Ordering::Acquire) < 4 && azos_time::now() < due {
        sleep_until(azos_time::now() + ms(1));
    }
    sleep_until(due - lead / MASK_SHARE);
    let irq = azos_arch::ARCH.disable_all();
    let early = azos_time::now() < due && ARMED.load(Ordering::Acquire) == 4;
    while early && azos_time::now() < due + ms(1) {
        core::hint::spin_loop();
    }
    HELD.store(if early { 1 } else { 2 }, Ordering::Release);
    azos_arch::ARCH.restore(irq);
    azos_sched::task_exit();
}

/// `Ok(false)`: the holder came after the instant, so the wakes were not one.
fn once(cpu: i8) -> Result<bool, &'static str> {
    DUE.store(0, Ordering::Release);
    for c in [&UP, &ARMED, &RAN, &REFUSED, &HELD, &CHARGED] {
        c.store(0, Ordering::Release);
    }
    for o in &ORDER {
        o.store(NONE, Ordering::Release);
    }
    let last = RT_PRIORITY_THRESHOLD - 1;
    for (class, prio) in [(Class::Fair, RT_PRIORITY_THRESHOLD), (Class::Rt, 1), (Class::Dl, last), (Class::Stop, last)] {
        azos_sched::task_create_affinity("cls-order", contender, usize::from(class.rank()), prio, cpu);
    }
    let up = crate::ktest::wait("a task of the four never ran", || UP.load(Ordering::Acquire) == 4);
    // Without the four the holder still sets the instant they wait for.
    azos_sched::task_create_affinity("cls-hold", holder, 0, RT_PRIORITY_THRESHOLD, cpu);
    crate::ktest::wait("the four tasks never ended", || {
        HELD.load(Ordering::Acquire) != 0 && RAN.load(Ordering::Acquire) >= UP.load(Ordering::Acquire)
    })?;
    up?;
    if REFUSED.load(Ordering::Acquire) != 0 {
        return Err("a task is not in the class it asked for");
    }
    if CHARGED.load(Ordering::Acquire) != 0 {
        return Err("the DL task was charged for time it did not run");
    }
    if HELD.load(Ordering::Acquire) != 1 {
        LEAD.store(LEAD.load(Ordering::Acquire).saturating_mul(2), Ordering::Release);
        return Ok(false);
    }
    let ran = ORDER.each_ref().map(|o| o.load(Ordering::Acquire));
    if ran != WANT.map(|c| u32::from(c.rank())) {
        azos_records::kprintln!("# sched_class_order_live: ran {:?} (0 stop, 1 dl, 2 rt, 3 fair)", ran);
        return Err("the pick did not take stop, DL, RT, fair in that order");
    }
    Ok(true)
}

azos_ktest::ktest_late! {
    fn sched_class_order_live() {
        if !azos_limits::SCHED_CLASS_DL || !azos_limits::SCHED_CLASS_RT {
            return skip!("a class of the four is compiled out");
        }
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        LEAD.store(LEAD_MS, Ordering::Release);
        azos_sched::classes::canary_invert_pick(Some(cpu));
        let verdict = (0..TRIES).find_map(|_| once(cpu as i8).map(|ok| ok.then_some(())).transpose());
        azos_sched::classes::canary_invert_pick(None);
        if verdict.is_none() {
            azos_records::kprintln!("# sched_class_order_live: the holder came late {} times, the last with a lead of {} ms", TRIES, LEAD.load(Ordering::Acquire) / 2);
        }
        verdict.unwrap_or(Err("the holder came after the instant in every try"))
    }
}
