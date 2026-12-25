// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Declared fixed-priority tasks: the declaration, the latch that holds a demoted task out, and the console lines the pick
//! leaves for thread context.

use super::*;

/// Per task: the counter value before which a demoted task may not declare again, shifted left by two, and two flags. Set by
/// [`flush_demote`]; cleared when the slot is freed ([`release`]), not by a withdraw.
pub(super) static LATCH: [core::sync::atomic::AtomicU64; MAX_TASKS] = [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];
/// The demotion has not been written to the console yet.
pub(super) const LATCH_NOTE: u64 = 2;
/// A refused declaration while latched has been written to the console.
pub(super) const LATCH_REFUSED: u64 = 1;

/// The console lines the pick could not write: one per demotion since the last call. From thread context (admission, withdraw,
/// the counters); the decision record of each is already in the ring.
pub(super) fn drain_notes() {
    for idx in 0..MAX_TASKS {
        if LATCH[idx].load(Ordering::Relaxed) & LATCH_NOTE != 0
            && LATCH[idx].fetch_and(!LATCH_NOTE, Ordering::Relaxed) & LATCH_NOTE != 0
        {
            azos_records::kwarn!("[SCHED-RT] declared task DEMOTED tid={} to its fair priority; it may declare again after {} periods",
                tid_of(idx), rt_core::RELATCH_PERIODS);
        }
    }
}

const BUSY_DEMOTED: &str = "demoted-latch";

/// Give task `idx` a place in the real-time band at `level`: it declares `runtime_us` of CPU per `period_us` (its deadline is the
/// period) and runs there at fixed priority above every fair task. The first hart of its placement whose declared tasks and
/// reservations all still meet their periods ([`rt_core::rta_ok`]) books it and pins it there; if none does, the request is refused
/// ([`Refusal::Unschedulable`] when density fits but the analysis does not). A declared task that runs over its budget in a period is
/// recorded and demoted to its previous fair priority, alone ([`flush_demote`]). The priority is set once this returns ([`declare_and_enter`]).
pub fn declare(idx: usize, level: u32, runtime_us: u64, period_us: u64) -> Result<usize, Refusal> {
    declare_booked(idx, level, runtime_us, period_us, false).map(|b| b.cpu)
}

/// A booked declaration: the hart, the priority to go back to, and whether the caller declared itself and runs there.
struct Booked {
    cpu: usize,
    back: u32,
    here: bool,
}

/// [`declare`]. `defer`: a caller that declared itself is not charged yet; [`begin_charging`] starts it once its priority is set.
fn declare_booked(idx: usize, level: u32, runtime_us: u64, period_us: u64, defer: bool) -> Result<Booked, Refusal> {
    drain_notes();
    let tid = tid_of(idx);
    let claim = claim_share(idx, rt_core::density_ppm(runtime_us, period_us, 0).unwrap_or(0));
    let was_booked = booked_anywhere(idx);
    let held = !was_booked && idx < MAX_TASKS && crate::rt_receipt::held_by_row(tid, runtime_us, period_us, 0, claim.beside());
    let ahead = !was_booked && !held && idx < MAX_TASKS && held_by_debt(idx, runtime_us, period_us, 0, claim.beside());
    let mut quiet = false;
    let admission = azos_sync::preempt::critical_section();
    let me = crate::smp::current_cpu_id();
    let online = crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_CPUS);
    let mut asked_mask = 0u64;
    let mut cause = "-";
    let res_ = (|| {
        if held {
            return Err(Refusal::Envelope);
        }
        if was_booked {
            cause = BUSY_BOOKED;
            return Err(Refusal::Busy);
        }
        if ahead {
            return Err(Refusal::RunAhead);
        }
        if !azos_limits::SCHED_CLASS_RT {
            return Err(Refusal::ClassOff);
        }
        if idx >= MAX_TASKS || level >= RT_PRIORITY_THRESHOLD || runtime_us >= period_us {
            return Err(Refusal::Malformed);
        }
        let density = rt_core::density_ppm(runtime_us, period_us, 0)?;
        let w = LATCH[idx].load(Ordering::Relaxed);
        if w >> 2 > now() {
            cause = BUSY_DEMOTED;
            quiet = w & LATCH_REFUSED != 0;
            LATCH[idx].fetch_or(LATCH_REFUSED, Ordering::Relaxed);
            return Err(Refusal::Busy);
        }
        let Place { t, mask, span, explicit, here } = place(idx, me, online, 0);
        asked_mask = mask;
        if crate::topo::ASYM && crate::topo::differs() && !canary_class_skipped() {
            rt_core::single_class(explicit, span, crate::topo::class)?;
        }
        let f = azos_time::TIMER_FREQ;
        let cand = FpDecl {
            level: prio_bucket(level) as u32,
            c: rt_core::us_to_ticks(runtime_us, f),
            t: rt_core::us_to_ticks(period_us, f),
        };
        let (mut load, cpu) = admit_fit(Cand { fp: Some(cand), dl: None }, online, mask, density, true, |_| true)
            .map_err(|e| raced(e, &mut cause))?;
        if cpu_left(cpu) {
            cause = BUSY_CPU_LEFT;
            return Err(Refusal::Busy);
        }
        if (0..ncpu()).any(|c| slot_of(c, idx).is_some() || fp_slot_of(c, idx).is_some()) {
            cause = BUSY_BOOKED;
            return Err(Refusal::Busy);
        }
        if running_elsewhere(idx, cpu).is_some() {
            cause = BUSY_RUNNING_ELSEWHERE;
            return Err(Refusal::Busy);
        }
        let k = rt_cpu(cpu).fp_set.iter().position(|s| s.load(Ordering::Relaxed) == usize::MAX)
            .ok_or_else(|| {
                cause = BUSY_SET_FULL;
                Refusal::Busy
            })?;
        let base = t.base_priority.load(Ordering::Relaxed);
        let back = if base >= RT_PRIORITY_THRESHOLD { base } else { crate::task::DEFAULT_PRIORITY };
        let booked = Decl { c: cand.c, t: cand.t, level: cand.level, back, density_ppm: density };
        rt_cpu(cpu).declared[k].write(booked.words());
        rt_cpu(cpu).armed[k].store(!defer, Ordering::Relaxed);
        let prev_affinity = t.affinity();
        t.set_affinity(cpu as i8);
        crate::scheduler::band_reaccount(idx);
        load[cpu].total_ppm = load[cpu].total_ppm.saturating_add(density);
        load[cpu].band_ppm = load[cpu].band_ppm.saturating_add(density);
        ADMITTED_PPM[cpu].store(load[cpu].total_ppm, Ordering::Relaxed);
        claim.keep(idx);
        rt_cpu(cpu).fp_set[k].store(idx, Ordering::Release);
        FLAGS[cpu].fetch_or(F_FP, Ordering::Release);
        admit_changed(cpu);
        // The caller declared itself: it is the task running here, and no switch will charge it unless it is booked as running.
        let here = cpu == me && here;
        if !defer && here && !cfg!(feature = "rt-self-declare-unowned-canary") {
            start_running(cpu, k, idx);
        }
        Ok((cpu, density, load[cpu], prev_affinity, back, here))
    })();
    drop(admission);
    let res_ = res_.and_then(|(cpu, density, load, prev_affinity, back, here)| {
        move_ready_task(idx, cpu, prev_affinity, here).inspect_err(|_| cause = BUSY_RUNNING_ELSEWHERE)?;
        Ok((cpu, density, load, back, here))
    });
    match res_ {
        Ok((cpu, density, load, back, here)) => {
            ADMITTED.fetch_add(1, Ordering::Relaxed);
            azos_records::kprintln!(
                "[SCHED-RT] declared tid={} hart={} runtime_us={} period_us={} level={} density_ppm={} hart_load_ppm={} band_load_ppm={}",
                tid, cpu, runtime_us, period_us, level, density, load.total_ppm, load.band_ppm,
            );
            Ok(Booked { cpu, back, here })
        }
        Err(why) if quiet => {
            REFUSALS.fetch_add(1, Ordering::Relaxed);
            Err(why)
        }
        Err(why) => {
            REFUSALS.fetch_add(1, Ordering::Relaxed);
            let load = ADMIT.lock_irqsave().booked(now());
            azos_records::kwarn!(
                "[SCHED-RT] declaration REFUSED tid={} reason={} cause={} status=-{} runtime_us={} period_us={} level={} mask={:#x} \
                 hart0_load_ppm={} band_limit_ppm={}",
                tid, why.name(), cause, why.status().code(), runtime_us, period_us, level, asked_mask,
                load[0].total_ppm, BAND_LIMIT_PPM,
            );
            crate::rt_receipt::record_refusal(
                tid, why,
                rt_core::Ask { runtime_us, period_us, deadline_us: 0, band: true },
                &load[..online], asked_mask, BAND_LIMIT_PPM,
            );
            Err(why)
        }
    }
}

/// The running task as [`roam::admit`] takes it from hart to hart.
struct Roamer {
    idx: usize,
    cand: Cand,
    booked: Option<rt_core::Booked>,
    density: u32,
    pinned: bool,
}

/// Sleeps that take the task to the hart it is pinned to; one does, unless a wake finds it before its context is saved.
const MOVE_TRIES: usize = 8;

impl Roamer {
    /// The task in slot `idx` with its request, and the harts it may go to. None when it is not the caller, has a pin, holds an
    /// admission or waits out a demotion: the request is then answered where the task is. Where CPUs differ only those of the class it
    /// runs on, which its budget is for, and never one of `isolcpus`.
    fn new(idx: usize, cand: Cand, booked: Option<rt_core::Booked>, density: Result<u32, Refusal>) -> (Self, u64) {
        let who = Self { idx, cand, booked, density: density.unwrap_or(0), pinned: false };
        let stays = density.is_err()
            || idx != super::super::my_idx()
            || idx >= MAX_TASKS
            || task_ref(idx).pinned().is_some()
            || booked_anywhere(idx)
            || LATCH[idx].load(Ordering::Relaxed) >> 2 > now();
        if stays || cfg!(feature = "rt-admit-own-cpu-canary") {
            return (who, 0);
        }
        // percpu-hint: a stale hart only narrows the mask to the class of the hart the task has just left
        let me = crate::smp::current_cpu_id();
        let online = online_harts();
        let mut mask = if online >= 64 { u64::MAX } else { (1u64 << online) - 1 };
        mask &= !super::super::fairq::isolated_cpus().low_word();
        if crate::topo::ASYM && crate::topo::differs() {
            mask &= crate::topo::class_mask(crate::topo::class(me));
        }
        (who, mask)
    }

    fn pin(&self, cpu: i8) {
        task_ref(self.idx).set_affinity(cpu);
        crate::scheduler::band_reaccount(self.idx);
    }
}

fn online_harts() -> usize {
    crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire).clamp(1, MAX_CPUS)
}

impl roam::Caller for Roamer {
    fn cpu(&self) -> usize {
        // percpu-hint: a stale hart costs a move: `go` pins the task before it looks again
        crate::smp::current_cpu_id()
    }

    fn room(&self, mask: u64) -> Option<usize> {
        let levels = |h| self.booked.is_none_or(|b| levels_ok(h, b));
        for _ in 0..rt_core::ADMIT_RACES {
            match admit_fit(self.cand, online_harts(), mask, self.density, true, levels) {
                Ok((_, h)) => return Some(h),
                // Other admissions changed the harts under every look: no verdict on them.
                Err(Refusal::Busy) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// A wake sends a pinned task to its pin, so a short sleep moves it.
    fn go(&mut self, cpu: usize) -> bool {
        self.pin(cpu as i8);
        self.pinned = true;
        for _ in 0..MOVE_TRIES {
            // percpu-hint: the task is pinned: once it runs on `cpu` it stays
            if crate::smp::current_cpu_id() == cpu {
                return true;
            }
            crate::wait::task_block_unless_killed(crate::task::WaitReason::Timer(now() + azos_time::TIMER_FREQ / 20_000));
        }
        // percpu-hint: as above
        crate::smp::current_cpu_id() == cpu
    }

    fn unpin(&mut self) {
        if self.pinned {
            self.pin(-1);
            self.pinned = false;
        }
    }
}

/// [`reserve`] for the running task and a request that names no hart, in the band: on its own hart if that has room, else on another one
/// the task goes to ([`roam::admit`]).
pub fn reserve_where_room(idx: usize, r: Reservation) -> Result<usize, Refusal> {
    let density = rt_core::density_ppm(r.runtime_us, r.period_us, r.deadline_us);
    let cand = Cand { fp: None, dl: Some(interf(&r)) };
    let (mut who, harts) = Roamer::new(idx, cand, Some(booked(&r, density.unwrap_or(0))), density);
    roam::admit(&mut who, harts, || reserve(idx, r))
}

/// [`declare`], then the task's base priority becomes `level`, then it is charged: the one call a class change makes. A caller whose hart
/// has no room is taken to one that has ([`roam::admit`]). The order is
/// the point: a task charged before its priority is set could be demoted in between and then raised to the band undeclared, so
/// the booking is not charged until the priority is in, and the call checks once more that the declaration still stands.
pub fn declare_and_enter(idx: usize, level: u32, runtime_us: u64, period_us: u64) -> Result<usize, Refusal> {
    let f = azos_time::TIMER_FREQ;
    let cand = FpDecl {
        level: prio_bucket(level) as u32,
        c: rt_core::us_to_ticks(runtime_us, f),
        t: rt_core::us_to_ticks(period_us, f),
    };
    let density = rt_core::density_ppm(runtime_us, period_us, 0);
    let (mut who, harts) = Roamer::new(idx, Cand { fp: Some(cand), dl: None }, None, density);
    let b = roam::admit(&mut who, harts, || declare_booked(idx, level, runtime_us, period_us, true))?;
    super::set_base_priority(idx, level);
    begin_charging(idx, b.here);
    if task_declared(idx).is_none() {
        super::set_base_priority(idx, b.back);
        return Err(Refusal::Busy);
    }
    Ok(b.cpu)
}
