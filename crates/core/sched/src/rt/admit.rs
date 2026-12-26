// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admission of declared tasks and reservations: the response-time analysis of one hart and the walk of it off the
//! admission lock.

use super::*;

/// What the response-time analysis of one hart reads: its declared tasks, its reservations and the tick and, with them, the
/// blocking and jitter term. A copy: the walk runs on it outside the admission lock.
#[derive(Clone, Copy)]
pub(super) struct Analysis {
    pub(super) fp: [FpDecl; FP_CAP + 1],
    pub(super) nf: usize,
    pub(super) dl: [Interf; rt_core::DL_ROOM],
    pub(super) nd: usize,
    pub(super) blocking: u64,
}

impl Analysis {
    /// With `ran` ticks that bookings which ended may have taken from a window still open: once, above every level.
    fn after(mut self, ran: u64) -> Self {
        if ran != 0 {
            self.dl[self.nd] = Interf { q: ran, t: u64::MAX };
            self.nd += 1;
        }
        self
    }
}

/// What an admission adds to the analysis of the hart it tries.
#[derive(Clone, Copy)]
pub(super) struct Cand {
    pub(super) fp: Option<FpDecl>,
    pub(super) dl: Option<Interf>,
}

/// `cpu`'s published declarations and reservations, with `extra_fp` and `extra_dl` added. The tick counts as a reservation of
/// `RT_TICK_COST_US` every `1 / SCHED_HZ`: `tick_work` has no bound the code proves, so the Kconfig value stands for it. Under
/// [`ADMIT`].
pub(super) fn analysis(cpu: usize, extra_fp: Option<FpDecl>, extra_dl: Option<Interf>) -> Analysis {
    let freq = azos_time::TIMER_FREQ;
    let mut a = Analysis {
        fp: [FpDecl { level: 0, c: 0, t: 1 }; FP_CAP + 1],
        nf: 0,
        dl: [Interf { q: 0, t: 1 }; rt_core::DL_ROOM],
        nd: 0,
        blocking: rt_core::us_to_ticks(azos_limits::LOCK_MAX_HOLD_US as u64, freq),
    };
    for (k, _) in fp_iter(cpu) {
        let f = decl(cpu, k);
        a.fp[a.nf] = FpDecl { level: f.level, c: f.c, t: f.t };
        a.nf += 1;
    }
    if let Some(e) = extra_fp {
        a.fp[a.nf] = e;
        a.nf += 1;
    }
    let mut resv = [Interf { q: 0, t: 1 }; SET_CAP];
    let mut nr = 0;
    for (k, _) in set_iter(cpu) {
        let r = super::resv(cpu, k);
        resv[nr] = Interf { q: r.q, t: r.t };
        nr += 1;
    }
    let tick = rt_core::tick_interferer(azos_limits::RT_TICK_COST_US as u64, freq, azos_limits::SCHED_HZ as u64);
    (a.dl, a.nd) = rt_core::dl_interferers(&resv[..nr], extra_dl, tick);
    a
}

/// Bumped under [`ADMIT`] whenever a hart's load or sets change: an analysis taken under the lock and walked outside it counts only
/// if this is the number it saw.
static ADMIT_GEN: AtomicU32 = AtomicU32::new(0);

/// The sets of `cpu` changed: every analysis taken before is out of date, and its owner hart looks at them again.
#[inline]
pub(super) fn admit_changed(cpu: usize) {
    ADMIT_GEN.fetch_add(1, Ordering::Relaxed);
    rt_cpu(cpu).changes.fetch_add(1, Ordering::Release);
}

/// The refusal `admit_fit` gives when other admissions changed the hart under every try: not a verdict on the set.
const BUSY_RACED: &str = "admission-raced";

/// `cpu` went offline after the request chose among the online harts. Asked with [`ADMIT`] held: a CPU that stops leaves the online
/// ones first and asks for its load under the same lock after, so one of the two sees the other.
fn cpu_left(cpu: usize) -> bool {
    cpu >= crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire)
}

/// What happened since the request was asked that keeps task `idx` from being booked on `cpu`: the `cause=` of its refusal. Under
/// [`ADMIT`], between [`admit_fit`] and the booking.
pub(super) fn overtaken(asked: &Asked, idx: usize, cpu: usize) -> Option<&'static str> {
    if cpu_left(cpu) {
        Some(BUSY_CPU_LEFT)
    } else if asked.has_moved(idx) {
        Some(BUSY_DOMAIN_CHANGED)
    } else if (0..ncpu()).any(|c| slot_of(c, idx).is_some() || fp_slot_of(c, idx).is_some()) {
        Some(BUSY_BOOKED)
    } else {
        running_elsewhere(idx, cpu).map(|_| BUSY_RUNNING_ELSEWHERE)
    }
}

pub(super) fn raced(e: Refusal, cause: &mut &'static str) -> Refusal {
    if e == Refusal::Busy {
        *cause = BUSY_RACED;
    }
    e
}

/// The first hart of `mask` that has the density room, passes `levels` and whose declared tasks and reservations, with `cand` added,
/// all meet their periods, with what bookings that ended still count for ([`owed`]); it comes back with [`ADMIT`] held and the hart as it
/// was analysed. The response-time walk (up to `RTA_ROUNDS` rounds a task) runs on a copy with the lock released, so no interrupt waits behind it: a copy another admission
/// outdated is taken again, [`rt_core::ADMIT_RACES`] times, and then the request is refused ([`Refusal::Busy`], never admitted on a
/// stale view). A hart that fails the walk is skipped; when none passes the refusal is [`Refusal::RunAhead`] if one would but for
/// bookings that ended, [`Refusal::Unschedulable`] if any failed the walk, else the one [`rt_core::first_fit_by`] gave.
pub(super) fn admit_fit(
    cand: Cand, online: usize, mask: u64, density: u32, band: bool, levels: impl Fn(usize) -> bool,
) -> Result<(azos_sync::IrqSaveGuard<'static, Ledger<MAX_CPUS>>, usize), Refusal> {
    let mut skip = 0u64;
    let mut races = 0;
    let mut failed = None;
    loop {
        let load = ADMIT.lock_irqsave();
        let seen = ADMIT_GEN.load(Ordering::Relaxed);
        let at = now();
        let snap = core::cell::Cell::new(None);
        let pick = rt_core::first_fit_by(&load.booked(at)[..online], mask & !skip, density, band, BAND_LIMIT_PPM, |h| {
            if !levels(h) {
                return false;
            }
            if ADMIT_ON {
                snap.set(Some(analysis(h, cand.fp, cand.dl)));
            }
            true
        });
        let h = match pick {
            Ok(h) => h,
            Err(e) => {
                let live = rt_core::first_fit_by(&load.live()[..online], mask & !skip, density, band, BAND_LIMIT_PPM, &levels);
                return Err(if live.is_ok() { Refusal::RunAhead } else { failed.unwrap_or(e) });
            }
        };
        let Some(a) = snap.take() else { return Ok((load, h)) };
        let ran = load.ran(h, at);
        drop(load);
        let meets = |a: &Analysis| rt_core::rta_ok(&a.fp[..a.nf], &a.dl[..a.nd], a.blocking);
        let fits = meets(&a.after(ran));
        let fits_later = !fits && ran != 0 && meets(&a);
        let load = ADMIT.lock_irqsave();
        if ADMIT_GEN.load(Ordering::Relaxed) != seen {
            races += 1;
            if races > rt_core::ADMIT_RACES {
                return Err(Refusal::Busy);
            }
            continue;
        }
        if fits {
            return Ok((load, h));
        }
        if fits_later {
            failed = Some(Refusal::RunAhead);
        }
        failed = failed.or(Some(Refusal::Unschedulable));
        skip |= 1u64 << h;
    }
}
