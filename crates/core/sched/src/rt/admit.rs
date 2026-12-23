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

/// What an admission adds to the analysis of the hart it tries.
#[derive(Clone, Copy)]
pub(super) struct Cand {
    pub(super) fp: Option<FpDecl>,
    pub(super) dl: Option<Interf>,
}

/// `cpu`'s published declarations and reservations, with `extra_fp` and `extra_dl` added. The tick counts as a reservation of
/// `RT_TICK_COST_US` every `1 / SCHED_HZ`: `tick_work` has no bound the code proves, so the Kconfig value stands for it. Under
/// [`ADMIT`] (or from the rows, which read what admission published).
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
        let f = with_fp(cpu, k, |f| f.terms());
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
        resv[nr] = res_interf(cpu, k);
        nr += 1;
    }
    let tick = rt_core::tick_interferer(azos_limits::RT_TICK_COST_US as u64, freq, azos_limits::SCHED_HZ as u64);
    (a.dl, a.nd) = rt_core::dl_interferers(&resv[..nr], extra_dl, tick);
    a
}

/// Bumped under [`ADMIT`] whenever a hart's load or sets change: an analysis taken under the lock and walked outside it counts only
/// if this is the number it saw.
static ADMIT_GEN: AtomicU32 = AtomicU32::new(0);

#[inline]
pub(super) fn admit_changed() {
    ADMIT_GEN.fetch_add(1, Ordering::Relaxed);
}

/// The refusal `admit_fit` gives when other admissions changed the hart under every try: not a verdict on the set.
const BUSY_RACED: &str = "admission-raced";

/// `cpu` went offline after the request chose among the online harts. Asked with [`ADMIT`] held: a CPU that stops leaves the online
/// ones first and asks for its load under the same lock after, so one of the two sees the other.
pub(super) fn cpu_left(cpu: usize) -> bool {
    cpu >= crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire)
}

pub(super) fn raced(e: Refusal, cause: &mut &'static str) -> Refusal {
    if e == Refusal::Busy {
        *cause = BUSY_RACED;
    }
    e
}

/// The first hart of `mask` that has the density room, passes `levels` and whose declared tasks and reservations, with `cand` added,
/// all meet their periods; it comes back with [`ADMIT`] held and the hart as it was analysed. The response-time walk (up to
/// `RTA_ROUNDS` rounds a task) runs on a copy with the lock released, so no interrupt waits behind it: a copy another admission
/// outdated is taken again, [`rt_core::ADMIT_RACES`] times, and then the request is refused ([`Refusal::Busy`], never admitted on a
/// stale view). A hart that fails the walk is skipped; when none passes the refusal is [`Refusal::Unschedulable`] if any hart
/// failed the walk, else the one [`rt_core::first_fit_by`] gave.
pub(super) fn admit_fit(
    cand: Cand, online: usize, mask: u64, density: u32, band: bool, levels: impl Fn(usize) -> bool,
) -> Result<(azos_sync::IrqSaveGuard<'static, [HartLoad; MAX_CPUS]>, usize), Refusal> {
    let mut skip = 0u64;
    let mut races = 0;
    let mut failed = false;
    loop {
        let load = ADMIT.lock_irqsave();
        let seen = ADMIT_GEN.load(Ordering::Relaxed);
        let snap = core::cell::Cell::new(None);
        let pick = rt_core::first_fit_by(&load[..online], mask & !skip, density, band, BAND_LIMIT_PPM, |h| {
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
            Err(e) => return Err(if failed { Refusal::Unschedulable } else { e }),
        };
        let Some(a) = snap.take() else { return Ok((load, h)) };
        drop(load);
        let fits = rt_core::rta_ok(&a.fp[..a.nf], &a.dl[..a.nd], a.blocking);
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
        failed = true;
        skip |= 1u64 << h;
    }
}
