// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A Domain's CPU ceiling is for its fair tasks only. A task of the Domain that holds a deadline reservation at a fair level runs beside a
// fair hog of the same Domain: the hog still gets its ceiling, and no more.
// Canary `domain-cap-bills-reservation`: the reservation's run is billed to the ceiling and the hog is held back for good.

use super::domain_cap::{count_ran, start};
use azos_ktest::skip;
use azos_sched::domain;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const WINDOW_MS: u64 = 1000;
const PERIOD_US: u32 = 100_000;
/// A tenth of one CPU.
const CEILING_US: u32 = 10_000;
/// Three times the ceiling.
const RESV_US: u64 = 30_000;
const RESERVED: usize = 0;
const HOG: usize = 1;

static STOP: AtomicBool = AtomicBool::new(false);
static UP: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
const ASKING: u8 = 0;
const BOOKED: u8 = 1;
const REFUSED: u8 = 2;
static BOOKING: AtomicU8 = AtomicU8::new(ASKING);
/// Timer counts each task saw pass while it ran.
static RAN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn hog(k: usize) {
    UP.fetch_add(1, Ordering::AcqRel);
    count_ran(&RAN[k], &STOP);
    GONE.fetch_add(1, Ordering::AcqRel);
}

/// Books itself on the CPU it was started on, then runs as [`hog`] does.
fn reserved(k: usize) {
    use azos_sched::rt::{self, Reservation};
    let r = Reservation {
        runtime_us: RESV_US, period_us: PERIOD_US as u64, deadline_us: 0, cpu_mask: 0, band: false, level: azos_sched::DEFAULT_PRIORITY,
    };
    let me = azos_sched::classes::current();
    let booked = me.is_some_and(|me| rt::reserve(me, r).is_ok());
    BOOKING.store(if booked { BOOKED } else { REFUSED }, Ordering::Release);
    UP.fetch_add(1, Ordering::AcqRel);
    count_ran(&RAN[k], &STOP);
    if let (true, Some(me)) = (booked, me) {
        rt::ktest_release(me);
    }
    GONE.fetch_add(1, Ordering::AcqRel);
}

fn measure(dom: domain::Key) -> Result<[u64; 2], &'static str> {
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    let started = [start("dcr-resv", reserved, RESERVED, dom, cpu), start("dcr-hog", hog, HOG, dom, cpu)].iter().filter(|&&s| s).count() as u32;
    let read = || RAN.each_ref().map(|r| r.load(Ordering::Acquire));
    let up = crate::ktest::wait("the tasks never started", || started == 2 && UP.load(Ordering::Acquire) == started);
    let before = read();
    if up.is_ok() && BOOKING.load(Ordering::Acquire) == BOOKED {
        let _ = crate::ktest::until_for(WINDOW_MS, || false);
    }
    let after = read();
    STOP.store(true, Ordering::Release);
    let gone = crate::ktest::wait("the tasks never ended", || GONE.load(Ordering::Acquire) == started);
    up.and(gone)?;
    if BOOKING.load(Ordering::Acquire) != BOOKED {
        return Err("the reservation was refused");
    }
    Ok([after[RESERVED] - before[RESERVED], after[HOG] - before[HOG]])
}

azos_ktest::ktest_late! {
    fn a_reservation_does_not_spend_its_domains_ceiling() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        if !azos_limits::SCHED_CLASS_DL {
            return skip!("the deadline class is compiled out");
        }
        STOP.store(false, Ordering::Release);
        UP.store(0, Ordering::Release);
        GONE.store(0, Ordering::Release);
        BOOKING.store(ASKING, Ordering::Release);
        for r in &RAN {
            r.store(0, Ordering::Release);
        }
        let dom = domain::create().ok_or("no Domain slot")?;
        let r = if domain::set_cpu_weight(dom, 100) && domain::set_cpu_max(dom, CEILING_US, PERIOD_US) {
            measure(dom)
        } else {
            Err("no CPU share was free")
        };
        domain::leave(dom);
        let [resv, hog] = r?;
        azos_records::kprintln!("# a_reservation_does_not_spend_its_domains_ceiling: reserved {} counts, fair hog {} counts", resv, hog);
        if resv == 0 {
            return Err("the reserved task never ran");
        }
        // A third of the reservation; billed with it, the hog owes more than the ceiling gives and never runs again.
        if hog * 10 < resv {
            return Err("the reservation's run was billed to its Domain's ceiling");
        }
        // Without the ceiling the hog takes what the reservation leaves, more than twice the reservation.
        if hog > resv {
            return Err("the fair task of the Domain ran past its ceiling");
        }
        Ok(())
    }
}
