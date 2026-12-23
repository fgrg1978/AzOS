// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Two Domains of equal weight on one CPU, one with a hog and one with four: each gets half.
// Canary `domain-share-flat`: the shares are ignored, so the Domain with four hogs gets four fifths.

use azos_ktest::skip;
use azos_sched::domain;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const WINDOW_MS: u64 = 600;
const HOGS: usize = 5;

static STOP: AtomicBool = AtomicBool::new(false);
static UP: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
/// Timer counts each hog saw pass while it ran.
static RAN: [AtomicU64; HOGS] = [const { AtomicU64::new(0) }; HOGS];

fn hog(k: usize) {
    UP.fetch_add(1, Ordering::AcqRel);
    // A gap longer than this is time another task ran.
    let gap = azos_time::freq() / 5_000;
    let mut last = azos_time::now();
    while !STOP.load(Ordering::Acquire) {
        let t = azos_time::now();
        let d = t.wrapping_sub(last);
        if d < gap {
            RAN[k].fetch_add(d, Ordering::Relaxed);
        }
        last = t;
    }
    GONE.fetch_add(1, Ordering::AcqRel);
}

fn measure(one: domain::Key, four: domain::Key) -> Result<[u64; 2], &'static str> {
    if !(domain::set_cpu_weight(one, 100) && domain::set_cpu_weight(four, 100)) {
        return Err("no CPU share was free");
    }
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    let mut started = 0;
    for k in 0..HOGS {
        let init = azos_sched::TaskInit { domain: Some(if k == 0 { one } else { four }), ..Default::default() };
        started += u32::from(azos_sched::try_task_create_init("ds-hog", hog, k, azos_sched::DEFAULT_PRIORITY, cpu, init).is_some());
    }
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
    fn domains_share_a_cpu_evenly() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        STOP.store(false, Ordering::Release);
        UP.store(0, Ordering::Release);
        GONE.store(0, Ordering::Release);
        for r in &RAN {
            r.store(0, Ordering::Release);
        }
        let one = domain::create().ok_or("no Domain slot")?;
        let Some(four) = domain::create() else {
            domain::leave(one);
            return Err("no Domain slot");
        };
        let r = measure(one, four);
        domain::leave(one);
        domain::leave(four);
        let [a, b] = r?;
        azos_records::kprintln!("# domains_share_a_cpu_evenly: one hog {} counts, four hogs {} counts", a, b);
        if a == 0 || b == 0 {
            return Err("a Domain never ran in the window");
        }
        // Half each; a flat queue gives 20 and 80.
        if a * 3 < b * 2 || b * 3 < a * 2 {
            return Err("two Domains of equal weight did not get the same CPU");
        }
        Ok(())
    }
}
