// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Two Domains of equal weight on one CPU, one with a hog and one with four: each is charged half.
// Canary `domain-share-flat`: the shares are ignored, so the Domain with four hogs gets four fifths.
// A host that stops the CPU takes work from the Domain it stops, not time: the judge reads the charges (steady::Shares).

use azos_arch_api::Interrupts;
use azos_ktest::skip;
use azos_sched::domain;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::steady::{Share, Shares};

const HOGS: usize = 5;
/// Timer time the hogs are charged for together in one try.
const WINDOW_US: u64 = 1_200_000;
const LIMIT_MS: u64 = 10_000;
/// Points of the whole a Domain's share may be off by: 40 to 60.
const POINTS: u64 = 10;
/// A read farther than this from the last is not time the hog is known to have run.
const READ_US: u64 = 200;
const TRIES: u32 = 3;

static STOP: AtomicBool = AtomicBool::new(false);
static UP: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
static SLOT: [AtomicUsize; HOGS] = [const { AtomicUsize::new(usize::MAX) }; HOGS];
static SHARES: Shares = Shares::new();

fn us(n: u64) -> u64 {
    azos_time::freq() * n / 1_000_000
}

fn side(k: usize) -> usize {
    usize::from(k != 0)
}

fn hog(k: usize) {
    SLOT[k].store(azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX), Ordering::Relaxed);
    UP.fetch_add(1, Ordering::AcqRel);
    let gap = us(READ_US);
    while !STOP.load(Ordering::Acquire) {
        let irq = azos_arch::ARCH.disable_all();
        SHARES.look(side(k), azos_time::now(), gap);
        azos_arch::ARCH.restore(irq);
        core::hint::spin_loop();
    }
    GONE.fetch_add(1, Ordering::AcqRel);
}

/// What each Domain was charged since `from`, the lone hog's first.
fn per_domain(from: &[u64; HOGS]) -> [u64; 2] {
    let mut d = [0u64; 2];
    for (k, s) in SLOT.iter().enumerate() {
        d[side(k)] += azos_sched::scheduler::fairq::ktest_charged(s.load(Ordering::Relaxed)).saturating_sub(from[k]);
    }
    d
}

fn measure(one: domain::Key, four: domain::Key) -> Result<Share, &'static str> {
    if !(domain::set_cpu_weight(one, 100) && domain::set_cpu_weight(four, 100)) {
        return Err("no CPU share was free");
    }
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    let mut started = 0;
    for k in 0..HOGS {
        let init = azos_sched::TaskInit { domain: Some(if k == 0 { one } else { four }), ..Default::default() };
        started += u32::from(azos_sched::try_task_create_init("ds-hog", hog, k, azos_sched::DEFAULT_PRIORITY, cpu, init).is_some());
    }
    let up = crate::ktest::wait("the hogs never started", || started as usize == HOGS && UP.load(Ordering::Acquire) == started);
    SHARES.open();
    let from = SLOT.each_ref().map(|s| azos_sched::scheduler::fairq::ktest_charged(s.load(Ordering::Relaxed)));
    let full = up.is_ok() && crate::ktest::until_for(LIMIT_MS, || per_domain(&from).iter().sum::<u64>() >= us(WINDOW_US));
    let got = per_domain(&from);
    STOP.store(true, Ordering::Release);
    let gone = crate::ktest::wait("the hogs never ended", || GONE.load(Ordering::Acquire) == started);
    up.and(gone)?;
    if !full {
        return Err("the hogs were not charged for the window");
    }
    let says = SHARES.says(got, [1, 1], POINTS);
    let whole = (got[0] + got[1]).max(1);
    azos_records::kprintln!("# domains_share_a_cpu_evenly: one hog {}% of {} us; longest stop {} us: {:?}",
        got[0] * 100 / whole, whole / us(1).max(1), SHARES.longest() / us(1).max(1), says);
    Ok(says)
}

fn once() -> Result<Share, &'static str> {
    STOP.store(false, Ordering::Release);
    UP.store(0, Ordering::Release);
    GONE.store(0, Ordering::Release);
    for s in &SLOT {
        s.store(usize::MAX, Ordering::Release);
    }
    let one = domain::create().ok_or("no Domain slot")?;
    let Some(four) = domain::create() else {
        domain::leave(one);
        return Err("no Domain slot");
    };
    let r = measure(one, four);
    domain::leave(one);
    domain::leave(four);
    r
}

azos_ktest::ktest_late! {
    fn domains_share_a_cpu_evenly() {
        if !azos_limits::SCHED_DOMAIN_SHARE {
            return skip!("no CPU shares by Domain");
        }
        for _ in 0..TRIES {
            match once()? {
                Share::Right => return Ok(()),
                Share::Wrong => return Err("two Domains of equal weight did not get the same CPU"),
                Share::Uncharged => return Err("a hog ran for longer than it was charged"),
                Share::Unknown => {}
            }
        }
        Err("the CPU was stopped for too long in every try")
    }
}
