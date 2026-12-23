// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! REAL and TAI under a rate correction: slew never steps them back.

use azos_abi::time::{clock_now_with, ClockId, ClockOffsets, ClockRateWords, ClockWords, CLOCK_RATE_PPB_MAX, NS_PER_SEC};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

const T0: u64 = 1_700_000_000 * NS_PER_SEC;
const LEAP_AT: u64 = 1_483_228_800;
const LEAPS: [(u64, u16); 2] = [(1_435_708_800, 36), (LEAP_AT, 37)];

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 17
    }
    fn rate(&mut self, max: i64) -> i64 {
        (self.next() % (2 * max as u64 + 1)) as i64 - max
    }
}

fn now(id: ClockId, m: u64, o: ClockOffsets) -> u64 {
    clock_now_with(id, || m, || o).unwrap()
}

fn real(m: u64, o: ClockOffsets) -> u64 {
    now(ClockId::REAL, m, o)
}

fn floor_ref(dt: i128, rate: i64) -> i64 {
    (dt * rate as i128).div_euclid(NS_PER_SEC as i128) as i64
}

#[test]
fn slew_never_steps_real_back() {
    let mut g = Lcg(7);
    let mut o = ClockOffsets::ZERO.with_wall(0, T0, LEAPS).rebased(0, -500_000);
    let (mut m, mut last) = (0u64, (0u64, 0u64));
    while m < 60 * NS_PER_SEC {
        m += match g.next() % 4 {
            0 => 1,
            1 => g.next() % 1_000,
            _ => g.next() % (200 * 1_000_000),
        };
        if g.next() % 8 == 0 {
            let max = if g.next() % 2 == 0 { 500_000 } else { CLOCK_RATE_PPB_MAX };
            o = o.rebased(m, g.rate(max));
        }
        let r = (real(m, o), now(ClockId::TAI, m, o));
        assert!(r.0 >= last.0 && r.1 >= last.1, "m={m}: {r:?} after {last:?} ({o:?})");
        last = r;
    }
}

#[test]
fn rebase_keeps_real_continuous() {
    let mut g = Lcg(11);
    for _ in 0..2_000 {
        let o = ClockOffsets::ZERO.with_wall(0, T0, LEAPS).rebased(g.next() % NS_PER_SEC, g.rate(500_000));
        let m = o.mono_base + g.next() % (100 * NS_PER_SEC);
        let n = o.rebased(m, g.rate(CLOCK_RATE_PPB_MAX));
        assert_eq!((real(m, n), now(ClockId::TAI, m, n)), (real(m, o), now(ClockId::TAI, m, o)));
        assert!(real(m - 1, o) <= real(m, n));
        assert_eq!(n.step_gen, o.step_gen);
    }
}

#[test]
fn steps_bump_step_gen() {
    let o = ClockOffsets::ZERO.with_wall(0, T0, LEAPS).rebased(0, 300);
    let m = 5 * NS_PER_SEC;
    let back = o.stepped(m, -2 * NS_PER_SEC as i64, 0, LEAPS);
    assert!(real(m, back) < real(m - 1, o));
    assert_eq!(real(m, back), real(m, o) - 2 * NS_PER_SEC);
    assert_eq!((back.step_gen, back.rate_ppb, back.mono_base), (1, 0, m));
    let same = back.stepped(m + 7, 0, 42, LEAPS);
    assert_eq!((same.step_gen, same.rate_ppb, real(m + 7, same)), (1, 42, real(m + 7, back)));
    let first_leap = ClockOffsets::ZERO.with_wall(0, T0, []).stepped(m, 0, 0, LEAPS);
    assert_eq!((first_leap.step_gen, first_leap.tai - first_leap.real), (1, 37 * NS_PER_SEC));
    let before = ClockOffsets::ZERO.with_wall(0, (LEAP_AT - 1) * NS_PER_SEC, LEAPS);
    assert_eq!(before.tai - before.real, 36 * NS_PER_SEC);
    let passed = before.stepped(2 * NS_PER_SEC, 0, 0, LEAPS);
    assert_eq!((passed.step_gen, passed.tai - passed.real), (1, 37 * NS_PER_SEC));
    assert_eq!(before.stepped(NS_PER_SEC / 2, 0, 0, LEAPS).step_gen, 0);
}

#[test]
fn drift_floors_exactly() {
    let at = |rate: i64, dt: i64| {
        let base: u64 = 1_000 * NS_PER_SEC;
        ClockOffsets { mono_base: base, rate_ppb: rate, ..ClockOffsets::ZERO }.drift_ns(base.wrapping_add_signed(dt))
    };
    let ns = NS_PER_SEC as i64;
    assert_eq!([at(1, -1), at(1, -ns), at(1, -ns - 1), at(1, ns - 1), at(1, ns)], [-1, -1, -2, 0, 1]);
    assert_eq!([at(-1, 1), at(-1, ns), at(-1, ns + 1), at(-1, -ns), at(-1, -1)], [-1, -1, -2, 1, 0]);
    assert_eq!(at(500_000, -3 * ns), -1_500_000);
    let mut g = Lcg(3);
    for _ in 0..20_000 {
        let rate = g.rate(CLOCK_RATE_PPB_MAX);
        let dt = (g.next() % (2_000 * NS_PER_SEC)) as i64 - 1_000 * ns;
        assert_eq!(at(rate, dt), floor_ref(dt as i128, rate), "rate={rate} dt={dt}");
    }
    let far = ClockOffsets { mono_base: u64::MAX, rate_ppb: -CLOCK_RATE_PPB_MAX, ..ClockOffsets::ZERO };
    assert_eq!(far.drift_ns(0), floor_ref(-(i64::MAX as i128), -CLOCK_RATE_PPB_MAX));
}

#[test]
fn corrupt_rate_is_clamped() {
    let max = CLOCK_RATE_PPB_MAX;
    for (bad, cap) in [(i64::MIN, -max), (i64::MAX, max), (1_000_000_000_000, max)] {
        let o = ClockOffsets { real: T0, mono_base: NS_PER_SEC, rate_ppb: bad, ..ClockOffsets::ZERO };
        let c = ClockOffsets { rate_ppb: cap, ..o };
        assert_eq!(o.rebased(0, bad).rate_ppb, cap);
        let mut last = 0;
        for m in (0..40).map(|i| i * NS_PER_SEC / 7) {
            assert_eq!(o.drift_ns(m), c.drift_ns(m));
            assert!(real(m, o) >= last, "rate {bad} m={m}");
            last = real(m, o);
        }
    }
}

#[test]
fn mono_of_real_inverts_real() {
    let mut g = Lcg(5);
    for rate in [-500_000, 0, 500_000] {
        let o = ClockOffsets::ZERO.with_wall(3 * NS_PER_SEC, T0, LEAPS).rebased(4 * NS_PER_SEC, rate);
        for _ in 0..5_000 {
            let r = real(0, o) + g.next() % (1_000 * NS_PER_SEC);
            let m = o.mono_of_real(r);
            assert!(real(m, o) >= r && (m == 0 || real(m - 1, o) < r), "rate={rate} r={r} m={m}");
            if rate == 0 {
                assert_eq!(m, r - o.real);
            }
        }
    }
    assert_eq!(ClockOffsets { real: T0, ..ClockOffsets::ZERO }.mono_of_real(T0 - 5), 0);
}

/// A port timer's deadline on each served clock reads the same monotonic instant its clock reaches it; a reserved clock has none.
#[test]
fn clock_deadline_is_mono() {
    let o = ClockOffsets { real: 1_000, boot: 40, ..ClockOffsets::ZERO };
    assert_eq!(o.mono_of(ClockId::KIND_MONO, 500), Some(500));
    assert_eq!(o.mono_of(ClockId::KIND_REAL, 5_000), Some(4_000));
    assert_eq!(o.mono_of(ClockId::KIND_BOOT, 540), Some(500));
    assert_eq!(o.mono_of(ClockId::KIND_BOOT, 10), Some(0), "a boot time before the suspended span saturates");
    for kind in [ClockId::KIND_TAI, ClockId::KIND_TSC_RAW, ClockId::KIND_RETIRED, ClockId::KIND_TSN_DOMAIN, ClockId::KIND_VCPU, 0xEE] {
        assert_eq!(o.mono_of(kind, 1), None, "kind {kind}");
    }
}

#[test]
fn clock_words_carry_every_field() {
    let (w, r) = (ClockWords::new(), ClockRateWords::new());
    let o = ClockOffsets { real: 1, tai: 2, boot: 3, mono_base: 4, rate_ppb: -5, step_gen: 6 };
    r.update(&w, |_| o);
    assert_eq!(r.read(&w), o);
    r.update(&w, |c| ClockOffsets { step_gen: c.step_gen + 1, rate_ppb: i64::MIN, ..c });
    assert_eq!(r.read(&w), ClockOffsets { step_gen: 7, rate_ppb: i64::MIN, ..o });
    assert_eq!((core::mem::size_of::<ClockWords>(), core::mem::align_of::<ClockWords>()), (32, 8));
    assert_eq!((core::mem::size_of::<ClockRateWords>(), core::mem::align_of::<ClockRateWords>()), (48, 8));
}

/// A program built for layout 1.2 reads the first block alone: a write under a rate still reaches it.
/// Mutation: drop `words.update` from `ClockRateWords::update`.
#[test]
fn first_block_serves_older_readers() {
    let (w, r) = (ClockWords::new(), ClockRateWords::new());
    r.update(&w, |_| ClockOffsets { real: T0, tai: T0 + 37, boot: 3, mono_base: 4, rate_ppb: 500, step_gen: 1 });
    assert_eq!(w.read(), ClockOffsets { real: T0, tai: T0 + 37, boot: 3, ..ClockOffsets::ZERO });
}

#[test]
fn clock_words_reads_untorn() {
    let (w, r) = (ClockWords::new(), ClockRateWords::new());
    let stop = AtomicBool::new(false);
    let tuple = |n: u64| ClockOffsets {
        real: n,
        tai: n + 1,
        boot: n + 2,
        mono_base: n + 3,
        rate_ppb: -(n as i64),
        step_gen: n,
    };
    std::thread::scope(|sc| {
        sc.spawn(|| {
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                r.update(&w, |_| tuple(n));
                for _ in 0..8 {
                    core::hint::spin_loop();
                }
            }
        });
        let until = std::time::Instant::now() + std::time::Duration::from_millis(200);
        let (mut reads, mut torn) = (0u64, None);
        while std::time::Instant::now() < until && torn.is_none() {
            let o = r.read(&w);
            reads += 1;
            if o != ClockOffsets::ZERO && o != tuple(o.real) {
                torn = Some(o);
            }
        }
        stop.store(true, Ordering::Relaxed);
        assert_eq!(torn, None);
        assert!(reads > 1_000, "only {reads} reads");
    });
}

#[test]
fn lazy_clock_reads_counter_first() {
    let o = ClockOffsets::ZERO.with_wall(0, T0, LEAPS);
    for (id, want_off) in [(ClockId::MONO, false), (ClockId::REAL, true), (ClockId::TAI, true), (ClockId::BOOT, true)] {
        let (step, at_mono, at_off) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let mono = || {
            step.set(step.get() + 1);
            at_mono.set(step.get());
            9
        };
        let offs = || {
            step.set(step.get() + 1);
            at_off.set(step.get());
            o
        };
        clock_now_with(id, mono, offs).unwrap();
        assert_eq!((at_mono.get(), at_off.get()), if want_off { (1, 2) } else { (1, 0) }, "{id:?}");
    }
    let (m, o) = (Cell::new(0), Cell::new(0));
    let r = clock_now_with(ClockId::new(ClockId::KIND_RETIRED, 0), || { m.set(1); 0 }, || { o.set(1); ClockOffsets::ZERO });
    assert!(r.is_err() && m.get() + o.get() == 0);
}

#[test]
fn stale_counter_reads_rebase_instant() {
    let old = ClockOffsets::ZERO.with_wall(0, T0, LEAPS).rebased(0, -500_000);
    let m_a = 30 * NS_PER_SEC;
    let new = old.rebased(m_a + 10_000_000, 500_000);
    assert!(real(m_a, new) >= real(m_a, old));
    assert_eq!(real(m_a, new), real(new.mono_base, old));
    assert_eq!(now(ClockId::BOOT, 5, ClockOffsets { boot: 2, mono_base: 9, ..new }), 7);
}
