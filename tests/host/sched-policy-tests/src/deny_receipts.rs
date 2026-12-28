// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_decision::{record, Rule, Verdict, DENY_DURABLE_BURST as BURST, DENY_DURABLE_PER_SEC as RATE};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const HZ: u64 = 1000;
static GUARD: Mutex<()> = Mutex::new(());
static NOW: AtomicU64 = AtomicU64::new(0);
static GOT: Mutex<Vec<(u8, u8, u32, [u64; 3])>> = Mutex::new(Vec::new());

fn clock() -> u64 { NOW.load(Ordering::Relaxed) }
fn sink(p: &azos_decision::ProvenanceRecord) {
    GOT.lock().unwrap().push((p.rule, p.verdict, p.subject, p.n));
}
/// Sink and clock installed, the clock a hundred seconds on, the log empty.
fn scene() -> std::sync::MutexGuard<'static, ()> {
    let g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
    azos_decision::set_durable_sink(sink);
    azos_decision::set_clock(clock, HZ);
    NOW.fetch_add(100 * HZ, Ordering::Relaxed);
    deny(0xFFFF_0000);
    GOT.lock().unwrap().clear();
    g
}
fn deny(subject: u32) { record(Rule::CapDenial, Verdict::Deny, subject, [1, 2, 0]); }
fn written(subject: u32) -> Vec<[u64; 3]> {
    let lim = Rule::RefusalLimited as u8;
    GOT.lock().unwrap().iter().filter(|r| r.2 == subject && r.0 != lim).map(|r| r.3).collect()
}
/// The `refusal-limited` reports of a Domain key: `(rule, held, started)`.
fn reports(key: u32) -> Vec<[u64; 3]> {
    let lim = Rule::RefusalLimited as u8;
    GOT.lock().unwrap().iter().filter(|r| r.2 == key && r.0 == lim).map(|r| r.3).collect()
}
fn expired(tid: u32, key: u32) {
    azos_decision::record_keyed(Rule::DeadlineExpired, Verdict::Refuse, tid, key, [10, 20, 0]);
}
fn refused_with(rule: u8) -> usize {
    GOT.lock().unwrap().iter().filter(|r| r.0 == rule && r.1 == Verdict::Refuse as u8).count()
}

/// The bucket's depth bounds the refill. A second later, `RATE` more denials are durable.
#[test]
fn a_subject_gets_its_burst_then_its_rate() {
    let _g = scene();
    for _ in 0..BURST * 3 { deny(11); }
    assert_eq!(written(11).len() as u64, BURST, "the burst");
    NOW.fetch_add(HZ, Ordering::Relaxed);
    for _ in 0..BURST * 3 { deny(11); }
    assert_eq!(written(11).len() as u64, BURST + RATE.min(BURST), "one second's refill");
}


#[test]
fn one_subjects_flood_does_not_cost_another() {
    let _g = scene();
    for _ in 0..BURST * 3 { deny(21); }
    deny(22);
    assert_eq!(written(22).len(), 1, "a quiet subject's first denial was dropped");
}

/// Threads of one Domain share a bucket key, and one burst.
#[test]
fn subjects_sharing_a_bucket_key_share_a_burst() {
    let _g = scene();
    let k = 0x7700_0001;
    for _ in 0..BURST { azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 61, k, [1, 2, 0]); }
    for _ in 0..BURST { azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 62, k, [1, 2, 0]); }
    assert_eq!(written(61).len() as u64 + written(62).len() as u64, BURST, "one bucket for the pair");
    azos_decision::record_keyed(Rule::CapDenial, Verdict::Deny, 63, 0x7700_0002, [1, 2, 0]);
    assert_eq!(written(63).len(), 1, "another key has its own bucket");
}

/// A warrant revoke is a `Deny` with the slot count in its third number. The bucket leaves it alone.
#[test]
fn a_warrant_revoke_is_not_limited_and_keeps_its_number() {
    let _g = scene();
    for _ in 0..BURST * 3 { record(Rule::CapRevoke, Verdict::Deny, 71, [5, 6, 3]); }
    assert!(written(71).is_empty(), "a revoke is a ring record, never durable through the bucket");
    if azos_decision::ON {
        let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
        assert_eq!(r.n, [5, 6, 3], "the slot count is intact");
    }
}

/// The count is in the third number of the next record only. The total is `decisions/deny_dropped`.
#[test]
fn the_dropped_count_rides_in_the_next_record_written() {
    let _g = scene();
    let t0 = azos_decision::deny_dropped_total();
    for _ in 0..BURST + 5 { deny(31); }
    assert_eq!(azos_decision::deny_dropped_total() - t0, 5);
    assert!(written(31).iter().all(|n| n[2] == 0), "a record carried a drop count before any was owed");
    NOW.fetch_add(HZ, Ordering::Relaxed);
    deny(31);
    deny(31);
    let w = written(31);
    assert_eq!(w[BURST as usize], [1, 2, 5], "the next record written carries the 5 dropped before it");
    assert_eq!(w[BURST as usize + 1], [1, 2, 0], "and only that one");
    assert_eq!(azos_decision::deny_dropped_total() - t0, 5, "a record that was written is not a drop");
    if azos_decision::ON {
        let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
        assert_eq!((r.verdict, r.n), (Verdict::Deny as u8, [1, 2, 0]));
    }
}

/// The ring shows the count on the record that carries it. Without `decision-dev` there is no ring.
#[cfg(feature = "decision-dev")]
#[test]
fn the_ring_shows_the_count_on_the_record_that_carries_it() {
    let _g = scene();
    for _ in 0..BURST + 3 { deny(41); }
    NOW.fetch_add(HZ, Ordering::Relaxed);
    deny(41);
    let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
    assert_eq!((r.verdict, r.subject, r.n), (Verdict::Deny as u8, 41, [1, 2, 3]));
    let mut line = String::new();
    azos_decision::ProvenanceRecord::from_record(&r).write_line(&mut line).unwrap();
    assert!(line.contains(" dropped=3 "), "{line}");
    deny(41);
    let r = azos_decision::get(azos_decision::total()).expect("the ring has it");
    let mut line = String::new();
    azos_decision::ProvenanceRecord::from_record(&r).write_line(&mut line).unwrap();
    assert!(!line.contains("dropped"), "a zero count is not printed: {line}");
}

/// The first drop is reported at once. The rest ride the next record.
#[test]
fn an_expired_deadline_flood_is_limited_and_accounted() {
    let _g = scene();
    let key = 0x7800_0001;
    let calls = BURST * 3;
    for i in 0..calls { expired(100 + i as u32 % 4, key); }
    assert_eq!(refused_with(Rule::DeadlineExpired as u8) as u64, BURST, "the burst, whichever threads");
    assert_eq!(reports(key), vec![[Rule::DeadlineExpired as u64, 1, 1]], "the start of the run is reported at once");
    NOW.fetch_add(HZ, Ordering::Relaxed);
    expired(100, key);
    let held: u64 = reports(key).iter().map(|r| r[1]).sum();
    assert_eq!(held + BURST + 1, calls + 1, "the reports and the records account for every call");
}

/// An admitted exec is never durable.
#[test]
fn a_flood_of_refused_execs_is_limited() {
    let _g = scene();
    let key = 0x7800_0020;
    let calls = BURST * 3;
    for i in 0..calls {
        azos_decision::record_keyed(Rule::ExecGrant, Verdict::Refuse, 100 + i as u32 % 4, key, [0xD1, 4, 0]);
    }
    assert_eq!(refused_with(Rule::ExecGrant as u8) as u64, BURST, "the burst, whichever threads");
    assert_eq!(reports(key), vec![[Rule::ExecGrant as u64, 1, 1]], "the start of the run is reported at once");
    azos_decision::record_keyed(Rule::ExecGrant, Verdict::Admit, 100, key, [0xD1, 1, 0]);
    assert_eq!(refused_with(Rule::ExecGrant as u8) as u64, BURST, "an admitted exec adds no durable record");
}

/// `pledge-unpaced-canary`: the `Deny`s after the first stay in the ring, and nothing past the first is durable.
#[test]
fn a_pledge_refusal_flood_is_durable_to_the_burst_and_reported() {
    let _g = scene();
    let tid = 0x7800_0040;
    record(Rule::Pledge, Verdict::Refuse, tid, [0b101, 1, 7]);
    for _ in 0..BURST * 3 {
        record(Rule::Pledge, Verdict::Deny, tid, [0b101, 1, 7]);
    }
    let durable = GOT.lock().unwrap().iter().filter(|r| r.0 == Rule::Pledge as u8 && r.2 == tid).count() as u64;
    assert_eq!(durable, BURST + 1, "the first refusal (never paced) and the burst of denials");
    assert_eq!(reports(tid), vec![[Rule::Pledge as u64, 1, 1]], "the start of the run is reported at once");
}

/// Otherwise a `brk` loop pushes every other receipt out of the journal.
#[test]
fn a_loop_of_growths_past_the_ceiling_is_limited() {
    let _g = scene();
    let key = 0x7800_0030;
    let calls = BURST * 3;
    for _ in 0..calls {
        record(Rule::BudgetGrow, Verdict::Refuse, key, [64, 32, 48]);
    }
    assert_eq!(refused_with(Rule::BudgetGrow as u8) as u64, BURST, "the burst");
    assert_eq!(reports(key), vec![[Rule::BudgetGrow as u64, 1, 1]], "the start of the run is reported at once");
}


#[test]
fn a_flood_of_unserved_effects_is_limited() {
    let _g = scene();
    let key = 0x7800_0021;
    let calls = BURST * 3;
    for i in 0..calls {
        azos_decision::record_receipt(Rule::EffectUnserved, Verdict::Refuse, key, [1 << 8 | 1, i as u64 % 2, 0]);
    }
    assert_eq!(refused_with(Rule::EffectUnserved as u8) as u64, BURST, "the burst");
    assert_eq!(reports(key), vec![[Rule::EffectUnserved as u64, 1, 1]], "the start of the run is reported at once");
}

/// `flush_limited` reports the flooder's silence. Another Domain's one refusal stays durable.
#[test]
fn a_flood_does_not_cost_another_domain_and_a_stopped_flood_is_reported() {
    let _g = scene();
    let (flood, quiet) = (0x7800_0010, 0x7800_0011);
    for _ in 0..BURST * 5 { expired(200, flood); }
    expired(300, quiet);
    assert_eq!(GOT.lock().unwrap().iter().filter(|r| r.0 == Rule::DeadlineExpired as u8 && r.2 == 300).count(), 1);
    azos_decision::flush_limited();
    let before: u64 = reports(flood).iter().map(|r| r[1]).sum();
    assert_eq!(before, 1, "not quiet yet");
    NOW.fetch_add(2 * HZ, Ordering::Relaxed);
    azos_decision::flush_limited();
    let held: u64 = reports(flood).iter().map(|r| r[1]).sum();
    assert_eq!(held, BURST * 4, "every call past the burst is in a report");
    azos_decision::flush_limited();
    assert_eq!(reports(flood).iter().map(|r| r[1]).sum::<u64>(), held, "reported twice");
}

static MASKED: AtomicU64 = AtomicU64::new(0);

fn masked(f: &mut dyn FnMut()) {
    MASKED.fetch_add(1, Ordering::Relaxed);
    f();
}

/// What a waiter sees while a holder it interrupted keeps the buckets: no look takes them.
fn never_free(_: &mut dyn FnMut()) {}

/// **Canary** `limiter-irqs-on-canary`: the buckets are held with interrupts on.
#[test]
fn limiter_masks_interrupts() {
    let _g = scene();
    azos_decision::set_irqs_off(masked);
    let before = MASKED.load(Ordering::Relaxed);
    deny(81);
    assert_ne!(MASKED.load(Ordering::Relaxed), before);
    assert_eq!(written(81).len(), 1);
}

/// **Canary** `limiter-spins-canary`: the denial never returns.
#[test]
fn busy_limiter_counts_and_returns() {
    let _g = scene();
    let t0 = azos_decision::deny_dropped_total();
    azos_decision::set_irqs_off(never_free);
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        deny(82);
        deny(82);
        done.send(()).unwrap();
    });
    let returned = wait.recv_timeout(std::time::Duration::from_secs(20));
    assert!(returned.is_ok(), "a refusal waited for a holder that cannot run");
    assert!(written(82).is_empty(), "no bucket, no durable record");
    assert_eq!(azos_decision::deny_dropped_total() - t0, 2);
    azos_decision::set_irqs_off(masked);
    deny(83);
    assert_eq!(reports(0), vec![[Rule::CapDenial as u64, 2, 0]], "the drops are reported by rule, under no Domain");
    deny(83);
    assert_eq!(reports(0).len(), 1, "reported once");
}

/// A refusal is not a drop, and it does not owe the next denial anything.
#[test]
fn refusals_are_not_limited_and_not_touched() {
    let _g = scene();
    for _ in 0..BURST * 3 { deny(51); }
    let t0 = azos_decision::deny_dropped_total();
    let n: usize = BURST as usize * 10;
    for i in 0..n {
        record(Rule::DeadlineAdmission, Verdict::Refuse, 52, [7, 8, 9 + i as u64]);
    }
    let lim = Rule::RefusalLimited as u8;
    let got: Vec<_> =
        GOT.lock().unwrap().iter().filter(|r| r.1 == Verdict::Refuse as u8 && r.0 != lim).cloned().collect();
    assert_eq!(got.len(), n, "a refusal was dropped");
    assert!(got.iter().enumerate().all(|(i, r)| r.3 == [7, 8, 9 + i as u64]), "a refusal's numbers changed");
    assert_eq!(azos_decision::deny_dropped_total(), t0, "a refusal counted as a drop");
    // The denials' owed count is still owed.
    NOW.fetch_add(HZ, Ordering::Relaxed);
    deny(51);
    assert_eq!(*written(51).last().unwrap(), [1, 2, BURST * 2], "the owed count was spent on a refusal");
}
