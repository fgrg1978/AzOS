// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How often a refused connection is recorded, and when the Domain counts as short of memory.

use crate::policy::{may_listen, Pressure, Refusals, SeedStep, SeedWait, Trail, Volume};

#[test]
fn a_flood_of_refusals_is_one_record_per_window() {
    let mut r = Refusals::new(10_000);
    assert_eq!(r.refused(1_000), Some(1));
    let mut recorded = 0;
    for i in 0..1_000u64 {
        recorded += r.refused(1_001 + i * 5).is_some() as u32; // 5 s of flood
    }
    assert_eq!(recorded, 0);
    // The window ends: the next one carries the held count.
    assert_eq!(r.refused(11_000), Some(1_001));
    assert_eq!(r.refused(11_001), None);
    // At the end of the connection the rest is written, once.
    assert_eq!(r.flush_due(21_001), Some(1));
    assert_eq!(r.flush_due(21_002), None);
}

fn drain(levels: &[u8]) -> impl FnMut() -> Option<u8> + '_ {
    let mut at = 0;
    move || {
        let l = levels.get(at).copied();
        at += 1;
        l
    }
}

#[test]
fn memory_is_short_from_the_warning_level_on() {
    for (level, short) in [(0u8, false), (1, true), (2, true)] {
        let p = Pressure::new();
        assert_eq!(p.short(drain(&[level])), short, "level {level}");
    }
}

/// **Canary.** The kernel reports a CHANGE of level, so an ask that finds the
/// port empty must answer from the level it knew: forget it and the allocator
/// trims once, at the ask that drained the event, and not again while the
/// Domain stays short.
#[test]
fn the_level_is_kept_until_the_next_event() {
    let p = Pressure::new();
    assert!(!p.short(drain(&[])), "nothing was ever reported: normal");
    assert!(p.short(drain(&[1])));
    assert!(p.short(drain(&[])), "still warning: no event since");
    assert!(p.short(drain(&[])));
    assert!(!p.short(drain(&[0])), "back to normal");
    assert!(!p.short(drain(&[])));
}

/// **Canary.** Several events queued between two asks (up and down again)
/// leave the Domain at the last one, not at the highest.
#[test]
fn the_last_of_the_queued_events_is_the_level() {
    let p = Pressure::new();
    assert!(!p.short(drain(&[1, 2, 0])));
    assert!(p.short(drain(&[0, 2, 1])));
}

#[derive(Default)]
struct Disk {
    fail_appends: u32,
    fail_rotations: u32,
    log: Vec<u8>,
    old: Vec<u8>,
}

impl Volume for Disk {
    fn append(&mut self, rec: &[u8]) -> bool {
        if self.fail_appends > 0 {
            self.fail_appends -= 1;
            return false;
        }
        self.log.extend_from_slice(rec);
        true
    }

    fn rotate(&mut self) -> bool {
        if self.fail_rotations > 0 {
            self.fail_rotations -= 1;
            return false;
        }
        self.old = std::mem::take(&mut self.log);
        true
    }
}

/// A record is never written over a log a failed rotation did not save. The next connection tries again.
///
/// **Canary.** `sshd-log-latch-canary`: the log stays stopped for good.
#[test]
fn a_log_that_failed_is_tried_again_at_the_next_connection() {
    let mut t = Trail::new(100, true);
    let mut d = Disk { fail_appends: 1, ..Disk::default() };
    assert!(!t.record(&mut d, b"one\n"));
    assert!(!t.record(&mut d, b"two\n"), "no write is tried while it is stopped");
    t.begin_connection();
    assert!(t.record(&mut d, b"three\n"));
    assert_eq!(d.log, b"three\n");
}

#[test]
fn a_log_that_failed_stays_stopped_when_it_is_not_to_retry() {
    let mut t = Trail::new(100, false);
    let mut d = Disk { fail_appends: 1, ..Disk::default() };
    assert!(!t.record(&mut d, b"one\n"));
    t.begin_connection();
    assert!(!t.record(&mut d, b"two\n"));
    assert!(d.log.is_empty());
}

#[test]
fn a_full_log_is_rotated_and_a_rotation_that_fails_keeps_the_log() {
    let mut t = Trail::new(10, true);
    let mut d = Disk::default();
    assert!(t.record(&mut d, b"123456\n"));
    d.fail_rotations = 1;
    assert!(!t.record(&mut d, b"abcdef\n"));
    assert_eq!(d.log, b"123456\n", "the log a failed rotation could not save is left whole");
    t.begin_connection();
    assert!(t.record(&mut d, b"abcdef\n"));
    assert_eq!((d.old.as_slice(), d.log.as_slice()), (&b"123456\n"[..], &b"abcdef\n"[..]));
}

#[test]
fn a_flood_of_key_queries_costs_one_record_a_window() {
    let mut r = Refusals::new(10_000);
    let mut records = 0u32;
    let mut counted = 0u32;
    for i in 0..10_000u64 {
        if let Some(n) = r.refused(i) {
            records += 1;
            counted += n;
        }
    }
    counted += r.flush_due(20_000).unwrap_or(0);
    assert_eq!(records, 1);
    assert_eq!(counted, 10_000, "every query is in a count");
}

/// What a connection holds back stays held across its end until the window is over.
///
/// **Canary.** `sshd-flush-canary`: every connection's end records it.
#[test]
fn one_refusal_per_connection_costs_one_record_a_window() {
    let mut r = Refusals::new(10_000);
    let (mut records, mut counted) = (0u32, 0u32);
    for i in 0..100u64 {
        let now = 1_000 + i * 50;
        for n in [r.refused(now), r.flush_due(now + 10)].into_iter().flatten() {
            records += 1;
            counted += n;
        }
    }
    assert_eq!(records, 1, "the first refusal is recorded at once and the rest held");
    // The window is over: the held count is recorded, whatever the next event is.
    let due = r.flush_due(12_000).expect("due");
    assert_eq!(counted + due, 100);
    assert_eq!(r.flush_due(12_001), None);
}

/// **Canary.** `sshd-listen-canary`: it listens with none.
#[test]
fn port_opens_only_with_login() {
    assert!(!may_listen(0), "a port with nobody to log in");
    assert!(may_listen(1));
}

/// **Canary.** `sshd-unseeded-canary`: it goes on at once with an unseeded pool.
#[test]
fn host_key_waits_for_seed() {
    let mut w = SeedWait::new();
    assert_eq!(w.step(0, false), SeedStep::Note, "the first wait says so");
    assert_eq!(w.step(5_000, false), SeedStep::Wait);
    assert_eq!(w.step(SeedWait::NOTE_MS, false), SeedStep::Note, "and again once per period");
    assert_eq!(w.step(SeedWait::NOTE_MS + 1, true), SeedStep::Go, "seeded: the key is made");
}
