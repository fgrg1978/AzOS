// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How often a refused connection is recorded, and when the Domain counts as short of memory.

use crate::harness::*;
use crate::policy::{first_read, may_listen, sent, Clock, Line, Logs, Port, Pressure, Records, Refusals, LISTEN_TRIES, READ_TRIES, SeedStep, SeedWait, Stage, Trail, Turn, Volume, WINDOW_MAX_MS};
use crate::server::{Decision, Report, Rule, Sent, Verdict, MAX_EVENTS, MAX_FAILURES};
use crate::t_auth::at_service;
use crate::wire::*;
use azos_abi::call_error::NetError;
use core::cell::Cell;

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
    // The rest is written at the end of the next window, which is twice as long, and once.
    assert_eq!(r.flush_due(30_999), None);
    assert_eq!(r.flush_due(31_000), Some(1));
    assert_eq!(r.flush_due(100_000), None);
}

/// A full window can last as long as the client likes. A send that fails may pass, and one that goes on failing is the end.
#[test]
fn failed_sends_end_the_connection() {
    for full in [Ok(0), Err(NetError::WouldBlock), Err(NetError::NoMemory)] {
        assert_eq!(sent(full), Sent::Full);
    }
    assert_eq!(sent(Ok(7)), Sent::Took(7));
    for lost in [NetError::Refused, NetError::Reset, NetError::Denied] {
        assert_eq!(sent(Err(lost)), Sent::Failed);
    }
    let mut line = Line::default();
    assert!((0..100).all(|s| !line.is_gone(s * 1000, false)));
    assert!(!line.is_gone(100_000, true));
    assert!(!line.is_gone(100_000 + Line::FAILING_MS, true));
    assert!(!line.is_gone(100_001 + Line::FAILING_MS, false), "it passed");
    assert!(!line.is_gone(200_000, true), "an earlier failure counts no more");
    assert!(line.is_gone(200_001 + Line::FAILING_MS, true));
}

/// What the socket took is gone from the queue, and the answer that stopped it comes out.
#[test]
fn flush_tells_why_it_stopped() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    assert_eq!(srv.write(b"hello"), 5);
    let all = srv.pending().to_vec();
    for stop in [Sent::Full, Sent::Failed] {
        assert_eq!(srv.flush(|_| stop), (false, stop));
    }
    let mut answers = [Sent::Took(3), Sent::Failed].into_iter();
    assert_eq!(srv.flush(|_| answers.next().unwrap()), (true, Sent::Failed));
    assert_eq!(srv.pending(), &all[3..]);
    cl.feed(&all[..3]);
    let mut rest = Vec::new();
    let (moved, last) = srv.flush(|p| {
        rest.push(p[0]);
        Sent::Took(1)
    });
    assert!(moved && last != Sent::Failed && srv.pending().is_empty());
    cl.feed(&rest);
    cl.take_type(MSG_CHANNEL_DATA);
}

/// Events wait behind data the command never reads. In the end the server does not read the client either, and only a send can fail.
#[test]
fn unread_client_is_probed() {
    let mut line = Line::default();
    assert!(!line.is_probe_due(1_000, true));
    assert!(!line.is_probe_due(999 + Line::PROBE_MS, true));
    assert!(line.is_probe_due(1_000 + Line::PROBE_MS, true));
    assert!(!line.is_probe_due(1_001 + Line::PROBE_MS, true), "one, and the wait starts again");
    assert!(!line.is_probe_due(1_002 + Line::PROBE_MS, false));
    assert!(!line.is_probe_due(1_001 + 2 * Line::PROBE_MS, true), "it read since");

    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    srv.pop_event();
    assert!(!srv.is_deaf());
    cl.data(0, b"never read");
    let mut size = Writer::default();
    size.u32(80).u32(24).u32(0).u32(0);
    for _ in 0..MAX_EVENTS {
        cl.channel_request(0, b"window-change", false, &size.buf);
        srv.feed(&mut env, &std::mem::take(&mut cl.out));
    }
    assert!(srv.is_deaf());
    srv.probe();
    let probe = srv.pending().to_vec();
    assert!(!probe.is_empty(), "nothing to send, so nothing can fail");
    srv.advance(probe.len());
    cl.feed(&probe);
    assert!(cl.got.is_empty() && cl.disconnected.is_none(), "the client has nothing to answer");
    while srv.pop_event().is_some() {}
    exchange(&mut cl, &mut srv, &mut env);
    assert!(!srv.is_closed());
    assert_eq!(srv.write(b"on"), 2);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(cl.got.iter().any(|p| p[0] == MSG_CHANNEL_DATA));

    let (mut srv, _cl) = connected(&cfg, &mut env, true);
    srv.probe();
    assert!(srv.pending().is_empty(), "before the login the grace time is enough");
}

/// **Canary.** Leave the window as it is after the quiet hour.
#[test]
fn window_falls_back_after_quiet() {
    let mut r = Refusals::new(10_000);
    let mut last = 0;
    for now in (0..WINDOW_MAX_MS).step_by(1_000) {
        if r.refused(now).is_some() {
            last = now;
        }
    }
    let end = WINDOW_MAX_MS - 1_000;
    assert!(end - last > 10_000, "the window did not grow");
    // Less than an hour of quiet is a flood that pauses.
    assert!(r.flush_due(last + WINDOW_MAX_MS).is_some());
    assert_eq!(r.refused(end + WINDOW_MAX_MS - 1), None);
    // An hour of it is the end: a record at once, and the next after the first window.
    let later = end + 2 * WINDOW_MAX_MS;
    assert!(r.refused(later).is_some());
    assert_eq!(r.refused(later + 9_999), None);
    assert_eq!(r.refused(later + 10_000), Some(2));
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

fn refusal(rule: Rule, why: &'static str) -> Decision {
    let report = Some(Report { reason: 3, attempt: 0, user: Vec::new(), proof: None });
    Decision { rule, verdict: Verdict::Refuse, subject: b"mallory".to_vec(), key: None, why, count: 1, report }
}

/// **Canary.** Leave out the `Verdict::Admit` of `Records::record`.
#[test]
fn login_is_never_held_back() {
    let mut r = Records::new(10_000);
    let first = r.record(refusal(Rule::Login, "first"), 1_000).expect("the first refusal is written at once");
    assert_eq!((first.count, first.report.as_ref().unwrap().attempt), (1, 0));
    assert_eq!(r.record(refusal(Rule::Login, "second"), 1_001), None);
    let mut login = refusal(Rule::Login, "in");
    login.verdict = Verdict::Admit;
    assert_eq!(r.record(login.clone(), 1_002), Some(login), "written, and as it is");
    assert_eq!(r.record(refusal(Rule::Login, "third"), 1_003), None);
    // Another kind has its own window.
    assert!(r.record(refusal(Rule::Session, "session"), 1_004).is_some());
    assert!(r.record(refusal(Rule::Kex, "kex"), 1_005).is_some());
    assert_eq!(r.due(10_999), None);
    // The window is over: the count shows the last one.
    let held = r.due(11_000).expect("two were held back");
    assert_eq!((held.why, held.count, held.report.as_ref().unwrap().attempt), ("third", 2, 2));
    assert!(String::from_utf8(held.line()).unwrap().contains("login refuse user=mallory count=2 why=third"));
    assert_eq!(r.due(50_000), None);
}

/// The count goes with the next refusal when that comes before the end of the window is seen.
#[test]
fn next_refusal_carries_the_count() {
    let mut r = Records::new(10_000);
    for now in 0..5 {
        let _ = r.record(refusal(Rule::Session, "early"), now);
    }
    let next = r.record(refusal(Rule::Session, "late"), 10_000).expect("a new window");
    assert_eq!((next.why, next.count), ("late", 5));
    assert_eq!(r.due(50_000), None, "nothing is counted twice");
}

/// Strangers who try keys, and a user who asks for what is not offered: one record of each kind a window.
/// **Canary.** Write every decision in `Records::record`.
#[test]
fn flood_keeps_the_login_record() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    let login = env.decisions.last().expect("the login").line();
    for _ in 0..200 {
        cl.channel_request(0, b"x11-req", false, b"");
        exchange(&mut cl, &mut srv, &mut env);
    }
    for _ in 0..40 {
        let (mut srv, mut cl) = at_service(&cfg, &mut env);
        for _ in 0..MAX_FAILURES {
            cl.auth_publickey(b"root", &other_seed(), true);
            exchange(&mut cl, &mut srv, &mut env);
        }
        assert!(srv.is_closed());
    }
    let made = std::mem::take(&mut env.decisions);
    assert_eq!(made.len() as u32, 1 + 200 + 40 * MAX_FAILURES);

    let mut records = Records::new(10_000);
    let mut written = Vec::new();
    for (now, d) in made.into_iter().enumerate() {
        written.extend(records.record(d, now as u64));
    }
    while let Some(d) = records.due(20_000) {
        written.push(d);
    }
    // The login, and of each kind the first refusal and the count of the rest.
    assert_eq!(written.len(), 1 + 2 + 2);
    let refused: u32 = written.iter().filter(|d| d.verdict == Verdict::Refuse).map(|d| d.count).sum();
    assert_eq!(refused, 200 + 40 * MAX_FAILURES, "every refusal is in a count");
    let mut trail = Trail::new(8 * 1024, true);
    let mut disk = Disk::default();
    for d in &written {
        assert!(trail.record(&mut disk, &d.line()));
    }
    assert!(disk.log.starts_with(&login), "the login was pushed out of the log");
}

/// A week of refusals of every kind, each second.
/// **Canary.** Write the logins where the refusals are, or let the window stay at 10 s.
#[test]
fn login_outlives_days_of_flood() {
    const HOURS: u64 = 7 * 24;
    let cfg = config();
    let mut env = TestEnv::default();
    let _ = logged_in(&cfg, &mut env, true);
    let login = env.decisions.last().expect("the login");
    let mut logs = Logs::new(32 * 1024, true, Disk::default(), Disk::default(), b"logins are elsewhere\n");
    assert!(logs.record(login.verdict, &login.line()));
    let mut records = Records::new(10_000);
    let mut written = 0;
    for s in 0..HOURS * 3600 {
        for rule in [Rule::Kex, Rule::Login, Rule::Session] {
            if let Some(d) = records.record(refusal(rule, "flood"), s * 1000) {
                assert!(logs.record(d.verdict, &d.line()));
                written += 1;
            }
        }
    }
    assert_eq!(logs.logins.log, login.line(), "the first login is not in its log");
    assert!(logs.logins.old.is_empty());
    assert!(!logs.refusals.old.is_empty(), "the flood was too short to rotate its own log");
    for log in [&logs.refusals.log, &logs.refusals.old] {
        assert!(log.starts_with(b"logins are elsewhere\n"), "a log of refusals does not say where the logins are");
    }
    // One an hour of each kind, once the window has grown.
    assert!(written <= 3 * (HOURS + 10), "{written} writes of the flash");
}

/// A client that keeps the only connection without a session keeps everybody out.
#[test]
fn only_a_session_may_last() {
    let late = Clock::STAGE_MS + 1;
    let mut c = Clock::new(0);
    assert_eq!(c.overdue(Clock::STAGE_MS), None);
    assert_eq!(c.overdue(late), Some(Stage::Login));
    c.reach(Stage::Idle, 5_000);
    assert_eq!(c.overdue(late), None, "the login starts its own time");
    assert_eq!(c.overdue(5_000 + late), Some(Stage::Idle));
    c.reach(Stage::Session, 6_000);
    assert_eq!(c.overdue(u64::MAX), None);
    c.reach(Stage::Over, 7_000);
    c.reach(Stage::Session, 8_000);
    assert_eq!(c.overdue(7_000 + late), Some(Stage::Over), "a second session does not start it again");
}

/// **Canary.** `sshd-listen-canary`: it listens with none.
#[test]
fn port_opens_only_with_login() {
    assert!(!may_listen(0), "a port with nobody to log in");
    assert!(may_listen(1));
}

/// A listening socket: how many are open is counted outside.
struct Listening<'a>(&'a Cell<u32>);

impl Drop for Listening<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

#[test]
fn port_follows_the_keys() {
    let open = Cell::new(0);
    let listen = || {
        open.set(open.get() + 1);
        Some(Listening(&open))
    };
    let mut port = Port::new();
    for _ in 0..3 {
        assert_eq!((port.follow(0, listen), open.get()), (Turn::Same, 0), "nobody has a key yet");
    }
    assert_eq!((port.follow(1, listen), open.get()), (Turn::Opened, 1));
    assert_eq!((port.follow(2, listen), open.get()), (Turn::Same, 1), "a second key opens nothing more");
    assert_eq!((port.follow(0, listen), open.get()), (Turn::Closed, 0), "the last key is gone");
    assert_eq!((port.follow(0, listen), open.get()), (Turn::Same, 0));
    for _ in 0..2 {
        for _ in 1..LISTEN_TRIES {
            assert_eq!(port.follow(1, || None), Turn::Again);
        }
        assert_eq!(port.follow(0, listen), Turn::Same, "with no key left the refusals are over");
    }
    for _ in 1..LISTEN_TRIES {
        assert_eq!(port.follow(1, || None), Turn::Again);
    }
    assert_eq!(port.follow(1, || None), Turn::Failed);
    assert!(port.listener().is_none());
    assert_eq!((port.follow(1, listen), open.get()), (Turn::Opened, 1), "a key again");
}

/// Mutant `sshd-first-read-not-repeated`.
#[test]
fn unread_keys_are_read_again() {
    let after = |unread: u32| {
        let (reads, pauses) = (Cell::new(0), Cell::new(0));
        let read = || {
            reads.set(reads.get() + 1);
            (reads.get() > unread).then_some(7u32)
        };
        (first_read(read, || pauses.set(pauses.get() + 1)), reads.get(), pauses.get())
    };
    assert_eq!(after(0), (7, 1, 0));
    assert_eq!(after(READ_TRIES - 1), (7, READ_TRIES, READ_TRIES - 1));
    assert_eq!(after(u32::MAX), (0, READ_TRIES, READ_TRIES - 1), "it stays unread, and nobody logs in");
}

/// A look that failed says nothing about the keys: the sessions, the port and the next connection keep the ones there were.
///
/// Mutants `sshd-unread-view-no-keys`, `sshd-unread-view-ends-session`, `sshd-moved-row-skipped`.
#[test]
fn failed_look_changes_no_key() {
    let server = include_str!("../../../../userspace/services/sshd/src/main.rs");
    assert!(server.contains("if let Some(read) = load_keys() {\n        cfg.authorized = read.keys;"));
    assert!(server.contains("load_keys().is_some_and(|read| !read.keys.contains(k))"));
    assert!(server.contains("        })?;\n        moved\n"));
    assert_eq!(server.matches("read_again(").count(), 4);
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
