// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Most tests leave the vDSO page out, so `status` is the observable; the rate
// tests map it and move the host counter.

use super::harness::serial;
use azos_abi::cap::CapPerms;
use azos_devif::clock::{FILTERED, ROLE_RTC, ROLE_STEP, SLEWED, SOURCE_NTP, SOURCE_PTP, SOURCE_PTP_PINNED, STATE_SYNCED, STATE_UNSET, STEPPED};
use azos_devif::{key, outcome, Clock, ClockIdl, Out};
use azos_idl::{header, MsgDesc, Writer, MSG_VERSION};
use crate::khost::Caller;

const SLOT: usize = 48;
const UNIX_2026: i64 = 1_789_257_600_000_000_000;
const MS: i64 = 1_000_000;

fn setup() -> u32 {
    crate::clock::__clock_reset_for_tests();
    let tid = 0x7e45_0001;
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0);
    azos_sched::set_current_task_tid(tid);
    tid
}

/// The unbadged `clock`: it reads.
fn server(tid: u32, rights: CapPerms) -> crate::clock::Server {
    badged(tid, 0, rights)
}

fn badged(tid: u32, badge: u32, rights: CapPerms) -> crate::clock::Server {
    crate::clock::Server(Caller { tid, badge, rights, ep: 0 })
}

/// `clock.ntp` or `clock.ptp` with `WRITE`: the badge is the source.
fn sampler(tid: u32, source: u32) -> crate::clock::Server {
    badged(tid, source, CapPerms::WRITE)
}

/// `sample` needs `WRITE` and `status` `READ`; a refusal changes nothing.
/// **Canary:** skip the gate: the `READ`-only caller sets the clock.
#[test]
fn the_right_is_checked_first() {
    let _g = serial();
    let tid = setup();
    for rights in [CapPerms::NONE, CapPerms::READ, CapPerms::EXEC] {
        assert_eq!(badged(tid, SOURCE_NTP, rights).sample(UNIX_2026, 100_000, 1), Out::err(outcome::DENIED), "{rights:?}");
    }
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        assert_eq!(server(tid, rights).status().code, outcome::DENIED, "{rights:?}");
    }
    let st = server(tid, CapPerms::READ).status();
    assert!(st.is_ok());
    assert_eq!((st.value.state, st.value.steps), (STATE_UNSET, 0), "nothing was taken from a refused call");
}

/// A source the interface does not name is `BAD_ARGUMENT` and counts for
/// nothing.
#[test]
fn an_unknown_source_is_refused_before_the_discipline() {
    let _g = serial();
    let tid = setup();
    let mut s = sampler(tid, SOURCE_NTP);
    for src in [0, SOURCE_PTP_PINNED + 1, u32::MAX] {
        assert_eq!(s.sample(UNIX_2026, 100_000, src), Out::err(outcome::BAD_ARGUMENT), "source {src}");
    }
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
}

/// The answers, in order: the first sample sets the clock (STEPPED), a small
/// offset is slewed (and `status` shows the phase and the source), an offset
/// over the threshold needs a second to agree (FILTERED, then STEPPED), and a
/// jump past the panic threshold is `REFUSED` and counted.
/// **Canary:** `confirm = 1` makes the FILTERED row a STEPPED.
#[test]
fn the_discipline_answers_through_the_interface() {
    let _g = serial();
    let tid = setup();
    let mut ntp = sampler(tid, SOURCE_NTP);
    let mut w = sampler(tid, SOURCE_PTP);
    let r = server(tid, CapPerms::READ);

    assert_eq!(ntp.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED), "the first sample is the boot step");
    let st = r.status().value;
    assert_eq!((st.state, st.steps, st.source), (STATE_SYNCED, 1, 1));

    assert_eq!(w.sample(5 * MS, 100_000, 2), Out::ok(SLEWED));
    let st = r.status().value;
    assert_eq!((st.source, st.phase_ns), (2, 5 * MS), "the phase to remove is the offset, from the PTP source");

    assert_eq!(w.sample(500 * MS, 100_000, 2), Out::ok(FILTERED), "the first of a step");
    assert_eq!(w.sample(500 * MS, 100_000, 2), Out::ok(STEPPED), "agreed");
    assert_eq!(r.status().value.steps, 2);

    assert_eq!(w.sample(2_000_000 * MS, 100_000, 2), Out::err(outcome::REFUSED), "2000 s after boot");
    assert_eq!(r.status().value.steps, 2);
    assert!(r.status().value.rejected >= 2, "the filtered and the refused");
}

/// A delay the discipline does not trust is FILTERED and moves nothing.
#[test]
fn a_late_sample_is_filtered() {
    let _g = serial();
    let tid = setup();
    let mut w = sampler(tid, SOURCE_NTP);
    assert_eq!(w.sample(UNIX_2026, 5_000_000_000, 1), Out::ok(FILTERED), "over the delay ceiling, even the first");
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
}

/// Through the dispatcher: the op's two words and signed offset travel the
/// wire form, and `status` comes back as six words.
#[test]
fn the_wire_form_round_trips() {
    let _g = serial();
    let tid = setup();
    let who = Caller { tid, badge: SOURCE_NTP, rights: CapPerms::RW, ep: 0 };
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(ClockIdl::ID, ClockIdl::LEVEL, ClockIdl::OP_SAMPLE));
        w.word(UNIX_2026 as u64);
        w.word(100_000);
        w.word(1);
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::CLOCK, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32, rep.words[2] as u32), (azos_idl::STATUS_OK, outcome::OK, STEPPED));

    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(ClockIdl::ID, ClockIdl::LEVEL, ClockIdl::OP_STATUS));
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::CLOCK, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
    assert_eq!((rep.words[2], rep.words[3], rep.words[6]), (STATE_SYNCED as u64, 1, 1), "state, source, steps");
}

/// Records of the clock-step rule, oldest first.
fn step_records() -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::ClockStep as u8 {
            v.push(*r);
        }
    });
    v
}

/// **A step is a decision on the record**: the boot step and a confirmed one
/// are written `Admit`, a refused one `Refuse`, each with the clock, the size
/// of the jump and the threshold it crossed (0 for the boot step); a slewed,
/// a filtered and a rejected sample write nothing.
/// **Canary:** drop the `record` call: the counts do not move.
#[test]
fn steps_and_refusals_are_recorded() {
    use azos_decision::Verdict;
    let _g = serial();
    let tid = setup();
    let before = step_records().len();
    let mut w = sampler(tid, SOURCE_NTP);
    assert_eq!(w.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(w.sample(5 * MS, 100_000, 1), Out::ok(SLEWED));
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(step_records().len(), before + 1, "only the boot step so far");
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(w.sample(2_000_000 * MS, 100_000, 1), Out::err(outcome::REFUSED));
    let all = step_records();
    let mine = &all[before..];
    assert_eq!(mine.len(), 3);
    let clock = azos_abi::time::ClockId::REAL.raw() as u64;
    assert_eq!((mine[0].verdict, mine[0].n), (Verdict::Admit as u8, [clock, UNIX_2026 as u64, 0]), "boot step");
    assert_eq!((mine[1].verdict, mine[1].n), (Verdict::Admit as u8, [clock, 500 * MS as u64, 128 * MS as u64]), "over the threshold");
    assert_eq!((mine[2].verdict, mine[2].n), (Verdict::Refuse as u8, [clock | 1 << 32, 2_000_000 * MS as u64, 1_000_000 * MS as u64]), "past the panic threshold, cause 1");
    assert!(mine.iter().all(|r| r.subject == clock as u32));
}

use azos_devif::clock::STATE_SEEDED;
use crate::clock::{RtcFault, RtcHost};
use std::sync::Mutex;

struct FakeRtc {
    read: Mutex<Result<u64, RtcFault>>,
    set_result: Mutex<Result<(), RtcFault>>,
    /// Every `set`: the time and the task charged.
    sets: Mutex<Vec<(u64, u32)>>,
}

impl RtcHost for FakeRtc {
    fn read(&self) -> Result<u64, RtcFault> {
        *self.read.lock().unwrap()
    }
    fn set(&self, unix_secs: u64, tid: u32) -> Result<(), RtcFault> {
        self.sets.lock().unwrap().push((unix_secs, tid));
        *self.set_result.lock().unwrap()
    }
}

/// Install a fresh fake as the machine's RTC (leaked: it is `'static` like the
/// kernel's).
fn fake_rtc(read: Result<u64, RtcFault>) -> &'static FakeRtc {
    let f: &'static FakeRtc = Box::leak(Box::new(FakeRtc {
        read: Mutex::new(read),
        set_result: Mutex::new(Ok(())),
        sets: Mutex::new(Vec::new()),
    }));
    crate::clock::install_rtc(f);
    f
}

const SECS_2026: u64 = 1_789_257_600;

/// **The right comes first, as for `sample`**: `rtc_read` needs `READ`,
/// `rtc_set` needs `WRITE`, and a refused call reaches no chip.
/// **Canary:** skip the gate in `rtc_set`: the `READ`-only caller sets the chip.
#[test]
fn the_rtc_ops_check_the_right_first() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    for rights in [CapPerms::NONE, CapPerms::WRITE, CapPerms::EXEC] {
        assert_eq!(server(tid, rights).rtc_read().code, outcome::DENIED, "{rights:?}");
    }
    for rights in [CapPerms::NONE, CapPerms::READ, CapPerms::EXEC] {
        assert_eq!(badged(tid, ROLE_RTC, rights).rtc_set(SECS_2026), Out::err(outcome::DENIED), "{rights:?}");
    }
    assert!(rtc.sets.lock().unwrap().is_empty(), "a refused set reached the chip");
}

/// A machine without an RTC answers `NO_RESOURCE`, to both ops.
#[test]
fn the_rtc_ops_without_a_chip_say_so() {
    let _g = serial();
    let tid = setup();
    assert_eq!(server(tid, CapPerms::READ).rtc_read().code, outcome::NO_RESOURCE);
    assert_eq!(badged(tid, ROLE_RTC, CapPerms::WRITE).rtc_set(SECS_2026), Out::err(outcome::NO_RESOURCE));
}

/// What the chip says becomes what the caller is told: a time, "lost" as
/// `NOT_READY` (a dead battery is not a fault of the call), a bus failure as
/// `FAULT`, a time the chip cannot hold as `BAD_ARGUMENT`, a refused effect
/// record as `REFUSED`; and `rtc_set` charges the caller.
#[test]
fn the_rtc_ops_map_the_chips_answers() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    assert_eq!(server(tid, CapPerms::READ).rtc_read(), Out::ok(SECS_2026));
    for (fault, code) in [(RtcFault::Lost, outcome::NOT_READY), (RtcFault::Bus, outcome::FAULT)] {
        *rtc.read.lock().unwrap() = Err(fault);
        assert_eq!(server(tid, CapPerms::READ).rtc_read().code, code, "{fault:?}");
    }
    let mut w = badged(tid, ROLE_RTC, CapPerms::WRITE);
    assert_eq!(w.rtc_set(SECS_2026 + 1), Out::ok(()));
    assert_eq!(*rtc.sets.lock().unwrap(), [(SECS_2026 + 1, tid)]);
    for (fault, code) in [(RtcFault::Range, outcome::BAD_ARGUMENT), (RtcFault::Refused, outcome::REFUSED), (RtcFault::Bus, outcome::FAULT)] {
        after_gap();
        *rtc.set_result.lock().unwrap() = Err(fault);
        assert_eq!(w.rtc_set(SECS_2026), Out::err(code), "{fault:?}");
    }
    // `rtc_set` moves the chip, not the wall clock.
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
}

#[test]
fn an_rtc_seed_requires_agreeing_samples_before_a_reference_step() {
    use azos_decision::Verdict;
    let _g = serial();
    let tid = setup();
    let before = step_records().len();
    assert!(crate::clock::seed_wall(SECS_2026));
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps, st.source), (STATE_SEEDED, 0, 0));
    let all = step_records();
    assert_eq!(all.len(), before + 1);
    let clock = azos_abi::time::ClockId::REAL.raw() as u64;
    let r = all.last().unwrap();
    assert_eq!((r.verdict, r.subject, r.n[0], r.n[2]), (Verdict::Admit as u8, clock as u32, clock, 0), "limit 0: no threshold");
    // The page is not initialised on the host, so the wall clock starts at the
    // counter: the jump is the time minus the counter, within a minute of it.
    let ns = SECS_2026 * 1_000_000_000;
    assert!(r.n[1] <= ns && r.n[1] > ns - 60_000_000_000, "delta {}", r.n[1]);

    assert!(!crate::clock::seed_wall(SECS_2026 + 5), "a seeded clock is not seeded again");
    assert_eq!(step_records().len(), before + 1);

    let mut w = sampler(tid, SOURCE_NTP);
    assert_eq!(w.sample(7_000 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(w.sample(50 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_SEEDED);
    assert_eq!(step_records().len(), before + 1);
    assert_eq!(w.sample(55 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_SYNCED);
}

/// A clock a reference already set is not seeded; nor is a time that does not
/// fit the nanosecond count.
#[test]
fn the_seed_is_only_for_a_clock_nobody_set() {
    let _g = serial();
    let tid = setup();
    assert!(!crate::clock::seed_wall(u64::MAX), "past the i64 nanosecond count");
    assert!(!crate::clock::seed_wall(i64::MAX as u64 / 1_000_000_000 + 1));
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
    sampler(tid, SOURCE_NTP).sample(UNIX_2026, 100_000, 1);
    assert!(!crate::clock::seed_wall(SECS_2026), "a reference did better");
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_SYNCED);
}

/// **A clock seeded before the topology gets TAI at the install**: until then
/// TAI reads as UTC; at it TAI moves by the table's seconds, REAL does not, and
/// the step generation says so once. A clock nobody set, or one seeded with
/// the table there, is left alone.
#[test]
fn early_seed_tai_at_install() {
    let _g = serial();
    setup();
    super::subtree_policy::topology();
    let topology = azos_topology::installed().expect("the test topology");
    azos_mm::vdso::vdso_init();
    let words = azos_mm::vdso::clock_offsets;
    at(SEC);
    crate::clock::topology_installed(topology);
    assert_eq!(words(), azos_abi::time::ClockOffsets::ZERO, "nobody set the clock");
    assert_eq!(crate::clock::record_tai_offset(SEC), Some(0), "a record says the time since boot");

    assert!(crate::clock::seed_wall_with(SECS_2026, None));
    let early = words();
    assert_eq!((real(), early.tai), (SECS_2026 * SEC, early.real), "no table yet: TAI is UTC");
    assert_eq!(crate::clock::record_tai_offset(SEC), None, "a record does not call that TAI");
    at(3 * SEC);
    let before = real();
    crate::clock::topology_installed(topology);
    let o = words();
    assert_eq!((real(), o.tai - o.real, o.step_gen), (before, 37 * SEC, early.step_gen + 1));
    assert_eq!(crate::clock::record_tai_offset(SEC), Some(o.tai_offset(SEC)));
    at(4 * SEC);
    crate::clock::topology_installed(topology);
    assert_eq!(words(), o, "the table is owed once");

    setup();
    assert!(crate::clock::seed_wall(SECS_2026));
    let late = words();
    assert_eq!(late.tai - late.real, 37 * SEC, "seeded with the table there");
    at(5 * SEC);
    crate::clock::topology_installed(topology);
    assert_eq!(words(), late);
}

/// **A reference that steps the clock leaves the RTC set**: one write-back per
/// step, charged to the kernel (task 0), with the wall clock's seconds; a
/// slewed sample, a filtered one and a refused one write nothing.
/// **Canary:** drop the `persist_wall` call: no write-back after the step.
#[test]
fn a_step_is_written_back_to_the_rtc() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    let mut w = sampler(tid, SOURCE_NTP);
    assert_eq!(w.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED));
    let sets = rtc.sets.lock().unwrap().clone();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].1, 0, "charged to the kernel");
    // The page does not exist on the host: the wall clock is the counter.
    assert!(sets[0].0 <= 60, "the wall clock's seconds, not the sample's: {}", sets[0].0);
    assert_eq!(w.sample(5 * MS, 100_000, 1), Out::ok(SLEWED));
    assert_eq!(w.sample(2_000_000 * MS, 100_000, 1), Out::err(outcome::REFUSED));
    assert_eq!(w.sample(-500 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(rtc.sets.lock().unwrap().len(), 1, "only a step writes back");
    after_gap();
    assert_eq!(w.sample(-500 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(rtc.sets.lock().unwrap().len(), 2);
    // A chip that fails the write-back costs a line, not the step.
    after_gap();
    *rtc.set_result.lock().unwrap() = Err(RtcFault::Bus);
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(rtc.sets.lock().unwrap().len(), 3);
}

/// Through the dispatcher: `rtc_read` is a header and answers the time in the
/// first reply word; `rtc_set` takes the time as a word.
#[test]
fn the_rtc_ops_round_trip_the_wire_form() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    let who = Caller { tid, badge: ROLE_RTC, rights: CapPerms::RW, ep: 0 };

    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(ClockIdl::ID, ClockIdl::LEVEL, ClockIdl::OP_RTC_READ));
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::CLOCK, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32, rep.words[2]), (azos_idl::STATUS_OK, outcome::OK, SECS_2026));

    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(ClockIdl::ID, ClockIdl::LEVEL, ClockIdl::OP_RTC_SET));
        w.word(SECS_2026 + 9);
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::CLOCK, &who, &req, &mut rep);
    assert_eq!((rep.words[0], rep.words[1] as u32), (azos_idl::STATUS_OK, outcome::OK));
    assert_eq!(*rtc.sets.lock().unwrap(), [(SECS_2026 + 9, tid)]);
}

/// **A sampler reports only the source its badge names**: `clock.ptp` claiming
/// NTP is `DENIED` and the discipline takes nothing; the same capability
/// naming PTP is taken and credited to PTP.
#[test]
fn the_badge_names_the_source() {
    let _g = serial();
    let tid = setup();
    let mut ptp = sampler(tid, SOURCE_PTP);
    assert_eq!(ptp.sample(UNIX_2026, 100_000, SOURCE_NTP), Out::err(outcome::DENIED));
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps, st.source, st.rejected), (STATE_UNSET, 0, 0, 0), "a refused claim moved the discipline");
    assert_eq!(ptp.sample(UNIX_2026, 100_000, SOURCE_PTP), Out::ok(STEPPED));
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps, st.source), (STATE_SYNCED, 1, SOURCE_PTP));
    let mut ntp = sampler(tid, SOURCE_NTP);
    assert_eq!(ntp.sample(5 * MS, 100_000, SOURCE_PTP), Out::err(outcome::DENIED));
    assert_eq!(server(tid, CapPerms::READ).status().value.source, SOURCE_PTP);
}

/// **Only a source badge samples**: badge 0, the roles, or a badge naming
/// nothing is `DENIED` whatever the argument says.
#[test]
fn only_a_source_badge_samples() {
    let _g = serial();
    let tid = setup();
    for badge in [0, ROLE_RTC, ROLE_STEP, 6, u32::MAX] {
        let mut s = badged(tid, badge, CapPerms::RW);
        for src in [0, SOURCE_NTP, SOURCE_PTP, SOURCE_PTP_PINNED] {
            assert_eq!(s.sample(UNIX_2026, 100_000, src), Out::err(outcome::DENIED), "badge {badge} source {src}");
        }
    }
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps, st.rejected), (STATE_UNSET, 0, 0));
}

/// **A sampler's `WRITE` does not reach the RTC**: only `clock.rtc` sets the
/// chip; `rtc_read` and `status` answer any badge.
/// **Canary:** `rtc-set-with-sample-right-canary` lets a sampler's badge through.
#[test]
fn samplers_cannot_set_the_rtc() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    for badge in [0, SOURCE_NTP, SOURCE_PTP, ROLE_STEP] {
        let mut s = badged(tid, badge, CapPerms::RW);
        assert_eq!(s.rtc_set(SECS_2026), Out::err(outcome::DENIED), "badge {badge}");
        assert_eq!(s.rtc_read(), Out::ok(SECS_2026), "badge {badge}");
        assert!(s.status().is_ok(), "badge {badge}");
    }
    assert!(rtc.sets.lock().unwrap().is_empty(), "a sampler set the chip");
    assert_eq!(badged(tid, ROLE_RTC, CapPerms::WRITE).rtc_set(SECS_2026), Out::ok(()));
    assert_eq!(*rtc.sets.lock().unwrap(), [(SECS_2026, tid)]);
}

/// The request, through the dispatcher, as `caller`; the reply's outcome.
fn served(caller: &Caller, op: u16, args: &[u64]) -> u32 {
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut req);
        w.word(header(ClockIdl::ID, ClockIdl::LEVEL, op));
        for &a in args {
            w.word(a);
        }
        w.finish();
    }
    let mut rep = MsgDesc::default();
    crate::khost::serve(key::CLOCK, caller, &req, &mut rep);
    assert_eq!(rep.words[0], azos_idl::STATUS_OK);
    rep.words[1] as u32
}

/// The wire carries the same refusals: a mislabelled sample, a sample from
/// the operator and an RTC set from a sampler.
#[test]
fn the_wire_refuses_by_badge() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    let as_badge = |badge| Caller { tid, badge, rights: CapPerms::RW, ep: 0 };
    let sample = [UNIX_2026 as u64, 100_000];
    assert_eq!(served(&as_badge(SOURCE_PTP), ClockIdl::OP_SAMPLE, &[sample[0], sample[1], SOURCE_NTP as u64]), outcome::DENIED);
    assert_eq!(served(&as_badge(0), ClockIdl::OP_SAMPLE, &[sample[0], sample[1], SOURCE_NTP as u64]), outcome::DENIED);
    assert_eq!(served(&as_badge(SOURCE_NTP), ClockIdl::OP_RTC_SET, &[SECS_2026]), outcome::DENIED);
    assert!(rtc.sets.lock().unwrap().is_empty());
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
    assert_eq!(served(&as_badge(SOURCE_PTP), ClockIdl::OP_SAMPLE, &[sample[0], sample[1], SOURCE_PTP as u64]), outcome::OK);
    assert_eq!(served(&as_badge(0), ClockIdl::OP_RTC_SET, &[SECS_2026]), outcome::DENIED);
    after_gap();
    assert_eq!(served(&as_badge(ROLE_RTC), ClockIdl::OP_RTC_SET, &[SECS_2026]), outcome::OK);
    assert_eq!(server(tid, CapPerms::READ).status().value.source, SOURCE_PTP);
}

const SEC: u64 = 1_000_000_000;

/// Sets the host counter to `ns` of monotonic time.
fn at(ns: u64) {
    let f = azos_time::TIMER_FREQ;
    azos_drv_irqchip::clint::set_time(ns / SEC * f + ns % SEC * f / SEC);
    assert_eq!(mono(), ns, "the counter cannot hold that instant");
}

/// Moves the host counter past the least gap between two writes of the chip.
fn after_gap() {
    at(mono() + (azos_limits::RTC_WRITEBACK_MIN_S as u64 + 1) * SEC);
}

/// The monotonic clock as `clock.rs` reads it.
fn mono() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

fn real_with(o: azos_abi::time::ClockOffsets) -> u64 {
    azos_abi::time::clock_now_with(azos_abi::time::ClockId::REAL, mono, || o).unwrap()
}

fn real() -> u64 {
    real_with(azos_mm::vdso::clock_offsets())
}

/// The page mapped, the clock set at 1 s, then at 11 s a sample 100 ms
/// behind: a ramp on top of the frequency the 10 s gap measured. The ramp's
/// rate (frequency included) and the monotonic ns it ends.
fn behind_by_100ms(tid: u32) -> (i64, u64) {
    azos_mm::vdso::vdso_init();
    let mut w = sampler(tid, SOURCE_NTP);
    at(SEC);
    assert_eq!(w.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED));
    at(11 * SEC);
    let before = real();
    assert_eq!(w.sample(-100 * MS, 100_000, 1), Out::ok(SLEWED));
    assert_eq!(real(), before, "a slew does not move REAL at its instant");
    let o = azos_mm::vdso::clock_offsets();
    let freq = server(tid, CapPerms::READ).status().value.freq_ppb;
    let slew = o.rate_ppb - freq;
    assert!(o.rate_ppb < 0 && slew < 0, "behind: rate {} freq {freq}", o.rate_ppb);
    assert_eq!(o.mono_base, 11 * SEC);
    (o.rate_ppb, o.mono_base + (100 * MS as u64 * SEC).div_ceil(slew.unsigned_abs()))
}

#[test]
fn idle_timer_ends_ramp() {
    let _g = serial();
    let tid = setup();
    let hz = azos_time::TIMER_FREQ;
    let (rate, end_ns) = behind_by_100ms(tid);
    let end = azos_abi::time::ns_to_ticks_ceil(end_ns, hz);
    let sleeper = end + 60 * hz;
    let idle = || azos_time::ramp_bounded_timer(azos_time::timer_arm::next_event(
        azos_time::now(), Some(sleeper), azos_time::timer_arm::Cap::IdleCeiling, 0, 0, 60 * hz,
    ));
    assert_eq!(azos_time::clock_ramp_end(), end);
    assert_eq!(idle(), end);
    azos_drv_irqchip::clint::set_time(end - 1);
    crate::clock::tick();
    assert_eq!(azos_mm::vdso::clock_offsets().rate_ppb, rate);
    azos_drv_irqchip::clint::set_time(idle());
    crate::clock::tick();
    assert_ne!(azos_mm::vdso::clock_offsets().rate_ppb, rate);
    assert_eq!(azos_time::clock_ramp_end(), 0);
    assert_eq!(idle(), sleeper);
}

/// **REAL never runs back across a ramp**: 10^4 reads 1 ms apart across the
/// ramp's end, each 1 ms on less at most the ramp's rate; the end leaves the
/// frequency as the rate, from the end.
/// **Canary:** publish the slew as a step of the offset, or drop the rate at
/// the ramp's end.
#[test]
fn real_monotonic_across_ramp_end() {
    let _g = serial();
    let tid = setup();
    let (rate, end) = behind_by_100ms(tid);
    let step = MS as u64;
    let least = step - (step * rate.unsigned_abs()).div_ceil(SEC) - 1;
    let mut m = end - 5_000 * step;
    at(m);
    crate::clock::tick();
    let mut prev = real();
    for _ in 0..10_000 {
        m += step;
        at(m);
        crate::clock::tick();
        let now = real();
        assert!(now >= prev && (least..=step).contains(&(now - prev)), "REAL {prev} -> {now} at mono {m}");
        prev = now;
    }
    let o = azos_mm::vdso::clock_offsets();
    let st = server(tid, CapPerms::READ).status().value;
    assert_ne!(st.freq_ppb, 0, "the 10 s gap measured a frequency");
    assert_eq!((o.rate_ppb, o.mono_base, st.phase_ns), (st.freq_ppb, end, 0));
}

/// **Only a step moves the step generation**: the boot step and a confirmed
/// one bump it, a slewed, a filtered and a refused sample do not.
/// **Canary:** publish a step with delta 0.
#[test]
fn only_steps_bump_step_gen() {
    let _g = serial();
    let tid = setup();
    azos_mm::vdso::vdso_init();
    let step_gen = || azos_mm::vdso::clock_offsets().step_gen;
    let mut w = sampler(tid, SOURCE_NTP);
    at(SEC);
    assert_eq!(step_gen(), 0);
    assert_eq!(w.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(step_gen(), 1, "the boot step");
    assert_eq!(w.sample(5 * MS, 100_000, 1), Out::ok(SLEWED));
    assert_ne!(azos_mm::vdso::clock_offsets().rate_ppb, 0, "the slew is published");
    assert_eq!(w.sample(-500 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(step_gen(), 1);
    let before = real();
    assert_eq!(w.sample(-500 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(step_gen(), 2, "a confirmed step");
    assert_eq!(real(), before - 500 * MS as u64);
    assert_eq!(azos_mm::vdso::clock_offsets().rate_ppb, 0, "a step drops the ramp");
    assert_eq!(w.sample(2_000_000 * MS, 100_000, 1), Out::err(outcome::REFUSED));
    assert_eq!(step_gen(), 2);
}

/// **The interrupt writes the page once, at the ramp's end**: neither a tick
/// nor `status` before it writes the clock words; the tick at the end
/// rebases there with REAL unchanged and the step generation kept; the ticks
/// after it write nothing.
/// **Canary:** publish on every `advance`, or skip the ramp's end.
#[test]
fn ramp_end_publishes_once() {
    let _g = serial();
    let tid = setup();
    let (_, end) = behind_by_100ms(tid);
    let words = azos_mm::vdso::clock_offsets;
    at(end - MS as u64);
    let mut last = words();
    crate::clock::tick();
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_SYNCED);
    assert_eq!(words(), last, "written before the end");
    let mut writes = Vec::new();
    for k in 0..4 {
        let m = end + k * MS as u64;
        at(m);
        let real_before = real_with(last);
        crate::clock::tick();
        let now = words();
        if now != last {
            writes.push(m);
            assert_eq!((now.mono_base, now.step_gen), (m, last.step_gen));
            assert_eq!(real(), real_before, "the rate change moved REAL");
        }
        last = now;
    }
    assert_eq!(writes, [end]);
}

/// **The chip is written once per `RTC_WRITEBACK_MIN_S`**: two steps close
/// together write it once, an operator's `rtc_set` inside the gap is `BUSY`,
/// and after the gap both write again.
/// **Canary:** `rtc-writeback-every-step-canary` writes on every step.
#[test]
fn writeback_is_rate_limited() {
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    let mut w = sampler(tid, SOURCE_NTP);
    assert_eq!(w.sample(UNIX_2026, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(FILTERED));
    assert_eq!(w.sample(500 * MS, 100_000, 1), Out::ok(STEPPED));
    assert_eq!(rtc.sets.lock().unwrap().len(), 1, "the second step wrote the chip");
    let mut chip = badged(tid, ROLE_RTC, CapPerms::WRITE);
    assert_eq!(chip.rtc_set(SECS_2026), Out::err(outcome::BUSY));
    assert_eq!(rtc.sets.lock().unwrap().len(), 1);
    after_gap();
    assert_eq!(chip.rtc_set(SECS_2026), Out::ok(()));
    assert_eq!(rtc.sets.lock().unwrap().len(), 2);
    assert_eq!(chip.rtc_set(SECS_2026), Out::err(outcome::BUSY), "a set is a write like a step's");
}

/// **A source the topology does not trust steps within its budget only**:
/// the refusal is recorded with the window as its cause and moves nothing; a
/// trusted source takes the same sample.
/// **Canary:** `clock-first-step-unbounded-canary` lifts the bound.
#[test]
fn untrusted_first_step_refused() {
    use azos_decision::Verdict;
    let _g = serial();
    let tid = setup();
    crate::clock::__clock_params_for_tests(azos_time::clockdisc::Params { step_budget_ns: 100 * SEC, ..azos_time::clockdisc::Params::DEVELOPMENT });
    let before = step_records().len();
    assert_eq!(sampler(tid, SOURCE_NTP).sample(UNIX_2026, 100_000, SOURCE_NTP), Out::err(outcome::REFUSED));
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps, st.rejected), (STATE_UNSET, 0, 1));
    let all = step_records();
    assert_eq!(all.len(), before + 1);
    let clock = azos_abi::time::ClockId::REAL.raw() as u64;
    assert_eq!((all[before].verdict, all[before].n[0], all[before].n[2]), (Verdict::Refuse as u8, clock | 2 << 32, 100 * SEC));
    assert!(crate::clock::__clock_trust_for_tests(SOURCE_PTP));
    assert!(!crate::clock::__clock_trust_for_tests(9));
    assert_eq!(sampler(tid, SOURCE_NTP).sample(UNIX_2026, 100_000, SOURCE_NTP), Out::err(outcome::REFUSED), "trust is per source");
    assert_eq!(sampler(tid, SOURCE_PTP).sample(UNIX_2026, 100_000, SOURCE_PTP), Out::ok(STEPPED));
}

/// **No step lands before the floor but the operator's**: a trusted source
/// asking for a time before it is refused with the floor as the cause.
/// **Canary:** `clock-floor-skip-canary` lets it through.
#[test]
fn floor_refuses_but_operator_steps() {
    use azos_decision::Verdict;
    let _g = serial();
    let tid = setup();
    crate::clock::__clock_params_for_tests(azos_time::clockdisc::Params { floor_ns: UNIX_2026 as u64, ..azos_time::clockdisc::Params::DEVELOPMENT });
    let before = step_records().len();
    assert!(crate::clock::__clock_trust_for_tests(SOURCE_PTP));
    assert_eq!(sampler(tid, SOURCE_PTP).sample(UNIX_2026 / 2, 100_000, SOURCE_PTP), Out::err(outcome::REFUSED));
    let all = step_records();
    assert_eq!((all[before].verdict, all[before].n[0] >> 32), (Verdict::Refuse as u8, 3));
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
    assert_eq!(sampler(tid, SOURCE_PTP).sample(UNIX_2026, 100_000, SOURCE_PTP), Out::ok(STEPPED));
    crate::clock::raise_floor(SECS_2026 + 1_000_000);
    let mut op = badged(tid, ROLE_STEP, CapPerms::WRITE);
    assert_eq!(op.operator_step(SECS_2026 - 1_000_000), Out::ok(STEPPED), "the operator may go below the floor");
}

/// **The operator's step has its own badge and its own cause**: `clock`,
/// a sampler and `clock.rtc` are `DENIED`, a read-only `clock.step` too;
/// the step is recorded `Admit` with cause 4 and sets the clock.
/// **Canary:** none: the badge check is `operator_step`'s only guard.
#[test]
fn operator_step_needs_its_badge() {
    use azos_decision::Verdict;
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    for badge in [0, SOURCE_NTP, SOURCE_PTP, ROLE_RTC, 9] {
        assert_eq!(badged(tid, badge, CapPerms::RW).operator_step(SECS_2026), Out::err(outcome::DENIED), "badge {badge}");
    }
    assert_eq!(badged(tid, ROLE_STEP, CapPerms::READ).operator_step(SECS_2026), Out::err(outcome::DENIED));
    assert_eq!(badged(tid, ROLE_STEP, CapPerms::WRITE).operator_step(u64::MAX), Out::err(outcome::BAD_ARGUMENT));
    assert_eq!(server(tid, CapPerms::READ).status().value.state, STATE_UNSET);
    let before = step_records().len();
    assert_eq!(badged(tid, ROLE_STEP, CapPerms::WRITE).operator_step(SECS_2026), Out::ok(STEPPED));
    let st = server(tid, CapPerms::READ).status().value;
    assert_eq!((st.state, st.steps), (STATE_SYNCED, 1));
    let all = step_records();
    assert_eq!(all.len(), before + 1);
    let clock = azos_abi::time::ClockId::REAL.raw() as u64;
    assert_eq!((all[before].verdict, all[before].n[0]), (Verdict::Admit as u8, clock | 4 << 32));
    assert_eq!(rtc.sets.lock().unwrap().len(), 1, "written back like any step");
}

/// **The pinned label is no trust of its own**: without a topology that pins
/// a master, a sample under `clock.ptp.pinned` is bounded like any other;
/// once the kernel trusts the label it steps.
/// **Canary:** `pinned-label-self-trusted-canary` trusts it in `feed` whatever the topology says.
#[test]
fn pinned_label_needs_a_pin() {
    let _g = serial();
    let tid = setup();
    crate::clock::__clock_params_for_tests(azos_time::clockdisc::Params { step_budget_ns: 100 * SEC, ..azos_time::clockdisc::Params::DEVELOPMENT });
    assert_eq!(sampler(tid, SOURCE_PTP_PINNED).sample(UNIX_2026, 100_000, SOURCE_PTP_PINNED), Out::err(outcome::REFUSED));
    assert!(crate::clock::__clock_trust_for_tests(SOURCE_PTP_PINNED));
    assert_eq!(sampler(tid, SOURCE_PTP_PINNED).sample(UNIX_2026, 100_000, SOURCE_PTP_PINNED), Out::ok(STEPPED));
}

/// The receiver is the kernel's: no capability speaks for it, and its step does not reach the chip the next boot starts from.
/// **Mutant** `gnss-step-kept-in-rtc`: it does, and comes back as the RTC's word.
#[test]
fn receiver_time_stays_the_kernels() {
    use azos_devif::clock::SOURCE_GNSS;
    use azos_time::clockdisc::Verdict as V;
    let _g = serial();
    let tid = setup();
    let rtc = fake_rtc(Ok(SECS_2026));
    assert_eq!(sampler(tid, SOURCE_GNSS).sample(0, 100_000, SOURCE_GNSS), Out::err(outcome::DENIED));
    assert_eq!(sampler(tid, SOURCE_NTP).sample(0, 100_000, SOURCE_GNSS), Out::err(outcome::BAD_ARGUMENT));
    assert!(crate::clock::seed_wall(SECS_2026));
    let writes = || rtc.sets.lock().unwrap().len();
    let before = writes();
    let now = || azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    // The page is not initialised on the host: the wall clock reads like the counter.
    let hear = || crate::clock::gnss_time(now() + 300 * SEC, now(), SEC);
    let _ = hear();
    assert!(matches!(hear(), V::Stepped { .. }));
    assert_eq!(server(tid, CapPerms::READ).status().value.source, SOURCE_GNSS);
    assert_eq!(writes(), before, "the chip keeps the other source's time");
}
