// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which task a hung call is blamed on. The passes of the detector run here on its own watch and its own walk, over tasks whose waits a
//! test writes down.

#[path = "../../../../crates/core/sched/src/hung_chain.rs"]
mod hung_chain;

use hung_chain::{held_up_by, Blame, Late, Link, WaitId, Watch};
use Blame::{Nobody, NotYet, Task};

const DEPTH: usize = 16;
const T: u64 = 1_000;
const PASS: u64 = 50;

const CLIENT: u32 = 1;
const SERVICE: u32 = 2;
const DRIVER: u32 = 3;
const TASKS: std::ops::RangeInclusive<u32> = CLIENT..=DRIVER;

/// The call task `t` is in at a time: its handle and the task it waits for. No switch is counted, as in a build without the counters.
type World<'a> = &'a dyn Fn(u64, u32) -> Option<(u64, u32)>;

fn id(tid: u32, call: u64) -> WaitId {
    WaitId { tid, switches: 0, call }
}

/// Every report up to `until`: when, whose wait, and who is blamed. As the watchdog that restarts: a wait that blames nobody yet is asked
/// about again, and reported again only when that settles it.
fn passes(world: World, until: u64) -> Vec<(u64, u32, Blame)> {
    let seen: Vec<Watch> = TASKS.map(|_| Watch::new()).collect();
    let watch = |t: u32| &seen[(t - CLIENT) as usize];
    let mut found = vec![];
    for now in (PASS..=until).step_by(PASS as usize) {
        for t in TASKS {
            let Some((call, on)) = world(now, t) else {
                watch(t).clear();
                continue;
            };
            let Some(Late { again, .. }) = watch(t).late(id(t, call), now, T) else { continue };
            let link = |x: u32| match world(now, x) {
                None => Link::Free,
                Some((call, on)) => Link::WaitsFor(Some(on), watch(x).stood(id(x, call), now)),
            };
            let blame = held_up_by(on, DEPTH, T, link);
            watch(t).answered(blame != NotYet);
            if !again || blame != NotYet {
                found.push((now, t, blame));
            }
        }
    }
    found
}

/// A program never answers its client, a thread of its own perhaps, and calls a healthy server without a pause: whenever it is looked at
/// it waits for that server. It is the one that is late.
///
/// Mutants `hung-follows-any-wait`, `hung-call-is-not-a-new-wait`.
#[test]
fn looping_program_is_blamed() {
    for period in [1, PASS, 3 * PASS, T / 3] {
        let world = move |now: u64, t: u32| match t {
            CLIENT => Some((7, SERVICE)),
            SERVICE => Some((1_000 + now / period, DRIVER)),
            _ => None,
        };
        let found = passes(&world, 10 * T);
        assert_eq!(found.len(), 1, "a call every {period}: {found:?}");
        assert_eq!((found[0].1, found[0].2), (CLIENT, Task(SERVICE)), "a call every {period}");
    }
}

/// A service whose calls each last long, and end: a slow server, or a dead one it gives up on at a deadline and calls again. The server is
/// never blamed, whatever moment the client's time runs out at. While a call of the service is well on its way nobody is, and the client
/// is asked about again until that call ends: every case ends with the service, reported at most twice.
///
/// Mutants `hung-blames-the-busy-service`, `hung-asks-once`.
#[test]
fn slow_service_waits_its_turn() {
    let (mut spared, mut at_once) = (0, 0);
    for each in [T * 6 / 10, T * 9 / 10] {
        for start in (0..each).step_by(PASS as usize) {
            let world = move |now: u64, t: u32| match t {
                CLIENT => Some((7, SERVICE)),
                SERVICE => Some((1_000 + (now + start) / each, DRIVER)),
                _ => None,
            };
            match passes(&world, 10 * T)[..] {
                [(_, CLIENT, Task(SERVICE))] => at_once += 1,
                [(first, CLIENT, NotYet), (then, CLIENT, Task(SERVICE))] => {
                    assert!(then - first <= T / 2 + PASS, "calls of {each} from {start}: {first}, then {then}");
                    spared += 1;
                }
                ref found => panic!("calls of {each} from {start}: {found:?}"),
            }
        }
    }
    assert!(spared > 0 && at_once > 0, "{spared} {at_once}");
}

/// A driver that neither accepts nor answers holds up the service that calls it and everyone who calls the service. The client's time runs
/// out first and blames nobody while the service's own call is younger; when that one has stood as long, the driver is named.
///
/// Mutant `hung-blames-the-middle`.
#[test]
fn hung_driver_is_blamed() {
    for late in [0, T / 5] {
        let world = move |now: u64, t: u32| match t {
            CLIENT => Some((7, SERVICE)),
            SERVICE => (now > late).then_some((8, DRIVER)),
            _ => None,
        };
        let found: Vec<_> = passes(&world, 3 * T).into_iter().map(|(_, who, blame)| (who, blame)).collect();
        let named = [(CLIENT, NotYet), (CLIENT, Task(DRIVER)), (SERVICE, Task(DRIVER))];
        assert_eq!(found, named[usize::from(late == 0)..], "the driver was called {late} later");
    }
}

/// A settled wait is not handed out again, a new one starts afresh.
#[test]
fn settled_wait_stays_settled() {
    let w = Watch::new();
    assert_eq!((w.late(id(1, 7), 0, T), w.late(id(1, 7), T, T)), (None, None));
    assert_eq!(w.late(id(1, 7), T + 1, T), Some(Late { waited: T + 1, again: false }));
    w.answered(false);
    assert_eq!(w.late(id(1, 7), T + 2, T), Some(Late { waited: T + 2, again: true }));
    w.answered(true);
    assert_eq!(w.late(id(1, 7), 9 * T, T), None);
    assert_eq!(w.late(id(1, 8), 10 * T, T), None);
    assert_eq!(w.late(id(1, 8), 12 * T, T), Some(Late { waited: 2 * T, again: false }));
}

/// Mutant `hung-blames-the-reader`.
#[test]
fn outside_waits_blame_nobody() {
    let shell = |t| if t == DRIVER { Link::Outside } else { Link::WaitsFor(Some(DRIVER), Some(T)) };
    assert_eq!(held_up_by(DRIVER, DEPTH, T, shell), Nobody, "a shell that waits for a key");
    assert_eq!(held_up_by(SERVICE, DEPTH, T, shell), Nobody);
    assert_eq!(held_up_by(SERVICE, DEPTH, T, |_| Link::WaitsFor(None, Some(T))), Nobody, "a call that names no server");
    assert_eq!(held_up_by(SERVICE, DEPTH, T, |_| Link::WaitsFor(None, None)), Task(SERVICE), "seen for the first time");
}

#[test]
fn changing_chain_ends() {
    assert_eq!(held_up_by(1, DEPTH, T, |t| Link::WaitsFor(Some(3 - t), Some(T))), Nobody);
    let link = |t| if t < DEPTH as u32 { Link::WaitsFor(Some(t + 1), Some(T)) } else { Link::Free };
    assert_eq!(held_up_by(0, DEPTH, T, link), Task(DEPTH as u32), "as long as the wait graph lets one be");
}

/// The wiring: the watchdog blames through the walk, over the detector's own ages, and the driver registry waits for no beat.
///
/// Mutants `hung-stops-the-first`, `hung-open-wait-settled`.
#[test]
fn watchdog_acts_on_the_chain() {
    let wdt = include_str!("../../../../crates/core/actuation/src/sys_wdt.rs");
    assert!(wdt.contains("let blamed = first.map_or(Blame::Nobody, blame);"));
    assert!(wdt.contains("|first| held_up_by(first, PI_MAX_DEPTH, task_ticks, link)"));
    assert!(wdt.contains("let settled = blamed != Blame::NotYet || action != HungAction::Restart;"));
    assert!(include_str!("../../../../crates/core/sched/src/hung.rs").contains("seen.answered(settled);"));
    assert!(wdt.contains("let link = |tid: u32| h.link(tid, now, input_wait);"));
    assert!(!include_str!("../../../../crates/core/sched/src/driver.rs").contains("heartbeat"));
}

/// A wait does not age while its task is frozen in a partial wake, and runs out of time as usual after the thaw.
///
/// Mutants `hung-ages-frozen`, `hung-scans-frozen`.
#[test]
fn frozen_wait_does_not_age() {
    let (w, call) = (Watch::new(), id(CLIENT, 7));
    assert_eq!(w.late(call, 100, T), None);
    for _ in 0..3 {
        w.stand(T);
    }
    assert_eq!(w.stood(call, 100 + 3 * T + PASS), Some(PASS), "the freeze counted as a wait");
    assert_eq!(w.late(call, 100 + 4 * T, T), None);
    assert_eq!(w.late(call, 101 + 4 * T, T), Some(Late { waited: T + 1, again: false }), "the wait after the thaw is not seen");
    let hung: String = include_str!("../../../../crates/core/sched/src/hung.rs").split_whitespace().collect();
    assert!(hung.contains("would_freeze(idx){seen.stand(step);continue;}"), "the scan ages a frozen task");
}
