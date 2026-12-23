// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pressure service around its policy: victims found late or restarted, what the world was told and when.

use azos_abi::syscall_nr::{PortEventInfo, PORT_EVENT_PRESSURE, PORT_EVENT_PRESSURE_FULL};

use crate::pressd_svc::policy::{Config, Event, Level, Resource};
use crate::pressd_svc::service::{victim_event, Asked, Params, Service, World};

const PARAMS: Params = Params { policy: Config { trim_wait_ms: 500, act_permille: 0 }, trim_pages: 64, probe_ms: 250 };

#[derive(Default)]
struct Fake {
    present: [bool; 3],
    finds: Vec<usize>,
    trims: Vec<(usize, u32, u32)>,
    ends: Vec<usize>,
    gone: [bool; 3],
}

impl World for Fake {
    fn find(&mut self, i: usize) -> bool {
        self.finds.push(i);
        self.present[i]
    }

    fn trim(&mut self, i: usize, pages: u32, wait_ms: u32) -> Asked {
        self.trims.push((i, pages, wait_ms));
        if self.gone[i] {
            Asked::Gone
        } else {
            Asked::Done
        }
    }

    fn end(&mut self, i: usize) -> bool {
        self.ends.push(i);
        !self.gone[i]
    }
}

fn critical() -> Event {
    Event { resource: Resource::MemSome, level: Level::Critical, permille: 0 }
}

fn calm() -> Event {
    Event { resource: Resource::MemSome, level: Level::Normal, permille: 0 }
}

/// **A victim not running is looked for again, not given up.** The first look finds the one that runs; the other
/// is asked for again after `probe_ms` and not before.
///
/// **Mutation.** `refresh` marks every victim live after one look, or never looks again: red.
#[test]
fn absent_victim_looked_for_again() {
    let mut w = Fake { present: [true, false, false], ..Fake::default() };
    let mut s = Service::new(PARAMS, 2);
    s.refresh(&mut w, 0);
    assert!(s.live(0) && !s.live(1));
    assert_eq!(w.finds, [0, 1]);
    s.refresh(&mut w, 249);
    assert_eq!(w.finds, [0, 1], "not before probe_ms");
    w.present[1] = true;
    s.refresh(&mut w, 250);
    assert_eq!(w.finds, [0, 1, 1]);
    assert!(s.live(1));
    s.refresh(&mut w, 10_000);
    assert_eq!(w.finds, [0, 1, 1], "nothing missing: no look");
}

/// **Only a victim that is held counts.** An event of a victim the service holds no Domain for asks nobody.
///
/// **Mutation.** `on_event` skips the `live` check: the policy is fed by an unheld victim and asks.
#[test]
fn unheld_victim_events_are_ignored() {
    let mut w = Fake::default();
    let mut s = Service::new(PARAMS, 2);
    s.on_event(&mut w, 1_000, 0, critical());
    s.on_event(&mut w, 1_000, 7, critical());
    assert!(w.trims.is_empty() && w.ends.is_empty());
}

/// **Ask with the Kconfig count and the row's wait, then end after it.** The least expendable is never reached before.
///
/// **Mutation.** The trim passes another count or wait, or `act` ends without waiting: red.
#[test]
fn trim_then_end_via_world() {
    let mut w = Fake { present: [true, true, false], ..Fake::default() };
    let mut s = Service::new(PARAMS, 2);
    s.refresh(&mut w, 0);
    s.on_event(&mut w, 1_000, 1, critical());
    assert_eq!(w.trims, [(0, 64, 500)]);
    s.on_tick(&mut w, 1_499);
    assert!(w.ends.is_empty());
    s.on_tick(&mut w, 1_500);
    assert_eq!(w.ends, [0]);
    assert!(!s.live(0), "an ended victim is looked for again");
}

/// **Pressure from any victim keeps the pressure on.** One victim calming while another is critical does not clear it.
///
/// **Mutation.** `merge` keeps the last event instead of the worst per victim: the calm event clears the pressure.
#[test]
fn worst_victim_keeps_pressure_on() {
    let mut w = Fake { present: [true, true, false], ..Fake::default() };
    let mut s = Service::new(PARAMS, 2);
    s.refresh(&mut w, 0);
    s.on_event(&mut w, 1_000, 0, critical());
    s.on_event(&mut w, 1_100, 1, calm());
    s.on_tick(&mut w, 1_500);
    assert_eq!(w.ends, [0], "victim 0 still reports critical");
    let mut q = Fake { present: [true, true, false], ..Fake::default() };
    let mut t = Service::new(PARAMS, 2);
    t.refresh(&mut q, 0);
    t.on_event(&mut q, 1_000, 0, critical());
    t.on_event(&mut q, 1_100, 0, calm());
    t.on_tick(&mut q, 1_500);
    assert!(q.ends.is_empty(), "the one reporting calmed");
}

/// **A Domain that is gone is asked again as a new one.** A trim that finds the Domain gone drops it and the next look finds the restart.
///
/// **Mutation.** `act` keeps the victim live on `Gone`: it is never looked for again.
#[test]
fn gone_victim_is_found_again() {
    let mut w = Fake { present: [true, false, false], gone: [true, false, false], ..Fake::default() };
    let mut s = Service::new(PARAMS, 1);
    s.refresh(&mut w, 0);
    s.on_event(&mut w, 1_000, 0, critical());
    assert!(!s.live(0));
    w.gone[0] = false;
    s.on_tick(&mut w, 1_300);
    assert!(s.live(0));
    assert_eq!(w.trims.len(), 2, "the restart is asked while the pressure lasts");
}

/// **The wake is the nearer of the wait's end and the next look.**
///
/// **Mutation.** `next_wake_ms` drops the probe term: a victim not running is never looked for while the system is quiet.
#[test]
fn wake_is_the_nearer_deadline() {
    let mut w = Fake { present: [true, false, false], ..Fake::default() };
    let mut s = Service::new(PARAMS, 2);
    s.refresh(&mut w, 100);
    assert_eq!(s.next_wake_ms(100), Some(350));
    s.on_event(&mut w, 200, 0, critical());
    assert_eq!(s.next_wake_ms(200), Some(350));
    s.on_tick(&mut w, 400);
    assert_eq!(s.next_wake_ms(400), Some(650));
    let mut full = Service::new(PARAMS, 1);
    let mut z = Fake { present: [true, false, false], ..Fake::default() };
    full.refresh(&mut z, 0);
    assert_eq!(full.next_wake_ms(0), None);
}

/// **The key names the victim.** A pressure event on key 1 is victim 1; a key past the list is nobody's.
///
/// **Mutation.** `victim_event` reads `source_id` or drops the bound: red.
#[test]
fn event_key_is_victim_place() {
    let e = |key| PortEventInfo { key, source_type: PORT_EVENT_PRESSURE, code: 0, cpu: 0, source_id: 2 };
    let (v, ev) = victim_event(1, &e(1)).unwrap();
    assert_eq!((v, ev.level), (1, Level::Critical));
    assert!(victim_event(8, &e(8)).is_none());
    assert!(victim_event(u64::MAX, &e(u64::MAX)).is_none());
}

fn share_event(source_type: u8, level: u32, share: u16) -> PortEventInfo {
    PortEventInfo { key: 0, source_type, code: share, cpu: 0, source_id: u64::from(level) }
}

/// **The share the kernel reports gates a warning.** A warning under `act_permille` asks nobody; the same level
/// repeated with a share at it does, and a critical level counts at any share. The full event carries its own share.
///
/// **Mutation.** `Event::read` drops `code`, or the policy ignores `act_permille`: the first warning asks.
#[test]
fn share_gates_a_warning() {
    let params = Params { policy: Config { trim_wait_ms: 500, act_permille: 100 }, ..PARAMS };
    let mut w = Fake { present: [true, true, false], ..Fake::default() };
    let mut s = Service::new(params, 2);
    s.refresh(&mut w, 0);
    let (v, low) = victim_event(0, &share_event(PORT_EVENT_PRESSURE, 1, 99)).unwrap();
    s.on_event(&mut w, 1_000, v, low);
    assert!(w.trims.is_empty(), "99 per mille is under the share");
    let (v, at) = victim_event(0, &share_event(PORT_EVENT_PRESSURE, 1, 100)).unwrap();
    s.on_event(&mut w, 1_100, v, at);
    assert_eq!(w.trims, [(0, 64, 500)]);
    let mut q = Fake { present: [true, true, false], ..Fake::default() };
    let mut t = Service::new(params, 2);
    t.refresh(&mut q, 0);
    let (v, full) = victim_event(1, &share_event(PORT_EVENT_PRESSURE_FULL, 1, 400)).unwrap();
    assert_eq!((v, full.resource, full.permille), (1, Resource::MemFull, 400));
    t.on_event(&mut q, 1_000, v, full);
    assert_eq!(q.trims.len(), 1, "a full share over the line asks");
    let mut r = Fake { present: [true, true, false], ..Fake::default() };
    let mut u = Service::new(params, 2);
    u.refresh(&mut r, 0);
    let (v, crit) = victim_event(0, &share_event(PORT_EVENT_PRESSURE, 2, 0)).unwrap();
    u.on_event(&mut r, 1_000, v, crit);
    assert_eq!(r.trims.len(), 1, "critical counts at any share");
}
