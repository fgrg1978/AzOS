// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The policy of `userspace/services/pressd` fed the events the kernel reports: a Domain is asked to
//! shrink, and ended only after the wait the row gives, only while the pressure lasts, the most
//! expendable first, and never one that was not asked.

use azos_abi::syscall_nr::{PortEventInfo, PORT_EVENT_PRESSURE, PORT_EVENT_PRESSURE_CPU, PORT_EVENT_PRESSURE_FULL, PORT_EVENT_LAZY};

use crate::pressd_svc::policy::{Config, Event, Level, Policy, Resource, Step};

const CFG: Config = Config { trim_wait_ms: 500, act_permille: 100 };

fn ev(resource: Resource, level: Level, permille: u16) -> Event {
    Event { resource, level, permille }
}

fn pressed() -> Event {
    ev(Resource::MemSome, Level::Warning, 300)
}

fn calm() -> Event {
    ev(Resource::MemSome, Level::Normal, 0)
}

/// **Ask, wait, then end.** Nothing is ended before the wait, and what ends was asked first.
///
/// **Mutation.** `on_tick` ends at once, ignores `trim_wait_ms`, or ends a Domain in `Idle`: red.
#[test]
fn trim_then_end() {
    let mut p = Policy::new(CFG, 2);
    assert_eq!(p.on_event(1_000, pressed()), Step::Trim(0));
    assert_eq!(p.on_tick(1_499), Step::None);
    assert_eq!(p.on_tick(1_500), Step::End(0));
    let mut q = Policy::new(CFG, 2);
    assert_eq!(q.on_tick(5_000), Step::None);
}

/// **Recovery cancels the end.**
///
/// **Mutation.** `on_event` keeps `Asked` when the pressure clears: the end comes anyway.
#[test]
fn recovery_cancels_the_end() {
    let mut p = Policy::new(CFG, 2);
    assert_eq!(p.on_event(0, pressed()), Step::Trim(0));
    assert_eq!(p.on_event(100, calm()), Step::None);
    assert_eq!(p.on_tick(900), Step::None);
    assert_eq!(p.on_event(1_000, pressed()), Step::Trim(0));
}

/// **The most expendable first, one at a time, and a pause after an end.**
///
/// **Mutation.** Ask two at once, drop `settle_until`, or skip an `Ended` victim wrongly: red.
#[test]
fn victims_in_order_paused() {
    let mut p = Policy::new(CFG, 3);
    assert_eq!(p.on_event(0, pressed()), Step::Trim(0));
    assert_eq!(p.on_event(10, pressed()), Step::None);
    assert_eq!(p.on_tick(500), Step::End(0));
    assert_eq!(p.on_event(501, pressed()), Step::None);
    assert_eq!(p.next_wake_ms(501), Some(1_000));
    assert_eq!(p.on_tick(1_000), Step::Trim(1));
    assert_eq!(p.on_tick(1_500), Step::End(1));
    assert_eq!(p.on_tick(2_000), Step::Trim(2));
    assert_eq!(p.on_tick(2_500), Step::End(2));
    assert_eq!(p.on_tick(9_000), Step::None);
    assert_eq!(p.next_wake_ms(9_000), None);
}

/// **A share under the trigger is not pressure, a full budget is whatever the share.**
///
/// **Mutation.** Compare with `>` instead of `>=`, or ignore the level: red.
#[test]
fn the_trigger_and_the_level() {
    let mut p = Policy::new(CFG, 1);
    assert_eq!(p.on_event(0, ev(Resource::MemSome, Level::Warning, 99)), Step::None);
    assert_eq!(p.on_event(0, ev(Resource::CpuSome, Level::Warning, 100)), Step::Trim(0));
    let mut q = Policy::new(CFG, 1);
    assert_eq!(q.on_event(0, ev(Resource::MemFull, Level::Critical, 0)), Step::Trim(0));
}

/// **Pressure on another resource keeps the pressure on.** One resource clearing is not recovery
/// while another is still pressed.
///
/// **Mutation.** One flag for all resources: the end is cancelled by the wrong event.
#[test]
fn each_resource_is_its_own() {
    let mut p = Policy::new(CFG, 1);
    assert_eq!(p.on_event(0, pressed()), Step::Trim(0));
    assert_eq!(p.on_event(10, ev(Resource::CpuSome, Level::Warning, 400)), Step::None);
    assert_eq!(p.on_event(20, calm()), Step::None);
    assert_eq!(p.on_tick(500), Step::End(0));
}

/// **A Domain that ended is not asked, and a restarted one is new.**
///
/// **Mutation.** `on_domain` ignores `live`: red.
#[test]
fn ended_domains_are_skipped() {
    let mut p = Policy::new(CFG, 2);
    p.on_domain(0, false);
    assert_eq!(p.on_event(0, pressed()), Step::Trim(1));
    p.on_domain(0, true);
    p.on_domain(1, false);
    assert_eq!(p.on_tick(500), Step::Trim(0));
    assert_eq!(p.on_event(600, calm()), Step::None);
    assert_eq!(p.on_event(700, pressed()), Step::Trim(0));
    p.on_domain(9, false);
}

/// **The events are read as the kernel writes them.**
///
/// **Mutation.** Map a kind to the wrong resource, accept a share above a thousand or an unknown
/// level: red.
#[test]
fn port_events_are_read() {
    let e = |source_type, source_id, code| PortEventInfo { key: 0, source_type, code, cpu: 0, source_id };
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE, 1, 250)), Some(ev(Resource::MemSome, Level::Warning, 250)));
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE_FULL, 2, 1000)), Some(ev(Resource::MemFull, Level::Critical, 1000)));
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE_CPU, 0, 40)), Some(ev(Resource::CpuSome, Level::Warning, 40)));
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE, 0, 0)), Some(calm()));
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE, 3, 0)), None);
    assert_eq!(Event::read(&e(PORT_EVENT_PRESSURE, 1, 1001)), None);
    assert_eq!(Event::read(&e(PORT_EVENT_LAZY, 1, 5)), None);
}

/// **Whatever the events, an end is of a Domain that was asked, no sooner than the wait.** A fixed
/// pseudo-random walk over events and ticks.
///
/// **Mutation.** Any of the above mutations turns one step of the walk into an `End` of an Idle
/// Domain or before the wait: red.
#[test]
fn ends_follow_asks_any_walk() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for n in 1..=8usize {
        let mut p = Policy::new(CFG, n);
        let mut asked: Vec<Option<u64>> = vec![None; n];
        let mut ended = vec![false; n];
        let mut now = 0u64;
        let mut model = [false; 3];
        for _ in 0..4_000 {
            now += next() % 300;
            let step = if next() % 2 == 0 {
                p.on_tick(now)
            } else {
                let r = (next() % 3) as usize;
                let resource = [Resource::MemSome, Resource::MemFull, Resource::CpuSome][r];
                let level = [Level::Normal, Level::Warning, Level::Critical][(next() % 3) as usize];
                let permille = (next() % 1001) as u16;
                model[r] = level == Level::Critical || (level == Level::Warning && permille >= CFG.act_permille);
                if !model.iter().any(|&m| m) {
                    asked.iter_mut().for_each(|a| *a = None);
                }
                p.on_event(now, ev(resource, level, permille))
            };
            match step {
                Step::None => {}
                Step::Trim(i) => {
                    assert!(i < n && !ended[i], "asked an ended or unknown victim");
                    asked[i] = Some(now);
                }
                Step::End(i) => {
                    assert!(i < n && !ended[i], "ended twice or unknown");
                    let at = asked[i].expect("ended without being asked");
                    assert!(now - at >= u64::from(CFG.trim_wait_ms), "ended before the wait");
                    ended[i] = true;
                }
            }
        }
    }
}
