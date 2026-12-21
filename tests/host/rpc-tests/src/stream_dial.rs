// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_rpc::stream::{ipv4, redial, REDIAL_MAX_MS, REDIAL_MIN_MS};
use std::cell::RefCell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::rc::Rc;

type Log = Rc<RefCell<Vec<String>>>;

struct Stop;

struct Conn(Log);

impl Drop for Conn {
    fn drop(&mut self) {
        self.0.borrow_mut().push("drop".into());
    }
}

/// Runs the loop over `dials` (true: the dial yields a link) until `sleeps` pauses have happened.
fn run(dials: &[bool], sleeps: usize) -> Vec<String> {
    let log = Log::default();
    let mut script = dials.iter().copied();
    let ended = catch_unwind(AssertUnwindSafe(|| {
        redial(
            || {
                log.borrow_mut().push("dial".into());
                script.next().unwrap().then(|| Conn(log.clone()))
            },
            |ms| {
                let mut log = log.borrow_mut();
                log.push(format!("sleep {ms}"));
                if log.iter().filter(|e| e.starts_with("sleep")).count() == sleeps {
                    resume_unwind(Box::new(Stop));
                }
            },
            |_| log.borrow_mut().push("session".into()),
        );
    }));
    assert!(ended.unwrap_err().is::<Stop>());
    let events = log.borrow().clone();
    events
}

fn sleeps(events: &[String]) -> Vec<u64> {
    events.iter().filter_map(|e| e.strip_prefix("sleep ")?.parse().ok()).collect()
}

#[test]
fn redial_caps_backoff() {
    let events = run(&[false; 9], 9);
    assert_eq!(sleeps(&events), [250, 500, 1000, 2000, 4000, 5000, 5000, 5000, 5000]);
    assert_eq!((REDIAL_MIN_MS, REDIAL_MAX_MS), (250, 5000));
    assert!(!events.contains(&"session".to_string()));
}

#[test]
fn session_resets_backoff() {
    let events = run(&[false, false, false, true, false, false], 6);
    assert_eq!(sleeps(&events), [250, 500, 1000, 250, 250, 500]);
}

#[test]
fn redial_drops_link_before_sleep() {
    let events = run(&[true, false], 2);
    assert_eq!(events, ["dial", "session", "drop", "sleep 250", "dial", "sleep 250"]);
}

#[test]
fn ipv4_accepts_exactly_four_octets() {
    assert_eq!(ipv4("10.0.2.15"), Some([10, 0, 2, 15]));
    assert_eq!(ipv4("255.255.255.255"), Some([255; 4]));
    for bad in ["", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.x", "1..3.4", "1.2.3.4.", "+1.2.3.4"] {
        assert_eq!(ipv4(bad), None, "{bad}");
    }
}
