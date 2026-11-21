// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `crates/core/sched/src/timeprot.rs`, the real file: which
//! switch is protected, what the record says ran, the pad, and the group a
//! child Domain inherits. The flush and the clock are closures, the seams
//! `asid::tp_protect` fills with `Cpu::time_protect` and `Cpu::now_ticks`.

use std::cell::Cell;

use azos_arch_api::qos::mech::{BRANCH, L1D, LLC, PAD};

use crate::domain;
use crate::domain_tests::serial;
use crate::timeprot::{mechanisms, pad, pad_ticks, protect, record_once, Held, Last};

const fn held(group: u32, partition: u16, isolated: bool) -> Held {
    Held { group, partition, isolated }
}

#[test]
fn protection_survives_unprotected_switches() {
    let last = Last::new();
    let (a, b) = (held(0x11, 0, false), held(0x22, 0, false));
    assert_eq!(last.enter(0, a), None, "nothing held yet");
    assert_eq!(last.enter(0, held(0, 0, false)), None, "an unprotected Domain is not protected from");
    assert_eq!(last.enter(0, b), Some(a), "A, idle, B: A's state is still in the core");
    assert_eq!(last.enter(0, b), None, "the same group");
    assert_eq!(last.enter(1, a), None, "another hart holds nothing of B");
    assert_eq!(last.enter(0, a), Some(b));
}

#[test]
fn mechanisms_name_what_ran() {
    let (p1, p2) = (held(1, 1, true), held(2, 2, true));
    assert_eq!(mechanisms(L1D | BRANCH, p1, p2, true), L1D | BRANCH | LLC | PAD);
    assert_eq!(mechanisms(0, p1, held(2, 1, true), false), 0, "one partition shared");
    assert_eq!(mechanisms(0, p1, held(2, 2, false), false), 0, "one not isolated");
    assert_eq!(mechanisms(0xF0, p1, p1, false), 0, "only flush bits come from the flush");
}

#[test]
fn pad_holds_or_counts_overrun() {
    let t = Cell::new(5u64);
    let tick = || {
        let v = t.get();
        t.set(v + 1);
        v
    };
    assert!(!pad(0, 0, tick), "no pad configured");
    assert!(pad(0, 10, tick));
    assert!(t.get() > 10, "spun to the end");
    t.set(20);
    assert!(!pad(0, 10, tick), "already past it: an overrun");
    assert_eq!(pad_ticks(1, 1_000_000_000), 1);
    assert_eq!(pad_ticks(1, 10_000_000), 1, "rounded up");
    assert_eq!(pad_ticks(1_000, 24_000_000), 24);
}

#[test]
fn protect_runs_flush_and_pad() {
    let asked = Cell::new(0u8);
    let ran = protect(held(1, 0, false), held(2, 0, false), 0, || 0, |m| {
        asked.set(m);
        m & BRANCH
    });
    assert_eq!(asked.get(), L1D | BRANCH, "every flush is asked for");
    assert_eq!(ran, BRANCH, "the record names what the CPU ran, not what was asked");
    assert_eq!(protect(held(1, 0, false), held(2, 0, false), 0, || 0, |_| 0), 0, "none");
}

#[test]
fn record_once_per_mechanism_set() {
    let _s = serial();
    let d = domain::create().unwrap();
    let (from, to) = (held(0x11, 0, false), held(d, 0, false));
    let before = records(d);
    assert!(record_once(d, from, to, BRANCH), "the first switch that ran it");
    assert!(!record_once(d, from, to, BRANCH), "not on every switch");
    assert!(record_once(d, from, to, 0), "\"none\" is a set of its own");
    assert_eq!(records(d).len(), before.len() + 2);
    let mine: Vec<_> = records(d).into_iter().skip(before.len()).collect();
    assert_eq!(mine, [(0, [0x11, d as u64, BRANCH as u64]), (3, [0x11, d as u64, 0])], "Admit with the set, Deny with none");
    while domain::live(d) != 0 {
        domain::leave(d);
    }
}

#[test]
fn child_inherits_protection_group() {
    let _s = serial();
    let a = domain::create().unwrap();
    assert_eq!(domain::tp_group(a), domain::NONE);
    domain::set_time_protection(a, true);
    domain::set_isolated(a, true);
    assert_eq!(domain::tp_group(a), a);
    let c = domain::create_child(a).unwrap();
    assert_eq!(domain::tp_group(c), c, "the child is protected, as a Domain of its own");
    assert!(domain::isolated(c), "and as isolated as its creator");
    domain::set_time_protection(c, false);
    assert_eq!(domain::tp_group(c), domain::NONE, "its own row decides");
    for k in [c, a] {
        while domain::live(k) != 0 {
            domain::leave(k);
        }
    }
}

/// The `time-protection` records of subject `d` in the ring: (verdict, numbers).
fn records(d: u32) -> Vec<(u8, [u64; 3])> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::TimeProtection as u8 && r.subject == d {
            v.push((r.verdict, r.n));
        }
    });
    v
}

/// Kconfig `TIME_PROTECTION` off: an opted-in Domain arms nothing; on, it
/// arms the switch path (gate rows for both values).
#[test]
fn armed_needs_kconfig_opt_in() {
    let _s = serial();
    assert!(!crate::timeprot::armed() || crate::timeprot::ON);
    let d = domain::create().unwrap();
    domain::set_time_protection(d, true);
    assert_eq!(crate::timeprot::armed(), crate::timeprot::ON);
    while domain::live(d) != 0 {
        domain::leave(d);
    }
}
