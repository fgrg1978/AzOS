// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The signed early-floor mark (`floor_now = true`): a topology that carries it raises its counter floor when it
//! is admitted, where the build honours the mark (Kconfig `TOPOLOGY_EARLY_FLOOR`, which the security level
//! defaults). Canaries: `early-floor-ignored-canary` (the mark is never honoured), `early-floor-always-canary`
//! (it is honoured where the build does not).

use azos_topology::device_record::FloorStep;
use azos_topology::emit::emit_caps;
use azos_topology::floors::{mark_effect, weaker_than_level, FloorKind, FloorStore, Floors, Mark};
use azos_topology::parser::{CAPS_FORMAT_MINOR, EARLY_FLOOR_MINOR};
use azos_topology::signed::{check_binding, floor_mark, DeviceContext, SignedRefusal, UNBOUND_COUNTER};
use azos_topology::{parse_binding, Binding, ParseError, Topology};

use crate::signed_topology_tests::{builtin, emitted_bound};

#[derive(Default)]
struct Disk {
    topology: u64,
    writes: Vec<(u64, u64)>,
}

impl FloorStore for Disk {
    fn stored(&mut self, _: FloorKind) -> u64 {
        self.topology
    }

    fn raise(&mut self, _: FloorKind, old: u64, new: u64) {
        self.writes.push((old, new));
        self.topology = new;
    }
}

fn admit(honour: bool, marked: bool, stored: u64, counter: u64) -> (FloorStep, Disk, Floors) {
    let (floors, mut disk) = (Floors::new(), Disk { topology: stored, ..Disk::default() });
    let step = floors.admit_marked(&mut disk, FloorKind::Topology, counter, true, mark_effect(marked, honour));
    (step, disk, floors)
}

/// **A honoured mark raises the floor at admission**, through the same writer, with a boot-good path present.
///
/// **Canary.** `early-floor-ignored-canary`: the mark is never honoured.
#[test]
fn honoured_mark_raises_at_admission() {
    let (step, disk, floors) = admit(true, true, 2, 4);
    assert_eq!(step, FloorStep::Raise(4));
    assert_eq!(disk.topology, 4, "the floor did not rise at admission");
    assert_eq!(disk.writes, vec![(2, 4)]);
    let mut disk = disk;
    assert_eq!(floors.on_boot_mark(&mut disk, true), 0, "nothing was left held for boot-good");
}

/// **A mark the build does not honour waits for boot-good** like every floor: it is read, and ignored.
///
/// **Canary.** `early-floor-always-canary`: it is honoured where the build does not.
#[test]
fn unhonoured_mark_waits_boot_good() {
    let (step, mut disk, floors) = admit(false, true, 2, 4);
    assert_eq!(step, FloorStep::Hold(4));
    assert_eq!(disk.topology, 2, "the floor rose without boot-good");
    assert_eq!(floors.on_boot_mark(&mut disk, true), 1);
    assert_eq!(disk.topology, 4);
}

/// **A file with no mark waits for boot-good whatever the build honours.**
#[test]
fn unmarked_waits_for_boot_good() {
    for honour in [false, true] {
        let (step, disk, _) = admit(honour, false, 2, 4);
        assert_eq!(step, FloorStep::Hold(4), "honour {honour}");
        assert_eq!(disk.topology, 2);
    }
}

/// **The mark never lowers a floor**: a counter not above the stored one is kept, not written.
#[test]
fn mark_never_lowers_a_floor() {
    for counter in [1, 5] {
        let (step, disk, _) = admit(true, true, 5, counter);
        assert_eq!(step, FloorStep::Keep);
        assert!(disk.writes.is_empty());
        assert_eq!(disk.topology, 5);
    }
}

/// **A build with no boot-good path raises at admission with or without the mark**: the mark adds nothing there.
#[test]
fn no_boot_good_adds_nothing() {
    for marked in [false, true] {
        let (floors, mut disk) = (Floors::new(), Disk { topology: 2, ..Disk::default() });
        let step = floors.admit_marked(&mut disk, FloorKind::Topology, 4, false, mark_effect(marked, true));
        assert_eq!(step, FloorStep::Raise(4));
    }
}

#[test]
fn mark_effect_table() {
    assert_eq!(mark_effect(false, true), Mark::Absent);
    assert_eq!(mark_effect(false, false), Mark::Absent);
    assert_eq!(mark_effect(true, true), Mark::Honoured);
    assert_eq!(mark_effect(true, false), Mark::Ignored);
}

/// **A build weaker than its level says so**: the option is off where the level asks for it, and only there.
#[test]
fn below_level_is_named() {
    assert!(weaker_than_level(false, true));
    assert!(!weaker_than_level(true, true));
    assert!(!weaker_than_level(false, false));
    assert!(!weaker_than_level(true, false));
}

fn marked_caps(counter: Option<u64>, floor_now: bool) -> String {
    let t = builtin();
    let (_, sched) = emitted_bound(&t, None, counter);
    let b = Binding {
        minor: CAPS_FORMAT_MINOR,
        counter,
        floor_now,
        sched_sha256: Some(azos_crypto::sha256::sha256(sched.as_bytes())),
        format: azos_topology::emit::EMIT_FORMAT,
        ..Binding::default()
    };
    let mut caps = String::new();
    emit_caps(&t, &b, &mut caps).expect("emit CAPS.TOM");
    caps
}

#[test]
fn mark_round_trips() {
    let caps = marked_caps(Some(3), true);
    assert!(caps.contains("\nfloor_now = true\n"));
    let b = parse_binding(caps.as_bytes()).unwrap();
    assert!(b.floor_now);
    assert!(floor_mark(caps.as_bytes()));
    assert!(!marked_caps(Some(3), false).contains("floor_now"));
    assert!(!floor_mark(marked_caps(Some(3), false).as_bytes()));
}

#[test]
fn the_key_needs_its_minor() {
    let caps = marked_caps(Some(3), true).replace(&format!("\"1.{CAPS_FORMAT_MINOR}\""), &format!("\"1.{}\"", EARLY_FLOOR_MINOR - 1));
    assert_eq!(parse_binding(caps.as_bytes()), Err(ParseError::UnknownField));
}

#[test]
fn the_key_takes_true_once() {
    let caps = marked_caps(Some(3), true);
    for bad in ["floor_now = false", "floor_now = \"true\"", "floor_now = 1", "floor_now = true # twice\nfloor_now = true"] {
        let text = caps.replacen("floor_now = true", bad, 1);
        let r = parse_binding(text.as_bytes());
        assert!(matches!(r, Err(ParseError::BadValue)), "{bad}: {r:?}");
    }
}

/// **A mark with no counter has nothing to raise to**: refused as unbound, whether or not the device enforces a floor.
#[test]
fn mark_needs_a_counter() {
    let caps = marked_caps(None, true);
    let b = parse_binding(caps.as_bytes()).unwrap();
    assert!(b.floor_now && b.counter.is_none());
    assert!(!floor_mark(caps.as_bytes()), "a mark without a counter was reported");
    let sched = emitted_bound(&builtin(), None, None).1;
    let ctx = DeviceContext { device_id: None, floor: 0, bind_device: false, enforce_floor: false };
    assert_eq!(check_binding(&b, sched.as_bytes(), &ctx), Err(SignedRefusal::Unbound { missing: UNBOUND_COUNTER }));
    let ok = parse_binding(marked_caps(None, false).as_bytes()).unwrap();
    assert_eq!(check_binding(&ok, sched.as_bytes(), &ctx), Ok(None));
}

#[test]
fn builtin_has_no_mark() {
    let t: Box<Topology<'_>> = builtin();
    let (caps, _) = emitted_bound(&t, None, Some(1));
    assert!(!floor_mark(caps.as_bytes()));
}
