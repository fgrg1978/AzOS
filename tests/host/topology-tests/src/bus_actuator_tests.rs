// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The actuator class of an I2C or SPI grant, the rule that keeps it to the actuation rows, and the periodic
//! actuator's declared safe state.

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::parser::{ACTUATOR_ROW_MINOR, CAPS_FORMAT_MINOR};
use azos_topology::{AdmissionError, BusDevice, CapSpec, MaybeStr, ParseError, PeriodicSpec, RowKind, Topology};

use crate::topo_rows::{parse_with, round_trip, SCHED};

const SERVER: Env = Env { desktop: false, certifiable: false };

fn grant(perms: CapPerms, target: &'static [u8], actuator: bool) -> CapSpec<'static> {
    CapSpec { kind: CapKind::Endpoint, perms, target: MaybeStr::from_bytes(target), transfer: false, actuator, ops: 0 }
}

fn rows(rows: &[(&'static [u8], &[CapSpec<'static>])]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    for &(name, caps) in rows {
        t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 0, caps).unwrap();
    }
    t
}

fn refused_by(t: &Topology<'_>) -> Option<&'static str> {
    neverallow::check(t, &SERVER).err().map(|r| RULES[r.rule as usize].id)
}

const RULE: &str = "bus-actuator-outside-actuation-row";

/// A ring-3 row that is no actuation row cannot write a bus device the topology marks as an actuator; reading it,
/// writing an unmarked one, or being an actuation row is fine. The mark belongs to the device: a row that lists
/// the device without it is refused too, and a kernel row is not a ring-3 row.
///
/// **Canary.** `bus-actuator-ignored-canary`: the rule finds nothing and the first assertion goes red.
#[test]
fn bus_actuator_needs_actuation_row() {
    for target in [&b"i2c.1.0x40"[..], b"spi.0.1"] {
        let t = rows(&[(b"APP.ELF", &[grant(CapPerms::WRITE, target, true)])]);
        assert_eq!(refused_by(&t), Some(RULE), "{}", String::from_utf8_lossy(target));
        let t = rows(&[(b"APP.ELF", &[grant(CapPerms::RW, target, true)])]);
        assert_eq!(refused_by(&t), Some(RULE), "read and write");
        let t = rows(&[(b"APP.ELF", &[grant(CapPerms::READ, target, true)])]);
        assert_eq!(refused_by(&t), None, "reading an actuator is observation");
        let t = rows(&[(b"APP.ELF", &[grant(CapPerms::WRITE, target, false)])]);
        assert_eq!(refused_by(&t), None, "no row marks the device");
        let t = rows(&[(b"kernel_task", &[grant(CapPerms::WRITE, target, true)])]);
        assert_eq!(refused_by(&t), None, "a kernel row is not a ring-3 row");
        for row in [&b"autorun"[..], b"FLIGHT.ELF", b"BUZZDRV.ELF"] {
            let t = rows(&[(row, &[grant(CapPerms::WRITE, target, true)])]);
            assert_eq!(refused_by(&t), None, "{}", String::from_utf8_lossy(row));
        }
        let t = rows(&[
            (b"FLIGHT.ELF", &[grant(CapPerms::WRITE, target, true)]),
            (b"APP.ELF", &[grant(CapPerms::WRITE, target, false)]),
        ]);
        assert_eq!(refused_by(&t), Some(RULE), "the mark is the device's, not the grant's");
    }
    assert!(RULES.iter().find(|r| r.id == RULE).is_some_and(|r| r.always), "a signed topology is held to it at boot");
}

/// The class names a bus device and nothing else; a handed-on grant of one is refused.
///
/// **Canary.** Drop the `actuator` answer of `one_bus_device`: the motor and the file tree are accepted.
#[test]
fn actuator_class_is_bus_only() {
    let moved = CapSpec { transfer: true, ..grant(CapPerms::WRITE, b"i2c.1.0x40", true) };
    let t = rows(&[(b"FLIGHT.ELF", &[moved])]);
    assert_eq!(refused_by(&t), Some("actuation-grant-not-transferable"));
    let unmarked = CapSpec { transfer: true, ..grant(CapPerms::WRITE, b"i2c.1.0x40", false) };
    assert_eq!(refused_by(&rows(&[(b"FLIGHT.ELF", &[unmarked])])), None, "an unmarked device stays as it was");
    let beside = rows(&[
        (b"FLIGHT.ELF", &[grant(CapPerms::WRITE, b"i2c.1.0x40", true)]),
        (b"OTHER.ELF", &[CapSpec { transfer: true, ..grant(CapPerms::READ, b"i2c.1.0x40", false) }]),
    ]);
    assert_eq!(refused_by(&beside), Some("actuation-grant-not-transferable"), "the mark is the device's");

    let head = format!("format = \"1.{ACTUATOR_ROW_MINOR}\"\n");
    let text = |grant: &str| format!("{head}[task.FLIGHT.ELF]\ncaps = [\n  {grant},\n]\n");
    let parse = |grant: &str| {
        let text: &'static str = Box::leak(text(grant).into_boxed_str());
        parse_with(SCHED, text)
    };
    let (t, r) = parse(r#"{ kind = "endpoint", target = "i2c.1.0x40", perm = "w", class = "actuator" }"#);
    assert_eq!(r, Ok(()));
    assert!(t.bus_device_is_actuator(b"i2c.1.0x40") && !t.bus_device_is_actuator(b"i2c.1.0x41"));
    assert_eq!(round_trip(&t), None, "the emitter writes the class back");
    let (t, r) = parse(r#"{ kind = "endpoint", target = "spi.0.2", perm = "w", class = "actuator" }"#);
    assert_eq!((r, t.bus_device_is_actuator(b"spi.0.2")), (Ok(()), true));

    for target in ["gpio.20", "pwm.4", "i2c", "i2c.1", "i2c.1.0x40.7", "spi.", "endpoint.i2c.1.0x40"] {
        let (_, r) = parse(&format!(r#"{{ kind = "endpoint", target = "{target}", perm = "w", class = "actuator" }}"#));
        assert_eq!(r, Err(ParseError::BadValue), "{target}");
    }
    let (_, r) = parse(r#"{ kind = "node", target = "/fat", perm = "r", class = "actuator" }"#);
    assert_eq!(r, Err(ParseError::BadValue));
    let (_, r) = parse(r#"{ kind = "endpoint", target = "i2c.1.0x40", perm = "w", class = "sensor" }"#);
    assert_eq!(r, Err(ParseError::UnknownEnumValue));
    let (_, r) = parse(r#"{ kind = "endpoint", target = "i2c.1.0x40", perm = "w", class = 1 }"#);
    assert_eq!(r, Err(ParseError::TypeMismatch));

    let older = format!("format = \"1.{}\"\n[task.FLIGHT.ELF]\ncaps = [\n  {{ kind = \"endpoint\", target = \"i2c.1.0x40\", perm = \"w\", class = \"actuator\" }},\n]\n", ACTUATOR_ROW_MINOR - 1);
    let (_, r) = parse_with(SCHED, Box::leak(older.into_boxed_str()));
    assert_eq!(r, Err(ParseError::UnknownField), "a file of an older minor that carries the key is refused, never dropped");
    assert!(CAPS_FORMAT_MINOR >= ACTUATOR_ROW_MINOR);
}

/// A bus device has one spelling in a grant, marked or not, and the refusal of another shows it: the rules compare targets as
/// text, the servers as devices. **Mutants** `bus-spelling-any`, `bus-spelling-prefix`, `bus-unreadable-kept`.
#[test]
fn bus_target_has_one_spelling() {
    let parse = |target: &str, mark: &str| {
        let row = format!("format = \"1.{CAPS_FORMAT_MINOR}\"\n[task.FLIGHT.ELF]\ncaps = [\n  {{ kind = \"endpoint\", target = \"{target}\", perm = \"w\"{mark} }},\n]\n");
        parse_with(SCHED, Box::leak(row.into_boxed_str())).1
    };
    for mark in ["", ", class = \"actuator\""] {
        for (target, own) in [
            ("i2c.1.80", "i2c.1.0x50"), ("i2c.0x1.0x50", "i2c.1.0x50"), ("i2c.01.0x50", "i2c.1.0x50"), ("i2c.1.0x050", "i2c.1.0x50"),
            ("i2c.1.0x4A", "i2c.1.0x4a"), ("i2c.1.0x8", "i2c.1.0x08"), ("spi.0.0x2", "spi.0.2"), ("spi.0.02", "spi.0.2"),
        ] {
            let device = BusDevice::read(own).expect("a device");
            assert_eq!(parse(target, mark), Err(ParseError::BusSpelling(device)), "{target}");
            assert_eq!(format!("{:?}", ParseError::BusSpelling(device)), format!("BusSpelling({own})"), "the refusal shows it");
            assert_eq!(azos_devif::parse_target(target).map(|t| t.1), azos_devif::parse_target(own).map(|t| t.1), "one device");
            assert_eq!(parse(own, mark), Ok(()), "{own}");
        }
        for none in ["i2c.1.x", "i2c.256.0x40", "spi.0.256", "i2c.1.0x"] {
            assert_eq!(parse(none, mark), Err(ParseError::BadValue), "{none}");
        }
    }
    for (bus, at) in (0..=255u8).flat_map(|b| [0, 9, 10, 0x4a, 255].map(|a| (b, a))) {
        for target in [format!("i2c.{bus}.0x{at:02x}"), format!("spi.{bus}.{at}")] {
            let device = BusDevice::read(&target).expect("a device");
            assert!(device.is_spelled(&target) && device.to_string() == target, "{target}");
            assert_eq!(Some(device.code()), azos_devif::parse_target(&target).map(|t| t.1), "{target}: the server's device");
        }
    }
    assert_eq!(ParseError::BusSpelling(BusDevice::read("i2c.1.0x50").unwrap()).code(), 30 << 16 | 0x150);
}

/// A row that runs on a period declares when its output is stale and the operation that makes it safe: all three
/// keys or none, a stale bound never below the period, a safe operation that names an op.
///
/// **Canary.** Accept a period with no `safe_op` (drop the `MissingField` arm of `TaskExt::commit`): the second part
/// goes red.
#[test]
fn periodic_needs_safe_state() {
    let body = |keys: &str| format!("format = \"1.{ACTUATOR_ROW_MINOR}\"\n[task.CTRL.ELF]\n{keys}caps = []\n");
    let parse = |keys: &str| parse_with(SCHED, Box::leak(body(keys).into_boxed_str()));
    let (t, r) = parse("period_us = 10000\nstale_after_us = 30000\nsafe_op = \"brake\"\n");
    assert_eq!(r, Ok(()));
    assert_eq!(
        t.tasks()[0].periodic,
        Some(PeriodicSpec { period_us: 10_000, stale_after_us: 30_000, safe_op: MaybeStr::from_bytes(b"brake") }),
    );
    assert_eq!(round_trip(&t), None, "the emitter writes the periodic keys back");
    let (t, r) = parse("");
    assert_eq!((r, t.tasks()[0].periodic), (Ok(()), None), "a row that is not periodic says nothing");
    let (t, r) = parse("period_us = 10000\nstale_after_us = 10000\nsafe_op = \"hold\"\n");
    assert_eq!((r, t.tasks()[0].periodic.map(|p| p.stale_after_us)), (Ok(()), Some(10_000)), "stale at one period is allowed");

    for keys in [
        "period_us = 10000\nstale_after_us = 30000\n",
        "period_us = 10000\nsafe_op = \"brake\"\n",
        "stale_after_us = 30000\nsafe_op = \"brake\"\n",
        "safe_op = \"brake\"\n",
    ] {
        assert_eq!(parse(keys).1, Err(ParseError::MissingField), "{keys}");
    }
    let bad_row = Err(ParseError::Admission(AdmissionError::BadRow(RowKind::Task)));
    for keys in [
        "period_us = 0\nstale_after_us = 30000\nsafe_op = \"brake\"\n",
        "period_us = 10000\nstale_after_us = 9999\nsafe_op = \"brake\"\n",
        "period_us = 10000\nstale_after_us = 30000\nsafe_op = \"\"\n",
        "period_us = 10000\nstale_after_us = 30000\nsafe_op = \"two words\"\n",
    ] {
        assert_eq!(parse(keys).1, bad_row, "{keys}");
    }
    for keys in [
        "period_us = 1\nperiod_us = 2\nstale_after_us = 3\nsafe_op = \"b\"\n",
        "period_us = 1\nstale_after_us = 3\nsafe_op = \"b\"\nsafe_op = \"c\"\n",
        "period_us = 1\nstale_after_us = 3\nsafe_op = b\n",
    ] {
        assert!(parse(keys).1.is_err(), "{keys}");
    }

    let older = format!("format = \"1.{}\"\n[task.CTRL.ELF]\nperiod_us = 10000\nstale_after_us = 30000\nsafe_op = \"brake\"\ncaps = []\n", ACTUATOR_ROW_MINOR - 1);
    assert_eq!(parse_with(SCHED, Box::leak(older.into_boxed_str())).1, Err(ParseError::UnknownField));
}

/// `period_us` is one key: a real-time row keeps its period and is admitted with no actuator keys, an actuator row
/// reads the same period for its safe state, and a repeated key is refused in either.
///
/// **Canary.** `period-actuator-only-canary`: the key stops filling the real-time profile and the first assertion
/// goes red.
#[test]
fn period_us_has_one_meaning() {
    use azos_topology::deadline::LevelOrder;
    const SCHED_RT: &str = "[class.rt]\ncpu_budget_min_pct = 10\ncpu_budget_max_pct = 100\npolicy = \"edf\"\nadmission_control = true\n";
    let rt = |keys: &str| {
        let caps = format!("format = \"1.{ACTUATOR_ROW_MINOR}\"\n[task.CTRL.ELF]\nclass = \"rt\"\npriority = 5\nmem = \"locked\"\nmem_pages = 1\n{keys}caps = []\n");
        parse_with(SCHED_RT, Box::leak(caps.into_boxed_str()))
    };
    let (t, r) = rt("period_us = 10000\nruntime_us = 2000\ncpu_mask = 1\n");
    assert_eq!(r, Ok(()));
    assert_eq!((t.tasks()[0].profile.period_us, t.tasks()[0].profile.runtime_us), (10_000, 2_000));
    assert_eq!(t.tasks()[0].periodic, None, "a period alone is no actuator row");
    assert!(t.deadline_admission(1, LevelOrder::Edf).is_ok(), "and it is admitted");

    let (t, r) = rt("period_us = 10000\nruntime_us = 2000\ncpu_mask = 1\nstale_after_us = 30000\nsafe_op = \"brake\"\n");
    assert_eq!(r, Ok(()));
    assert_eq!(t.tasks()[0].profile.period_us, 10_000, "the actuator row keeps its real-time period");
    assert_eq!(t.tasks()[0].periodic.map(|p| (p.period_us, p.stale_after_us)), Some((10_000, 30_000)));

    let (_, r) = rt("runtime_us = 2000\ncpu_mask = 1\nstale_after_us = 30000\nsafe_op = \"brake\"\n");
    assert_eq!(r, Err(ParseError::MissingField), "an actuator row needs its period");
    let (_, r) = rt("period_us = 10000\nperiod_us = 20000\nruntime_us = 2000\ncpu_mask = 1\n");
    assert_eq!(r, Err(ParseError::BadValue), "a repeated period");
    let (_, r) = rt("period_us = 10000\nstale_after_us = 30000\n");
    assert_eq!(r, Err(ParseError::MissingField), "a stale bound with no safe state");
}
