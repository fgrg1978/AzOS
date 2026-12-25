// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The registry of kernel-hosted interfaces and the wire form of `Out`.

use azos_devif::{by_key, by_name, key, outcome, parse_target, Out, IFACES};
use azos_idl::{MsgDesc, Reader, Wire, Writer, MSG_VERSION};

/// **Canary.** Give two interfaces one id, or skip a key: red.
#[test]
fn the_registry_is_dense_and_unique() {
    for (i, f) in IFACES.iter().enumerate() {
        assert_eq!(f.key as usize, i + 1, "{}: keys are dense from 1", f.name);
        assert_eq!(by_key(f.key).map(|x| x.name), Some(f.name));
        assert_eq!(by_name(f.name).map(|x| x.key), Some(f.key));
    }
    let mut ids: Vec<u32> = IFACES.iter().map(|f| f.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), IFACES.len(), "two interfaces share an id");
    let mut names: Vec<&str> = IFACES.iter().map(|f| f.name).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), IFACES.len(), "two interfaces share a name");
    assert!(by_key(0).is_none(), "key 0 names nothing");
    assert!(by_key(IFACES.len() as u16 + 1).is_none());
    assert_eq!(key::ENTROPY, 1);
}

#[test]
fn a_target_names_an_interface_and_its_resource() {
    assert_eq!(parse_target("entropy").map(|(i, b)| (i.key, b)), Some((key::ENTROPY, 0)));
    assert_eq!(parse_target("power").map(|(i, b)| (i.key, b)), Some((key::POWER, 0)));
    assert_eq!(parse_target("energypolicy").map(|(i, b)| (i.key, b)), Some((key::ENERGY_POLICY, 0)));
    // An interface with no resource takes none.
    assert!(parse_target("entropy.0").is_none());
    assert!(parse_target("entropy2").is_none());
    assert!(parse_target("entrop").is_none());
    assert!(parse_target("").is_none());
    // A task-hosted endpoint is spelled `endpoint.<name>`: never an interface.
    assert!(parse_target("endpoint.names").is_none());
}

#[test]
fn out_crosses_as_the_code_then_the_value() {
    let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    {
        let mut w = Writer::new(&mut m);
        Out::new(outcome::REFUSED, [7u64, 8]).put(&mut w);
        w.finish();
    }
    assert_eq!((m.n_words, m.words[0], m.words[1], m.words[2]), (3, outcome::REFUSED as u64, 7, 8));
    let mut r = Reader::new(&m);
    assert_eq!(<Out<[u64; 2]> as Wire>::get(&mut r), Out::new(outcome::REFUSED, [7, 8]));
    assert!(r.finish().is_ok());
    assert_eq!(<Out<[u64; 2]> as Wire>::WORDS, 3);
    assert_eq!(<Out<()> as Wire>::WORDS, 1);
    // A code that is not a u32 is a malformed reply, not a wrapped code.
    let mut bad = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    bad.words[0] = 1 << 40;
    let mut r = Reader::new(&bad);
    let _ = <Out<()> as Wire>::get(&mut r);
    assert!(r.finish().is_err());
}

/// **Canary.** Read `block.<n>` as a badge in `block_partition`: the last block lines go red.
/// Drop controller 0's `BOARD_PINS` bound from `gpio_pin`: the `gpio.64` line goes red.
#[test]
fn a_device_resource_spelling_is_bounded() {
    let badge = |t: &str| parse_target(t).map(|(i, b)| (i.key, b));
    assert_eq!(badge("gpio.17"), Some((key::GPIO, 17)));
    assert!(badge("gpio.9999").is_none());
    assert!(badge("gpio").is_none(), "a pin needs a number");
    assert!(badge("gpio.1.256").is_none());
    assert!(badge("gpio.256.1").is_none());
    assert!(badge("gpio.64").is_none(), "the board's controller has 64 pins");
    assert!(badge("gpio.0.64").is_none());
    assert!(badge("gpio.1.64").is_some(), "another controller's pins are its own");
    assert_eq!(badge("pwm.3"), Some((key::PWM, 3)));
    assert_eq!(badge("motor.0"), Some((key::MOTOR, 0)));
    assert_eq!(badge("motor.1"), Some((key::MOTOR, 1)));
    assert!(badge("motor.2").is_none(), "the drivetrain has two wheels");
    assert_eq!(badge("sensor.0"), Some((key::SENSOR, 0)));
    assert_eq!(badge("sensor.9"), Some((key::SENSOR, 9)));
    assert_eq!(badge("sensor.254"), Some((key::SENSOR, 254)));
    assert!(badge("sensor.255").is_none());
    assert!(badge("sensor.imu").is_none());
    assert_eq!(badge("i2c.0.0x68").map(|b| b.0), Some(key::I2C));
    assert!(badge("i2c.256.1").is_none());
    // A partition of any disk, by its GUID, the same in either case. The top bit is the denial record's write mark.
    let by_guid = badge("block.gpt.c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    assert_eq!(by_guid.map(|b| (b.0, b.1 >> 30)), Some((key::BLOCK, 1)));
    assert_eq!(badge("block.gpt.C12A7328-F81F-11D2-BA4B-00A0C93EC93B"), by_guid);
    assert_ne!(badge("block.gpt.c12a7328-f81f-11d2-ba4b-00a0c93ec93c"), by_guid);
    assert!(badge("block.gpt.00000000-0000-0000-0000-000000000000").is_none());
    assert!(badge("block.gpt.c12a7328f81f11d2ba4b00a0c93ec93b").is_none());
    assert_eq!(badge("block.install_target"), Some((key::BLOCK, azos_devif::block::INSTALL_TARGET)), "a right to ask, no partition's badge");
    assert!(badge("block.install_target.0").is_none());
    for number in ["block.0", "block.part.0", "block.part.1", "block.1"] {
        assert!(badge(number).is_none(), "{number}: a partition has no number");
    }
    assert!(badge("block").is_none());
    assert_eq!(badge("time"), Some((key::TIME, 0)));
    assert!(badge("time.0").is_none());
}

/// The short form is controller 0, so a one-controller board's row means what it meant. The same pin on two controllers is two badges.
/// **Canary.** `badge-without-controller-canary` (the badge is stamped without the controller): `gpio.1.3` names controller 0's pin 3 and the second line goes red.
#[test]
fn a_gpio_badge_names_its_controller() {
    use azos_devif::gpio;
    let badge = |t: &str| parse_target(t).map(|(i, b)| (i.key, b));
    assert_eq!(badge("gpio.0.17"), badge("gpio.17"));
    assert_ne!(badge("gpio.1.3"), badge("gpio.3"), "controller 1's pin 3 is not controller 0's");
    assert_eq!(badge("gpio.1.3"), Some((key::GPIO, gpio::badge(1, 3))));
    assert_eq!(gpio::unbadge(gpio::badge(1, 3)), (1, 3));
    assert_eq!(badge("gpio.0x2.0x10").map(|b| gpio::unbadge(b.1)), Some((2, 16)));
}

/// Neighbouring lines are one badge, one line spelled as a range is that line, and no range leaves its controller.
#[test]
fn gpio_range_names_neighbouring_lines() {
    use azos_devif::gpio;
    let lines = |t: &str| parse_target(t).and_then(|(_, b)| gpio::lines(b));
    assert_eq!(lines("gpio.1.4-7"), Some((1, 4, 4)));
    assert_eq!(lines("gpio.0-31"), Some((0, 0, 32)));
    assert_eq!(lines("gpio.1.255"), Some((1, 255, 1)));
    assert_eq!(parse_target("gpio.1.4-4").map(|t| t.1), parse_target("gpio.1.4").map(|t| t.1));
    for bad in ["gpio.7-4", "gpio.0-32", "gpio.60-64", "gpio.1.250-256", "gpio.1.4-", "gpio.1.-4", "gpio.1.1-2-3", "gpio.0-1.3"] {
        assert_eq!(lines(bad), None, "{bad}");
    }
    assert_eq!(gpio::lines(32 << 16), None);
}

/// Mutation: give the serial number's length and kind one byte (the last four letters of a full serial are lost).
#[test]
fn blank_disk_round_trips() {
    use azos_devif::block::{BlankDisk, BLANK_ID_WWN};
    let d = BlankDisk { name: u64::MAX - 1, at: 0x18 | 7 << 32, id: core::array::from_fn(|i| i as u8 + 1), id_kind: BLANK_ID_WWN, id_len: 20, block_shift: 12, sectors: 1 << 40 };
    let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let mut w = Writer::new(&mut m);
    Out::ok(d).put(&mut w);
    w.finish();
    let mut r = Reader::new(&m);
    assert_eq!(<Out<BlankDisk> as Wire>::get(&mut r), Out::ok(d));
    assert!(r.finish().is_ok());
}
