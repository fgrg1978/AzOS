// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device no signed row names waits for an administrator (Kconfig `USB_APPROVE`): what is read of it before the answer, and whom an answer reaches.

use azos_devif::outcome::{GONE, NO_RESOURCE};
use azos_usb::admit::{Admission, On, Reason, Row, MAX_ROWS};
use azos_usb::class::{Claim, Match};
use azos_usb::usbcore::Standing;

use crate::devices::{config_desc, ep, iface, keyboard, stick, DevRef};
use crate::harness::Rig;
use crate::mock::Config;

/// GET_DESCRIPTOR, the one request a waiting device is sent.
const GET_DESCRIPTOR: u8 = 6;

fn row(class: Option<u8>, allow: bool) -> Row {
    Row { port: None, vid: None, pid: None, class, allow, on: On::Any, bulk_only: false }
}

/// A machine with a keyboard that asks about devices, with drivers for mass storage (0), vendor interfaces (1) and HID (2).
fn asking(cfg: Config, rows: &[Row]) -> Rig {
    let mut a = Admission::with_default(false);
    rows.iter().for_each(|r| a.push(*r));
    let mut rig = Rig::with(cfg);
    rig.usb.set_admission(a);
    rig.usb.set_approval(true);
    rig.usb.set_keyboard(true, true);
    for class in [8, 0xff, 3] {
        rig.add_driver(Match::interface_class(class), true);
    }
    rig
}

fn plugged(rows: &[Row], dev: &DevRef) -> Rig {
    let mut rig = asking(Config::default(), rows);
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    rig
}

fn bound(rig: &Rig) -> [usize; 3] {
    [0, 1, 2].map(|i| rig.driver(i).attached.len())
}

fn standing(rig: &Rig, dev: &DevRef) -> Standing {
    rig.usb.device(rig.slot_of(dev)).expect("device").standing()
}

fn claim(rig: &Rig, dev: &DevRef) -> Claim {
    rig.usb.claim_of(rig.usb.device(rig.slot_of(dev)).expect("device"))
}

#[test]
fn waiting_device_is_only_named() {
    let dev = stick();
    let rig = plugged(&[], &dev);
    assert_eq!(standing(&rig, &dev), Standing::Waiting);
    assert_eq!(bound(&rig), [0, 0, 0]);
    let d = dev.borrow();
    assert_eq!(d.configuration, 0, "no function of it works");
    assert!(d.out_log.is_empty(), "a disk was sent a command");
    assert!(d.requests.iter().all(|(setup, _)| setup[..2] == [0x80, GET_DESCRIPTOR]), "{:?}", d.requests);
    assert!(rig.usb.at_rest(), "it waits for a person, and the task sleeps");
}

#[test]
fn usb_approve_binds_the_device() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let c = claim(&rig, &dev);
    assert_eq!(rig.usb.answer(c, 3, true), Ok(()));
    assert_eq!(rig.usb.answer(c, 3, true), Err(NO_RESOURCE), "one answer");
    assert!(!rig.usb.at_rest());
    rig.settle();
    assert_eq!(standing(&rig, &dev), Standing::Approved { by: 3 });
    assert_eq!(bound(&rig), [1, 1, 0]);
    assert_eq!(dev.borrow().configuration, 1);
}

#[test]
fn refused_device_stays_refused() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let c = claim(&rig, &dev);
    assert_eq!(rig.usb.answer(c, 3, false), Ok(()));
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Refused, [0, 0, 0]));
    assert_eq!(rig.usb.answer(c, 3, true), Err(NO_RESOURCE));
}

/// The answer is for the plug it was asked about: the same stick plugged in again is asked about again.
#[test]
fn answer_after_unplug_finds_nobody() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let old = claim(&rig, &dev);
    rig.hw.detach_root(1);
    rig.settle();
    assert_eq!(rig.usb.answer(old, 3, true), Err(GONE));
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    assert_eq!(rig.usb.answer(old, 3, true), Err(GONE), "the slot number came back, the device did not");
    // It leaves after the yes and before it was read again.
    let c = claim(&rig, &dev);
    assert_eq!(rig.usb.answer(c, 3, true), Ok(()));
    rig.service();
    rig.hw.detach_root(1);
    rig.settle();
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
}

#[test]
fn approval_ends_at_unplug() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let c = claim(&rig, &dev);
    rig.usb.answer(c, 3, true).unwrap();
    rig.settle();
    rig.hw.detach_root(1);
    rig.settle();
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [1, 1, 0]));
}

#[test]
fn answer_reaches_one_twin() {
    let (one, two) = (stick(), stick());
    let mut rig = plugged(&[], &one);
    rig.hw.attach_root(2, two.clone());
    rig.settle();
    let c = claim(&rig, &two);
    assert_ne!(claim(&rig, &one), c);
    rig.usb.answer(c, 1, true).unwrap();
    rig.settle();
    assert_eq!(standing(&rig, &one), Standing::Waiting);
    assert_eq!(standing(&rig, &two), Standing::Approved { by: 1 });
    assert_eq!((one.borrow().configuration, two.borrow().configuration), (0, 1));
}

/// It showed a disk to the person, and is a keyboard once it was approved.
#[test]
fn changed_device_is_refused() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let c = claim(&rig, &dev);
    let other = keyboard().borrow().config.clone();
    dev.borrow_mut().config = other;
    rig.usb.answer(c, 1, true).unwrap();
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Refused, [0, 0, 0]));
    assert_eq!(dev.borrow().configuration, 0);
}

/// Waiting devices hold every slot: one more changes nothing for them, and an answer needs no slot of its own.
#[test]
fn full_table_keeps_waiting_devices() {
    let devs = [stick(), stick(), stick()];
    let mut rig = asking(Config { max_slots: 2, ..Config::default() }, &[]);
    for (i, d) in devs.iter().enumerate() {
        rig.hw.attach_root(i + 1, d.clone());
        rig.settle();
    }
    assert_eq!(rig.usb.devices().count(), 2);
    assert_eq!((devs[2].borrow().configuration, bound(&rig)), (0, [0, 0, 0]));
    let c = claim(&rig, &devs[0]);
    rig.usb.answer(c, 1, true).unwrap();
    rig.settle();
    assert_eq!(standing(&rig, &devs[0]), Standing::Approved { by: 1 });
    assert_eq!(standing(&rig, &devs[1]), Standing::Waiting);
}

/// A stick that is a keyboard too.
fn stick_that_types() -> DevRef {
    let dev = stick();
    let disk = iface(0, 8, 6, 0x50, vec![ep(0x81, 2, 512, 0), ep(0x02, 2, 512, 0)]);
    dev.borrow_mut().config = config_desc(1, &[disk, iface(1, 3, 1, 1, vec![ep(0x83, 3, 8, 4)])]);
    dev
}

/// The rows admit everything here. What works when the containment begins goes on, also over a reset of the controller. Mutants
/// `usb-contained-named-works`, `usb-contained-keyboard-refused`, `usb-contained-working-dropped`, `usb-contained-refused-returns`.
#[test]
fn contained_machine_admits_only_keyboards() {
    let (working, late, typing) = (stick(), stick(), stick_that_types());
    let mut rig = plugged(&[row(None, true)], &working);
    rig.usb.set_contained(true);
    rig.settle();
    assert_eq!((bound(&rig), rig.driver(0).detached.len()), ([1, 1, 0], 0));
    rig.hw.attach_root(2, late.clone());
    rig.settle();
    assert_eq!((bound(&rig), rig.usb.last_refusal().map(|r| r.reason)), ([1, 1, 0], Some(Reason::Contained)));
    rig.hw.attach_root(3, typing.clone());
    rig.settle();
    assert_eq!(bound(&rig), [1, 1, 1], "its keyboard alone");
    rig.hw.raise_hse();
    rig.settle();
    assert_eq!((rig.hw.hc_resets(), bound(&rig)), (2, [2, 2, 2]), "each is what it was");
    rig.usb.set_contained(false);
    rig.hw.detach_root(2);
    rig.settle();
    rig.hw.attach_root(2, late);
    rig.settle();
    assert_eq!(bound(&rig), [3, 3, 2]);
}

/// Mutant `usb-contained-changed-stays`.
#[test]
fn changed_device_has_not_stayed() {
    let dev = stick();
    let mut rig = plugged(&[row(None, true)], &dev);
    rig.usb.set_contained(true);
    let other = stick_that_types().borrow().config.clone();
    dev.borrow_mut().config = other;
    rig.hw.raise_hse();
    rig.settle();
    assert_eq!(bound(&rig), [1, 1, 1], "a keyboard now, and its disk is not the one that worked");
}

/// Nobody can say yes, so the code decides, also beside the machine's keyboard. Mutants `usb-contained-keyboard-waits`,
/// `usb-contained-row-ignored`.
#[test]
fn contained_machine_asks_waiting_keyboards() {
    let (dev, disk) = (stick_that_types(), stick());
    let mut rig = plugged(&[], &dev);
    rig.hw.attach_root(2, disk.clone());
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
    rig.usb.set_contained(true);
    assert!(!rig.usb.at_rest());
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::OnlyKeyboard, [0, 0, 1]), "its disk stays out");
    assert_eq!(standing(&rig, &disk), Standing::Waiting);
    // No code can be shown.
    let mut rig = plugged(&[], &dev);
    rig.usb.set_keyboard(true, false);
    rig.usb.set_contained(true);
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
    // A row refuses its keyboard, and it waits for what else it does.
    let mut rig = plugged(&[row(Some(3), false)], &dev);
    rig.usb.set_contained(true);
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
}

/// A row that refuses is the machine's word, and so may be one that did not fit.
#[test]
fn refusing_rows_are_not_asked() {
    let dev = stick();
    let rig = plugged(&[row(None, false)], &dev);
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::ByRow, [0, 0, 0]));
    let rig = plugged(&[row(Some(9), true); MAX_ROWS + 1], &stick());
    assert!(rig.usb.devices().all(|d| d.standing() == Standing::ByRow));
    // Refused by a row for one function: a yes does not give it back.
    let mut rig = plugged(&[row(Some(8), false)], &dev);
    let c = claim(&rig, &dev);
    rig.usb.answer(c, 1, true).unwrap();
    rig.settle();
    assert_eq!(bound(&rig), [0, 1, 0]);
}

/// With no keyboard nobody could answer: it goes to the driver, whose gate asks for the code.
#[test]
fn only_keyboard_is_not_asked() {
    let dev = keyboard();
    let mut rig = plugged(&[], &dev);
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
    // The machine's keyboard was unplugged, and no code can be shown.
    rig.usb.set_keyboard(false, false);
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::Waiting, [0, 0, 0]));
    rig.usb.set_keyboard(false, true);
    assert!(!rig.usb.at_rest());
    rig.settle();
    assert_eq!((standing(&rig, &dev), bound(&rig)), (Standing::OnlyKeyboard, [0, 0, 1]));
    // A disk is no keyboard.
    let disk = stick();
    rig.hw.attach_root(2, disk.clone());
    rig.settle();
    assert_eq!(standing(&rig, &disk), Standing::Waiting);
}

/// What the view `inspect.usb` says of a device, read back from its tree.
struct Shown {
    claim: u64,
    standing: u64,
    functions: String,
    maker: String,
    name: String,
}

fn shown(rig: &mut Rig, dev: &DevRef) -> Shown {
    use azos_inspect::{Class, NodeId, Reader, Region, Value, Writer};
    let (slot, c) = (rig.slot_of(dev), claim(rig, dev));
    rig.lister.0.tell(c, rig.usb.device(slot).unwrap());
    let words: Vec<_> = (0..(64 * 1024) / 8).map(|_| std::sync::atomic::AtomicU64::new(0)).collect();
    let region = Region::from_atomics(&words);
    let w = Writer::init(region, Class::Public).unwrap();
    let mut tree = None;
    w.rebuild(|b| {
        tree = Some(azos_usb::listing::build_names(b, NodeId::ROOT, |_| false)?);
        Ok(())
    })
    .unwrap();
    assert_eq!(azos_usb::listing::refresh_names(&w, &tree.unwrap(), &rig.lister.0), 0);
    let r = Reader::open(region, Class::Public).unwrap();
    let read = |what: &str| r.read(r.lookup(&format!("usb/hc0/dev{}/{what}", slot - 1)).unwrap().unwrap()).unwrap();
    let number = |what: &str| match read(what) {
        Value::U64(v) => v,
        _ => panic!("{what} is not a number"),
    };
    let text = |what: &str| match read(what) {
        Value::Str(s) => s.as_str().to_string(),
        _ => panic!("{what} is not text"),
    };
    Shown { claim: number("claim"), standing: number("standing"), functions: text("functions"), maker: text("maker"), name: text("name") }
}

/// It says it is a disk of a known maker, its device descriptor names no class, and its keyboard is the last interface.
#[test]
fn hidden_keyboard_is_shown_first() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    assert_eq!(shown(&mut rig, &dev).functions, "storage, other");
    let dev = stick_that_types();
    let mut rig = plugged(&[], &dev);
    assert_eq!(standing(&rig, &dev), Standing::Waiting);
    assert_eq!(shown(&mut rig, &dev).functions, "keyboard, storage");
}

#[test]
fn every_function_is_named() {
    let dev = stick();
    let one = |i: u8, (class, sub, proto): (u8, u8, u8)| iface(i, class, sub, proto, vec![]);
    let all = [(1, 1, 0), (0x0e, 1, 0), (8, 6, 0x50), (2, 6, 0), (2, 2, 1), (3, 0, 0), (3, 1, 1), (7, 1, 2)];
    dev.borrow_mut().config = config_desc(1, &std::array::from_fn::<_, 8, _>(|i| one(i as u8, all[i])));
    let mut rig = plugged(&[], &dev);
    assert_eq!(shown(&mut rig, &dev).functions, "keyboard, input that may type, serial port, network, storage, camera, audio, other");
}

/// The view that a person is asked from says what the device calls itself while it waits, and forgets it with the answer.
///
/// Mutants `usb-waiting-unnamed`, `usb-view-unnamed`.
#[test]
fn waiting_device_shows_its_name() {
    let dev = stick();
    let mut rig = plugged(&[], &dev);
    let (slot, c) = (rig.slot_of(&dev), claim(&rig, &dev));
    let lister = &mut rig.lister.0;
    let d = rig.usb.device(slot).unwrap();
    assert!(lister.tell(c, d));
    assert!(!lister.tell(c, d), "said once");
    let r = lister.rows()[slot as usize - 1];
    assert_eq!((r.standing, r.claim, r.maker.as_str(), r.name.as_str()), (Standing::Waiting.code(), c.0, "SanDisk", "Cruzer Blade"));
    let s = shown(&mut rig, &dev);
    assert_eq!((s.standing, s.claim, s.maker.as_str(), s.name.as_str()), (Standing::Waiting.code() as u64, c.0, "SanDisk", "Cruzer Blade"));
    rig.usb.answer(c, 1, true).unwrap();
    rig.settle();
    rig.lister.0.tell(c, rig.usb.device(slot).unwrap());
    let r = rig.lister.0.rows()[slot as usize - 1];
    assert_eq!((r.standing, r.claim, r.name.as_str()), (3, 0, ""));
    let s = shown(&mut rig, &dev);
    assert_eq!((s.standing, s.claim, s.maker.as_str(), s.name.as_str()), (3, 0, "", ""));
}
