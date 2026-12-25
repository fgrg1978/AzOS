// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A keyboard plugged in after boot, over the xHCI mock, with the driver in the kernel and in ring 3.

use azos_input_wire::event::*;
use azos_usb::admit::{Admission, Reason, Row};
use azos_usb::confirm::{Code, Gate, Kind, RootPort, Standing, Subject, DIGITS, LOCK_MS, TRIES};
use azos_usb::usbcore::Standing as Admitted;
use azos_usb::Claim;
use azos_usb_tests::devices::*;

use crate::driver::all_records;
use crate::fixtures::*;
use crate::ring3::{device, keyboard_with_descriptor, Direct, Place, Ring3, Screen};

const BOOT_MS: u64 = azos_limits::USB_HID_BOOT_MS;
const CONFIRM_MS: u64 = azos_limits::USB_HID_CONFIRM_S as u64 * 1000;
const USAGE_ENTER: u8 = 0x28;
const USAGE_A: u8 = 4;
const CTRL: u8 = 1;
const CTRL_ALT: u8 = 1 | 4;

/// The machine is up and nothing was plugged in.
fn after_boot<P: Place>() -> P {
    let mut b = P::gated();
    b.run(BOOT_MS + 1);
    b
}

fn plug<P: Place>(b: &mut P, port: usize, pid: u16) -> DevRef {
    let kb = keyboard_with_descriptor(0x7777, pid);
    b.hw().attach_root(port, kb.clone());
    b.run(600);
    kb
}

fn press<P: Place>(b: &mut P, kb: &DevRef, ep: usize, modifiers: u8, usage: u8) {
    b.hw().inject_in(kb, ep, &[modifiers, 0, usage, 0, 0, 0, 0, 0]);
    b.run(15);
    b.hw().inject_in(kb, ep, &[0; 8]);
    b.run(15);
}

fn usage(digit: u8) -> u8 {
    if digit == b'0' { 0x27 } else { 0x1e + digit - b'1' }
}

fn type_code<P: Place>(b: &mut P, kb: &DevRef, code: [u8; DIGITS]) {
    for d in code {
        press(b, kb, 1, 0, usage(d));
    }
    press(b, kb, 1, 0, USAGE_ENTER);
}

fn wrong(code: [u8; DIGITS]) -> [u8; DIGITS] {
    code.map(|d| if d == b'9' { b'0' } else { d + 1 })
}

fn shown<P: Place>(b: &mut P) -> Option<[u8; DIGITS]> {
    b.with_desk(|d| d.screen.shown)
}

/// Whether an `a` typed on `kb` comes out.
fn types<P: Place>(b: &mut P, kb: &DevRef) -> bool {
    let before = b.events().len();
    press(b, kb, 1, 0, USAGE_A);
    let new = b.events()[before..].to_vec();
    assert!(new.is_empty() || new.iter().map(|e| (e.2, e.3)).eq([(KEY_A, 1), (KEY_A, 0)]), "{new:?}");
    !new.is_empty()
}

/// What the code's records say of the device. Tests share the ring, so each test and placement has its own ids.
fn reasons(vid_pid: u32) -> Vec<u64> {
    all_records(vid_pid).iter().map(|r| r.n[2]).filter(|&r| r >= Reason::AwaitingConfirm as u64).collect()
}

fn first_at_boot<P: Place>() {
    let mut b = P::gated();
    let kb = plug(&mut b, 1, 0x01);
    assert!(types(&mut b, &kb));
    assert_eq!(b.with_desk(|d| d.screen.challenges), 0);
    assert!(reasons(0x7777_0001).iter().all(|&r| r == Reason::FirstAtBoot as u64));
}

fn second_at_boot<P: Place>() {
    let mut b = P::gated();
    let (first, second) = (keyboard_with_descriptor(0x7777, 2), keyboard_with_descriptor(0x7777, 3));
    b.hw().attach_root(1, first.clone());
    b.hw().attach_root(2, second.clone());
    b.run(600);
    assert!(!types(&mut b, &second));
    assert!(types(&mut b, &first));
    assert!(shown(&mut b).is_some());
}

fn silent_until_code<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x04);
    let code = shown(&mut b).expect("a code is on the screen");
    // A modifier under a letter: neither leaves the guard.
    press(&mut b, &kb, 1, CTRL, USAGE_A);
    assert!(!types(&mut b, &kb));
    type_code(&mut b, &kb, code);
    assert!(b.events().is_empty(), "{:?}", b.events());
    assert!(shown(&mut b).is_none(), "the code left the screen");
    assert!(types(&mut b, &kb));
}

fn enter_does_not_repeat<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x05);
    for d in shown(&mut b).unwrap() {
        press(&mut b, &kb, 1, 0, usage(d));
    }
    b.hw().inject_in(&kb, 1, &[0, 0, USAGE_ENTER, 0, 0, 0, 0, 0]);
    b.run(azos_limits::USB_HID_REPEAT_DELAY_MS + 200);
    assert!(shown(&mut b).is_none());
    assert!(b.events().is_empty(), "{:?}", b.events());
}

fn no_screen<P: Place>() {
    let mut b: P = after_boot();
    b.with_desk(|d| d.screen.works = false);
    let kb = plug(&mut b, 1, 0x06);
    assert!(!types(&mut b, &kb));
    assert_eq!(b.with_desk(|d| d.gate.refused), 1);
    assert!(reasons(0x7777_0006).iter().all(|&r| r == Reason::CannotAsk as u64));
}

fn another_keyboard<P: Place>() {
    let mut b = P::gated();
    let accepted = plug(&mut b, 1, 0x07);
    b.run(BOOT_MS);
    let kb = plug(&mut b, 2, 0x08);
    let code = shown(&mut b).unwrap();
    // More often than a wrong code is forgiven: a program saw each one, and none counts as an attempt.
    let mut code = code;
    for _ in 0..=TRIES {
        type_code(&mut b, &accepted, code);
        let next = shown(&mut b).expect("a new code");
        assert_ne!(code, next);
        type_code(&mut b, &accepted, wrong(next));
        assert_eq!(shown(&mut b), Some(next), "other digits change nothing");
        code = next;
    }
    assert!(!types(&mut b, &kb), "digits alone let it in");
    assert_eq!(b.with_desk(|d| d.gate.refused), 0);
    // With Ctrl and Alt held it is on purpose, and the digits reach no program.
    let before = b.events().len();
    for d in code {
        press(&mut b, &accepted, 1, CTRL_ALT, usage(d));
    }
    assert!(b.events()[before..].iter().all(|e| matches!(e.2, KEY_LEFTCTRL | KEY_LEFTALT)));
    assert!(types(&mut b, &kb));
    assert!(shown(&mut b).is_none());
}

fn on_the_wrong_device<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x2a);
    let waiting = plug(&mut b, 2, 0x2b);
    let code = shown(&mut b).unwrap();
    type_code(&mut b, &waiting, code);
    let next = shown(&mut b).expect("one attempt less, and a new code");
    assert_ne!(code, next);
    type_code(&mut b, &kb, code);
    assert!(!types(&mut b, &kb) && !types(&mut b, &waiting), "a burned code lets nobody in");
    // The attempts are of the port the code was typed behind: those of port 2 end, and port 1 is still asked.
    for _ in 1..TRIES {
        let burned = shown(&mut b).unwrap();
        type_code(&mut b, &waiting, burned);
    }
    assert_eq!(b.with_desk(|d| d.gate.refused), 0);
    let code = shown(&mut b).expect("still asked");
    type_code(&mut b, &kb, code);
    assert!(types(&mut b, &kb));
    assert!(shown(&mut b).is_none(), "port 2 is locked when its turn comes");
    assert_eq!(b.with_desk(|d| d.gate.refused), 1);
}

fn wrong_codes<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x09);
    for _ in 0..TRIES {
        let code = shown(&mut b).expect("a new code after a wrong one");
        type_code(&mut b, &kb, wrong(code));
    }
    assert!(shown(&mut b).is_none());
    assert_eq!(b.with_desk(|d| (d.screen.challenges, d.gate.refused)), (TRIES as u64, 1), "each code is used once");
    // The port gets no code until its lock ends, whatever is plugged into it. Another port is not held up.
    b.hw().detach_root(1);
    b.run(300);
    plug(&mut b, 1, 0x0a);
    assert!(shown(&mut b).is_none());
    let mine = plug(&mut b, 2, 0x0b);
    assert_eq!(b.with_desk(|d| d.screen.at), Some(RootPort { controller: 0, port: 2 }));
    let code = shown(&mut b).expect("another port is asked");
    type_code(&mut b, &mine, code);
    assert!(types(&mut b, &mine));
    b.hw().detach_root(1);
    b.run(LOCK_MS);
    plug(&mut b, 1, 0x0c);
    assert!(shown(&mut b).is_some());
}

fn replug<P: Place>() {
    let mut b: P = after_boot();
    for n in 0..TRIES {
        let kb = plug(&mut b, 1, 0x10 + n as u16);
        let code = shown(&mut b).expect("asked");
        type_code(&mut b, &kb, wrong(code));
        assert_eq!(b.with_desk(|d| d.gate.refused), (n + 1 == TRIES) as u32, "the third wrong code, though its first on this plug");
        b.hw().detach_root(1);
        b.run(300);
        assert!(shown(&mut b).is_none(), "an unplugged keyboard leaves no code on the screen");
    }
}

fn plugged_again<P: Place>() {
    let mut b = P::gated();
    plug(&mut b, 1, 0x20);
    b.hw().detach_root(1);
    b.run(300);
    let again = plug(&mut b, 1, 0x20);
    assert!(shown(&mut b).is_some());
    assert!(!types(&mut b, &again));
}

fn runs_out<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x21);
    let code = shown(&mut b).unwrap();
    assert!(!b.with_desk(|d| d.gate.at_rest()), "the question ends by itself");
    b.run(CONFIRM_MS + 1);
    assert!(shown(&mut b).is_none());
    assert!(b.with_desk(|d| d.gate.at_rest()));
    type_code(&mut b, &kb, code);
    assert!(!types(&mut b, &kb));
}

fn every_interface<P: Place>() {
    let mut b: P = after_boot();
    let ifaces = [iface(0, 3, 0, 0, vec![ep(0x81, 3, 8, 10)]), iface(1, 3, 1, 1, vec![ep(0x82, 3, 8, 10)])];
    let kb = device(0x7777, 0x22, &ifaces);
    kb.borrow_mut().report_descs.push((0, BOOT_KEYBOARD.to_vec()));
    kb.borrow_mut().report_descs.push((1, BOOT_KEYBOARD.to_vec()));
    b.hw().attach_root(1, kb.clone());
    b.run(600);
    assert_eq!(b.with_desk(|d| d.screen.challenges), 1);
    // The code comes from the second interface.
    for u in shown(&mut b).unwrap().map(usage).into_iter().chain([USAGE_ENTER]) {
        press(&mut b, &kb, 2, 0, u);
    }
    assert!(types(&mut b, &kb), "the first interface types");
}

fn late_mouse<P: Place>() {
    let mut b: P = after_boot();
    let mouse = device(0x7777, 0x23, &[iface(0, 3, 1, 2, vec![ep(0x81, 3, 8, 10)])]);
    mouse.borrow_mut().report_descs.push((0, BOOT_MOUSE.to_vec()));
    b.hw().attach_root(1, mouse.clone());
    b.run(600);
    b.hw().inject_in(&mouse, 1, &[1, 5, 0]);
    b.run(30);
    assert_eq!(b.with_desk(|d| d.screen.challenges), 0);
    assert!(b.events().iter().any(|e| (e.1, e.2) == (EV_REL, REL_X)) && b.events().iter().any(|e| e.2 == BTN_LEFT));
}

fn over_a_reset<P: Place>() {
    let mut b: P = after_boot();
    let kb = plug(&mut b, 1, 0x24);
    let code = shown(&mut b).unwrap();
    type_code(&mut b, &kb, code);
    b.hw().raise_hse();
    b.run(600);
    assert!(types(&mut b, &kb), "it never left its port");
    assert_eq!(b.with_desk(|d| d.screen.challenges), 1);
}

fn swapped_before<P: Place>() {
    let mut b = P::gated();
    plug(&mut b, 1, 0x25);
    b.hw().raise_hse();
    b.hw().detach_root(1);
    let clone = plug(&mut b, 1, 0x25);
    assert!(!types(&mut b, &clone));
    assert!(shown(&mut b).is_some());
}

fn swapped_after<P: Place>() {
    let mut b = P::gated();
    let kb = plug(&mut b, 1, 0x26);
    // It comes back from the reset and answers nothing, so its port waits for the next attempt.
    kb.borrow_mut().nak_requests.push((0x80, 6));
    b.hw().raise_hse();
    b.run(100);
    b.hw().detach_root(1);
    let clone = plug(&mut b, 1, 0x26);
    b.run(4_000);
    assert!(!types(&mut b, &clone));
    assert!(shown(&mut b).is_some());
}

fn behind_a_hub<P: Place>() {
    let mut b = P::gated();
    let h = hub_device(false, 4, 3, false);
    let kb = keyboard_with_descriptor(0x7777, 0x27);
    b.hw().attach_root(1, h.clone());
    b.hw().hub_attach(&h, 1, kb.clone());
    b.run(1_500);
    assert!(types(&mut b, &kb));
    b.hw().raise_hse();
    b.run(4_000);
    assert!(!types(&mut b, &kb), "nobody can tell whether it left its hub");
    assert!(shown(&mut b).is_some());
}

fn naming_row<P: Place>() {
    let mut b: P = after_boot();
    let mut rows = Admission::with_default(false);
    rows.push(Row { port: None, vid: Some(0x7777), pid: Some(0x28), class: Some(3), allow: true, on: azos_usb::admit::On::Any, bulk_only: false });
    rows.push(Row { port: None, vid: None, pid: None, class: Some(3), allow: true, on: azos_usb::admit::On::Any, bulk_only: false });
    b.with_usb(|u| u.set_admission(rows));
    let presenter = plug(&mut b, 1, 0x28);
    assert!(types(&mut b, &presenter));
    let other = plug(&mut b, 2, 0x29);
    assert!(!types(&mut b, &other));
    assert!(shown(&mut b).is_some());
}

fn row(pid: u16) -> Row {
    Row { port: None, vid: Some(0x7777), pid: Some(pid), class: Some(3), allow: true, on: azos_usb::admit::On::Any, bulk_only: false }
}

/// A machine at boot whose signed rows name the keyboard `listed` and nothing else. It asks about other devices.
fn asking<P: Place>(listed: u16) -> P {
    let mut b = P::gated();
    let mut rows = Admission::with_default(false);
    rows.push(row(listed));
    b.with_usb(|u| {
        u.set_admission(rows);
        u.set_approval(true);
    });
    b
}

/// The device `pid`: how the core admitted it, and its name for an answer.
fn found<P: Place>(b: &mut P, pid: u16) -> (Admitted, Claim) {
    b.with_usb(|u| u.devices().find(|d| d.vid_pid() == 0x7777_0000 | pid as u32).map(|d| (d.standing(), u.claim_of(d)))).expect("device")
}

fn approve<P: Place>(b: &mut P, pid: u16) {
    let (standing, claim) = found(b, pid);
    assert_eq!(standing, Admitted::Waiting);
    b.with_usb(|u| u.answer(claim, 1, true)).unwrap();
    b.run(600);
}

fn unlisted_at_boot<P: Place>() {
    let mut b: P = asking(0x30);
    let kb = plug(&mut b, 1, 0x31);
    assert!(!types(&mut b, &kb), "present at boot, and still silent");
    let code = shown(&mut b).expect("a code is on the screen");
    type_code(&mut b, &kb, code);
    assert!(types(&mut b, &kb));
    assert!(reasons(0x7777_0031).iter().all(|&r| r != Reason::FirstAtBoot as u64));
}

fn unlisted_ignores_code<P: Place>() {
    let mut b: P = asking(0x32);
    let kb = plug(&mut b, 1, 0x33);
    b.run(CONFIRM_MS + 1);
    assert!(!types(&mut b, &kb));
    assert_eq!((shown(&mut b), b.with_desk(|d| d.gate.refused)), (None, 1));
    let (standing, claim) = found(&mut b, 0x33);
    assert_eq!(standing, Admitted::OnlyKeyboard, "the screen showed the code");
    assert!(b.with_usb(|u| u.answer(claim, 1, true)).is_err(), "nothing waits");
}

/// A machine with a serial line and no trusted screen, whose code nobody types on the keyboard `pid`.
fn serial_only<P: Place>(listed: u16, pid: u16) -> (P, DevRef) {
    let mut b: P = asking(listed);
    b.with_desk(|d| d.screen.serial = true);
    let kb = plug(&mut b, 1, pid);
    assert!(shown(&mut b).is_some(), "the serial line shows a code");
    b.run(CONFIRM_MS + 1);
    (b, kb)
}

fn serial_then_approved<P: Place>() {
    let (mut b, kb): (P, _) = serial_only(0x40, 0x41);
    assert_eq!((found(&mut b, 0x41).0, b.running(), b.pipes_in_use()), (Admitted::Waiting, 0, 0));
    assert_eq!(b.with_usb(|u| u.devices().count()), 1);
    let asked = kb.borrow().requests.len();
    b.run(CONFIRM_MS + 1);
    assert_eq!(kb.borrow().requests.len(), asked, "nothing is read from it");
    assert_eq!((found(&mut b, 0x41).0, b.with_desk(|d| d.screen.challenges)), (Admitted::Waiting, 1), "no second code");
    approve(&mut b, 0x41);
    assert!(types(&mut b, &kb));
    assert_eq!(b.with_desk(|d| d.screen.challenges), 1, "the answer replaces the code");
}

fn serial_then_refused<P: Place>() {
    let (mut b, _kb): (P, _) = serial_only(0x42, 0x43);
    let (standing, claim) = found(&mut b, 0x43);
    assert_eq!(standing, Admitted::Waiting);
    b.with_usb(|u| u.answer(claim, 1, false)).unwrap();
    b.run(600);
    assert_eq!((found(&mut b, 0x43).0, b.running()), (Admitted::Refused, 0));
    assert!(reasons(0x7777_0043).iter().all(|&r| r != Reason::Approved as u64));
}

fn serial_wrong_code<P: Place>() {
    let mut b: P = asking(0x44);
    b.with_desk(|d| d.screen.serial = true);
    let kb = plug(&mut b, 1, 0x45);
    let code = shown(&mut b).unwrap();
    type_code(&mut b, &kb, wrong(code));
    b.run(CONFIRM_MS + 1);
    assert_eq!((found(&mut b, 0x45).0, shown(&mut b)), (Admitted::OnlyKeyboard, None), "a wrong code is not a missing one");
}

fn unlisted_no_screen<P: Place>() {
    let mut b: P = asking(0x34);
    b.with_desk(|d| d.screen.works = false);
    let kb = plug(&mut b, 1, 0x35);
    assert_eq!((found(&mut b, 0x35).0, b.running()), (Admitted::Waiting, 0), "no driver has it");
    approve(&mut b, 0x35);
    assert!(types(&mut b, &kb), "nobody could read a code to type");
}

fn unlisted_beside_listed<P: Place>() {
    let mut b: P = asking(0x36);
    let (unlisted, listed) = (keyboard_with_descriptor(0x7777, 0x37), keyboard_with_descriptor(0x7777, 0x36));
    b.hw().attach_root(1, unlisted.clone());
    b.run(600);
    assert_eq!(found(&mut b, 0x37).0, Admitted::OnlyKeyboard, "it came first");
    b.hw().attach_root(2, listed.clone());
    b.run(600);
    assert!(!types(&mut b, &unlisted));
    assert!(types(&mut b, &listed));
    assert_eq!(b.with_desk(|d| d.screen.challenges), 1, "only the unlisted one is asked");
}

fn listed_at_boot<P: Place>() {
    let mut b: P = asking(0x38);
    let kb = plug(&mut b, 1, 0x38);
    assert!(types(&mut b, &kb));
    assert_eq!(b.with_desk(|d| d.screen.challenges), 0);
}

fn approved_types_code<P: Place>() {
    let mut b: P = asking(0x39);
    plug(&mut b, 1, 0x39);
    let kb = plug(&mut b, 2, 0x3a);
    approve(&mut b, 0x3a);
    assert!(!types(&mut b, &kb), "a yes is not the code");
    let code = shown(&mut b).expect("a code is on the screen");
    type_code(&mut b, &kb, code);
    assert!(types(&mut b, &kb));
}

/// How many records of `reason` the device has.
fn count(vid_pid: u32, reason: Reason) -> usize {
    reasons(vid_pid).iter().filter(|&&r| r == reason as u64).count()
}

#[test]
fn answer_recorded_before_unplug() {
    let mut b: Direct = asking(0x3b);
    plug(&mut b, 1, 0x3b);
    plug(&mut b, 2, 0x3c);
    let (standing, claim) = found(&mut b, 0x3c);
    assert_eq!(standing, Admitted::Waiting);
    b.with_usb(|u| u.answer(claim, 1, true)).unwrap();
    b.hw().detach_root(2);
    b.run(300);
    assert_eq!(b.running(), 1, "it was never let in");
    assert_eq!((count(0x7777_003c, Reason::Approved), count(0x7777_003c, Reason::ApprovalEnded)), (1, 1));
}

#[test]
fn answer_recorded_once() {
    let mut b: Direct = asking(0x3d);
    plug(&mut b, 1, 0x3d);
    plug(&mut b, 2, 0x3e);
    approve(&mut b, 0x3e);
    assert_eq!((b.running(), count(0x7777_003e, Reason::Approved)), (2, 1));
}

#[test]
fn unlisted_boot_keyboard_is_asked() {
    unlisted_at_boot::<Direct>();
    unlisted_at_boot::<Ring3>();
}

#[test]
fn unlisted_keyboard_refused_without_code() {
    unlisted_ignores_code::<Direct>();
    unlisted_ignores_code::<Ring3>();
}

#[test]
fn serial_code_missed_then_approved() {
    serial_then_approved::<Direct>();
    serial_then_approved::<Ring3>();
}

#[test]
fn serial_code_missed_then_refused() {
    serial_then_refused::<Direct>();
    serial_then_refused::<Ring3>();
}

#[test]
fn serial_wrong_code_stays_refused() {
    serial_wrong_code::<Direct>();
    serial_wrong_code::<Ring3>();
}

#[test]
fn unlisted_keyboard_waits_without_screen() {
    unlisted_no_screen::<Direct>();
    unlisted_no_screen::<Ring3>();
}

#[test]
fn listed_keyboard_beats_unlisted() {
    unlisted_beside_listed::<Direct>();
    unlisted_beside_listed::<Ring3>();
}

#[test]
fn listed_boot_keyboard_not_asked() {
    listed_at_boot::<Direct>();
    listed_at_boot::<Ring3>();
}

#[test]
fn approved_keyboard_types_the_code() {
    approved_types_code::<Direct>();
    approved_types_code::<Ring3>();
}

#[test]
fn first_boot_keyboard_not_asked() {
    first_at_boot::<Direct>();
    first_at_boot::<Ring3>();
}

#[test]
fn second_boot_keyboard_is_asked() {
    second_at_boot::<Direct>();
    second_at_boot::<Ring3>();
}

#[test]
fn late_keyboard_silent_until_code() {
    silent_until_code::<Direct>();
    silent_until_code::<Ring3>();
}

#[test]
fn entering_code_does_not_repeat() {
    enter_does_not_repeat::<Direct>();
    enter_does_not_repeat::<Ring3>();
}

#[test]
fn no_screen_refuses_late_keyboard() {
    no_screen::<Direct>();
    no_screen::<Ring3>();
}

#[test]
fn other_keyboard_cannot_confirm() {
    another_keyboard::<Direct>();
    another_keyboard::<Ring3>();
}

#[test]
fn code_on_wrong_device_burns() {
    on_the_wrong_device::<Direct>();
    on_the_wrong_device::<Ring3>();
}

#[test]
fn wrong_codes_refuse_and_lock() {
    wrong_codes::<Direct>();
    wrong_codes::<Ring3>();
}

#[test]
fn replug_keeps_the_attempts() {
    replug::<Direct>();
    replug::<Ring3>();
}

#[test]
fn trust_ends_with_the_plug() {
    plugged_again::<Direct>();
    plugged_again::<Ring3>();
}

#[test]
fn code_runs_out() {
    runs_out::<Direct>();
    runs_out::<Ring3>();
}

#[test]
fn one_code_serves_every_interface() {
    every_interface::<Direct>();
    every_interface::<Ring3>();
}

#[test]
fn late_mouse_is_not_asked() {
    late_mouse::<Direct>();
    late_mouse::<Ring3>();
}

#[test]
fn accepted_keyboard_survives_a_reset() {
    over_a_reset::<Direct>();
    over_a_reset::<Ring3>();
}

#[test]
fn swapped_before_reset_is_asked() {
    swapped_before::<Direct>();
    swapped_before::<Ring3>();
}

#[test]
fn swapped_after_reset_is_asked() {
    swapped_after::<Direct>();
    swapped_after::<Ring3>();
}

#[test]
fn hub_keyboard_asked_after_reset() {
    behind_a_hub::<Direct>();
    behind_a_hub::<Ring3>();
}

#[test]
fn naming_row_skips_the_code() {
    naming_row::<Direct>();
    naming_row::<Ring3>();
}

#[test]
fn code_digits_follow_random_number() {
    assert_eq!(Code::from_random(0).ascii(), b"000000");
    assert_eq!(Code::from_random(123_456).ascii(), b"654321");
    assert_eq!(Code::from_random(u64::MAX).ascii(), b"516155");
}

/// The console over a serial device has no keyboard to share a turn with.
#[test]
fn late_serial_console_is_asked() {
    let who = |n: u32| Subject { claim: Claim::new(1, 1, n), root_port: 1, vid_pid: 0x7778_0000 | n, triple: 0x0a_0000, before: None, named: false, unlisted: false, approved: false };
    let (mut g, mut screen) = (Gate::new(true), Screen { works: true, ..Screen::default() });
    g.seen(&who(1), 0);
    assert_eq!(g.meet(who(1).claim, Kind::Serial), Standing::Trusted);
    g.forget(who(1).claim);
    g.seen(&who(2), 1);
    assert_eq!(g.meet(who(2).claim, Kind::Serial), Standing::Asked, "one serial console at boot");
    g.tend(1, &mut screen);
    for b in screen.shown.unwrap().into_iter().chain([b'\r']) {
        g.text(who(2).claim, b);
    }
    g.tend(2, &mut screen);
    assert_eq!(g.meet(who(2).claim, Kind::Serial), Standing::Trusted);
    assert_eq!(g.meet(who(3).claim, Kind::Serial), Standing::Refused, "a device nobody announced");
}

/// Devices given to the gate without a driver: only the order they come in matters.
struct Bare {
    gate: Gate,
    screen: Screen,
    now_ms: u64,
}

impl Bare {
    fn new() -> Bare {
        let mut b = Bare { gate: Gate::new(true), screen: Screen { works: true, ..Screen::default() }, now_ms: 0 };
        b.pass(BOOT_MS + 1);
        b
    }

    fn pass(&mut self, ms: u64) {
        self.gate.tend(self.now_ms, &mut self.screen);
        self.now_ms += ms;
        self.gate.tend(self.now_ms, &mut self.screen);
    }

    fn come(&mut self, n: u32, root_port: u8) -> Claim {
        let claim = Claim::new(1, 1, n);
        self.gate.seen(&Subject { claim, root_port, vid_pid: 0x7779_0000 | n, triple: 0x03_0101, before: None, named: false, unlisted: false, approved: false }, self.now_ms);
        self.gate.meet(claim, Kind::Keyboard);
        self.pass(1);
        claim
    }

    fn leave(&mut self, claim: Claim) {
        self.gate.forget(claim);
        self.pass(1);
    }

    fn enter(&mut self, claim: Claim, code: [u8; DIGITS]) {
        for d in code.into_iter().chain([b'\r']) {
            self.gate.text(claim, d);
        }
        self.pass(1);
    }

    /// The port on the screen, 0 for none.
    fn asked(&self) -> u8 {
        self.screen.shown.and(self.screen.at).map_or(0, |at| at.port)
    }

    fn standing(&mut self, claim: Claim) -> Standing {
        self.gate.meet(claim, Kind::Keyboard)
    }
}

/// Two silent devices that leave and come back, turn about, are first in the table each time.
#[test]
fn silent_devices_do_not_jump() {
    let mut b = Bare::new();
    let (first, second) = (b.come(1, 1), b.come(2, 3));
    let mine = b.come(3, 2);
    b.leave(first);
    assert_eq!(b.asked(), 3);
    b.come(4, 1);
    b.leave(second);
    assert_eq!(b.asked(), 2, "a port that was asked waits for one that was not");
    b.enter(mine, b.screen.shown.unwrap());
    assert_eq!(b.standing(mine), Standing::Trusted);
    assert_eq!(b.asked(), 1);
}

#[test]
fn one_port_asks_in_order() {
    let mut b = Bare::new();
    let (first, second) = (b.come(1, 1), b.come(2, 1));
    let mine = b.come(3, 1);
    b.leave(first);
    b.come(4, 1);
    b.leave(second);
    b.enter(mine, b.screen.shown.unwrap());
    assert_eq!(b.standing(mine), Standing::Trusted, "behind one hub, whoever came first");
}

#[test]
fn time_out_passes_the_turn() {
    let mut b = Bare::new();
    let mute = b.come(1, 1);
    let mine = b.come(2, 2);
    assert_eq!(b.asked(), 1);
    b.pass(CONFIRM_MS);
    assert_eq!((b.standing(mute), b.asked()), (Standing::Refused, 2));
    b.enter(mine, b.screen.shown.unwrap());
    assert_eq!(b.standing(mine), Standing::Trusted);
}

/// More ports than the gate remembers: one with wrong codes is not the one forgotten.
#[test]
fn many_ports_clear_no_lock() {
    let mut b = Bare::new();
    let hostile = b.come(1, 1);
    for _ in 0..TRIES {
        b.enter(hostile, wrong(b.screen.shown.unwrap()));
    }
    assert_eq!(b.standing(hostile), Standing::Refused);
    b.leave(hostile);
    for port in 2..=60 {
        let passing = b.come(port as u32, port);
        assert_eq!(b.asked(), port);
        b.leave(passing);
    }
    let again = b.come(100, 1);
    assert_eq!((b.standing(again), b.asked()), (Standing::Refused, 0));
}

#[test]
fn prompt_names_the_port() {
    assert_eq!(RootPort { controller: 1, port: 12 }.to_string(), "USB 1, port 12");
}
