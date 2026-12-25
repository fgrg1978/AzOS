// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What accepted keyboards type while a code is on the trusted screen (`crates/drivers/input/src/vouch.rs`).

use super::vouch::{digits, Pause, PAUSE_MS, Question, Verdict, Vouch};
use azos_input_wire::event::{BTN_LEFT, BTN_RIGHT, EV_KEY, EV_REL, KEY_A, KEY_LEFTALT, KEY_RIGHTCTRL};

const KEY_4: u16 = 5;
const KEYPAD_7: u16 = 71;

fn stroke(k: &Vouch, code: u16) -> [bool; 3] {
    [1, 2, 0].map(|value| k.key(EV_KEY, code, value))
}

#[test]
fn chorded_digit_reaches_no_program() {
    let k = Vouch::new();
    // Held before the code came up, on whichever keyboard.
    assert!(!k.key(EV_KEY, KEY_RIGHTCTRL, 1) && !k.key(EV_KEY, KEY_LEFTALT, 1));
    k.watch(true);
    assert_eq!(stroke(&k, KEY_4), [true; 3], "press, repeat and release");
    assert_eq!(stroke(&k, KEY_A), [false; 3]);
    k.key(EV_KEY, KEY_LEFTALT, 0);
    assert_eq!(stroke(&k, KEYPAD_7), [false; 3], "Ctrl alone is a program's");
    assert!(!k.key(EV_REL, KEY_4, 1));
    assert!(k.take().eq([(b'4', true), (b'7', false)]));
    assert_eq!(k.take().count(), 0, "taken once");
}

/// A mouse works at once and a driver in ring 3 may speak for it, so no button is a person's word.
/// Mutation: take a code that is no digit for one.
#[test]
fn buttons_confirm_nothing() {
    let k = Vouch::new();
    k.watch(true);
    k.key(EV_KEY, KEY_RIGHTCTRL, 1);
    k.key(EV_KEY, KEY_LEFTALT, 1);
    for button in [BTN_LEFT, BTN_RIGHT] {
        assert_eq!(stroke(&k, button), [false; 3], "programs get it");
    }
    assert_eq!(k.take().count(), 0);
}

/// The code left the screen under a key that was down.
#[test]
fn release_follows_its_press() {
    let k = Vouch::new();
    k.watch(true);
    k.key(EV_KEY, KEY_RIGHTCTRL, 1);
    k.key(EV_KEY, KEY_LEFTALT, 1);
    assert!(k.key(EV_KEY, KEY_4, 1));
    k.watch(false);
    assert!(k.key(EV_KEY, KEY_4, 0));
    assert_eq!(stroke(&k, KEY_4), [false; 3], "no code, no digit kept");
    assert_eq!(k.take().count(), 0);
}

#[test]
fn last_six_digits_are_kept() {
    let k = Vouch::new();
    k.watch(true);
    for code in 2..=11 {
        k.key(EV_KEY, code, 1);
    }
    assert!(k.take().map(|e| e.0).eq(*b"567890"));
}

/// Canary `question-open-digits-canary`: the program that typed the code answers for the person.
/// Mutation: look at the time after the digits (a yes said too late counts).
#[test]
fn chorded_code_answers_yes() {
    assert_eq!(&digits(9_876_543_210), b"012345");
    let say = |digits: &[u8], on_purpose: bool, now: u64| {
        let mut q = Question::new(*b"407177", 1000);
        digits.iter().for_each(|&d| q.heard(d, on_purpose));
        q.verdict(now)
    };
    assert_eq!(say(b"407177", true, 999), Verdict::Yes);
    assert_eq!(say(b"99407177", true, 0), Verdict::Yes, "the last six count");
    assert_eq!(say(b"407177", true, 1000), Verdict::No, "too late");
    assert_eq!(say(b"4071770", true, 0), Verdict::Waiting);
    assert_eq!(say(b"407177", false, 0), Verdict::No, "a program read it");
    assert_eq!(say(b"", true, 0), Verdict::Waiting);
    let mut q = Question::new(*b"407177", 1000);
    for (i, d) in b"407177".iter().enumerate() {
        q.heard(*d, i % 2 == 0);
    }
    assert_eq!(q.verdict(0), Verdict::Waiting, "half of it each way");
}

/// Mutation: drop the doubling, or the reset after a yes.
#[test]
fn no_frees_the_screen() {
    let mut p = Pause::new();
    assert!(p.over(0));
    p.answered(false, 10);
    assert!(!p.over(PAUSE_MS + 9) && p.over(PAUSE_MS + 10));
    p.answered(false, 0);
    assert!(!p.over(2 * PAUSE_MS - 1) && p.over(2 * PAUSE_MS));
    (0..100).for_each(|_| p.answered(false, 0));
    assert!(p.over(PAUSE_MS << 10), "it is not for ever");
    p.answered(true, 0);
    assert!(p.over(0));
    p.answered(false, 0);
    assert!(p.over(PAUSE_MS));
}
