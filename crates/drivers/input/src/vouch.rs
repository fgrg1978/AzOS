// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The digits typed on accepted keyboards while a trusted screen shows a code (`azos_usb::confirm`), kept for the `usb` task.
//! Every keyboard driver shows its keys here before it delivers them. A digit typed with Ctrl and Alt held is the person's word for the new device, and no program gets it.
//! An installer's question about a disk is answered the same way ([`Question`]).
//! Called from interrupts: atomics only, no lock.

use azos_input_wire::event::{key_digit, EV_KEY, KEY_LEFTALT, KEY_LEFTCTRL, KEY_RIGHTALT, KEY_RIGHTCTRL};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// The one the drivers share.
pub static KEYS: Vouch = Vouch::new();

const CTRL: u32 = 0b0011;
const ALT: u32 = 0b1100;
/// Digit plus one, then whether it was typed on purpose.
const ENTRY_BITS: u32 = 5;
const ON_PURPOSE: u32 = 1 << 4;
/// As many digits as a code has.
const ENTRIES: u32 = 6;
/// Every digit key is below 96.
const WORDS: usize = 3;

pub struct Vouch {
    on: AtomicBool,
    /// Ctrl and Alt keys down, over every keyboard.
    held: AtomicU32,
    /// Digit keys whose press was kept from the programs: their repeats and their release are too.
    eaten: [AtomicU32; WORDS],
    /// The last digits, the newest in the low bits. 0 is no digit.
    typed: AtomicU32,
}

impl Vouch {
    pub const fn new() -> Vouch {
        Vouch { on: AtomicBool::new(false), held: AtomicU32::new(0), eaten: [const { AtomicU32::new(0) }; WORDS], typed: AtomicU32::new(0) }
    }

    /// Whether a code is on the screen.
    pub fn watch(&self, on: bool) {
        if self.on.swap(on, Ordering::AcqRel) != on {
            self.typed.store(0, Ordering::Release);
        }
    }

    /// One event of an accepted keyboard. `true`: it goes nowhere else.
    pub fn key(&self, ty: u16, code: u16, value: u32) -> bool {
        if ty != EV_KEY {
            return false;
        }
        let modifier = match code {
            KEY_LEFTCTRL => 1,
            KEY_RIGHTCTRL => 2,
            KEY_LEFTALT => 4,
            KEY_RIGHTALT => 8,
            _ => 0,
        };
        if modifier != 0 {
            if value == 0 {
                self.held.fetch_and(!modifier, Ordering::Relaxed);
            } else {
                self.held.fetch_or(modifier, Ordering::Relaxed);
            }
            return false;
        }
        let Some(digit) = key_digit(code) else { return false };
        let (word, bit) = (&self.eaten[code as usize / 32], 1 << (code % 32));
        if value != 1 {
            let was = if value == 0 { word.fetch_and(!bit, Ordering::Relaxed) } else { word.load(Ordering::Relaxed) };
            return was & bit != 0;
        }
        if !self.on.load(Ordering::Acquire) {
            return false;
        }
        let held = self.held.load(Ordering::Relaxed);
        let on_purpose = held & CTRL != 0 && held & ALT != 0;
        let entry = (digit - b'0' + 1) as u32 | if on_purpose { ON_PURPOSE } else { 0 };
        let keep = (1 << (ENTRY_BITS * ENTRIES)) - 1;
        let _ = self.typed.fetch_update(Ordering::AcqRel, Ordering::Acquire, |q| Some((q << ENTRY_BITS | entry) & keep));
        if on_purpose {
            word.fetch_or(bit, Ordering::Relaxed);
        }
        on_purpose
    }

    /// The digits typed since the last call, oldest first, and whether each was typed on purpose.
    pub fn take(&self) -> impl Iterator<Item = (u8, bool)> {
        let q = self.typed.swap(0, Ordering::AcqRel);
        (0..ENTRIES).rev().map(move |i| q >> (ENTRY_BITS * i) & ((1 << ENTRY_BITS) - 1)).filter(|e| *e != 0).map(|e| {
            (b'0' + (e & !ON_PURPOSE) as u8 - 1, e & ON_PURPOSE != 0)
        })
    }
}

/// Digits of a code.
pub const DIGITS: usize = ENTRIES as usize;

/// `random` is 64 bits from a seeded generator.
pub const fn digits(random: u64) -> [u8; DIGITS] {
    let (mut rest, mut d, mut i) = (random, [0; DIGITS], 0);
    while i < DIGITS {
        d[i] = b'0' + (rest % 10) as u8;
        rest /= 10;
        i += 1;
    }
    d
}

/// Digits typed with Ctrl and Alt held that end a question: three codes' worth. A device that types cannot try them all.
pub const TRIED_DIGITS: u32 = 3 * ENTRIES;

/// One question on the trusted screen, and the code that answers yes. No `Debug`: a code must not reach a log.
pub struct Question {
    code: [u8; DIGITS],
    /// The last digits typed with Ctrl and Alt held, and otherwise.
    said: [u8; DIGITS],
    open: [u8; DIGITS],
    /// Digits typed with Ctrl and Alt held.
    chorded: u32,
    until_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Waiting,
    Yes,
    /// Nobody said it in time, too many other digits were typed, or the code was typed where a program reads it.
    No,
}

impl Question {
    /// `code` is ASCII digits.
    pub const fn new(code: [u8; DIGITS], until_ms: u64) -> Question {
        Question { code, said: [0; DIGITS], open: [0; DIGITS], chorded: 0, until_ms }
    }

    /// Did anybody try to answer?
    pub const fn tried(&self) -> bool {
        self.chorded != 0
    }

    /// One of [`Vouch::take`].
    pub fn heard(&mut self, digit: u8, on_purpose: bool) {
        let last = if on_purpose { &mut self.said } else { &mut self.open };
        last.rotate_left(1);
        last[DIGITS - 1] = digit;
        self.chorded = self.chorded.saturating_add(u32::from(on_purpose));
    }

    /// Canary `question-open-digits-canary`: a program that types the code answers for the person.
    pub fn verdict(&self, now_ms: u64) -> Verdict {
        if now_ms >= self.until_ms {
            Verdict::No
        } else if self.said == self.code {
            Verdict::Yes
        } else if self.open == self.code {
            if cfg!(feature = "question-open-digits-canary") { Verdict::Yes } else { Verdict::No }
        } else if self.chorded >= TRIED_DIGITS {
            Verdict::No
        } else {
            Verdict::Waiting
        }
    }
}

/// After a no the next question waits: [`PAUSE_MS`], twice as long after each further one in a row.
pub struct Pause {
    noes: u32,
    until_ms: u64,
}

pub const PAUSE_MS: u64 = 60_000;
const PAUSE_DOUBLINGS: u32 = 10;

impl Pause {
    pub const fn new() -> Pause {
        Pause { noes: 0, until_ms: 0 }
    }

    pub fn over(&self, now_ms: u64) -> bool {
        now_ms >= self.until_ms
    }

    pub fn answered(&mut self, yes: bool, now_ms: u64) {
        if yes {
            *self = Pause::new();
        } else {
            self.until_ms = now_ms.saturating_add(PAUSE_MS << self.noes.min(PAUSE_DOUBLINGS));
            self.noes = self.noes.saturating_add(1);
        }
    }
}

impl Default for Pause {
    fn default() -> Self {
        Pause::new()
    }
}

impl Default for Vouch {
    fn default() -> Self {
        Vouch::new()
    }
}
