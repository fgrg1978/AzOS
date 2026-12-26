// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Output signals of the JH7110 sys pin controller: a level, or a peripheral's signal the pin mux routes. Four pins share a
//! `DOUT` word, one byte each, and the block has no set or clear register, so every change is a read-modify-write. Writers
//! take turns under the caller's lock; a stop takes no lock, because the holder may be the code it interrupted. Any of
//! them can therefore overlap, and the later store of a word read earlier undoes another's pin.
//! Each side stamps its pin with the signal, says that it drives the pin, and only then reads the word; after its store it
//! looks whether anybody said something new. If so, its store may have undone that pin: it says that it drives that one
//! too, and stores again. It takes back what it said, leaving a count, after its last look.
//! Whoever reads the word while a pin is driven writes that pin from its stamp, and whoever read it before sees the change.
//! Nobody else writes a neighbour from its stamp. A held pin is written from its hold at every store of the word. A stop also
//! stamps its level, so a pin whose hold was released stays there.

use crate::gpio::GPIO_MAX_PINS;
use crate::hold::PinHold;
use azos_common::order::device_mb;
use azos_drvkit::Mmio;
use azos_sync::spinlock::irqs_masked;
use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// `JH7110_SYS_DOUT` of Linux `pinctrl-starfive-jh7110-sys.c`.
pub const DOUT: usize = 0x040;
/// Low 7 bits of each byte select the signal; 0 and 1 are the constants low and high.
const FIELD: u32 = 0x7F;
const LOW: u32 = 0;
const HIGH: u32 = 1;
const PINS_PER_WORD: u32 = 4;

/// A stop's looks at a word others keep changing. Past this many, only a hold that came or went since the word was
/// put together is worth another store. What is left open is the level of a neighbour no stop holds, under a writer that
/// never pauses.
const STOP_LOOKS: u32 = 64;

/// A stamp: a count above, then the signal the pin was last given ([`FIELD`]).
const COUNT: u32 = 1 << 8;
/// A pin's drives: how many sides drive it now, and above them a count of those that are done. A CPU has one side at
/// it, and one more for each stop that interrupted that, so the low byte does not fill.
const DRIVING: u32 = DONE - 1;
const DONE: u32 = 1 << 8;

/// Word offset and byte shift of `pin` in the packed `DOUT` and `DOEN` arrays.
pub const fn word_and_shift(pin: u32) -> (usize, u32) {
    (4 * (pin / PINS_PER_WORD) as usize, 8 * (pin % PINS_PER_WORD))
}

fn with_signal(word: u32, pin: u32, signal: u32) -> u32 {
    let (_, shift) = word_and_shift(pin);
    (word & !(FIELD << shift)) | signal << shift
}

/// What was said of one word's pins.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Said {
    drives: [u32; PINS_PER_WORD as usize],
    stamps: [u32; PINS_PER_WORD as usize],
}

pub struct Outputs {
    pub hold: PinHold,
    drives: [AtomicU32; GPIO_MAX_PINS],
    stamps: [AtomicU32; GPIO_MAX_PINS],
}

impl Outputs {
    pub const fn new() -> Self {
        Outputs {
            hold: PinHold::new(),
            drives: [const { AtomicU32::new(0) }; GPIO_MAX_PINS],
            stamps: [const { AtomicU32::new(0) }; GPIO_MAX_PINS],
        }
    }

    fn said(&self, first: u32) -> Said {
        let of_word = |all: &[AtomicU32; GPIO_MAX_PINS]| core::array::from_fn(|i| all[first as usize + i].load(SeqCst));
        // The drives first: a pin is stamped before it is driven, so one seen driven is seen with its stamp.
        let drives = of_word(&self.drives);
        Said { drives, stamps: of_word(&self.stamps) }
    }

    /// Stamp `pin` with the level a stop holds it at, else with `signal`. The hold is read again if another stamp came between,
    /// so the last stamp has the last hold.
    fn stamp(&self, pin: u32, signal: u32) {
        let stamp = &self.stamps[pin as usize];
        let mut old = stamp.load(SeqCst);
        loop {
            let new = (old & !FIELD).wrapping_add(COUNT) | self.hold.held(pin).unwrap_or(signal);
            match stamp.compare_exchange(old, new, SeqCst, SeqCst) {
                Ok(_) => return,
                Err(now) => old = now,
            }
        }
    }

    /// Say that this side drives `pin`; the pin's drives with it.
    fn begin(&self, pin: u32) -> u32 {
        self.drives[pin as usize].fetch_add(1, SeqCst).wrapping_add(1)
    }

    /// Take back one [`Self::begin`], and count it.
    fn end(&self, pin: u32) {
        self.drives[pin as usize].fetch_add(DONE - 1, SeqCst);
    }

    /// The held pins of the word that starts at `first`, and their levels: a hold on another word is no reason for one more store.
    fn word_holds(&self, first: u32) -> (u64, u64) {
        let (held, level) = self.hold.masks();
        (held & 0xF << first, level & 0xF << first)
    }

    /// Store `pin`'s word, with its stamp, until nobody said anything new since the word was read.
    fn settle(&self, bus: &impl Mmio, pin: u32, looks: u32) {
        let first = pin - pin % PINS_PER_WORD;
        let (word, _) = word_and_shift(pin);
        // The pins this side drives: its own, then those its store may have undone.
        let mut ours: [bool; PINS_PER_WORD as usize] = core::array::from_fn(|i| first + i as u32 == pin);
        self.begin(pin);
        let mut said = self.said(first);
        let mut left = looks;
        loop {
            device_mb();
            let mut v = bus.read32(DOUT + word);
            // Read after `said`: if a hold ends and its pin is written before our store, that write's stamp is new to our look.
            let holds = self.word_holds(first);
            let (held, level) = holds;
            for (p, (drives, stamp)) in (first..).zip(said.drives.into_iter().zip(said.stamps)) {
                if held >> p & 1 != 0 {
                    v = with_signal(v, p, if level >> p & 1 != 0 { HIGH } else { LOW });
                } else if drives & DRIVING != 0 {
                    v = with_signal(v, p, stamp & FIELD);
                }
            }
            bus.write32(DOUT + word, v);
            device_mb();
            let mut now = self.said(first);
            if now == said || cfg!(feature = "jh7110-panic-rmw-canary") {
                break;
            }
            for (i, ours) in ours.iter_mut().enumerate() {
                if !*ours && (now.drives[i], now.stamps[i]) != (said.drives[i], said.stamps[i]) {
                    *ours = true;
                    now.drives[i] = self.begin(first + i as u32);
                }
            }
            left = left.saturating_sub(1);
            if left == 0 && self.word_holds(first) == holds {
                break;
            }
            said = now;
        }
        for (p, _) in (first..).zip(ours).filter(|(_, ours)| *ours) {
            self.end(p);
        }
    }

    /// A stop holds `pin`, and at another signal.
    fn held_off(&self, pin: u32, signal: u32) -> bool {
        self.hold.held(pin).is_some_and(|level| level != signal)
    }

    /// Give `pin` the signal `signal`, a level or a peripheral's. The caller holds the block's lock with interrupts off: a CPU
    /// that parked between the store and the look would leave a stop undone. `false` when a stop holds the pin at another, or
    /// gave it another meanwhile.
    pub fn select(&self, bus: &impl Mmio, pin: u32, signal: u32) -> bool {
        let signal = signal & FIELD;
        if self.held_off(pin, signal) {
            return false;
        }
        self.stamp(pin, signal);
        self.settle(bus, pin, u32::MAX);
        !self.held_off(pin, signal) && self.stamps[pin as usize].load(SeqCst) & FIELD == signal
    }

    /// Drive `pin`, as [`Self::select`].
    pub fn write(&self, bus: &impl Mmio, pin: u32, high: bool) -> bool {
        self.select(bus, pin, if high { HIGH } else { LOW })
    }

    /// As [`Self::write`], to the other level of the one the word holds. A held pin does not toggle.
    pub fn toggle(&self, bus: &impl Mmio, pin: u32) -> bool {
        let (word, shift) = word_and_shift(pin);
        self.hold.held(pin).is_none() && self.write(bus, pin, bus.read32(DOUT + word) >> shift & FIELD != HIGH)
    }

    /// Drive `pin` for a stop and hold it there. No lock, and never a wait for anybody. This CPU's interrupts are off meanwhile,
    /// as a writer's are, and then as they were.
    pub fn stop(&self, bus: &impl Mmio, pin: u32, high: bool) {
        irqs_masked(|| {
            self.hold.hold(pin, u32::from(high));
            self.stamp(pin, if high { HIGH } else { LOW });
            self.settle(bus, pin, STOP_LOOKS);
        });
    }
}
