// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Output signals of the JH7110 sys pin controller: a level, or a peripheral's signal the pin mux routes. Four pins share a
//! `DOUT` word, one byte each, and the block has no set or clear register, so every change is a read-modify-write. Writers take turns under the caller's lock; a stop takes no lock,
//! because the holder may be the code it interrupted. Two of them can therefore overlap, and the later store of a word
//! read earlier undoes the other's pin.
//! Each side says what it is about to change before it reads the word (a stop its hold, a writer the pin's stamp), and
//! after its store looks whether anybody said something new. If so it stores again, with that included. Whoever stores
//! last has therefore looked last, and the word holds every hold and every write.

use crate::gpio::GPIO_MAX_PINS;
use crate::hold::PinHold;
use azos_common::order::device_mb;
use azos_drvkit::Mmio;
use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// `JH7110_SYS_DOUT` of Linux `pinctrl-starfive-jh7110-sys.c`.
pub const DOUT: usize = 0x040;
/// Low 7 bits of each byte select the signal; 0 and 1 are the constants low and high.
const FIELD: u32 = 0x7F;
const LOW: u32 = 0;
const HIGH: u32 = 1;
const PINS_PER_WORD: u32 = 4;

/// A stop's looks at a word others keep changing. Its own pin and every hold it saw are right after each store, so what is
/// left open past this many is a neighbour's level, under a writer that never pauses.
const STOP_LOOKS: u32 = 64;

/// A stamp: a count above, then whether the write is under way, then its selector ([`FIELD`]).
const BUSY: u32 = 1 << 7;
const COUNT: u32 = 1 << 8;

/// Word offset and byte shift of `pin` in the packed `DOUT` and `DOEN` arrays.
pub const fn word_and_shift(pin: u32) -> (usize, u32) {
    (4 * (pin / PINS_PER_WORD) as usize, 8 * (pin % PINS_PER_WORD))
}

fn with_signal(word: u32, pin: u32, signal: u32) -> u32 {
    let (_, shift) = word_and_shift(pin);
    (word & !(FIELD << shift)) | signal << shift
}

/// What is known of one word's pins: held, held levels, stamps.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Said {
    held: u64,
    level: u64,
    stamps: [u32; PINS_PER_WORD as usize],
}

pub struct Outputs {
    pub hold: PinHold,
    stamps: [AtomicU32; GPIO_MAX_PINS],
}

impl Outputs {
    pub const fn new() -> Self {
        Outputs { hold: PinHold::new(), stamps: [const { AtomicU32::new(0) }; GPIO_MAX_PINS] }
    }

    fn said(&self, first: u32) -> Said {
        let of_word = 0xF << first;
        let (held, level) = self.hold.masks();
        let stamps = core::array::from_fn(|i| self.stamps[first as usize + i].load(SeqCst));
        Said { held: held & of_word, level: level & held & of_word, stamps }
    }

    /// Store `pin`'s word until nobody said anything new since it was read. `mine`: the signal of a write under the lock.
    fn settle(&self, bus: &impl Mmio, pin: u32, mine: Option<u32>, looks: u32) {
        let first = pin - pin % PINS_PER_WORD;
        let (word, _) = word_and_shift(pin);
        // Pins whose writer may have been overtaken by our store: written again, with the signal last asked for.
        let mut redo = [false; PINS_PER_WORD as usize];
        let mut said = self.said(first);
        for _ in 0..looks {
            device_mb();
            let mut v = bus.read32(DOUT + word);
            for (i, (redo, stamp)) in (0..).zip(redo.iter().zip(said.stamps)) {
                if *redo || stamp & BUSY != 0 {
                    v = with_signal(v, first + i, stamp & FIELD);
                }
            }
            if let Some(signal) = mine {
                v = with_signal(v, pin, signal);
            }
            for p in (first..first + PINS_PER_WORD).filter(|p| said.held >> p & 1 != 0) {
                v = with_signal(v, p, if said.level >> p & 1 != 0 { HIGH } else { LOW });
            }
            bus.write32(DOUT + word, v);
            device_mb();
            let now = self.said(first);
            if now == said || cfg!(feature = "jh7110-panic-rmw-canary") {
                return;
            }
            for (redo, (old, new)) in redo.iter_mut().zip(said.stamps.into_iter().zip(now.stamps)) {
                *redo |= old != new;
            }
            said = now;
        }
    }

    /// A stop holds `pin`, and at another signal.
    fn held_off(&self, pin: u32, signal: u32) -> bool {
        self.hold.held(pin).is_some_and(|level| level != signal)
    }

    /// Give `pin` the signal `signal`, a level or a peripheral's. The caller holds the block's lock with interrupts off: a CPU
    /// that parked between the store and the look would leave a stop undone. `false` when a stop holds the pin at another.
    pub fn select(&self, bus: &impl Mmio, pin: u32, signal: u32) -> bool {
        let signal = signal & FIELD;
        if self.held_off(pin, signal) {
            return false;
        }
        let stamp = &self.stamps[pin as usize];
        let count = (stamp.load(SeqCst) & !(BUSY | FIELD)).wrapping_add(COUNT);
        stamp.store(count | BUSY | signal, SeqCst);
        self.settle(bus, pin, Some(signal), u32::MAX);
        stamp.store(count | signal, SeqCst);
        !self.held_off(pin, signal)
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

    /// Drive `pin` for a stop and hold it there. No lock, and never a wait for anybody.
    pub fn stop(&self, bus: &impl Mmio, pin: u32, high: bool) {
        self.hold.hold(pin, u32::from(high));
        self.settle(bus, pin, None, STOP_LOOKS);
    }
}
