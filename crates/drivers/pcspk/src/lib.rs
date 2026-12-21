// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PC speaker: 8254 PIT channel 2, mode 3, 1.193182 MHz / divisor. Port 0x61 bit 0 gates the counter, bit 1 connects the speaker, bit 5 reads `OUT2`.
//! Writes to 0x61 keep every other bit (NMI enables in bits 2 and 3, refresh toggle in bit 4). The mode word always names channel 2.

#![no_std]
#![forbid(unsafe_code)]

use azos_buzzer::{Pwm, DUTY_PCT};
use azos_drvkit::PortIo;

/// PIT channel 2's counter (lobyte, then hibyte).
pub const PORT_CH2: u16 = 0x42;
pub const PORT_MODE: u16 = 0x43;
/// System control port B: speaker gate and data, plus the bits a write must leave alone.
pub const PORT_GATE: u16 = 0x61;
pub const RANGE_PIT: (u16, u16) = (PORT_CH2, 2);
pub const RANGE_GATE: (u16, u16) = (PORT_GATE, 1);

/// The PIT's input clock, Hz (14.31818 MHz / 12).
pub const PIT_HZ: u64 = 1_193_182;

/// Mode word: channel 2, lobyte then hibyte, mode 3 (square wave), binary.
const MODE_CH2_SQUARE: u8 = 0b10_11_011_0;
const GATE2: u8 = 1 << 0;
const SPKR: u8 = 1 << 1;
const OUT2: u8 = 1 << 5;

/// Nearest divisor for `period_ns`, or `None` if none fits.
/// Mode 3 counts 2..=65536 (written 0); this driver keeps 2..=65535, 18.2 Hz to 596 kHz.
pub fn divisor(period_ns: u32) -> Option<u16> {
    let d = (period_ns as u64 * PIT_HZ + 500_000_000) / 1_000_000_000;
    (2..=u16::MAX as u64).contains(&d).then_some(d as u16)
}

pub struct PcSpeaker<P: PortIo> {
    ports: P,
}

impl<P: PortIo> PcSpeaker<P> {
    pub const fn new(ports: P) -> Self {
        PcSpeaker { ports }
    }

    /// Hand the ports back (a speaker whose check failed).
    pub fn into_ports(self) -> P {
        self.ports
    }

    fn program(&mut self, d: u16) {
        self.ports.outb(PORT_MODE, MODE_CH2_SQUARE);
        self.ports.outb(PORT_CH2, d as u8);
        self.ports.outb(PORT_CH2, (d >> 8) as u8);
    }

    /// Port 0x61 with `set` bits set and `clear` bits cleared, the rest as read.
    fn gate(&mut self, set: u8, clear: u8) {
        let v = self.ports.inb(PORT_GATE);
        self.ports.outb(PORT_GATE, (v & !clear) | set);
    }

    /// Programs `period_ns` with the gate on and the speaker off, then reads `OUT2` up to `reads` times.
    /// True once both levels were seen. Leaves the gate off. No PIT channel 2 behind port 0x61 (a floating bus reads 0xFF, a level that never changes) answers false.
    pub fn counter_runs(&mut self, period_ns: u32, reads: u32) -> bool {
        let Some(d) = divisor(period_ns) else { return false };
        self.gate(0, GATE2 | SPKR);
        self.program(d);
        self.gate(GATE2, SPKR);
        let (mut high, mut low) = (false, false);
        for _ in 0..reads {
            if self.ports.inb(PORT_GATE) & OUT2 != 0 {
                high = true;
            } else {
                low = true;
            }
            if high && low {
                break;
            }
        }
        self.gate(0, GATE2 | SPKR);
        high && low
    }
}

impl<P: PortIo> Pwm for PcSpeaker<P> {
    fn set_period_ns(&mut self, period_ns: u32) -> bool {
        match divisor(period_ns) {
            Some(d) => {
                self.program(d);
                true
            }
            None => false,
        }
    }
    /// Mode 3 is a square wave: the buzzer's 50% is the only duty it has.
    fn set_duty_pct(&mut self, pct: u32) -> bool {
        pct == DUTY_PCT
    }
    fn enable(&mut self) -> bool {
        self.gate(GATE2 | SPKR, 0);
        true
    }
    fn disable(&mut self) -> bool {
        self.gate(0, GATE2 | SPKR);
        true
    }
}
