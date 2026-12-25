// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SMBus host controller of Intel chipsets (ICH9 on, QEMU's q35), one polled transaction at a time.
//! It speaks SMBus commands, so a transfer is cut into the ones a register read or write of a device is on the wire:
//! read word, read byte, send byte, write byte, write word.

use azos_drvkit::PortIo;

/// Configuration space: the I/O base (BAR 4) and the host configuration byte.
pub const CFG_BASE: u16 = 0x20;
pub const CFG_HOSTC: u16 = 0x40;
pub const HOSTC_ENABLE: u32 = 1 << 0;

const STS: u16 = 0x00;
const CNT: u16 = 0x02;
const CMD: u16 = 0x03;
const ADD: u16 = 0x04;
const DAT0: u16 = 0x05;
const DAT1: u16 = 0x06;

const STS_BUSY: u8 = 1 << 0;
const STS_DONE: u8 = 1 << 1;
/// No acknowledge, a lost arbitration, a killed transaction.
const STS_FAILED: u8 = 1 << 2 | 1 << 3 | 1 << 4;
/// The hardware semaphore: a read that finds it clear takes it, writing it back frees it.
const STS_IN_USE: u8 = 1 << 6;
const STS_FLAGS: u8 = STS_DONE | STS_FAILED | 1 << 5 | 1 << 7;

const CNT_KILL: u8 = 1 << 1;
const CNT_START: u8 = 1 << 6;
const BYTE: u8 = 1 << 2;
const BYTE_DATA: u8 = 2 << 2;
const WORD_DATA: u8 = 3 << 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Firmware holds the controller, or it never went idle.
    Busy,
    /// The device did not acknowledge, or the bus failed.
    NoAnswer,
    /// No end within the caller's bound: the transaction was killed.
    Timeout,
    /// A length SMBus has no command for, or a register past 0xFF.
    BadLength,
    /// A write to a chip of a memory module.
    Protected,
}

/// The I/O base in BAR 4, `None` when nobody programmed it.
pub const fn io_base(bar: u32) -> Option<u16> {
    let base = bar & 0xFFE0;
    if bar & 1 == 0 || base == 0 || bar >> 16 != 0 { None } else { Some(base as u16) }
}

/// A chip of a memory module answers at its type code (the high four bits of the address, the codes of JESD300-5 and those of a
/// DDR4 module) and its slot. A stray write there leaves a machine that does not start, or a damaged one. Only the page select of
/// a DDR4 module (one byte to 0x36 or 0x37) passes.
pub const fn may_write(addr: u8, len: usize) -> bool {
    match addr >> 3 {
        0b0110 if addr >= 0x36 => len == 1,
        // Temperature sensors: DDR5's first, DDR4's, and DDR5's second, where a DDR4 module takes its write-protect commands.
        0b0010 | 0b0011 | 0b0110 => false,
        // Voltage regulators: the second, the first and the third of a module.
        0b1000 | 0b1001 | 0b1100 => false,
        // The configuration EEPROM or its hub, the register clock driver.
        0b1010 | 0b1011 => false,
        _ => true,
    }
}

pub struct Host<P: PortIo> {
    io: P,
    base: u16,
}

/// Called between two looks at the controller; `false` once the transaction has had its time.
pub type Wait<'a> = dyn FnMut() -> bool + 'a;

impl<P: PortIo> Host<P> {
    pub const fn new(io: P, base: u16) -> Self {
        Host { io, base }
    }

    fn get(&self, reg: u16) -> u8 {
        self.io.inb(self.base + reg)
    }

    fn put(&self, reg: u16, v: u8) {
        self.io.outb(self.base + reg, v);
    }

    /// At attach: `false` for a window nothing decodes, or a controller still at work when the wait is over: the transaction
    /// is another owner's, and is left alone. A semaphore held that long by nobody at work is one the firmware forgot.
    pub fn reset(&self, wait: &mut Wait<'_>) -> bool {
        if self.take(wait).is_err() && self.get(STS) & STS_BUSY != 0 {
            return false;
        }
        self.put(STS, STS_FLAGS | STS_IN_USE);
        true
    }

    fn kill(&self, wait: &mut Wait<'_>) {
        self.put(CNT, CNT_KILL);
        while self.get(STS) & STS_BUSY != 0 && wait() {}
        self.put(CNT, 0);
        self.put(STS, STS_FLAGS);
    }

    fn take(&self, wait: &mut Wait<'_>) -> Result<(), Fault> {
        let mut ours = false;
        loop {
            // The read that finds the semaphore clear sets it: every later one reads our own hold.
            let s = self.get(STS);
            ours |= s & STS_IN_USE == 0;
            if ours && s & STS_BUSY == 0 {
                self.put(STS, STS_FLAGS);
                return Ok(());
            }
            if !wait() {
                if ours {
                    self.put(STS, STS_IN_USE);
                }
                return Err(Fault::Busy);
            }
        }
    }

    fn held<R>(&self, wait: &mut Wait<'_>, op: impl FnOnce(&Self, &mut Wait<'_>) -> Result<R, Fault>) -> Result<R, Fault> {
        self.take(wait)?;
        let r = op(self, wait);
        self.put(STS, STS_FLAGS | STS_IN_USE);
        r
    }

    fn run(&self, protocol: u8, addr: u8, read: bool, wait: &mut Wait<'_>) -> Result<(), Fault> {
        self.put(ADD, addr << 1 | u8::from(read));
        self.put(CNT, if cfg!(feature = "smbus-no-start-canary") { protocol } else { protocol | CNT_START });
        loop {
            let s = self.get(STS);
            if s & STS_BUSY == 0 && s & (STS_DONE | STS_FAILED) != 0 {
                self.put(STS, STS_FLAGS);
                return if s & STS_FAILED == 0 { Ok(()) } else { Err(Fault::NoAnswer) };
            }
            if !wait() {
                self.kill(wait);
                return Err(Fault::Timeout);
            }
        }
    }

    /// `buf.len()` bytes from register `reg` on, two at a time. A device of 16-bit registers is read two bytes at a time by
    /// its caller; one that counts its register up after each byte is read at any length.
    pub fn read(&self, addr: u8, reg: u8, buf: &mut [u8], wait: &mut Wait<'_>) -> Result<(), Fault> {
        if addr > 0x7F || buf.is_empty() || usize::from(reg) + buf.len() > 0x100 {
            return Err(Fault::BadLength);
        }
        self.held(wait, |h, wait| {
            for (i, part) in buf.chunks_mut(2).enumerate() {
                h.put(CMD, reg + 2 * i as u8);
                h.run(if part.len() == 2 { WORD_DATA } else { BYTE_DATA }, addr, true, wait)?;
                part[0] = h.get(DAT0);
                if let Some(b) = part.get_mut(1) {
                    *b = h.get(DAT1);
                }
            }
            Ok(())
        })
    }

    /// `data`: a register and none, one or two bytes for it.
    pub fn write(&self, addr: u8, data: &[u8], wait: &mut Wait<'_>) -> Result<(), Fault> {
        let protocol = match data.len() {
            1 => BYTE,
            2 => BYTE_DATA,
            3 => WORD_DATA,
            _ => return Err(Fault::BadLength),
        };
        if addr > 0x7F {
            return Err(Fault::BadLength);
        }
        if !may_write(addr, data.len()) {
            return Err(Fault::Protected);
        }
        self.held(wait, |h, wait| {
            for (reg, &b) in [CMD, DAT0, DAT1].into_iter().zip(data) {
                h.put(reg, b);
            }
            h.run(protocol, addr, false, wait)
        })
    }

    /// Does `addr` acknowledge? A read, so the probe changes no register.
    pub fn present(&self, addr: u8, wait: &mut Wait<'_>) -> bool {
        addr <= 0x7F && self.held(wait, |h, wait| h.run(BYTE, addr, true, wait)).is_ok()
    }
}

/// Where memory modules answer: one address a slot.
pub const SPD_SLOTS: core::ops::RangeInclusive<u8> = 0x50..=0x57;

/// The memory type byte of the module `read` reaches. A DDR5 module puts a hub (id 0x5118 in its first two registers)
/// before the EEPROM, which it shows from register 0x80 on.
pub fn module_kind(mut read: impl FnMut(u8) -> Option<u8>) -> Option<u8> {
    let hub = read(0)? == 0x51 && read(1)? == 0x18;
    read(if hub { 0x82 } else { 0x02 })
}

/// JEDEC's memory types, byte 2 of the module's configuration.
pub const fn kind_name(kind: u8) -> &'static str {
    match kind {
        0x0B => "DDR3",
        0x0C => "DDR4",
        0x0F => "LPDDR3",
        0x10 => "LPDDR4",
        0x11 => "LPDDR4X",
        0x12 => "DDR5",
        0x13 => "LPDDR5",
        0x15 => "LPDDR5X",
        0x00 | 0xFF => "blank",
        _ => "unknown type",
    }
}
