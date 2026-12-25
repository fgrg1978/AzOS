// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One device on one bus. The badge is `bus << 8 | address`, so the capability names that device: `READ` reads and probes, `WRITE` writes.
//! A `read` or `write` is at most [`MAX_BYTES`] bytes, which ride inline in the message (four words): the bound is the message's, not a driver's. A longer transfer, or one with a register address wider than a byte, is [`I2c::transfer`] over a memory object.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};

/// Interface id (ASCII "I2C ").
pub const I2C_ID: u32 = 0x4932_4320;

/// Words of inline payload.
pub const BYTES_WORDS: usize = 4;
pub const MAX_BYTES: usize = BYTES_WORDS * 8;

/// The most bytes of one [`I2c::transfer`], sent and read together. A build may take fewer (Kconfig `I2C_TRANSFER_BYTES`).
pub const TRANSFER_MAX: usize = 1024;

/// Read-write memory object for [`I2c::transfer`]. It stays in the caller's table, and the kernel copies from it before the bus starts and to it after the bus ends: nothing the caller writes meanwhile reaches the device.
pub struct TransferBuf;

/// Value of a `FAULT` answer of [`I2c::transfer`].
pub mod fault {
    /// Nobody acknowledged the address, or the device a byte. The bus works.
    pub const NO_ACK: u32 = 1;
    /// Another master took the bus, or the controller gave up.
    pub const LOST: u32 = 2;
    /// The bus did not end the transfer in time, or never got to it.
    pub const TIMEOUT: u32 = 3;
}

pub const fn badge(bus: u8, addr: u8) -> u32 {
    ((bus as u32) << 8) | addr as u32
}

pub const fn unbadge(badge: u32) -> (u8, u8) {
    ((badge >> 8) as u8, badge as u8)
}

/// Up to [`MAX_BYTES`] bytes: count `n`, and the bytes packed little-endian into `w`, eight to a word (the rest zero).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    pub n: u32,
    pub w: [u64; BYTES_WORDS],
}

impl Bytes {
    /// The first [`MAX_BYTES`] bytes of `data`.
    pub fn from_slice(data: &[u8]) -> Bytes {
        let n = data.len().min(MAX_BYTES);
        let mut b = Bytes { n: n as u32, w: [0; BYTES_WORDS] };
        for (i, byte) in data[..n].iter().enumerate() {
            b.w[i / 8] |= (*byte as u64) << ((i % 8) * 8);
        }
        b
    }

    /// Copy the meaningful bytes into `out`. Returns how many were copied.
    pub fn copy_to(&self, out: &mut [u8]) -> usize {
        let n = (self.n as usize).min(MAX_BYTES).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = (self.w[i / 8] >> ((i % 8) * 8)) as u8;
        }
        n
    }
}

impl Wire for Bytes {
    const WORDS: usize = 1 + BYTES_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.n.put(w);
        self.w.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let n = u32::get(r);
        Bytes { n, w: <[u64; BYTES_WORDS]>::get(r) }
    }
}

/// The part numbers of [`Row::chip`].
pub mod chip {
    pub const INA219: u32 = 1;
    pub const ADS1115: u32 = 2;
    pub const MPU6050: u32 = 3;
    pub const BMP280: u32 = 4;
}

/// What the signed topology says of the device: its `[sensor.NAME]` row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    /// Which part it is ([`chip`]).
    pub chip: u32,
    /// A power monitor's shunt in micro-ohms and the largest current through it in milliamps; 0 for any other part.
    pub shunt_uohm: u32,
    pub max_current_ma: u32,
}

/// Words of a [`Row`] as the `azk_i2c_row` kit call hands it over.
pub const ROW_WORDS: usize = 3;

impl Row {
    pub const fn words(&self) -> [u32; ROW_WORDS] {
        [self.chip, self.shunt_uohm, self.max_current_ma]
    }

    pub const fn from_words(w: [u32; ROW_WORDS]) -> Row {
        Row { chip: w[0], shunt_uohm: w[1], max_current_ma: w[2] }
    }
}

impl Wire for Row {
    const WORDS: usize = ROW_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        for word in self.words() {
            word.put(w);
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Row::from_words([u32::get(r), u32::get(r), u32::get(r)])
    }
}

#[azos_interface(id = 0x4932_4320, level = 3)]
pub trait I2c {
    /// Read `len` (1..=[`MAX_BYTES`], else `BAD_ARGUMENT`) bytes at register `reg` (0..=255, else `BAD_ARGUMENT`). `FAULT` when the transfer failed. Needs `READ`.
    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes>;
    /// Write `data` (1..=[`MAX_BYTES`] bytes, else `BAD_ARGUMENT`). The first byte is the register, as the device's bus protocol has it. `FAULT` when the transfer failed. Needs `WRITE`.
    fn write(&mut self, data: Bytes) -> Out<()>;
    /// 1 when the device answers its address, else 0. Needs `READ`.
    fn detect(&mut self) -> Out<u32>;
    /// The device's row in the signed topology, `NO_RESOURCE` when it has none: a driver takes what it cannot read from the
    /// chip from here, never from itself. Needs `READ`.
    fn row(&mut self) -> Out<Row>;
    /// One bus transaction: send the first `send` bytes of `buf`, then, after a repeated start, read `len` bytes over the start of it. `send` or `len` may be 0, not both, and together they are at most [`TRANSFER_MAX`] or the build's own limit, else `BAD_ARGUMENT`. The answer is `len`.
    /// `FAULT` says how the bus failed ([`fault`]) and leaves `buf` as it was. `UNSUPPORTED` for a bus that has no such transaction (a PC's SMBus) or a buffer the kernel cannot touch as one piece. `REFUSED` for a memory module's chip. `BUSY` with no memory to copy through.
    /// Sending needs `WRITE`, whatever the bytes mean to the device; reading needs `READ`.
    fn transfer(&mut self, send: u32, len: u32, buf: Cap<TransferBuf>) -> Out<u32>;
}

/// Fill `buf` from the registers of the device `bus` is bound to, from `reg`, at most [`MAX_BYTES`] per transfer. A read past register 0xFF is refused before the first transfer; a short answer fails.
pub fn read_regs<C: I2cCall + ?Sized>(bus: &mut C, reg: u8, buf: &mut [u8]) -> Result<(), u32> {
    if reg as usize + buf.len() > 0x100 {
        return Err(crate::outcome::BAD_ARGUMENT);
    }
    let mut done = 0;
    while done < buf.len() {
        let n = (buf.len() - done).min(MAX_BYTES);
        let at = reg as usize + done;
        let got = crate::outcome::served(bus.read(at as u32, n as u32))?;
        if got.copy_to(&mut buf[done..done + n]) != n {
            return Err(crate::outcome::FAULT);
        }
        done += n;
    }
    Ok(())
}

/// Write `data` (register first, then its bytes) as one transfer. More than [`MAX_BYTES`] is `BAD_ARGUMENT`: a second transfer would start with a data byte where the device expects a register.
pub fn write_bytes<C: I2cCall + ?Sized>(bus: &mut C, data: &[u8]) -> Result<(), u32> {
    if data.is_empty() || data.len() > MAX_BYTES {
        return Err(crate::outcome::BAD_ARGUMENT);
    }
    crate::outcome::served(bus.write(Bytes::from_slice(data)))
}
