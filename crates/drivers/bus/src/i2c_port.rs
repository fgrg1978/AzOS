// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `I2c` for one device. Bus and address are the port's state. The kernel, a ring-3 host and a test each supply their own call.

use azos_devif::i2c::{self, Bytes, MAX_BYTES};
use azos_devif::{outcome, Out};

use crate::i2c::{i2c_detect, i2c_read, i2c_write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I2cPort {
    pub bus: u8,
    pub addr: u8,
}

impl I2cPort {
    pub const fn new(bus: u8, addr: u8) -> Self {
        I2cPort { bus, addr }
    }

    /// Port named by an endpoint badge (`bus << 8 | address`).
    pub const fn from_badge(badge: u32) -> Self {
        let (bus, addr) = i2c::unbadge(badge);
        I2cPort { bus, addr }
    }
}

impl azos_devif::I2c for I2cPort {
    fn read(&mut self, reg: u32, len: u32) -> Out<Bytes> {
        let len = len as usize;
        if reg > 0xFF || len == 0 || len > MAX_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let mut buf = [0u8; MAX_BYTES];
        let n = i2c_read(self.bus, self.addr, reg as u8, &mut buf[..len]);
        if n < 0 {
            return Out::err(outcome::FAULT);
        }
        Out::ok(Bytes::from_slice(&buf[..(n as usize).min(len)]))
    }

    fn write(&mut self, data: Bytes) -> Out<()> {
        let n = data.n as usize;
        if n == 0 || n > MAX_BYTES {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let mut buf = [0u8; MAX_BYTES];
        data.copy_to(&mut buf);
        if i2c_write(self.bus, self.addr, &buf[..n]) == 0 {
            Out::ok(())
        } else {
            Out::err(outcome::FAULT)
        }
    }

    fn detect(&mut self) -> Out<u32> {
        Out::ok(u32::from(i2c_detect(self.bus, self.addr)))
    }

    /// A caller in the kernel holds no memory object: it has [`crate::i2c::i2c_transfer`] over its own slices.
    fn transfer(&mut self, _send: u32, _len: u32, _buf: azos_devif::Cap<i2c::TransferBuf>) -> Out<u32> {
        Out::err(outcome::UNSUPPORTED)
    }

    /// The kernel's own drivers are given their row by the boot (`kernel/src/boot/sensors.rs`), not by the bus.
    fn row(&mut self) -> Out<i2c::Row> {
        Out::err(outcome::NO_RESOURCE)
    }
}
