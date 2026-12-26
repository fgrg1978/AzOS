// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one grant is, by its kind and target: a directory (a `node` whose target is an absolute path), or a device of a bus.

use azos_abi::cap::{CapKind, DirRights};

use core::fmt::{self, Write};

use super::{bus_device_target, CapSpec, MaybeStr};

/// The device a bus grant names. It is shown in the one spelling a row may use, so that two grants of a device have one
/// target: `i2c.1.0x50` (the bus in decimal, the address in two hex digits), `spi.0.2` (both in decimal).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BusDevice {
    spi: bool,
    bus: u8,
    at: u8,
}

impl BusDevice {
    /// Read `target` in any spelling the kernel's servers understand (`azos_devif::parse_target`).
    pub fn read(target: &str) -> Option<Self> {
        let (iface, rest) = target.split_once('.')?;
        let (bus, at) = rest.split_once('.')?;
        let spi = match iface {
            "i2c" => false,
            "spi" => true,
            _ => return None,
        };
        let number = |s: &str| match s.strip_prefix("0x") {
            Some(hex) => u8::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        };
        Some(BusDevice { spi, bus: number(bus)?, at: number(at)? })
    }

    /// Is `target` the spelling a row may use?
    pub fn is_spelled(&self, target: &str) -> bool {
        struct Left<'a>(&'a str);
        impl Write for Left<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0 = self.0.strip_prefix(s).ok_or(fmt::Error)?;
                Ok(())
            }
        }
        let mut left = Left(target);
        write!(left, "{self}").is_ok() && left.0.is_empty()
    }

    /// The bus and the address, as one number for a record.
    pub const fn code(&self) -> u32 {
        (self.bus as u32) << 8 | self.at as u32
    }
}

impl fmt::Display for BusDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.spi {
            true => write!(f, "spi.{}.{}", self.bus, self.at),
            false => write!(f, "i2c.{}.0x{:02x}", self.bus, self.at),
        }
    }
}

impl fmt::Debug for BusDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<'a> CapSpec<'a> {
    /// Is this a grant of one I2C or SPI device (`i2c.<bus>.<address>`, `spi.<bus>.<chip select>`)?
    pub fn is_bus_device(&self) -> bool {
        self.kind == CapKind::Endpoint && bus_device_target(self.target.as_bytes())
    }

    /// A grant of the directory tree at `target`.
    pub const fn folder(target: &'a [u8], rights: DirRights) -> Self {
        let own = rights.without(DirRights::LEND);
        Self {
            kind: CapKind::Node,
            perms: own.perms(),
            target: MaybeStr::from_bytes(target),
            transfer: rights.meets(DirRights::LEND),
            ops: own.intersection(DirRights::ABOVE_PERMS).bits() as u64,
            actuator: false,
        }
    }

    /// Is this a grant of a directory tree, and not of an image or a swap area?
    pub fn is_folder(&self) -> bool {
        self.kind == CapKind::Node && self.target.as_bytes().starts_with(b"/")
    }

    /// What a grant of a directory allows there. `None` for any other grant.
    pub fn dir_rights(&self) -> Option<DirRights> {
        let lend = if self.transfer { DirRights::LEND } else { DirRights::NONE };
        self.is_folder().then(|| DirRights::from_parts(self.perms, (self.ops >> 8) as u8).without(DirRights::LEND) | lend)
    }
}
