// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one grant is, by its kind and target: a directory (a `node` whose target is an absolute path), or a device of a bus.

use azos_abi::cap::{CapKind, DirRights};

use super::{bus_device_target, CapSpec, MaybeStr};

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
