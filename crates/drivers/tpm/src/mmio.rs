// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TIS over a memory-mapped window. Locality `n` is at `n * 0x1000`.

use crate::tis::{TisRegs, REG_DATA_FIFO};
use crate::BusError;
use azos_drvkit::Mmio;

/// Bytes between two localities' register pages.
pub const LOCALITY_STRIDE: usize = 0x1000;

/// The device tree binding of a TIS over MMIO.
pub const DT_COMPATIBLE: &[u8] = b"tcg,tpm-tis-mmio";

/// What one device tree node is to a TIS over MMIO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtNode {
    Other,
    /// Locality 0's page, at this physical address.
    Window(u64),
    /// Compatible, but its `reg` holds no page-aligned locality 0.
    Unusable,
}

/// `compatible` as the tree stores it (NUL-separated), `base` and `size` from the node's first `reg` entry.
pub fn dt_node(compatible: &[u8], base: u64, size: u64) -> DtNode {
    if !compatible.split(|&b| b == 0).any(|c| c == DT_COMPATIBLE) {
        return DtNode::Other;
    }
    let page = LOCALITY_STRIDE as u64;
    if base % page != 0 || size < page || base.checked_add(page).is_none() {
        return DtNode::Unusable;
    }
    DtNode::Window(base)
}

pub struct MmioTis<A: Mmio> {
    mmio: A,
}

impl<A: Mmio> MmioTis<A> {
    /// The TIS whose five locality pages `mmio` maps.
    pub fn new(mmio: A) -> Self {
        MmioTis { mmio }
    }

    pub fn into_inner(self) -> A {
        self.mmio
    }

    fn off(locality: u8, reg: u16) -> usize {
        locality as usize * LOCALITY_STRIDE + reg as usize
    }
}

impl<A: Mmio> TisRegs for MmioTis<A> {
    fn read(&mut self, locality: u8, reg: u16, buf: &mut [u8]) -> Result<(), BusError> {
        if locality > 4 {
            return Err(BusError);
        }
        let a = Self::off(locality, reg);
        if buf.len() == 4 && reg % 4 == 0 && reg != REG_DATA_FIFO {
            // One dword access: the status register's fields change between two byte reads.
            buf.copy_from_slice(&self.mmio.read32(a).to_le_bytes());
        } else if reg == REG_DATA_FIFO {
            for b in buf.iter_mut() {
                *b = self.mmio.read8(a);
            }
        } else {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.mmio.read8(a + i);
            }
        }
        Ok(())
    }

    fn write(&mut self, locality: u8, reg: u16, data: &[u8]) -> Result<(), BusError> {
        if locality > 4 {
            return Err(BusError);
        }
        let a = Self::off(locality, reg);
        for (i, b) in data.iter().enumerate() {
            let off = if reg == REG_DATA_FIFO { 0 } else { i };
            self.mmio.write8(a + off, *b);
        }
        Ok(())
    }
}
