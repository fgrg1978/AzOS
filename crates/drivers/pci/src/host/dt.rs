// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Big-endian host-bridge properties, decoded before the controller is programmed.
//! No MMIO in here, so a host fixture can feed the same bytes the boot path uses.

use super::{plda, InboundWindow, MemSpace, OutboundWindow};
use crate::HostWindow;

/// `compatible` string of the JH7110 PLDA root port.
pub const PLDA_COMPATIBLE: &str = "starfive,jh7110-pcie";
/// `compatible` string of the BCM2712 root complex.
pub const BRCMSTB_COMPATIBLE: &str = "brcm,bcm2712-pcie";

/// Which controller a DT node selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Controller {
    Plda,
    Brcmstb,
}

impl Controller {
    /// Controller named by a `compatible` string.
    pub fn from_compatible(c: &str) -> Option<Controller> {
        match c {
            PLDA_COMPATIBLE => Some(Controller::Plda),
            BRCMSTB_COMPATIBLE => Some(Controller::Brcmstb),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Controller::Plda => "plda (JH7110)",
            Controller::Brcmstb => "brcmstb (BCM2712)",
        }
    }
}

/// A bridge is described when its DT node has a child.
/// Described bridges come first. Order within each group stays as given.
pub fn bring_up_order<const N: usize>(described: &[bool; N], n: usize) -> ([usize; N], usize) {
    let n = n.min(N);
    let mut order = [0; N];
    let mut k = 0;
    for pass in [true, false] {
        for (i, &d) in described[..n].iter().enumerate() {
            if d == pass {
                order[k] = i;
                k += 1;
            }
        }
    }
    (order, k)
}

/// PLDA STG syscon block for DT `linux,pci-domain` 0 or 1.
pub fn plda_stg_base(domain: u32) -> Option<u32> {
    match domain {
        0 => Some(plda::STG_PCIE0_BASE),
        1 => Some(plda::STG_PCIE1_BASE),
        _ => None,
    }
}

/// A DT property could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtError {
    /// Truncated entry, or an address or size wider than two cells.
    Malformed,
    /// More entries than the caller has room to store.
    TooMany,
}

fn cell(v: &[u8], i: usize) -> Option<u32> {
    let b = v.get(i.checked_mul(4)?..)?.get(..4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn cells(v: &[u8], first: usize, count: usize) -> Option<u64> {
    match count {
        1 => cell(v, first).map(u64::from),
        2 => Some(u64::from(cell(v, first)?) << 32 | u64::from(cell(v, first + 1)?)),
        _ => None,
    }
}

/// `(base, size)` of the named `reg` entry, using the parent's cell counts.
/// Pass `names == None` only when the controller has a single block; that selects index 0.
pub fn reg_named(
    reg: &[u8],
    names: Option<&[u8]>,
    name: &str,
    addr_cells: usize,
    size_cells: usize,
) -> Option<(u64, u64)> {
    let stride = addr_cells + size_cells;
    if stride == 0 || reg.len() % (4 * stride) != 0 {
        return None;
    }
    let index = match names {
        None => 0,
        Some(n) => {
            let body = n.strip_suffix(&[0]).unwrap_or(n);
            body.split(|&b| b == 0).position(|s| s == name.as_bytes())?
        }
    };
    let first = index.checked_mul(stride)?;
    let base = cells(reg, first, addr_cells)?;
    let size = if size_cells == 0 { 0 } else { cells(reg, first + addr_cells, size_cells)? };
    Some((base, size))
}

/// One `ranges` or `dma-ranges` record. The PCI child address is three cells:
/// flags, then the two halves of the 64-bit address. Parent address and size follow.
struct Entry {
    hi: u32,
    pci: u64,
    parent: u64,
    size: u64,
}

fn entries<'a>(
    v: &'a [u8],
    parent_addr_cells: usize,
    size_cells: usize,
) -> Result<impl Iterator<Item = Entry> + 'a, DtError> {
    let stride = 3 + parent_addr_cells + size_cells;
    if !(1..=2).contains(&parent_addr_cells) || !(1..=2).contains(&size_cells) || v.len() % (4 * stride) != 0 {
        return Err(DtError::Malformed);
    }
    Ok((0..v.len() / (4 * stride)).filter_map(move |i| {
        let f = i * stride;
        Some(Entry {
            hi: cell(v, f)?,
            pci: cells(v, f + 1, 2)?,
            parent: cells(v, f + 3, parent_addr_cells)?,
            size: cells(v, f + 3 + parent_addr_cells, size_cells)?,
        })
    }))
}

/// Fill `out` with memory windows, in order, skipping I/O and config space.
pub fn parse_ranges(
    ranges: &[u8],
    parent_addr_cells: usize,
    size_cells: usize,
    out: &mut [OutboundWindow],
) -> Result<usize, DtError> {
    let mut n = 0;
    for e in entries(ranges, parent_addr_cells, size_cells)? {
        // Bits 25:24: 0 config, 1 I/O, 2 32-bit memory, 3 64-bit memory.
        let space = match (e.hi >> 24) & 3 {
            2 => MemSpace::Mem32,
            3 => MemSpace::Mem64,
            _ => continue,
        };
        if n == out.len() {
            return Err(DtError::TooMany);
        }
        out[n] = OutboundWindow { space, window: HostWindow { cpu_base: e.parent, bus_base: e.pci, size: e.size } };
        n += 1;
    }
    Ok(n)
}

/// Fill `out` with windows mapping PCI `[bus_base, bus_base + size)` onto `cpu_base`.
pub fn parse_dma_ranges(
    dma_ranges: &[u8],
    parent_addr_cells: usize,
    size_cells: usize,
    out: &mut [InboundWindow],
) -> Result<usize, DtError> {
    let mut n = 0;
    for e in entries(dma_ranges, parent_addr_cells, size_cells)? {
        if n == out.len() {
            return Err(DtError::TooMany);
        }
        out[n] = InboundWindow { bus_base: e.pci, cpu_base: e.parent, size: e.size };
        n += 1;
    }
    Ok(n)
}

/// Mask covering every inbound window. With none, the bridge imposes no limit.
pub fn dma_mask(inbound: &[InboundWindow]) -> u64 {
    let top = inbound.iter().map(|w| w.bus_base.saturating_add(w.size)).max().unwrap_or(0);
    if top <= 1 {
        u64::MAX
    } else {
        u64::MAX >> (top - 1).leading_zeros()
    }
}
