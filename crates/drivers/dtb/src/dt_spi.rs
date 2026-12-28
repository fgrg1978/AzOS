// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// A device on a SPI chip select, as the tree describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtSpiSlave {
    /// The chip select: the first cell of the node's `reg`.
    pub cs: u32,
    /// `spi-max-frequency` in Hz; 0 when the node has none.
    pub max_hz: u32,
}

/// The first enabled node whose `compatible` lists `compatible`, read as a
/// device on a SPI chip select: `reg` is the chip select (the parent's
/// `#address-cells` wide, at most one cell here), `spi-max-frequency` the
/// bus clock the part allows. `None` when no node matches, a match has no
/// readable `reg`, a node or an ancestor is not `okay`, or the blob is
/// malformed.
///
/// A walk of its own because [`dtb_devices`] cannot report these nodes: a
/// SPI slave's `reg` is a chip select, not a memory window, so its parent has
/// no `ranges` and the device list skips it by design. Which controller (the
/// bus number) the node sits under is the SPI driver's numbering, not the
/// tree's, and is left to the caller.
pub fn dtb_spi_slave(tree: Dtb<'_>, compatible: &[u8]) -> Option<DtSpiSlave> {
    let mut c = tree.cursor();

    const DEPTH: usize = 16;
    #[derive(Clone, Copy)]
    struct Node {
        matches: bool,
        cs: Option<u32>,
        hz: u32,
        enabled: bool,
        /// `#address-cells` this node's children are read with.
        addr_cells: u32,
    }
    let blank = Node { matches: false, cs: None, hz: 0, enabled: true, addr_cells: 2 };
    let mut stack = [blank; DEPTH];
    let mut depth = 0usize;
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                if depth < DEPTH {
                    stack[depth] = blank;
                }
            }
            Some(Tok::End) => {
                if depth == 0 {
                    return None;
                }
                if depth < DEPTH {
                    let n = stack[depth];
                    if let (true, Some(cs), true) = (n.matches, n.cs, stack[1..=depth].iter().all(|a| a.enabled)) {
                        return Some(DtSpiSlave { cs, max_hz: n.hz });
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth > 0 && depth < DEPTH {
                    let val = c.bytes(off, len);
                    let is = |n: &[u8]| c.name_is(name, n);
                    if is(b"#address-cells") && len == 4 {
                        stack[depth].addr_cells = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    } else if is(b"compatible") {
                        stack[depth].matches = compatible_has(val, compatible);
                    } else if is(b"status") {
                        stack[depth].enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"reg") {
                        // The chip select is the low cell of the first address.
                        let ac = if depth >= 2 { stack[depth - 1].addr_cells } else { 2 };
                        stack[depth].cs = cells_at(val, 0, ac).and_then(|v| u32::try_from(v).ok());
                    } else if is(b"spi-max-frequency") && len == 4 {
                        stack[depth].hz = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
}

