// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PCI host bridges. The MCFG gives the configuration space only: a bridge's memory windows are in AML, so they come
//! from the firmware's own root-bridge protocol, which returns them evaluated.

use azos_fdt_write::{unit, Fdt};

use crate::acpi::{le16, le64, McfgEntry, PhysMem};

pub const MAX_BRIDGES: usize = 16;
pub const MAX_WINDOWS: usize = 8;

/// A memory window: `address` as the CPU sees it; `offset` added to it gives the address on the bus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub prefetchable: bool,
    pub address: u64,
    pub offset: u64,
    pub len: u64,
}

impl Window {
    /// The space code of a `ranges` entry: 2 is memory that starts below 4 GiB on the bus, 3 the rest.
    fn space(&self) -> u32 {
        if self.address.wrapping_add(self.offset) >> 32 == 0 { 2 } else { 3 }
    }
}

/// A root bridge of the firmware and its memory windows. I/O space is left out: the kernel places no I/O BAR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bridge {
    pub segment: u32,
    pub first_bus: u64,
    windows: [Window; MAX_WINDOWS],
    n: usize,
}

const QWORD: usize = 46;
const END: u8 = 0x79;

impl Bridge {
    pub fn windows(&self) -> &[Window] {
        &self.windows[..self.n]
    }

    /// The bridge whose `Configuration()` returned `at`: ACPI QWORD address-space descriptors up to an end tag. The
    /// minimum is the CPU's address of the window (UEFI 2.7), the translation what makes it the bus's.
    pub fn read<M: PhysMem>(mem: &M, mut at: u64, segment: u32) -> Result<Bridge, &'static str> {
        const BAD: &str = "a PCI root bridge's resources do not read";
        let mut b = Bridge { segment, ..Bridge::default() };
        // Room for bus and I/O ranges beside the windows.
        for _ in 0..2 * MAX_WINDOWS {
            if mem.read(at, 1).ok_or(BAD)?[0] == END {
                return Ok(b);
            }
            let d = mem.read(at, QWORD).ok_or(BAD)?;
            if d[0] != 0x8a || le16(d, 1) as usize != QWORD - 3 {
                return Err(BAD);
            }
            at = at.checked_add(QWORD as u64).ok_or(BAD)?;
            let (address, offset, len) = (le64(d, 14), le64(d, 30), le64(d, 38));
            if len == 0 {
                continue;
            }
            // Neither view of the window may wrap.
            let last = len - 1;
            if address.checked_add(last).is_none() || address.wrapping_add(offset).checked_add(last).is_none() {
                return Err(BAD);
            }
            match d[3] {
                0 => {
                    let w = b.windows.get_mut(b.n).ok_or("a PCI root bridge with more windows than this application holds")?;
                    *w = Window { prefetchable: d[5] & 6 == 6, address, offset, len };
                    b.n += 1;
                }
                2 => b.first_bus = address,
                _ => {}
            }
        }
        Err("a PCI root bridge with more windows than this application holds")
    }
}

/// The host-bridge node of an MCFG entry. `false`, and no node, when no root bridge gave the window a 32-bit BAR needs:
/// the kernel takes a node without one for a machine with a window it knows.
///
/// The kernel starts at the first bus and takes the first window of each space, so that bus's bridge comes first, and
/// in it what is not prefetchable. `within` refuses a window that lies over RAM; `extra` adds properties.
pub fn node(
    f: &mut Fdt<'_>, e: &McfgEntry, bridges: &[Bridge], within: impl Fn(u64, u64) -> Result<(), &'static str>,
    extra: impl FnOnce(&mut Fdt<'_>) -> Result<(), &'static str>,
) -> Result<bool, &'static str> {
    let mut cells = [0u32; MAX_BRIDGES * MAX_WINDOWS * 7];
    let mut n = 0usize;
    let mut first = None;
    let mut bus = e.bus_start as u64;
    loop {
        let next = bridges.iter().filter(|b| b.segment == e.segment as u32 && b.first_bus >= bus && b.first_bus <= e.bus_end as u64);
        let Some(b) = next.clone().min_by_key(|b| b.first_bus) else { break };
        if next.filter(|o| o.first_bus == b.first_bus).count() != 1 {
            return Err("two PCI root bridges on one bus");
        }
        first = first.or(Some(b));
        for prefetchable in [false, true] {
            for w in b.windows().iter().filter(|w| w.prefetchable == prefetchable) {
                within(w.address, w.len)?;
                let pci = w.address.wrapping_add(w.offset);
                let entry = [
                    w.space() << 24 | (w.prefetchable as u32) << 30, (pci >> 32) as u32, pci as u32,
                    (w.address >> 32) as u32, w.address as u32, (w.len >> 32) as u32, w.len as u32,
                ];
                cells.get_mut(n..n + 7).ok_or("more PCI windows than this application holds")?.copy_from_slice(&entry);
                n += 7;
            }
        }
        bus = b.first_bus + 1;
    }
    if !first.is_some_and(|b| b.windows().iter().any(|w| w.space() == 2)) {
        return Ok(false);
    }
    // The table's address is that of bus 0, whatever the first bus is.
    let ecam = e.base.checked_add((e.bus_start as u64) << 20).filter(|b| b.checked_add(e.size()).is_some()).ok_or("ACPI MCFG: an address that wraps")?;
    within(ecam, e.size())?;
    f.begin(unit("pcie", ecam).bytes());
    f.str("compatible", b"pci-host-ecam-generic");
    f.str("device_type", b"pci");
    f.reg(ecam, e.size());
    f.u32("#address-cells", 3);
    f.u32("#size-cells", 2);
    f.cells("bus-range", &[e.bus_start as u32, e.bus_end as u32]);
    f.u32("linux,pci-domain", e.segment as u32);
    f.cells("ranges", &cells[..n]);
    extra(f)?;
    f.end();
    Ok(true)
}
