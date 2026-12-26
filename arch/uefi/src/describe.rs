// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device tree of a machine whose firmware gives only ACPI tables. The kernel keeps one description of the machine
//! and one parser: the static tables are translated here, before ExitBootServices, with the same `compatible`
//! strings a firmware tree would have. This is what every ISA shares; [`crate::arm`] and [`crate::riscv`] are the rest.

use azos_fdt_write::{unit, Fdt};

use crate::acpi::{is_named, le32, le64, parse_mcfg, table, McfgEntry, PhysMem, Root, SDT_HEADER_LEN};
use crate::map::{self, Error};
use crate::pci::{self, Bridge};

/// Facts only AML gives. It is not run, so the tree names them as missing and nothing guesses them.
pub const MISSING: &[&[u8]] = &[b"pci-interrupt-routing", b"power-button", b"battery", b"thermal-zones", b"devices-in-no-table"];

/// As many banks as the kernel's own map holds.
pub const MAX_BANKS: usize = 32;

/// [`MISSING`], and what this machine's tables or firmware left out.
#[derive(Clone, Copy)]
pub struct Gaps {
    names: [&'static [u8]; 13],
    n: usize,
}

impl Default for Gaps {
    fn default() -> Self {
        let mut names: [&'static [u8]; 13] = [b""; 13];
        names[..MISSING.len()].copy_from_slice(MISSING);
        Gaps { names, n: MISSING.len() }
    }
}

impl Gaps {
    pub fn add(&mut self, name: &'static [u8]) {
        if !self.names().contains(&name) {
            self.names[self.n] = name;
            self.n += 1;
        }
    }

    pub fn names(&self) -> &[&'static [u8]] {
        &self.names[..self.n]
    }

    /// Those of this machine only.
    pub fn found(&self) -> &[&'static [u8]] {
        &self.names[MISSING.len()..self.n]
    }
}

/// What the firmware gave: its tables, its memory map and its PCI root bridges.
pub struct Machine<'a, M> {
    pub mem: &'a M,
    pub rsdp: u64,
    pub map: &'a [u8],
    pub stride: usize,
    pub bridges: &'a [Bridge],
}

impl<'a, M: PhysMem> Machine<'a, M> {
    pub fn tables(&self) -> Result<Tables<'a, M>, &'static str> {
        let root = Root::find(self.mem, self.rsdp, |_| ()).map_err(|_| "the ACPI root table does not read")?;
        Ok(Tables { mem: self.mem, root })
    }
}

pub struct Tables<'a, M> {
    mem: &'a M,
    root: Root<'a>,
}

impl<'a, M: PhysMem> Tables<'a, M> {
    /// The first table with this signature. One that names itself so and is damaged is `Err(damaged)`, not absent.
    pub fn find(&self, signature: &[u8; 4], damaged: &'static str) -> Result<Option<&'a [u8]>, &'static str> {
        match self.pointer(signature) {
            Some(pa) => table(self.mem, pa).map(Some).ok_or(damaged),
            None => Ok(None),
        }
    }

    fn pointer(&self, signature: &[u8; 4]) -> Option<u64> {
        self.root.pointers().find(|&pa| is_named(self.mem, pa, signature))
    }

    /// A TPM the firmware names, by a `TPM2` table sound or damaged. Its registers are in AML, so the kernel gets the name alone:
    /// a TPM that does not work, not a machine without one.
    pub fn tpm(&self, gaps: &mut Gaps) {
        if self.pointer(b"TPM2").is_some() {
            gaps.add(b"tpm");
        }
    }
}

/// Opens the root node, for [`chosen`] to close.
pub fn root(f: &mut Fdt<'_>, compatible: &[&[u8]]) {
    f.begin(b"");
    f.strings("compatible", compatible);
    f.u32("#address-cells", 2);
    f.u32("#size-cells", 2);
}

/// `/chosen`, the last node: the console, and where the tree came from. `azos,described-by` is absent from a firmware's own tree.
pub fn chosen(f: &mut Fdt<'_>, rsdp: u64, console: Option<&Console>, gaps: &Gaps) {
    f.begin(b"chosen");
    if let Some(c) = console {
        let (name, mut path) = (c.name(), [b'/'; 65]);
        path[1..1 + name.bytes().len()].copy_from_slice(name.bytes());
        f.str("stdout-path", &path[..1 + name.bytes().len()]);
    }
    f.str("azos,described-by", b"acpi");
    f.cells("azos,acpi-rsdp", &[(rsdp >> 32) as u32, rsdp as u32]);
    f.strings("azos,missing", gaps.names());
    f.end();
    f.end();
}

/// RAM by its UEFI type: what the kernel may take, and the ACPI memory the caller reserves in it (`map::kept_ranges`).
/// Reserved and runtime memory is left a hole: it may be no RAM at all, and nothing here may map it.
const fn is_ram(ty: u32) -> bool {
    matches!(ty, 1..=4 | 7 | 9 | 10)
}

/// Each run of RAM in the UEFI memory map, `[start, end)`.
pub struct Banks {
    banks: [(u64, u64); MAX_BANKS],
    n: usize,
}

impl Banks {
    pub fn read(map: &[u8], stride: usize) -> Result<Banks, Error> {
        let mut banks = [(0u64, 0u64); MAX_BANKS];
        let mut n = 0usize;
        map::ascending(map, stride, |ty, start, end| {
            if !is_ram(ty) {
                return;
            }
            if n != 0 && n <= MAX_BANKS && banks[n - 1].1 == start {
                banks[n - 1].1 = end;
                return;
            }
            if let Some(b) = banks.get_mut(n) {
                *b = (start, end);
            }
            n += 1;
        })?;
        match n {
            0 => Err(Error::NoRam),
            n if n > MAX_BANKS => Err(Error::OutputFull { count: n }),
            n => Ok(Banks { banks, n }),
        }
    }

    pub fn get(&self) -> &[(u64, u64)] {
        &self.banks[..self.n]
    }

    /// A `memory` node each.
    pub fn nodes(&self, f: &mut Fdt<'_>) {
        for &(start, end) in self.get() {
            f.begin(unit("memory", start).bytes());
            f.str("device_type", b"memory");
            f.reg(start, end - start);
            f.end();
        }
    }

    /// Refuses a device window that is empty, wraps, or touches RAM: the kernel would drive memory as registers.
    pub fn device(&self, base: u64, len: u64) -> Result<(), &'static str> {
        let end = base.checked_add(len).filter(|_| base != 0 && len != 0).ok_or("ACPI: a device window that is empty or wraps")?;
        if self.get().iter().any(|&(lo, hi)| lo < end && base < hi) {
            return Err("ACPI: a device window over RAM");
        }
        Ok(())
    }
}

/// The UART the firmware's console is on (SPCR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Console {
    pub pl011: bool,
    pub base: u64,
    /// Bytes per access, and the stride of the registers.
    pub width: u8,
    pub gsi: Option<u32>,
    /// 0 when the table does not say.
    pub clock: u32,
}

const CONSOLE_BYTES: u64 = 0x1000;

impl Console {
    /// `None`: no console, or one the kernel has no driver for, which `gaps` then names.
    pub fn read(t: Option<&[u8]>, gaps: &mut Gaps) -> Result<Option<Console>, &'static str> {
        let Some(t) = t else { return Ok(None) };
        if t.len() < 80 {
            return Err("ACPI SPCR: too short");
        }
        let (space, access, base) = (t[40], t[43], le64(t, 44));
        // An address of 0 is redirection switched off; 0x15 is the SBI console, which is no device.
        if base == 0 || t[36] == 0x15 {
            return Ok(None);
        }
        // The stride is the access size, as Linux takes it: firmware gives a 32-bit register width for byte registers too.
        let pl011 = match (space, t[36]) {
            (0, 0x03) => true,
            (0, 0x00 | 0x01 | 0x12) if matches!(access, 0 | 1 | 3) => false,
            _ => {
                gaps.add(b"console-kind");
                return Ok(None);
            }
        };
        // Bits 3 and 4 of the interrupt type: a GIC, a PLIC or an APLIC.
        let gsi = (t[52] & 0x18 != 0).then(|| le32(t, 54));
        let clock = if t[8] >= 3 { le32(t, 76) } else { 0 };
        Ok(Some(Console { pl011, base, width: if access == 3 { 4 } else { 1 }, gsi, clock }))
    }

    fn name(&self) -> azos_fdt_write::Name {
        unit(if self.pl011 { "pl011" } else { "serial" }, self.base)
    }

    /// `interrupt` writes the line in the cells of the machine's controller.
    pub fn node(&self, f: &mut Fdt<'_>, banks: &Banks, interrupt: impl FnOnce(&mut Fdt<'_>, u32) -> Result<(), &'static str>) -> Result<(), &'static str> {
        banks.device(self.base, CONSOLE_BYTES)?;
        f.begin(self.name().bytes());
        if self.pl011 {
            f.strings("compatible", &[b"arm,pl011", b"arm,primecell"]);
        } else {
            f.str("compatible", b"ns16550a");
            f.u32("reg-shift", self.width.trailing_zeros());
            f.u32("reg-io-width", self.width as u32);
        }
        f.reg(self.base, CONSOLE_BYTES);
        if self.clock != 0 {
            f.u32("clock-frequency", self.clock);
        }
        if let Some(gsi) = self.gsi {
            interrupt(f, gsi)?;
        }
        f.end();
        Ok(())
    }
}

pub const MAX_ECAM: usize = 16;

/// A host-bridge node for each ECAM window of the MCFG that has a root bridge in the firmware. `extra` adds the ISA's
/// own properties to a segment's node.
pub fn pci<M: PhysMem>(
    f: &mut Fdt<'_>, m: &Machine<'_, M>, tables: &Tables<'_, M>, banks: &Banks, gaps: &mut Gaps,
    extra: impl Fn(&mut Fdt<'_>, u16, &mut Gaps) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let Some(t) = tables.find(b"MCFG", "ACPI MCFG: damaged")? else { return Ok(()) };
    if t.len().saturating_sub(SDT_HEADER_LEN + 8) / 16 > MAX_ECAM {
        return Err("ACPI MCFG: more PCI segments than this application holds");
    }
    let mut ecam = [McfgEntry::default(); MAX_ECAM];
    let n = parse_mcfg(t, &mut ecam);
    for e in &ecam[..n] {
        if !pci::node(f, e, m.bridges, |base, len| banks.device(base, len), |f| extra(f, e.segment, gaps))? {
            gaps.add(b"pci-memory-windows");
        }
    }
    Ok(())
}

/// Closes the tree: its size in the buffer `f` was given.
pub fn finish(f: Fdt<'_>) -> Result<usize, &'static str> {
    f.finish().ok_or("the machine's device tree does not fit")
}
