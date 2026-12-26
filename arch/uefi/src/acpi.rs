// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ACPI's static tables: the root, its pointers, and the MCFG. AML is never run, here or in an application.
//! Every table is read whole, its length bounded and its checksum zero, or not at all.

/// `len` bytes at `pa`, or `None` where that range is not mapped. On the kernel side this is the boot identity map.
pub trait PhysMem {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]>;
}

/// No real table is this large. A bigger length means the header is corrupt.
pub const MAX_TABLE_LEN: usize = 1 << 20;

pub const SDT_HEADER_LEN: usize = 36;

/// The configuration table that is the RSDP of ACPI 2.0 and later.
pub const GUID_ACPI20: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];

pub fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    le32(b, o) as u64 | (le32(b, o + 4) as u64) << 32
}

/// ACPI's checksum is an 8-bit sum. It comes out zero.
pub fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AcpiError {
    /// No `RSD PTR ` at the given address, and the EBDA / BIOS scan found none either.
    NoRsdp,
    /// The RSDP checksum did not come out zero.
    BadRsdp,
    /// The root table could not be read, or its checksum failed.
    BadRoot,
}

/// ECAM window covering one PCI segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct McfgEntry {
    pub base: u64,
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
}

impl McfgEntry {
    /// Each bus occupies 1 MiB of ECAM.
    pub const fn size(&self) -> u64 {
        (self.bus_end as u64 - self.bus_start as u64 + 1) << 20
    }
}

pub fn parse_mcfg(t: &[u8], out: &mut [McfgEntry]) -> usize {
    let mut n = 0;
    let mut o = SDT_HEADER_LEN + 8;
    while o + 16 <= t.len() && n < out.len() {
        let e = McfgEntry { base: le64(t, o), segment: le16(t, o + 8), bus_start: t[o + 10], bus_end: t[o + 11] };
        if e.base != 0 && e.bus_end >= e.bus_start {
            out[n] = e;
            n += 1;
        }
        o += 16;
    }
    n
}

/// The structures of a MADT, each at least its two-byte header. `None` stands for one whose length is a lie, and ends the walk.
pub fn madt_entries(t: &[u8]) -> impl Iterator<Item = Option<&[u8]>> {
    let mut rest = t.get(SDT_HEADER_LEN + 8..).unwrap_or(&[]);
    core::iter::from_fn(move || {
        let len = *rest.get(1)? as usize;
        if len < 2 || len > rest.len() {
            rest = &[];
            return Some(None);
        }
        let (e, tail) = rest.split_at(len);
        rest = tail;
        Some(Some(e))
    })
}

/// The MADT structures of one type, `kind` its number and its length up to the last field read.
pub fn madt_each<'a>(t: &'a [u8], (kind, len): (u8, usize)) -> impl Iterator<Item = Result<&'a [u8], &'static str>> {
    madt_entries(t).filter_map(move |e| match e {
        Some(e) if e[0] != kind => None,
        Some(e) if e.len() >= len => Some(Ok(e)),
        _ => Some(Err("ACPI MADT: a structure whose length is wrong")),
    })
}

/// `(revision, rsdt, xsdt)` when the checksum is zero.
pub fn check_rsdp<M: PhysMem>(mem: &M, pa: u64) -> Result<(u8, u32, u64), AcpiError> {
    let b = mem.read(pa, 20).ok_or(AcpiError::NoRsdp)?;
    if &b[0..8] != b"RSD PTR " {
        return Err(AcpiError::NoRsdp);
    }
    if !checksum_ok(b) {
        return Err(AcpiError::BadRsdp);
    }
    let rev = b[15];
    let rsdt = le32(b, 16);
    if rev >= 2 {
        let b = mem.read(pa, 36).ok_or(AcpiError::BadRsdp)?;
        let len = le32(b, 20) as usize;
        if len < 36 || len > 4096 {
            return Err(AcpiError::BadRsdp);
        }
        let full = mem.read(pa, len).ok_or(AcpiError::BadRsdp)?;
        if !checksum_ok(full) {
            return Err(AcpiError::BadRsdp);
        }
        return Ok((rev, rsdt, le64(b, 24)));
    }
    Ok((rev, rsdt, 0))
}

/// The table at `pa` says it is `signature`, sound or not.
pub fn is_named<M: PhysMem>(mem: &M, pa: u64, signature: &[u8; 4]) -> bool {
    pa != 0 && mem.read(pa, 4).is_some_and(|s| s == signature)
}

pub fn table<M: PhysMem>(mem: &M, pa: u64) -> Option<&[u8]> {
    if pa == 0 {
        return None;
    }
    let h = mem.read(pa, SDT_HEADER_LEN)?;
    let len = le32(h, 4) as usize;
    if len < SDT_HEADER_LEN || len > MAX_TABLE_LEN {
        return None;
    }
    let t = mem.read(pa, len)?;
    if checksum_ok(t) { Some(t) } else { None }
}

/// The XSDT, or the RSDT of a machine without one.
#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub pa: u64,
    pub xsdt: bool,
    pub table: &'a [u8],
}

impl<'a> Root<'a> {
    /// `good_rsdp` gets the RSDP's revision once its checksum passed, before the root is read.
    pub fn find<M: PhysMem>(mem: &'a M, rsdp: u64, good_rsdp: impl FnOnce(u8)) -> Result<Self, AcpiError> {
        let (rev, rsdt, xsdt) = check_rsdp(mem, rsdp)?;
        good_rsdp(rev);
        let (pa, want) = if xsdt != 0 { (xsdt, b"XSDT") } else { (rsdt as u64, b"RSDT") };
        let table = table(mem, pa).filter(|t| t[0..4] == *want).ok_or(AcpiError::BadRoot)?;
        Ok(Self { pa, xsdt: xsdt != 0, table })
    }

    /// The physical address of each table, in the root's order. A trailing partial pointer is no pointer.
    pub fn pointers(&self) -> impl Iterator<Item = u64> + 'a {
        let xsdt = self.xsdt;
        self.table[SDT_HEADER_LEN..]
            .chunks_exact(if xsdt { 8 } else { 4 })
            .map(move |p| if xsdt { le64(p, 0) } else { le32(p, 0) as u64 })
    }
}
