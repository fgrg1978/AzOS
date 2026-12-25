// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The IORT: which SMMU a PCI function's DMA goes through, and which ITS its messages reach, as the `iommu-map` and
//! `msi-map` of its host bridge.

use azos_fdt_write::{unit, Fdt};

use crate::acpi::{le16, le32, le64};
use crate::describe::{Banks, Gaps};

/// As many as the kernel's reader of `iommu-map` takes.
const MAX_ROWS: usize = 16;
const SMMU_HANDLE: u32 = 0x1000;

const ITS_GROUP: u8 = 0;
const ROOT_COMPLEX: u8 = 2;
const SMMU_V1_V2: u8 = 3;
const SMMU_V3: u8 = 4;
const RESERVED_MEMORY: u8 = 6;

const BAD: &str = "ACPI IORT: a node or a mapping whose length is wrong";

/// `len` ids from `input` become those from `output` at the node at offset `target`.
#[derive(Clone, Copy)]
struct Mapping {
    input: u32,
    output: u32,
    len: u32,
    target: usize,
    /// One id of the node's own, whatever comes in.
    single: bool,
}

/// A row of `iommu-map` or `msi-map`: requester ids `rid..rid + len` are `id..` at `handle`.
#[derive(Clone, Copy, Default)]
struct Row {
    rid: u32,
    handle: u32,
    id: u32,
    len: u32,
}

#[derive(Default)]
struct Rows {
    r: [Row; MAX_ROWS],
    n: usize,
}

impl Rows {
    /// Firmware that counts ids where the table wants the count less one makes a range run one into the next: the
    /// start of a range wins. Any other overlap gives one function two ids and is refused.
    fn add(&mut self, mut row: Row) -> Result<(), &'static str> {
        let last = |r: &Row| r.rid + (r.len - 1);
        for o in &mut self.r[..self.n] {
            if row.rid > last(o) || o.rid > last(&row) {
                continue;
            }
            if last(o) == row.rid && o.len > 1 {
                o.len -= 1;
            } else if last(&row) == o.rid && row.len > 1 {
                row.len -= 1;
            } else {
                return Err("ACPI IORT: one PCI function with two ids");
            }
        }
        *self.r.get_mut(self.n).ok_or("ACPI IORT: more ID mappings than the kernel holds")? = row;
        self.n += 1;
        Ok(())
    }

    fn property(&self, f: &mut Fdt<'_>, name: &str) {
        let mut cells = [0u32; 4 * MAX_ROWS];
        for (c, r) in cells.chunks_exact_mut(4).zip(&self.r[..self.n]) {
            c.copy_from_slice(&[r.rid, r.handle, r.id, r.len]);
        }
        if self.n != 0 {
            f.cells(name, &cells[..4 * self.n]);
        }
    }
}

pub struct Iort<'a>(&'a [u8]);

impl<'a> Iort<'a> {
    pub fn new(t: &'a [u8]) -> Result<Self, &'static str> {
        if t.len() < 48 { Err("ACPI IORT: too short") } else { Ok(Iort(t)) }
    }

    /// The node at `at`, whole, and at least as long as what is read of its type.
    fn node(&self, at: usize) -> Result<&'a [u8], &'static str> {
        let head = at.checked_add(16).and_then(|end| self.0.get(at..end)).ok_or(BAD)?;
        let min = match head[0] {
            ITS_GROUP => 24,
            ROOT_COMPLEX => 33,
            SMMU_V3 => 60,
            _ => 16,
        };
        let len = le16(head, 1) as usize;
        at.checked_add(len).filter(|_| len >= min).and_then(|end| self.0.get(at..end)).ok_or(BAD)
    }

    /// Every node with its offset, which is how the table names it.
    fn nodes(&self) -> impl Iterator<Item = Result<(usize, &'a [u8]), &'static str>> + '_ {
        let (mut at, mut left) = (le32(self.0, 40) as usize, le32(self.0, 36));
        core::iter::from_fn(move || {
            left = left.checked_sub(1)?;
            let node = self.node(at);
            let here = at;
            match node {
                Ok(n) => at += n.len(),
                Err(_) => left = 0,
            }
            Some(node.map(|n| (here, n)))
        })
    }

    fn mappings(node: &'a [u8]) -> Result<impl Iterator<Item = Result<Mapping, &'static str>> + 'a, &'static str> {
        let (count, at) = (le32(node, 8) as usize, le32(node, 12) as usize);
        let bytes = count.checked_mul(20).and_then(|n| at.checked_add(n)).and_then(|end| node.get(at..end)).ok_or(BAD)?;
        Ok(bytes.chunks_exact(20).map(|m| {
            let (input, last, output) = (le32(m, 0), le32(m, 4), le32(m, 8));
            let len = last.checked_add(1).ok_or(BAD)?;
            if input.checked_add(last).is_none() || output.checked_add(last).is_none() {
                return Err(BAD);
            }
            Ok(Mapping { input, output, len, target: le32(m, 12) as usize, single: le32(m, 16) & 1 != 0 })
        }))
    }

    /// The phandle of the SMMUv3 at offset `at`.
    fn smmu_handle(&self, at: usize) -> Result<u32, &'static str> {
        for (i, n) in self.nodes().filter(|n| !n.is_ok_and(|(_, n)| n[0] != SMMU_V3)).enumerate() {
            if n?.0 == at {
                return Ok(SMMU_HANDLE + i as u32);
            }
        }
        Err("ACPI IORT: a mapping to no node of the table")
    }

    /// The unit nodes, and what of the units the kernel will not know.
    pub fn units(&self, f: &mut Fdt<'_>, banks: &Banks, gaps: &mut Gaps, spi: impl Fn(u32) -> Option<[u32; 3]>, parent: u32) -> Result<(), &'static str> {
        const CAVIUM: u32 = 2;
        for n in self.nodes() {
            let (at, n) = n?;
            match n[0] {
                SMMU_V3 => {}
                // Memory a device uses since before the kernel: no binding here carries it.
                RESERVED_MEMORY => {
                    gaps.add(b"iommu-reserved-memory");
                    continue;
                }
                _ => continue,
            }
            let (base, len) = (le64(n, 16), if le32(n, 40) == CAVIUM { 0x1_0000 } else { 0x2_0000 });
            banks.device(base, len)?;
            f.begin(unit("iommu", base).bytes());
            f.str("compatible", b"arm,smmu-v3");
            f.reg(base, len);
            f.u32("#iommu-cells", 1);
            f.u32("phandle", self.smmu_handle(at)?);
            let (mut cells, mut names, mut lines) = ([0u32; 12], [&b""[..]; 4], 0);
            for (at, name) in [(44, &b"eventq"[..]), (48, &b"priq"[..]), (56, &b"cmdq-sync"[..]), (52, &b"gerror"[..])] {
                if let Some(line) = spi(le32(n, at)) {
                    cells[3 * lines..3 * lines + 3].copy_from_slice(&line);
                    names[lines] = name;
                    lines += 1;
                }
            }
            if lines != 0 {
                f.u32("interrupt-parent", parent);
                f.cells("interrupts", &cells[..3 * lines]);
                f.strings("interrupt-names", &names[..lines]);
            }
            // The table overrides a unit that wrongly says its walks are not coherent.
            if le32(n, 24) & 1 != 0 {
                f.flag("dma-coherent");
            }
            f.end();
        }
        Ok(())
    }

    /// The first ITS of the group at `at`: a function has one.
    fn its(&self, at: usize, handle: &impl Fn(u32) -> Result<u32, &'static str>) -> Result<u32, &'static str> {
        let n = self.node(at)?;
        if n[0] != ITS_GROUP || le32(n, 16) == 0 {
            return Err("ACPI IORT: messages that reach no ITS");
        }
        handle(le32(n, 20))
    }

    /// The properties of the host bridge of `segment`. `its` gives the phandle of an ITS by its number.
    pub fn bridge(&self, f: &mut Fdt<'_>, segment: u16, gaps: &mut Gaps, its: impl Fn(u32) -> Result<u32, &'static str>) -> Result<(), &'static str> {
        let (mut iommu, mut msi) = (Rows::default(), Rows::default());
        let (mut coherent, mut bits, mut found) = (true, 64u8, false);
        for n in self.nodes() {
            let (_, n) = n?;
            if n[0] != ROOT_COMPLEX || le32(n, 28) != segment as u32 {
                continue;
            }
            found = true;
            coherent &= le32(n, 16) == 1;
            if n[3] >= 1 {
                bits = bits.min(n[32]);
            }
            for m in Self::mappings(n)? {
                let m = m?;
                if m.single {
                    return Err("ACPI IORT: one id for every PCI function");
                }
                match self.node(m.target)?[0] {
                    ITS_GROUP => msi.add(Row { rid: m.input, handle: self.its(m.target, &its)?, id: m.output, len: m.len })?,
                    kind @ (SMMU_V3 | SMMU_V1_V2) => {
                        if kind == SMMU_V3 {
                            iommu.add(Row { rid: m.input, handle: self.smmu_handle(m.target)?, id: m.output, len: m.len })?;
                        } else {
                            gaps.add(b"iommu-kind");
                        }
                        self.behind(&m, &mut msi, &its)?;
                    }
                    _ => return Err("ACPI IORT: a mapping to a node that is no SMMU and no ITS"),
                }
            }
        }
        if !found {
            gaps.add(b"pci-id-maps");
            return Ok(());
        }
        iommu.property(f, "iommu-map");
        msi.property(f, "msi-map");
        if coherent {
            f.flag("dma-coherent");
        } else {
            gaps.add(b"dma-coherence");
        }
        match bits {
            0 => Err("ACPI IORT: a root complex that reaches no memory"),
            1..=63 => {
                let size = 1u64 << bits;
                f.cells("dma-ranges", &[0x0300_0000, 0, 0, 0, 0, (size >> 32) as u32, size as u32]);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The messages of the ids `m` gives an SMMU go through the SMMU's own mappings.
    fn behind(&self, m: &Mapping, msi: &mut Rows, its: &impl Fn(u32) -> Result<u32, &'static str>) -> Result<(), &'static str> {
        for s in Self::mappings(self.node(m.target)?)? {
            let s = s?;
            let lo = m.output.max(s.input);
            let hi = (m.output + (m.len - 1)).min(s.input + (s.len - 1));
            if s.single || lo > hi {
                continue;
            }
            msi.add(Row { rid: m.input + (lo - m.output), handle: self.its(s.target, its)?, id: s.output + (lo - s.input), len: hi - lo + 1 })?;
        }
        Ok(())
    }
}
