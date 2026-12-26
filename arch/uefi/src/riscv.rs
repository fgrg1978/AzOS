// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ACPI tables of a riscv64 machine (MADT, RHCT) as the nodes of a device tree: harts, their ISA, PLIC or
//! IMSIC and APLIC. What the tables do not say plainly refuses the boot by name.

use azos_fdt_write::{unit, Fdt};

use crate::acpi::{le16, le32, le64, madt_each, PhysMem};
use crate::describe::{self, Banks, Console, Gaps, Machine};

/// Contexts the register map of one PLIC has room for (RISC-V PLIC specification, memory map).
const MAX_CONTEXTS: usize = 15872;

const IMSIC_HANDLE: u32 = 1;
/// The wired controllers, in the MADT's order.
const WIRED_HANDLE: u32 = 2;
/// The harts' own controllers, in the MADT's order.
const HART_HANDLE: u32 = 0x100;

/// MADT structure types and lengths.
const RINTC: (u8, usize) = (0x18, 36);
const IMSIC: (u8, usize) = (0x19, 16);
const APLIC: (u8, usize) = (0x1a, 36);
const PLIC: (u8, usize) = (0x1b, 36);

/// Cause of a supervisor external interrupt, and the binding's mark of a context nothing is wired to.
const S_EXTERNAL: u32 = 9;
const UNWIRED: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Hart {
    id: u32,
    uid: u32,
    /// The controller in bits 31:24, its context for this hart's supervisor mode in 15:0.
    external: u32,
    imsic: u64,
}

impl Hart {
    /// `None` for one that is not enabled.
    fn of(e: &[u8]) -> Result<Option<Hart>, &'static str> {
        if le32(e, 4) & 1 == 0 {
            return Ok(None);
        }
        let id = u32::try_from(le64(e, 8)).map_err(|_| "ACPI MADT: a hart id past 32 bits")?;
        Ok(Some(Hart { id, uid: le32(e, 16), external: le32(e, 20), imsic: le64(e, 24) }))
    }

    fn context(&self) -> usize {
        (self.external & 0xffff) as usize
    }
}

/// The enabled harts, read from the MADT each time: a machine may have any number.
struct Harts<'a> {
    madt: &'a [u8],
    n: usize,
}

impl<'a> Harts<'a> {
    fn read(madt: &'a [u8]) -> Result<Self, &'static str> {
        let mut n = 0;
        for e in madt_each(madt, RINTC) {
            n += usize::from(Hart::of(e?)?.is_some());
        }
        if n == 0 { Err("ACPI MADT: no enabled hart") } else { Ok(Harts { madt, n }) }
    }

    /// In the table's order, which numbers their handles.
    fn each(&self) -> impl Iterator<Item = Hart> + 'a {
        madt_each(self.madt, RINTC).filter_map(|e| Hart::of(e.ok()?).ok()?)
    }

    /// `interrupts-extended` of a controller with `places` lines: the hart `at` puts at each, or none.
    fn lines(&self, f: &mut Fdt<'_>, places: usize, at: impl Fn(&Hart) -> Option<usize>) {
        let line = |place| match self.each().enumerate().find(|(_, h)| at(h) == Some(place)) {
            Some((i, _)) => [HART_HANDLE + i as u32, S_EXTERNAL],
            None => [HART_HANDLE, UNWIRED],
        };
        f.cells_from("interrupts-extended", 2 * places, (0..places).flat_map(line));
    }
}

/// What the RHCT says of one hart.
#[derive(Clone, Copy, Default)]
struct Isa<'a> {
    string: &'a [u8],
    mmu: Option<&'static [u8]>,
    /// Zicbom's and Zicboz's block in bytes; 0 when not given.
    cbom: u32,
    cboz: u32,
}

struct Rhct<'a>(&'a [u8]);

impl<'a> Rhct<'a> {
    fn new(t: &'a [u8]) -> Result<Self, &'static str> {
        if t.len() < 56 { Err("ACPI RHCT: too short") } else { Ok(Rhct(t)) }
    }

    fn timebase(&self) -> Result<u64, &'static str> {
        match le64(self.0, 40) {
            0 => Err("ACPI RHCT: no timebase"),
            hz => Ok(hz),
        }
    }

    /// `(type, node)` at `at`, whole and at least `min` bytes.
    fn node(&self, at: usize, min: usize) -> Result<(u16, &'a [u8]), &'static str> {
        const BAD: &str = "ACPI RHCT: a node whose length is wrong";
        let head = at.checked_add(6).and_then(|end| self.0.get(at..end)).ok_or(BAD)?;
        let len = le16(head, 2) as usize;
        let node = at.checked_add(len).filter(|_| len >= min).and_then(|end| self.0.get(at..end)).ok_or(BAD)?;
        Ok((le16(node, 0), node))
    }

    /// Follows the Hart Info node of the processor with this uid.
    fn isa(&self, uid: u32) -> Result<Isa<'a>, &'static str> {
        const HART_INFO: u16 = 0xffff;
        let mut at = le32(self.0, 52) as usize;
        for _ in 0..le32(self.0, 48) {
            let (kind, info) = self.node(at, 6)?;
            at += info.len();
            if kind != HART_INFO {
                continue;
            }
            if info.len() < 12 || info.len() < 12 + 4 * le16(info, 6) as usize {
                return Err("ACPI RHCT: a node whose length is wrong");
            }
            if le32(info, 8) != uid {
                continue;
            }
            let mut out = Isa::default();
            for i in 0..le16(info, 6) as usize {
                self.fact(le32(info, 12 + 4 * i) as usize, &mut out)?;
            }
            return if out.string.is_empty() { Err("ACPI RHCT: a hart with no ISA string") } else { Ok(out) };
        }
        Err("ACPI RHCT: a hart it does not describe")
    }

    fn fact(&self, at: usize, out: &mut Isa<'a>) -> Result<(), &'static str> {
        let (kind, n) = self.node(at, 8)?;
        // A block size is a power of two; past a page it is no cache block.
        let block = |log: u8| if log == 0 || log > 12 { 0 } else { 1u32 << log };
        match kind {
            0 => {
                let text = n.get(8..8 + le16(n, 6) as usize).ok_or("ACPI RHCT: an ISA string past its node")?;
                let text = text.split(|&b| b == 0).next().unwrap_or(&[]);
                if !text.starts_with(b"rv64") || !text.iter().all(|b| b.is_ascii_graphic()) {
                    return Err("ACPI RHCT: an ISA string that is not rv64");
                }
                out.string = text;
            }
            1 if n.len() >= 10 => (out.cbom, out.cboz) = (block(n[7]), block(n[9])),
            2 => {
                out.mmu = match n[7] {
                    0 => Some(&b"riscv,sv39"[..]),
                    1 => Some(&b"riscv,sv48"[..]),
                    2 => Some(&b"riscv,sv57"[..]),
                    _ => None,
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn hart_nodes(f: &mut Fdt<'_>, harts: &Harts<'_>, rhct: &Rhct<'_>) -> Result<(), &'static str> {
    f.begin(b"cpus");
    f.u32("#address-cells", 1);
    f.u32("#size-cells", 0);
    let hz = rhct.timebase()?;
    match u32::try_from(hz) {
        Ok(hz) => f.u32("timebase-frequency", hz),
        Err(_) => f.cells("timebase-frequency", &[(hz >> 32) as u32, hz as u32]),
    }
    for (i, h) in harts.each().enumerate() {
        let isa = rhct.isa(h.uid)?;
        f.begin(unit("cpu", h.id as u64).bytes());
        f.str("device_type", b"cpu");
        f.str("compatible", b"riscv");
        f.u32("reg", h.id);
        f.str("riscv,isa", isa.string);
        if let Some(mmu) = isa.mmu {
            f.str("mmu-type", mmu);
        }
        for (name, bytes) in [("riscv,cbom-block-size", isa.cbom), ("riscv,cboz-block-size", isa.cboz)] {
            if bytes != 0 {
                f.u32(name, bytes);
            }
        }
        f.begin(b"interrupt-controller");
        f.str("compatible", b"riscv,cpu-intc");
        controller(f, 1, HART_HANDLE + i as u32);
        f.end();
        f.end();
    }
    f.end();
    Ok(())
}

fn controller(f: &mut Fdt<'_>, cells: u32, handle: u32) {
    f.flag("interrupt-controller");
    f.u32("#interrupt-cells", cells);
    f.u32("phandle", handle);
}

/// The supervisor-level IMSICs. The kernel finds a hart's file by the hart's number, from one base, so any other layout is refused.
fn imsic_node(f: &mut Fdt<'_>, e: &[u8], harts: &Harts<'_>, banks: &Banks) -> Result<(), &'static str> {
    const LAYOUT: &str = "ACPI MADT: IMSIC files that do not follow the hart numbers from 0";
    let (ids, guests, group) = (le16(e, 8), e[12], e[14]);
    if ids == 0 || guests > 8 || group != 0 {
        return Err("ACPI MADT: an IMSIC shape the kernel does not drive");
    }
    let stride = 0x1000u64 << guests;
    let base = harts.each().find(|h| h.id == 0).ok_or(LAYOUT)?.imsic;
    for h in harts.each() {
        if base.checked_add(h.id as u64 * stride) != Some(h.imsic) {
            return Err(LAYOUT);
        }
        // As many harts as files: a number past the count is a hole, and one given twice leaves a hole.
        if h.id as usize >= harts.n || harts.each().filter(|other| other.id == h.id).count() != 1 {
            return Err(LAYOUT);
        }
    }
    let len = harts.n as u64 * stride;
    banks.device(base, len)?;
    f.begin(unit("interrupt-controller", base).bytes());
    f.str("compatible", b"riscv,imsics");
    f.reg(base, len);
    controller(f, 0, IMSIC_HANDLE);
    f.flag("msi-controller");
    f.u32("#msi-cells", 0);
    harts.lines(f, harts.n, |h| Some(h.id as usize));
    f.u32("riscv,num-ids", ids as u32);
    f.u32("riscv,guest-index-bits", guests as u32);
    f.end();
    Ok(())
}

/// The supervisor-level APLIC, which turns wired lines into messages for the IMSICs.
fn aplic_node(f: &mut Fdt<'_>, e: &[u8], handle: u32, banks: &Banks) -> Result<(), &'static str> {
    let (base, len) = (le64(e, 24), le32(e, 32) as u64);
    banks.device(base, len)?;
    f.begin(unit("interrupt-controller", base).bytes());
    f.str("compatible", b"riscv,aplic");
    f.reg(base, len);
    controller(f, 2, handle);
    f.u32("msi-parent", IMSIC_HANDLE);
    f.u32("riscv,num-sources", le16(e, 18) as u32);
    f.end();
    Ok(())
}

fn plic_node(f: &mut Fdt<'_>, e: &[u8], handle: u32, harts: &Harts<'_>, banks: &Banks) -> Result<(), &'static str> {
    let (base, len) = (le64(e, 24), le32(e, 20) as u64);
    banks.device(base, len)?;
    let id = e[3] as u32;
    let context = |h: &Hart| (h.external >> 24 == id).then(|| h.context());
    let mut n = 0;
    for at in harts.each().filter_map(|h| context(&h)) {
        if at >= MAX_CONTEXTS {
            return Err("ACPI MADT: a PLIC context past what a PLIC has");
        }
        if harts.each().filter(|h| context(h) == Some(at)).count() != 1 {
            return Err("ACPI MADT: two harts on one PLIC context");
        }
        n = n.max(at + 1);
    }
    f.begin(unit("plic", base).bytes());
    f.strings("compatible", &[b"sifive,plic-1.0.0", b"riscv,plic0"]);
    f.reg(base, len);
    controller(f, 1, handle);
    f.u32("#address-cells", 0);
    f.u32("riscv,ndev", le16(e, 12) as u32);
    harts.lines(f, n, context);
    f.end();
    Ok(())
}

/// The wired controllers of the machine: APLICs if there are IMSICs, else PLICs.
struct Wired<'a> {
    madt: &'a [u8],
    msi: bool,
}

impl Wired<'_> {
    fn nodes(&self, f: &mut Fdt<'_>, harts: &Harts<'_>, banks: &Banks) -> Result<(), &'static str> {
        let mut any = false;
        for (i, e) in madt_each(self.madt, if self.msi { APLIC } else { PLIC }).enumerate() {
            let (e, handle) = (e?, WIRED_HANDLE + i as u32);
            any = true;
            if self.msi {
                aplic_node(f, e, handle, banks)?;
            } else {
                plic_node(f, e, handle, harts, banks)?;
            }
        }
        match (any, madt_each(self.madt, APLIC).next()) {
            (true, _) => Ok(()),
            (false, Some(_)) if !self.msi => Err("ACPI MADT: an APLIC without IMSICs, which the kernel does not drive"),
            _ => Err("ACPI MADT: no controller for wired interrupts"),
        }
    }

    /// A global interrupt as the controller that has it takes it: level, active high.
    fn line(&self, f: &mut Fdt<'_>, gsi: u32) -> Result<(), &'static str> {
        for (i, e) in madt_each(self.madt, if self.msi { APLIC } else { PLIC }).enumerate() {
            let e = e?;
            let (first, count) = if self.msi { (le32(e, 20), le16(e, 18)) } else { (le32(e, 32), le16(e, 12)) };
            let Some(source) = gsi.checked_sub(first).filter(|&s| s != 0 && s <= count as u32) else { continue };
            f.u32("interrupt-parent", WIRED_HANDLE + i as u32);
            let cells = [source, 4];
            f.cells("interrupts", &cells[..if self.msi { 2 } else { 1 }]);
            return Ok(());
        }
        Err("ACPI SPCR: an interrupt no controller has")
    }
}

/// The whole tree in `out`: its size, and what the kernel will not learn from it.
pub fn tree<M: PhysMem>(m: &Machine<'_, M>, out: &mut [u8]) -> Result<(usize, Gaps), &'static str> {
    let tables = m.tables()?;
    let banks = Banks::read(m.map, m.stride).map_err(|_| "a memory map with no RAM, or with more banks than the kernel holds")?;
    let madt = tables.find(b"APIC", "ACPI MADT: damaged")?.ok_or("ACPI MADT: absent")?;
    let rhct = Rhct::new(tables.find(b"RHCT", "ACPI RHCT: damaged")?.ok_or("ACPI RHCT: absent")?)?;
    let mut gaps = Gaps::default();
    let console = Console::read(tables.find(b"SPCR", "ACPI SPCR: damaged")?, &mut gaps)?;
    let harts = Harts::read(madt)?;
    let imsic = madt_each(madt, IMSIC).next().transpose()?;
    let wired = Wired { madt, msi: imsic.is_some() };

    let mut fdt = Fdt::new(out);
    let f = &mut fdt;
    describe::root(f, &[b"azos,acpi-machine"]);
    banks.nodes(f);
    hart_nodes(f, &harts, &rhct)?;
    if let Some(e) = imsic {
        imsic_node(f, e, &harts, &banks)?;
    }
    wired.nodes(f, &harts, &banks)?;
    if let Some(c) = &console {
        c.node(f, &banks, |f, gsi| wired.line(f, gsi))?;
    }
    describe::pci(f, m, &tables, &banks, &mut gaps, |f, _, _| {
        if wired.msi {
            f.u32("msi-parent", IMSIC_HANDLE);
        }
        Ok(())
    })?;
    // `_CCA` is AML, and no static table of this ISA says it.
    gaps.add(b"dma-coherence");
    tables.tpm(&mut gaps);
    describe::chosen(f, m.rsdp, console.as_ref(), &gaps);
    Ok((describe::finish(fdt)?, gaps))
}
